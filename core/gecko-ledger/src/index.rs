//! The embedding pairs as a whole: how many are missing or wrong, and the rebuild that settles
//! it. They are derived data, so a rebuild moves no head and changes nothing that is believed.

use std::sync::Arc;

use gecko_extension_api::{DateTime, Embedder, EpistemicError, GraphWrite, MemId, validate_vector};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::warn;

use crate::embed::{DIM, Embedding};
use crate::{Ledger, Result, head, row, tql};

/// The most beliefs one batch of a rebuild reads, embeds and writes.
const BATCH: usize = 64;

/// The beliefs whose embedding a rebuild would change. A belief should have one while it holds
/// or may hold later, and when a person retracted it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EmbeddingStatus {
    /// Beliefs that should have an embedding and have none.
    pub missing: u64,
    /// Beliefs whose embedding another model produced.
    pub mismatched: u64,
    /// Beliefs that should have no embedding and have one.
    pub stale: u64,
}

impl EmbeddingStatus {
    /// Whether a rebuild would change any belief's embedding.
    pub fn needs_rebuild(&self) -> bool {
        self.missing + self.mismatched + self.stale > 0
    }
}

/// What a rebuild attempted. Each count is of writes attempted, not of embeddings changed: one
/// that a concurrent write made moot still counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EmbeddingRebuild {
    /// Beliefs given a fresh embedding.
    pub reembedded: u64,
    /// Beliefs that should have no embedding, whose embedding was removed.
    pub pruned: u64,
    /// Beliefs the embedder could not embed, left as they were.
    pub failures: u64,
}

/// A belief to embed.
struct Candidate {
    id: MemId,
    text: String,
}

impl Ledger {
    /// How many embeddings are missing, another model's than `model`, or stale at `now`.
    pub async fn embedding_status(&self, model: &str, now: DateTime) -> Result<EmbeddingStatus> {
        let docs = tql::index::status_read(model, now)
            .run(&*self.store)
            .await?;
        let [doc] = docs.as_slice() else {
            return Err(EpistemicError::Storage(format!(
                "the embedding status has {} documents, not one",
                docs.len()
            )));
        };
        Ok(EmbeddingStatus {
            missing: row::count(doc, "missing")?,
            mismatched: row::count(doc, "mismatched")?,
            stale: row::count(doc, "stale")?,
        })
    }

    /// Embeds every belief that should have an embedding at `now` and has none by the ledger's
    /// embedder, or with `force` every one that should have any, and then removes those of
    /// beliefs that should have none. The embedder may download its model when it is configured to.
    ///
    /// Each batch is one transaction, which skips a belief that has ended since it was read.
    /// When the very first text cannot be embedded, the model is unusable: its error is
    /// returned and nothing was written. After that, a belief that cannot be embedded is
    /// counted and left as it was. An error behind a committed batch says what was committed;
    /// running the rebuild again finishes the work.
    pub async fn rebuild_embeddings(&self, force: bool, now: DateTime) -> Result<EmbeddingRebuild> {
        let Some(embedder) = &self.embedder else {
            return Err(EpistemicError::InvalidInput(
                "rebuilding embeddings needs an embedder, and this ledger has none".into(),
            ));
        };
        let mut done = EmbeddingRebuild::default();
        let rebuilt = match self.reembed(embedder, force, now, &mut done).await {
            Ok(()) => self.prune(now, &mut done).await,
            failed => failed,
        };
        match rebuilt {
            Ok(()) => Ok(done),
            Err(e) if done.reembedded + done.pruned > 0 => Err(after_commits(e, &done)),
            Err(e) => Err(e),
        }
    }

    async fn reembed(
        &self,
        embedder: &Arc<dyn Embedder>,
        force: bool,
        now: DateTime,
        done: &mut EmbeddingRebuild,
    ) -> Result<()> {
        let model = (!force).then(|| embedder.model_id());
        let mut after = String::new();
        let mut probe = true;
        loop {
            let batch: Vec<Candidate> = tql::index::candidates_read(model, now, &after, BATCH)
                .run(&*self.store)
                .await?
                .iter()
                .map(candidate)
                .collect::<Result<_>>()?;
            let Some(last) = batch.last() else {
                return Ok(());
            };
            after = last.id.0.clone();
            let size = batch.len();

            let embedded = embed_batch(Arc::clone(embedder), batch, probe).await?;
            probe = false;
            done.failures += (size - embedded.len()) as u64;
            if !embedded.is_empty() {
                let ops: Vec<GraphWrite> = embedded
                    .iter()
                    .map(|(id, embedding)| tql::index::embed_op(id, embedding, now))
                    .collect();
                head::commit_beside(&*self.store, &ops).await?;
                done.reembedded += embedded.len() as u64;
            }
            if size < BATCH {
                return Ok(());
            }
        }
    }

    async fn prune(&self, now: DateTime, done: &mut EmbeddingRebuild) -> Result<()> {
        let mut after = String::new();
        loop {
            let docs = tql::index::stale_read(now, &after, BATCH)
                .run(&*self.store)
                .await?;
            let Some(last) = docs.last() else {
                return Ok(());
            };
            after = row::string(last, "id")?.to_owned();
            let ops: Vec<GraphWrite> = docs
                .iter()
                .map(|doc| Ok(tql::index::prune_op(&row::string(doc, "id")?.into(), now)))
                .collect::<Result<_>>()?;
            head::commit_beside(&*self.store, &ops).await?;
            done.pruned += ops.len() as u64;
            if ops.len() < BATCH {
                return Ok(());
            }
        }
    }
}

fn candidate(doc: &Value) -> Result<Candidate> {
    Ok(Candidate {
        id: row::string(doc, "id")?.into(),
        text: row::string(doc, "text")?.to_owned(),
    })
}

/// `e`, its message saying what the batches committed before it did.
fn after_commits(e: EpistemicError, done: &EmbeddingRebuild) -> EpistemicError {
    let note = |message: String| {
        format!(
            "{message} (earlier batches of the rebuild committed {} re-embedded and {} pruned; \
             running it again is safe)",
            done.reembedded, done.pruned
        )
    };
    match e {
        EpistemicError::Storage(m) => EpistemicError::Storage(note(m)),
        EpistemicError::Unreachable(m) => EpistemicError::Unreachable(note(m)),
        EpistemicError::Contended(m) => EpistemicError::Contended(note(m)),
        other => other,
    }
}

/// Embeds `batch` on the blocking pool and returns the embeddings a belief can have; what kept
/// a belief from getting one is logged. When `probe`, a failure over the first belief, or of
/// the whole task, is returned instead.
async fn embed_batch(
    embedder: Arc<dyn Embedder>,
    batch: Vec<Candidate>,
    probe: bool,
) -> Result<Vec<(MemId, Embedding)>> {
    let task = tokio::task::spawn_blocking(move || {
        let mut embedded = Vec::with_capacity(batch.len());
        for (i, Candidate { id, text }) in batch.into_iter().enumerate() {
            let vector = embedder.embed_document(&text).and_then(|vector| {
                validate_vector(&vector, DIM)?;
                Ok(vector)
            });
            match vector {
                Ok(vector) => {
                    let model = embedder.model_id().to_owned();
                    embedded.push((id, Embedding { vector, model }));
                }
                Err(e) if probe && i == 0 => return Err(e),
                Err(e) => warn!(belief = %id, error = %e, "a rebuild could not embed a belief"),
            }
        }
        Ok(embedded)
    });
    match task.await {
        Ok(embedded) => embedded,
        Err(panic) if probe => Err(EpistemicError::Embedding(format!(
            "the first batch of the rebuild failed: {panic}"
        ))),
        Err(panic) => {
            warn!(error = %panic, "a rebuild could not embed a batch");
            Ok(Vec::new())
        }
    }
}
