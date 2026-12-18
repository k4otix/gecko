//! The needs-rebuild count and the rebuild that settles it: every live belief holds
//! an embedding from the writer's model, and no other belief holds one (invariant 8:
//! the embeddings are derived data, rebuilt from the beliefs' text).

use std::sync::Arc;

use gecko_extension_api::{Embedder, EpistemicError, GraphWrite, MemId, validate_vector};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::warn;

use super::{MemWriter, Result, count_field, required_str};
use crate::tql::{self, BELIEF_EMBEDDING_DIM};

/// The most beliefs one rebuild batch reads, embeds and writes.
const BATCH: usize = 64;

/// The beliefs whose embedding a rebuild would change.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EmbeddingStatus {
    /// Live beliefs holding no embedding.
    pub missing: u64,
    /// Live beliefs holding an embedding another model produced.
    pub mismatched: u64,
    /// Beliefs no longer live that still hold an embedding.
    pub stale: u64,
}

impl EmbeddingStatus {
    /// Whether a rebuild would change any belief's embedding.
    pub fn needs_rebuild(&self) -> bool {
        self.missing + self.mismatched + self.stale > 0
    }
}

/// What a rebuild attempted. Each count is of writes attempted, not of embeddings
/// changed: a guarded write that a concurrent change made moot still counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EmbeddingRebuild {
    /// Live beliefs given a fresh embedding.
    pub reembedded: u64,
    /// Beliefs no longer live whose embedding was deleted.
    pub pruned: u64,
    /// Beliefs the embedder could not embed, left as they were.
    pub failures: u64,
}

/// One rebuild candidate: a live belief and the text it embeds.
struct Candidate {
    id: MemId,
    text: String,
}

impl MemWriter {
    /// The needs-rebuild counts against `model` at the writer's now.
    pub async fn embedding_status(&self, model: &str) -> Result<EmbeddingStatus> {
        let (q, v, r) = tql::embedding_status_read(self.clock.now(), model);
        let docs = self.graph.read(&q, &v, &r).await?;
        let [doc] = docs.as_slice() else {
            return Err(EpistemicError::Storage(format!(
                "the embedding status read returned {} documents, not one",
                docs.len()
            )));
        };
        Ok(EmbeddingStatus {
            missing: count_field(doc, "missing")?,
            mismatched: count_field(doc, "mismatched")?,
            stale: count_field(doc, "stale")?,
        })
    }

    /// Re-embeds, with the writer's embedder, every live belief holding no embedding
    /// or one another model produced (every live belief when `force`), then deletes
    /// the embedding of every belief no longer live. Each batch is read, embedded on
    /// the blocking pool and written in one transaction whose guards skip a belief
    /// that changed liveness after its read. The embedder may download its model when
    /// its configuration allows.
    ///
    /// The run's first embedding is a probe: when the embedder fails on it, the
    /// rebuild returns that error having written nothing, so an unusable model is one
    /// error. After it, a belief the embedder cannot embed, or whose vector
    /// `validate_vector` refuses, is counted in `failures` and left as it was. An
    /// error after a batch has committed says what the committed batches did; the
    /// rebuild is idempotent, so running it again finishes the work.
    pub async fn rebuild_embeddings(&self, force: bool) -> Result<EmbeddingRebuild> {
        let embedder = self.embedder.clone().ok_or_else(|| {
            EpistemicError::InvalidInput(
                "rebuilding embeddings needs an embedder: set `[semantic_index] enabled = true`"
                    .into(),
            )
        })?;
        let mut done = EmbeddingRebuild::default();
        match self.rebuild_into(embedder, force, &mut done).await {
            Ok(()) => Ok(done),
            Err(e) if done.reembedded + done.pruned > 0 => Err(after_commits(e, &done)),
            Err(e) => Err(e),
        }
    }

    /// The rebuild's batches, each committed batch counted into `done`.
    async fn rebuild_into(
        &self,
        embedder: Arc<dyn Embedder>,
        force: bool,
        done: &mut EmbeddingRebuild,
    ) -> Result<()> {
        let model = embedder.model_id().to_owned();
        let mut after = String::new();
        let mut probe = true;
        loop {
            let (q, v, r) =
                tql::embedding_candidates_read(self.clock.now(), &model, &after, BATCH, force);
            let batch = candidates(&self.graph.read(&q, &v, &r).await?)?;
            let Some(last) = batch.last() else { break };
            after = last.id.0.clone();
            let full = batch.len() == BATCH;

            let (embedded, failures) = embed_batch(Arc::clone(&embedder), batch, probe).await?;
            probe = false;
            done.failures += failures;
            if !embedded.is_empty() {
                let count = embedded.len() as u64;
                let ops: Vec<GraphWrite> = embedded
                    .into_iter()
                    .flat_map(|(id, e)| tql::replace_embedding_ops(&id, e, &model))
                    .collect();
                self.graph.write(&ops).await?;
                done.reembedded += count;
            }
            if !full {
                break;
            }
        }

        let mut after = String::new();
        loop {
            let (q, v, r) = tql::stale_embeddings_read(self.clock.now(), &after, BATCH);
            let docs = self.graph.read(&q, &v, &r).await?;
            let ids = docs
                .iter()
                .map(|d| required_str(d, "id").map(MemId))
                .collect::<Result<Vec<_>>>()?;
            let Some(last) = ids.last() else { break };
            after = last.0.clone();
            let ops: Vec<GraphWrite> = ids.iter().map(tql::drop_embedding_if_ended_op).collect();
            self.graph.write(&ops).await?;
            done.pruned += ids.len() as u64;
            if ids.len() < BATCH {
                break;
            }
        }
        Ok(())
    }
}

/// `e`, its message saying what the batches committed before it did.
fn after_commits(e: EpistemicError, done: &EmbeddingRebuild) -> EpistemicError {
    let note = |m: String| {
        format!(
            "{m} (earlier rebuild batches committed {} re-embedded and {} pruned; running \
             the rebuild again is safe)",
            done.reembedded, done.pruned
        )
    };
    match e {
        EpistemicError::Storage(m) => EpistemicError::Storage(note(m)),
        EpistemicError::Unreachable(m) => EpistemicError::Unreachable(note(m)),
        EpistemicError::Embedding(m) => EpistemicError::Embedding(note(m)),
        EpistemicError::Index(m) => EpistemicError::Index(note(m)),
        EpistemicError::InvalidInput(m) => EpistemicError::InvalidInput(note(m)),
        other => other,
    }
}

/// The candidates a rebuild read returned, one per belief.
fn candidates(docs: &[Value]) -> Result<Vec<Candidate>> {
    let mut out: Vec<Candidate> = Vec::with_capacity(docs.len());
    for d in docs {
        let id = MemId(required_str(d, "id")?);
        if out.iter().all(|c| c.id != id) {
            out.push(Candidate {
                id,
                text: required_str(d, "text")?,
            });
        }
    }
    Ok(out)
}

/// Embeds `batch` on the blocking pool: the embeddings `validate_vector` accepts, and
/// the count of beliefs that got none, each logged. When `probe`, an embedder error
/// on the batch's first belief, or a panic in the task, is returned instead. Otherwise
/// a panicked task counts the whole batch as failures.
async fn embed_batch(
    embedder: Arc<dyn Embedder>,
    batch: Vec<Candidate>,
    probe: bool,
) -> Result<(Vec<(MemId, Vec<f32>)>, u64)> {
    let size = batch.len() as u64;
    let joined = tokio::task::spawn_blocking(move || {
        let mut embedded = Vec::with_capacity(batch.len());
        let mut failures = 0;
        for (i, c) in batch.into_iter().enumerate() {
            let v = match embedder.embed_document(&c.text) {
                Ok(v) => v,
                Err(e) if probe && i == 0 => return Err(e),
                Err(e) => {
                    warn!(belief = %c.id.0, error = %e, "rebuild could not embed a belief");
                    failures += 1;
                    continue;
                }
            };
            match validate_vector(&v, BELIEF_EMBEDDING_DIM) {
                Ok(()) => embedded.push((c.id, v)),
                Err(e) => {
                    warn!(belief = %c.id.0, error = %e, "rebuild refused a belief's vector");
                    failures += 1;
                }
            }
        }
        Ok((embedded, failures))
    })
    .await;
    match joined {
        Ok(result) => result,
        Err(e) if probe => Err(EpistemicError::Embedding(format!(
            "the rebuild embedding probe failed: {e}"
        ))),
        Err(e) => {
            warn!(error = %e, "a rebuild embedding task failed");
            Ok((Vec::new(), size))
        }
    }
}
