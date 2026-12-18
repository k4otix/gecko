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
    /// that stopped being live after its read. A belief the embedder cannot embed is
    /// counted in `failures` and left as it was. The embedder may download its model
    /// when its configuration allows.
    pub async fn rebuild_embeddings(&self, force: bool) -> Result<EmbeddingRebuild> {
        let embedder = self.embedder.clone().ok_or_else(|| {
            EpistemicError::InvalidInput(
                "rebuilding embeddings needs an embedder: set `[semantic_index] enabled = true`"
                    .into(),
            )
        })?;
        let model = embedder.model_id().to_owned();
        let mut done = EmbeddingRebuild::default();

        let mut after = String::new();
        loop {
            let (q, v, r) =
                tql::embedding_candidates_read(self.clock.now(), &model, &after, BATCH, force);
            let batch = candidates(&self.graph.read(&q, &v, &r).await?)?;
            let Some(last) = batch.last() else { break };
            after = last.id.0.clone();
            let full = batch.len() == BATCH;

            let (embedded, failures) = embed_batch(Arc::clone(&embedder), batch).await;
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
            let ops: Vec<GraphWrite> = ids.iter().map(tql::drop_embedding_op).collect();
            self.graph.write(&ops).await?;
            done.pruned += ids.len() as u64;
            if ids.len() < BATCH {
                break;
            }
        }
        Ok(done)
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
/// the count of beliefs that got none, each logged. A panicked task fails the whole
/// batch.
async fn embed_batch(
    embedder: Arc<dyn Embedder>,
    batch: Vec<Candidate>,
) -> (Vec<(MemId, Vec<f32>)>, u64) {
    let size = batch.len() as u64;
    let joined = tokio::task::spawn_blocking(move || {
        let mut embedded = Vec::with_capacity(batch.len());
        let mut failures = 0;
        for c in batch {
            let v = embedder
                .embed_document(&c.text)
                .and_then(|v| validate_vector(&v, BELIEF_EMBEDDING_DIM).map(|()| v));
            match v {
                Ok(v) => embedded.push((c.id, v)),
                Err(e) => {
                    warn!(belief = %c.id.0, error = %e, "rebuild could not embed a belief");
                    failures += 1;
                }
            }
        }
        (embedded, failures)
    })
    .await;
    joined.unwrap_or_else(|e| {
        warn!(error = %e, "a rebuild embedding task failed");
        (Vec::new(), size)
    })
}
