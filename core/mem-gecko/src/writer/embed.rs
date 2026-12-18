//! The embedding a belief write carries: computed before the write transaction opens,
//! on the blocking pool, and dropped with a warning when it cannot be had.

use std::sync::Arc;

use gecko_extension_api::{DateTime, EpistemicError, GraphWrite, MemId, validate_vector};
use tracing::warn;

use super::MemWriter;
use crate::tql::{self, BELIEF_EMBEDDING_DIM};

/// Why a belief write carries no embedding.
enum Skipped {
    /// The embedder cannot embed without a download.
    NotReady,
    /// The embedder failed.
    Embed(EpistemicError),
    /// The vector is not one a `belief-embedding` stores.
    Refused(EpistemicError),
}

impl MemWriter {
    /// The embedding of `text` and the id of the model that produced it, for a belief
    /// write to carry. `None` when the writer has no embedder, and, with a warning,
    /// when the embedder is not ready, fails or panics, or returns a vector
    /// `validate_vector` refuses: the belief then commits without the pair.
    pub(super) async fn embed_for_write(&self, text: &str) -> Option<(Vec<f32>, String)> {
        let embedder = Arc::clone(self.embedder.as_ref()?);
        let text = text.to_owned();
        let joined = tokio::task::spawn_blocking(move || {
            if !embedder.is_ready() {
                return Err(Skipped::NotReady);
            }
            let v = embedder.embed_document(&text).map_err(Skipped::Embed)?;
            validate_vector(&v, BELIEF_EMBEDDING_DIM).map_err(Skipped::Refused)?;
            Ok((v, embedder.model_id().to_owned()))
        })
        .await;
        match joined {
            Ok(Ok(pair)) => Some(pair),
            Ok(Err(Skipped::NotReady)) => {
                warn!("belief embedding skipped: the embedding model is not ready");
                None
            }
            Ok(Err(Skipped::Embed(e))) => {
                warn!(error = %e, "belief embedding skipped: the embedder failed");
                None
            }
            Ok(Err(Skipped::Refused(e))) => {
                warn!(error = %e, "belief embedding skipped: the vector was refused");
                None
            }
            Err(e) => {
                warn!(error = %e, "belief embedding skipped: the embedding task failed");
                None
            }
        }
    }

    /// The ops that give belief `id`, drafted with `text` and a world window ending at
    /// `valid_to`, its embedding pair: none when the window had already ended by the
    /// writer's clock or [`embed_for_write`](Self::embed_for_write) yields nothing.
    pub(super) async fn belief_embedding_ops(
        &self,
        id: &MemId,
        text: &str,
        valid_to: Option<DateTime>,
    ) -> Vec<GraphWrite> {
        if valid_to.is_some_and(|vt| vt <= self.clock.now()) {
            return Vec::new();
        }
        match self.embed_for_write(text).await {
            Some((v, model)) => tql::embedding_ops(id, v, &model),
            None => Vec::new(),
        }
    }
}
