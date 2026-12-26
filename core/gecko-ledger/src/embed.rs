//! The embedding a belief is written with. It is derived data, so whatever keeps it from
//! being computed is a warning and the belief is written without it.

use std::sync::Arc;

use gecko_extension_api::{Embedder, EpistemicError, validate_vector};
use tracing::warn;

/// The width of a stored `belief-embedding`.
pub(crate) const DIM: usize = 1024;

/// A belief's embedding pair.
#[derive(Debug, Clone)]
pub(crate) struct Embedding {
    pub(crate) vector: Vec<f32>,
    /// The id of the model that produced it.
    pub(crate) model: String,
}

/// Embeds the text of a belief on the blocking pool, or warns and returns `None` when the
/// embedder is not ready, fails, panics or gives a vector the schema cannot store. Call it
/// before the transaction opens and once per operation, not once per attempt.
pub(crate) async fn embed(embedder: Option<&Arc<dyn Embedder>>, text: &str) -> Option<Embedding> {
    let embedder = Arc::clone(embedder?);
    let text = text.to_owned();
    let embedded = tokio::task::spawn_blocking(move || {
        if !embedder.is_ready() {
            return Err(EpistemicError::Embedding("the model is not ready".into()));
        }
        let vector = embedder.embed_document(&text)?;
        validate_vector(&vector, DIM)?;
        Ok(Embedding {
            vector,
            model: embedder.model_id().to_owned(),
        })
    })
    .await
    .unwrap_or_else(|panic| Err(EpistemicError::Embedding(panic.to_string())));
    embedded
        .inspect_err(|e| warn!(error = %e, "a belief is written without its embedding"))
        .ok()
}
