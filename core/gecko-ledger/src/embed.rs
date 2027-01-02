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

/// Embeds `texts` in one blocking task, returning one `Option<Embedding>` per text in order.
/// Any text the embedder cannot embed logs a warning and yields `None`.
pub(crate) async fn embed_many(
    embedder: Option<&Arc<dyn Embedder>>,
    texts: Vec<String>,
) -> Vec<Option<Embedding>> {
    let count = texts.len();
    if count == 0 {
        return Vec::new();
    }
    let Some(embedder) = embedder else {
        return vec![None; count];
    };
    let embedder = Arc::clone(embedder);
    let embedded = tokio::task::spawn_blocking(move || {
        if !embedder.is_ready() {
            warn!(
                error = "the model is not ready",
                count, "beliefs are written without embeddings"
            );
            return vec![None; count];
        }
        let model = embedder.model_id().to_owned();
        texts
            .into_iter()
            .map(|text| {
                let result = embedder.embed_document(&text).and_then(|vector| {
                    validate_vector(&vector, DIM)?;
                    Ok(Embedding {
                        vector,
                        model: model.clone(),
                    })
                });
                result
                    .inspect_err(|e| warn!(error = %e, "a belief is written without its embedding"))
                    .ok()
            })
            .collect()
    })
    .await;
    match embedded {
        Ok(results) => results,
        Err(panic) => {
            warn!(error = %panic, count, "beliefs are written without embeddings");
            vec![None; count]
        }
    }
}
