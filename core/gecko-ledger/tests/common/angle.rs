//! An embedder whose similarities a test chooses.

use std::collections::HashMap;
use std::sync::Arc;

use gecko_extension_api::{Embedder, EpistemicError, GraphStore, GraphValue, GraphWrite};
use gecko_ledger::Ledger;

use super::Db;

const DIM: usize = 1024;

/// The text whose similarity to every other is the one a test chose for that other.
pub const QUERY: &str = "the query";

/// The model an [`AngleEmbedder`] goes by.
pub const MODEL: &str = "angle";

/// Embeds each text it was given as similar to [`QUERY`] as chosen, and fails on any other.
pub struct AngleEmbedder(HashMap<String, f64>);

impl AngleEmbedder {
    pub fn new<'a>(similarities: impl IntoIterator<Item = (&'a str, f64)>) -> Arc<Self> {
        let chosen = similarities
            .into_iter()
            .chain([(QUERY, 1.0)])
            .map(|(text, similarity)| (text.to_owned(), similarity))
            .collect();
        Arc::new(Self(chosen))
    }
}

/// A unit vector whose cosine with that of similarity 1 is `similarity`.
fn vector(similarity: f64) -> Vec<f32> {
    let mut vector = vec![0.0; DIM];
    vector[0] = similarity as f32;
    vector[1] = (1.0 - similarity * similarity).sqrt() as f32;
    vector
}

impl Embedder for AngleEmbedder {
    fn model_id(&self) -> &str {
        MODEL
    }

    fn dim(&self) -> usize {
        DIM
    }

    fn embed_query(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.embed_document(text)
    }

    fn embed_document(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        let similarity = self.0.get(text).ok_or_else(|| {
            EpistemicError::Embedding(format!("no similarity was chosen for `{text}`"))
        })?;
        Ok(vector(*similarity))
    }
}

impl Db {
    /// A ledger whose embedder knows `similarities`.
    pub fn ledger_with(&self, similarities: &[(&str, f64)]) -> Ledger {
        let embedder = AngleEmbedder::new(similarities.iter().copied());
        Ledger::new(self.store.clone(), Some(embedder))
    }

    /// Gives each belief the embedding, by `model`, of a text that is so similar to [`QUERY`].
    pub async fn embed(&self, model: &str, similarities: &[(&str, f64)]) {
        let vectors = similarities
            .iter()
            .map(|(id, similarity)| (*id, vector(*similarity)));
        self.embed_vectors(model, vectors).await;
    }

    /// Gives each belief the embedding `vector` by `model`.
    pub async fn embed_vectors<'a>(
        &self,
        model: &str,
        vectors: impl IntoIterator<Item = (&'a str, Vec<f32>)>,
    ) {
        let op = GraphWrite::single(
            "given $id: string, $model: string, $vector: vector(1024, \"float32\");
             match $b isa belief, has concept-id == $id;
             insert $b has belief-embedding == $vector, has embedding-model == $model;",
            vec!["id".into(), "model".into(), "vector".into()],
            Vec::new(),
        );
        let rows = vectors
            .into_iter()
            .map(|(id, vector)| {
                vec![
                    GraphValue::from(id),
                    GraphValue::from(model),
                    GraphValue::Vector(vector),
                ]
            })
            .collect();
        let op = GraphWrite { rows, ..op }.expecting(1);
        self.store.write(&[op]).await.expect("embed the beliefs");
    }
}
