//! An embedder for timings: its similarities are compared, as a model's are, and say nothing.

use gecko_extension_api::{Embedder, EpistemicError};

pub const MODEL: &str = "scattered";

/// Embeds each text as a vector of its own, which looks random and is always the same.
pub struct Scattered;

pub fn scattered(text: &str) -> Vec<f32> {
    let mut state = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    let mut vector: Vec<f32> = (0..1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % 2_001) as f32 - 1_000.0
        })
        .collect();
    let norm = vector.iter().map(|x| x * x).sum::<f32>().sqrt();
    vector.iter_mut().for_each(|x| *x /= norm);
    vector
}

impl Embedder for Scattered {
    fn model_id(&self) -> &str {
        MODEL
    }

    fn dim(&self) -> usize {
        1024
    }

    fn embed_query(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.embed_document(text)
    }

    fn embed_document(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        Ok(scattered(text))
    }
}
