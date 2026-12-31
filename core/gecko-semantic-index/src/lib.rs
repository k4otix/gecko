//! # gecko-semantic-index
//!
//! The embedders behind GECKO's semantic recall: a deterministic hash-based
//! [`StubEmbedder`] and, under the `real-embedder` feature, the candle-backed
//! `CandleEmbedder`, both implementing the [`Embedder`] contract from
//! `gecko-extension-api`, plus the model acquisition in [`fetch`]. The vectors they
//! produce are stored and searched in TypeDB itself; this crate holds no index.
//!
//! [`Embedder`]: gecko_extension_api::Embedder

// The crate reports progress through return values and callbacks; a stray print
// would corrupt a caller's `--json` stdout.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

mod embedder;
pub mod fetch;

// Compiled with the tests of every build, so they run without candle.
#[cfg(any(test, feature = "real-embedder"))]
mod idle;

#[cfg(feature = "real-embedder")]
mod candle_embedder;

#[cfg(feature = "real-embedder")]
pub use candle_embedder::CandleEmbedder;
pub use embedder::StubEmbedder;

/// The BGE query-side prefix. Prepended on the query side only (never the
/// document side) so query and document embeddings of the same text
/// deterministically differ, mirroring the asymmetry BGE-style models require.
/// Shared by [`StubEmbedder`] and, under the `real-embedder` feature,
/// `CandleEmbedder` — hoisted here (always compiled) so the exact wording can't
/// drift between the two.
pub(crate) const QUERY_PREFIX: &str = "Represent this sentence for searching relevant passages: ";

/// L2-normalizes `v`, returning a unit vector (cosine-ready). A degenerate
/// all-zero vector maps to a fixed unit vector so downstream cosine math never
/// sees NaN. Shared by [`StubEmbedder`] and, under the `real-embedder` feature,
/// `CandleEmbedder`.
pub(crate) fn l2_normalize(mut v: Vec<f32>) -> Vec<f32> {
    let norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in &mut v {
            *x /= norm;
        }
    } else if !v.is_empty() {
        v[0] = 1.0;
    }
    v
}

#[cfg(test)]
mod tests {
    use super::l2_normalize;

    #[test]
    fn l2_normalize_yields_unit_vectors() {
        let v = l2_normalize(vec![3.0, 4.0]);
        let norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-6);
        // Zero vector → fixed unit vector (NaN-free).
        let z = l2_normalize(vec![0.0, 0.0, 0.0]);
        assert_eq!(z[0], 1.0);
        assert!(z.iter().all(|x| x.is_finite()));
    }
}
