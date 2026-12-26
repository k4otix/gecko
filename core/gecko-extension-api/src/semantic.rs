//! The embedder contract, vector validation, and the state of a belief.

use serde::{Deserialize, Serialize};

use crate::error::EpistemicError;

// Module-local alias so the trait signatures read exactly like the plan.
type Result<T> = std::result::Result<T, EpistemicError>;

/// A round-trippable enum of kebab-case strings.
macro_rules! kebab_enum {
    ($(#[$meta:meta])* $name:ident { $( $(#[$vmeta:meta])* $variant:ident => $s:literal ),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum $name {
            $( #[doc = $s] #[doc = ""] $(#[$vmeta])* $variant ),+
        }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: [Self; [$($s),+].len()] = [$(Self::$variant),+];

            /// The canonical kebab-case string.
            pub fn as_str(&self) -> &'static str {
                match self {
                    $( Self::$variant => $s ),+
                }
            }

            /// Parses the canonical kebab-case string. `None` on an unknown value.
            // Intentionally an inherent method, not `std::str::FromStr` (no `Err`
            // type is warranted — unknown values are just `None`).
            #[allow(clippy::should_implement_trait)]
            pub fn from_str(s: &str) -> Option<Self> {
                match s {
                    $( $s => Some(Self::$variant), )+
                    _ => None,
                }
            }
        }
    };
}
pub(crate) use kebab_enum;

kebab_enum! {
    /// The lifecycle state of a belief, as reads report it.
    BeliefState {
        Asserted => "asserted",
        Retracted => "retracted",
        Superseded => "superseded",
    }
}

/// Produces embedding vectors for text.
///
/// BGE-style models require an asymmetric prefix on queries vs documents; that
/// asymmetry is enforced **on the trait** so the recall and belief-write paths
/// cannot drift. Implementors override
/// [`embed_query`](Embedder::embed_query) / [`embed_document`](Embedder::embed_document);
/// [`embed`](Embedder::embed) defaults to the document side.
pub trait Embedder: Send + Sync {
    /// Model identity, stamped on each stored embedding.
    fn model_id(&self) -> &str;

    /// Embedding dimensionality.
    fn dim(&self) -> usize;

    /// Embeds text as a **query** (applies the query-side prefix).
    fn embed_query(&self, text: &str) -> Result<Vec<f32>>;

    /// Embeds text as a **document** (applies the document-side prefix).
    fn embed_document(&self, text: &str) -> Result<Vec<f32>>;

    /// Embeds text for storage. Defaults to the document side; the belief-write
    /// path always embeds documents.
    fn embed(&self, text: &str) -> Result<Vec<f32>> {
        self.embed_document(text)
    }

    /// Whether an embed can run without a download. Call only from blocking code:
    /// an implementor may read the filesystem.
    fn is_ready(&self) -> bool {
        true
    }

    /// Whether two texts that mean nearly the same get nearly the same vector. A stand-in
    /// that hashes words says no, and nothing is then concluded from a high similarity.
    fn is_semantic(&self) -> bool {
        true
    }
}

/// The smallest squared norm the cosine distance computes soundly: below it the
/// `f32` products underflow into subnormals, whose rounding pushes the cosine past 1
/// and trips the distance's sanity assertion.
const MIN_SQUARED_NORM: f64 = 1e-30;

/// Checks that `v` has `dim` components, each of whose square is finite in `f32`,
/// and a squared norm of at least [`MIN_SQUARED_NORM`]. The cosine distance
/// multiplies components in `f32` before widening, so a finite but huge component
/// (`1e38`) would overflow to infinity and a tiny one lose its precision. A zero
/// vector has no cosine direction at all.
pub fn validate_vector(v: &[f32], dim: usize) -> Result<()> {
    if v.len() != dim {
        return Err(EpistemicError::Index(format!(
            "dimension mismatch: index dim {dim}, vector dim {}",
            v.len()
        )));
    }
    if let Some(i) = v.iter().position(|x| !(x * x).is_finite()) {
        return Err(EpistemicError::Index(format!(
            "vector component {i} is {}, outside the finite range the cosine distance needs",
            v[i]
        )));
    }
    let n2: f64 = v.iter().map(|&x| f64::from(x) * f64::from(x)).sum();
    if n2 == 0.0 {
        return Err(EpistemicError::Index(
            "vector has zero norm; cosine distance is undefined".into(),
        ));
    }
    if n2 < MIN_SQUARED_NORM {
        return Err(EpistemicError::Index(format!(
            "vector squared norm {n2:e} is too small for the cosine distance"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod vector_tests {
    use super::*;
    use proptest::prelude::*;

    const DIM: usize = 4;

    /// A vector `validate_vector` accepts: finite components and a non-zero norm.
    fn valid_vector() -> impl Strategy<Value = Vec<f32>> {
        proptest::collection::vec(-4.0f32..4.0, DIM).prop_filter("a non-zero norm", |v| {
            v.iter().map(|&x| f64::from(x) * f64::from(x)).sum::<f64>() >= 1e-30
        })
    }

    /// A vector it refuses: the wrong length, a non-finite component, a component
    /// whose square overflows `f32`, a zero vector, or a squared norm below the floor.
    fn invalid_vector() -> impl Strategy<Value = Vec<f32>> {
        prop_oneof![
            Just(vec![1.0; DIM - 1]),
            Just(vec![1.0; DIM + 1]),
            Just(vec![f32::NAN, 0.0, 0.0, 0.0]),
            Just(vec![0.0, f32::INFINITY, 0.0, 0.0]),
            Just(vec![1e38, 0.0, 0.0, 0.0]),
            Just(vec![1e-20; DIM]),
            Just(vec![0.0; DIM]),
        ]
    }

    fn valid(v: &[f32]) -> bool {
        let n2: f64 = v.iter().map(|&x| f64::from(x) * f64::from(x)).sum();
        v.len() == DIM && v.iter().all(|x| (x * x).is_finite()) && n2 >= 1e-30
    }

    #[test]
    fn refuses_each_invalid_shape_with_an_index_error() {
        let bad: [Vec<f32>; 5] = [
            vec![1.0, 0.0],
            vec![f32::NAN, 0.0, 0.0, 0.0],
            vec![f32::INFINITY, 0.0, 0.0, 0.0],
            vec![1e38, 0.0, 0.0, 0.0],
            vec![4.57e-23; 4],
        ];
        for v in &bad {
            assert!(matches!(
                validate_vector(v, DIM),
                Err(EpistemicError::Index(_))
            ));
        }
    }

    #[test]
    fn a_zero_vector_is_refused_as_zero_norm() {
        let err = validate_vector(&[0.0; DIM], DIM).unwrap_err();
        assert!(err.to_string().contains("zero norm"), "{err}");
    }

    #[test]
    fn a_unit_vector_is_accepted() {
        assert!(validate_vector(&[1.0, 0.0, 0.0, 0.0], DIM).is_ok());
    }

    proptest! {
        #[test]
        fn valid_vectors_pass(v in valid_vector()) {
            prop_assert!(validate_vector(&v, DIM).is_ok());
        }

        #[test]
        fn invalid_vectors_are_refused(v in invalid_vector()) {
            prop_assert!(!valid(&v));
            prop_assert!(validate_vector(&v, DIM).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn belief_state_roundtrips() {
        for s in [
            BeliefState::Asserted,
            BeliefState::Retracted,
            BeliefState::Superseded,
        ] {
            assert_eq!(BeliefState::from_str(s.as_str()), Some(s));
        }
        assert_eq!(BeliefState::from_str("nonsense"), None);
    }

    #[test]
    fn belief_state_strings_are_kebab_case() {
        assert_eq!(BeliefState::Superseded.as_str(), "superseded");
    }
}
