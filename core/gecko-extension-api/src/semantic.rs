//! Embedder + semantic-index contract, and the coarse pre-filter metadata.
//!
//! These traits are **sync** and deliberately minimal so a native TypeDB vector
//! backend is a drop-in replacement later (invariant 8: the index is a pure,
//! rebuildable retrieval accelerator, never a source of truth).

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::error::EpistemicError;
use crate::ids::{ActorId, ConceptId, DateTime};

// Module-local alias so the trait signatures read exactly like the plan.
type Result<T> = std::result::Result<T, EpistemicError>;

/// Kebab-cased, round-trippable enum mirroring a schema `@values(...)` set.
macro_rules! kebab_enum {
    ($(#[$meta:meta])* $name:ident { $( $variant:ident => $s:literal ),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum $name {
            $( #[doc = $s] $variant ),+
        }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: [Self; [$($s),+].len()] = [$(Self::$variant),+];

            /// The canonical kebab-case string — this is the contract the mem
            /// schema's `@values(...)` mirrors.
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

kebab_enum! {
    /// Visibility scope of a belief (mirrors the schema `visibility @values`).
    Visibility {
        Private => "private",
        Team => "team",
        Shared => "shared",
    }
}

kebab_enum! {
    /// Lifecycle state of a belief (mirrors the schema `belief-state @values`).
    BeliefState {
        Asserted => "asserted",
        Retracted => "retracted",
        Superseded => "superseded",
    }
}

kebab_enum! {
    /// How entrenched (defeasible) a belief is (mirrors the schema
    /// `entrenchment @values`, highest→lowest: axiom > user-stated > tool-derived >
    /// inferred > llm). Governs invariant 7: a lower-entrenchment belief is
    /// structurally forbidden from superseding a higher-entrenchment one.
    Entrenchment {
        Axiom => "axiom",
        UserStated => "user-stated",
        ToolDerived => "tool-derived",
        Inferred => "inferred",
        Llm => "llm",
    }
}

impl Entrenchment {
    /// The tier a fresh belief derived by `method` takes.
    pub fn for_method(method: crate::DerivationMethod) -> Entrenchment {
        use crate::DerivationMethod as M;
        match method {
            M::HumanAssertion => Self::UserStated,
            M::LlmSynthesis => Self::Llm,
            M::TypeJoin
            | M::Cardinality
            | M::FunctionalDependency
            | M::TypeDbFunction
            | M::ExternalTool => Self::ToolDerived,
        }
    }

    /// Entrenchment strength: **higher is more entrenched** (`axiom` = 4 … `llm` = 0),
    /// the @values order. A supersede is forbidden when the new belief's strength is
    /// *below* the old belief's (invariant 7).
    pub fn strength(&self) -> u8 {
        match self {
            Self::Axiom => 4,
            Self::UserStated => 3,
            Self::ToolDerived => 2,
            Self::Inferred => 1,
            Self::Llm => 0,
        }
    }
}

/// Coarse, denormalized pre-filter carried alongside a vector in the index so ANN
/// does not return obviously-gateable candidates. **Best-effort, never
/// authoritative** — real gating happens in TypeDB after the fetch (invariant 8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterMeta {
    pub owner: ActorId,
    pub visibility: Visibility,
    pub belief_state: BeliefState,
    pub valid_from: DateTime,
}

/// Produces embedding vectors for text.
///
/// BGE-style models require an asymmetric prefix on queries vs documents; that
/// asymmetry is enforced **on the trait** so the recall and index-upsert paths
/// cannot drift. Implementors override
/// [`embed_query`](Embedder::embed_query) / [`embed_document`](Embedder::embed_document);
/// [`embed`](Embedder::embed) defaults to the document side.
pub trait Embedder: Send + Sync {
    /// Model identity, recorded in the index header for versioning.
    fn model_id(&self) -> &str;

    /// Embedding dimensionality.
    fn dim(&self) -> usize;

    /// Embeds text as a **query** (applies the query-side prefix).
    fn embed_query(&self, text: &str) -> Result<Vec<f32>>;

    /// Embeds text as a **document** (applies the document-side prefix).
    fn embed_document(&self, text: &str) -> Result<Vec<f32>>;

    /// Embeds text for storage. Defaults to the document side; the index-upsert
    /// path always embeds documents.
    fn embed(&self, text: &str) -> Result<Vec<f32>> {
        self.embed_document(text)
    }
}

/// A swappable approximate-nearest-neighbour index over belief embeddings.
///
/// Stores only `(embedding, concept_id, coarse FilterMeta)` and answers one
/// question: which concept-ids are semantically near a query. Every hit is then
/// fetched + gated in TypeDB (invariant 8).
pub trait SemanticIndex: Send + Sync {
    /// Inserts or replaces the vector + pre-filter for `id`.
    fn upsert(&self, id: ConceptId, v: &[f32], meta: FilterMeta) -> Result<()>;

    /// Inserts or replaces many vectors, persisting durable state at most once for
    /// the whole batch. Bulk-load paths (startup reconciliation) use
    /// this so a load of `n` vectors costs one persist rather than `n`. The default
    /// applies each item via [`upsert`](Self::upsert); impls that persist per call
    /// should override it to defer persistence until the batch completes.
    fn upsert_many(&self, items: Vec<(ConceptId, Vec<f32>, FilterMeta)>) -> Result<()> {
        for (id, v, meta) in items {
            self.upsert(id, &v, meta)?;
        }
        Ok(())
    }

    /// Removes `id`'s vector (e.g. on supersession).
    fn remove(&self, id: ConceptId) -> Result<()>;

    /// Removes many vectors, persisting durable state at most once for the batch.
    /// The default applies each id via [`remove`](Self::remove).
    fn remove_many(&self, ids: Vec<ConceptId>) -> Result<()> {
        for id in ids {
            self.remove(id)?;
        }
        Ok(())
    }

    /// The concept-ids the index holds with their pre-filters, for reconciling it
    /// with the graph. `None` means the backend keeps itself in step with the graph,
    /// so callers skip the diff; the default is `None`.
    fn held(&self) -> Option<HashMap<ConceptId, FilterMeta>> {
        None
    }

    /// The concept-ids of [`held`](Self::held). Defaults to its keys; an impl that
    /// can list its ids without cloning their pre-filters may override it.
    fn ids(&self) -> Option<HashSet<ConceptId>> {
        self.held().map(|held| held.into_keys().collect())
    }

    /// Returns up to `k` nearest concept-ids with similarity scores.
    fn query(&self, v: &[f32], k: usize, pre: &FilterMeta) -> Result<Vec<(ConceptId, f32)>>;

    /// Model identity; must match the [`Embedder`]'s or the index needs a rebuild.
    fn model_id(&self) -> &str;

    /// Number of live vectors currently held. A self-managed index (no
    /// [`ids`](Self::ids)) that reports `0` is rebuilt in full at startup. Defaults
    /// to `0` for trivial/no-op impls.
    fn len(&self) -> usize {
        0
    }

    /// Whether the index holds no live vectors (see [`len`](Self::len)).
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drops all vectors, returning the index to an empty state (retaining its
    /// model identity). Startup reconciliation calls this on a model change before
    /// replaying the graph's current-state embeddables. Defaults to a no-op.
    fn reset(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn for_method_maps_every_method() {
        use crate::DerivationMethod as M;
        let expect = [
            (M::TypeJoin, Entrenchment::ToolDerived),
            (M::Cardinality, Entrenchment::ToolDerived),
            (M::FunctionalDependency, Entrenchment::ToolDerived),
            (M::TypeDbFunction, Entrenchment::ToolDerived),
            (M::ExternalTool, Entrenchment::ToolDerived),
            (M::HumanAssertion, Entrenchment::UserStated),
            (M::LlmSynthesis, Entrenchment::Llm),
        ];
        assert_eq!(expect.len(), M::ALL.len());
        for (m, e) in expect {
            assert_eq!(Entrenchment::for_method(m), e, "{}", m.as_str());
        }
    }

    #[test]
    fn visibility_roundtrips() {
        for v in [Visibility::Private, Visibility::Team, Visibility::Shared] {
            assert_eq!(Visibility::from_str(v.as_str()), Some(v));
        }
        assert_eq!(Visibility::from_str("nonsense"), None);
    }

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
    fn belief_state_strings_are_the_schema_contract() {
        assert_eq!(BeliefState::Superseded.as_str(), "superseded");
        assert_eq!(Visibility::Private.as_str(), "private");
    }
}
