//! The host-mediated epistemic write/read contract.
//!
//! [`EpistemicWriter`] is the **exclusive** belief-write path (invariant 2): every
//! method takes a host-minted [`RunContext`], so every belief write is
//! run-id-stamped and attributable. mem-gecko implements these traits; the engine
//! hands mem's impls to sandbox host-fn injection. Signatures here are the stable
//! contract.

use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::belief_edge::Carry;
use crate::error::EpistemicError;
use crate::ids::{DateTime, MemId};
use crate::provenance::RunContext;
use crate::semantic::{Entrenchment, Visibility};

// Module-local alias so the trait signatures read exactly like the plan.
type Result<T> = std::result::Result<T, EpistemicError>;

/// How a belief was derived. Governs the provable/probabilistic grading of
/// invariant 7 and mirrors the schema's `derivation-method @values(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DerivationMethod {
    /// Type-enforced join. **Provable.**
    TypeJoin,
    /// Cardinality constraint. **Provable.**
    Cardinality,
    /// Functional dependency. **Provable.**
    FunctionalDependency,
    /// A persisted TypeDB function. Varies.
    TypeDbFunction,
    /// An external tool result. Varies.
    ExternalTool,
    /// A human assertion. Varies.
    HumanAssertion,
    /// LLM synthesis. **Probabilistic** (confidence < 1.0, cannot supersede
    /// higher-entrenchment beliefs).
    LlmSynthesis,
}

impl DerivationMethod {
    /// The canonical kebab-case string — the contract the mem schema's
    /// `derivation-method @values(...)` mirrors.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TypeJoin => "type-join",
            Self::Cardinality => "cardinality",
            Self::FunctionalDependency => "functional-dependency",
            Self::TypeDbFunction => "type-db-function",
            Self::ExternalTool => "external-tool",
            Self::HumanAssertion => "human-assertion",
            Self::LlmSynthesis => "llm-synthesis",
        }
    }

    /// Every derivation method, in declaration order.
    pub const ALL: [DerivationMethod; 7] = [
        Self::TypeJoin,
        Self::Cardinality,
        Self::FunctionalDependency,
        Self::TypeDbFunction,
        Self::ExternalTool,
        Self::HumanAssertion,
        Self::LlmSynthesis,
    ];

    /// Parses the canonical kebab-case string. `None` on an unknown value.
    // Intentionally an inherent method, not `std::str::FromStr` (no `Err` type
    // is warranted — unknown values are just `None`).
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == s)
    }

    /// `true` for the type-enforced derivations that may carry confidence 1.0
    /// (invariant 7): [`TypeJoin`](Self::TypeJoin),
    /// [`Cardinality`](Self::Cardinality),
    /// [`FunctionalDependency`](Self::FunctionalDependency).
    pub fn provable(&self) -> bool {
        matches!(
            self,
            Self::TypeJoin | Self::Cardinality | Self::FunctionalDependency
        )
    }

    /// `true` for derivations structurally forbidden from confidence 1.0 —
    /// currently [`LlmSynthesis`](Self::LlmSynthesis).
    pub fn probabilistic(&self) -> bool {
        matches!(self, Self::LlmSynthesis)
    }
}

/// A draft episode (episodic tier): an observation to be recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodeDraft {
    /// The observation text.
    pub text: String,
    /// When the observed event actually occurred (bitemporal event-time).
    pub event_time: DateTime,
    /// When it entered the system (bitemporal ingest-time).
    pub ingest_time: DateTime,
}

/// A draft belief (belief tier): a contested/derived/revisable claim, owned by the
/// actor of the run that writes it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BeliefDraft {
    /// The claim text (also the text the index embeds).
    pub text: String,
    /// Visibility scope. `None` takes the writer's default: `private` on assert, the
    /// replaced belief's on supersede.
    #[serde(default)]
    pub visibility: Option<Visibility>,
    /// Optional confidence in `[0.0, 1.0]`; provable methods may reach 1.0.
    pub confidence: Option<f64>,
    /// Optional explicit entrenchment tier. On assert it is the tier to write: it may
    /// not rank above the derivation method's tier, except that a human assertion may
    /// claim `axiom`, and `None` takes the method's tier. On
    /// [`supersede`](EpistemicWriter::supersede) it is the new belief's entrenchment,
    /// and the invariant-7 guard rejects it when it ranks *below* the belief it would
    /// replace; `None` inherits the old belief's tier (a revision preserves
    /// entrenchment).
    #[serde(default)]
    pub entrenchment: Option<Entrenchment>,
    /// Start of the world-time window; `None` is the run's `occurred_at`.
    #[serde(default)]
    pub valid_from: Option<DateTime>,
    /// End of the world-time window (exclusive); `None` is open-ended.
    #[serde(default)]
    pub valid_to: Option<DateTime>,
}

/// Where a superseding belief's tier comes from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SupersedeTier {
    /// The writer's policy decides: the old belief's tier, or `llm` under a tier cap.
    #[default]
    Inherit,
    /// This tier, named directly.
    Entrenchment(Entrenchment),
    /// The tier of this derivation method, which the writer's policy must allow.
    Method(DerivationMethod),
}

impl SupersedeTier {
    /// The tier the draft names and the method the writer checks.
    pub fn parts(self) -> (Option<Entrenchment>, Option<DerivationMethod>) {
        match self {
            Self::Inherit => (None, None),
            Self::Entrenchment(e) => (Some(e), None),
            Self::Method(m) => (Some(Entrenchment::for_method(m)), Some(m)),
        }
    }
}

/// How a supersede relates the new belief to the old one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum SupersedeMode {
    /// The world changed at the new belief's `valid_from` (default `occurred_at`):
    /// the old belief keeps holding up to that instant.
    #[default]
    WorldChange,
    /// The old belief was wrong for its whole window; the new belief replaces it.
    Correction,
}

impl SupersedeMode {
    /// The canonical kebab-case string: `"world-change"` or `"correction"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WorldChange => "world-change",
            Self::Correction => "correction",
        }
    }

    /// Parses the canonical kebab-case string. `None` on an unknown value.
    // An inherent method, like `DerivationMethod::from_str`: an unknown value is
    // just `None`.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        [Self::WorldChange, Self::Correction]
            .into_iter()
            .find(|m| m.as_str() == s)
    }
}

/// The outcome of a supersede: the new belief and the mode applied. A world change
/// effective at the old belief's own start is applied as a correction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Superseded {
    /// The new belief.
    pub id: MemId,
    /// The mode the supersede was applied as.
    pub mode: SupersedeMode,
}

/// How a belief's holding at one world time changed between two system times.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KnowledgeChange {
    /// Believed then, not believed now (retracted or corrected).
    Dropped,
    /// Believed now, not believed then (learned late).
    Added,
}

/// The resolved outcome of a recorded prediction (calibration flywheel).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// The prediction held.
    Confirmed,
    /// The prediction was refuted.
    Refuted,
    /// The prediction could not be resolved either way.
    Inconclusive,
}

/// A recall request against the epistemic reader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecallQuery {
    /// The natural-language query text (embedded for the present-state path).
    pub text: String,
    /// World time to recall at; with no `known_at`, current knowledge about it
    /// ([`believed_at`](EpistemicReader::believed_at)). Setting either time makes
    /// recall an as-of read that **skips the semantic index entirely** (invariant 8 —
    /// the index is present-state only); both `None` is present-state recall.
    #[serde(default)]
    pub as_of: Option<DateTime>,
    /// System time to recall as recorded at
    /// ([`believed_as_of`](EpistemicReader::believed_as_of)); alone, it is also the
    /// world time. `None` is current knowledge.
    #[serde(default)]
    pub known_at: Option<DateTime>,
}

impl RecallQuery {
    /// A present-state recall over `text` (no as-of constraint).
    pub fn now(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            as_of: None,
            known_at: None,
        }
    }
}

/// A budget bounding how much context recall may return.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextBudget {
    /// Maximum number of chunks to return.
    pub max_chunks: usize,
}

/// A unit of recalled context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Chunk {
    /// The source memory node.
    pub id: MemId,
    /// The recalled text.
    pub text: String,
    /// Retrieval similarity score (episodic provenance, never a derivation).
    pub score: f32,
}

/// The exclusive, host-mediated belief-write path.
///
/// Every method is stamped by the host-minted [`RunContext`]; sandbox code cannot
/// forge or omit provenance (invariant 2).
#[async_trait]
pub trait EpistemicWriter: Send + Sync {
    /// Records an episode in the episodic tier.
    async fn observe(&self, ctx: &RunContext, ep: EpisodeDraft) -> Result<MemId>;

    /// Asserts a new belief backed by `evidence`, derived via `method`.
    async fn assert_belief(
        &self,
        ctx: &RunContext,
        b: BeliefDraft,
        evidence: &[MemId],
        method: DerivationMethod,
    ) -> Result<MemId>;

    /// Supersedes `old` with a new belief, recording the lineage and `reason`. A
    /// [`WorldChange`](SupersedeMode::WorldChange) ends `old` at the new belief's
    /// `valid_from`; a [`Correction`](SupersedeMode::Correction) withdraws `old`'s
    /// whole window, and a draft giving neither bound inherits it. Returns the new
    /// belief and the mode applied.
    async fn supersede(
        &self,
        ctx: &RunContext,
        old: MemId,
        new: BeliefDraft,
        reason: &str,
        mode: SupersedeMode,
    ) -> Result<Superseded> {
        self.supersede_with(ctx, old, new, reason, mode, None, Carry::default())
            .await
    }

    /// [`supersede`](EpistemicWriter::supersede) for a new belief derived by
    /// `method`: before any I/O, the writer's policy refuses a method it does not
    /// allow, a draft with no tier takes the method's tier, and an explicit tier
    /// above the method's ceiling is refused. `None` names no method, and the draft's
    /// tier alone applies. What `carry` names is kept in the same transaction.
    #[expect(
        clippy::too_many_arguments,
        reason = "each input is a distinct part of the supersede"
    )]
    async fn supersede_with(
        &self,
        ctx: &RunContext,
        old: MemId,
        new: BeliefDraft,
        reason: &str,
        mode: SupersedeMode,
        method: Option<DerivationMethod>,
        carry: Carry,
    ) -> Result<Superseded>;

    /// Withdraws belief `id` with no replacement, recording the caller, the run and
    /// `reason`, and ending every interval it is currently believed over. Returns
    /// the beliefs that rested on it (its blast radius) that the caller can see and
    /// that are still current, sorted by id. The radius crosses a supersession marked
    /// [`same_claim`](Carry::same_claim): it counts what rested on a belief this one
    /// replaced so, and what replaced a dependent so.
    async fn retract(
        &self,
        ctx: &RunContext,
        id: MemId,
        reason: Option<&str>,
    ) -> Result<Vec<MemId>>;

    /// Records a contradiction among `claims`, minting an anomaly.
    async fn contest(&self, ctx: &RunContext, claims: &[MemId]) -> Result<crate::ids::AnomalyId>;

    /// Records that `resting` depends on `assumptions` (assumption graph). The resting
    /// item and every assumption must be visible to `ctx.actor`, and the edge is
    /// stamped with the actor, the run and `ctx.occurred_at`.
    async fn rests_on(&self, ctx: &RunContext, resting: MemId, assumptions: &[MemId])
    -> Result<()>;

    /// Records a probability `p` predicted for belief `b`.
    async fn record_prediction(&self, ctx: &RunContext, b: MemId, p: f64) -> Result<()>;

    /// Resolves a previously recorded prediction on `b`.
    async fn resolve_prediction(&self, ctx: &RunContext, b: MemId, outcome: Outcome) -> Result<()>;

    /// If this writer is ALSO an [`EpistemicReader`] (mem's `MemWriter` is), returns
    /// it as one so the host can wire the sandbox **reader** bridge (`mem.recall`)
    /// from the same object and the same shared per-run scratch — this is what lets
    /// a recall and a later `assert_belief` in one run correlate. Write-only
    /// writers keep the default `None`, and `mem.recall` stays unavailable for them.
    fn as_epistemic_reader(self: Arc<Self>) -> Option<Arc<dyn EpistemicReader>> {
        None
    }
}

/// The read side of the epistemic substrate.
#[async_trait]
pub trait EpistemicReader: Send + Sync {
    /// Retrieves relevant context for `q` within `budget` (present-state; may use
    /// the index).
    async fn recall(
        &self,
        ctx: &RunContext,
        q: RecallQuery,
        budget: ContextBudget,
    ) -> Result<Vec<Chunk>>;

    /// Walks the derivation chain backing belief `b`.
    async fn derivation_chain(&self, b: MemId) -> Result<Vec<MemId>>;

    /// The beliefs visible to `ctx.actor` that are currently believed to hold at
    /// world time `at` (a currently believed interval contains it), newest start of
    /// that interval first — routes through TypeDB's temporal path, never the index
    /// (invariant 8).
    async fn believed_at(&self, ctx: &RunContext, at: DateTime) -> Result<Vec<MemId>>;

    /// The beliefs visible to `ctx.actor` that, as recorded at system time `tt`, held
    /// at world time `vt`, newest start of the answering interval first; never the
    /// index (invariant 8).
    async fn believed_as_of(
        &self,
        ctx: &RunContext,
        vt: DateTime,
        tt: DateTime,
    ) -> Result<Vec<MemId>>;

    /// The beliefs visible to `ctx.actor` whose holding at world time `vt` differs
    /// between what was recorded at system time `tt` and what is believed now, sorted
    /// by id.
    async fn knowledge_diff(
        &self,
        ctx: &RunContext,
        vt: DateTime,
        tt: DateTime,
    ) -> Result<Vec<(MemId, KnowledgeChange)>>;

    /// The memory items undermined by retracting memory item `retracted`: everything
    /// reachable from it through `rests-on` (assumption to resting) and derivation
    /// (source to derived) edges.
    async fn blast_radius(&self, retracted: MemId) -> Result<Vec<MemId>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_method_roundtrips_all_seven() {
        let all = [
            DerivationMethod::TypeJoin,
            DerivationMethod::Cardinality,
            DerivationMethod::FunctionalDependency,
            DerivationMethod::TypeDbFunction,
            DerivationMethod::ExternalTool,
            DerivationMethod::HumanAssertion,
            DerivationMethod::LlmSynthesis,
        ];
        assert_eq!(all.len(), 7);
        for m in all {
            assert_eq!(DerivationMethod::from_str(m.as_str()), Some(m));
        }
        assert_eq!(DerivationMethod::from_str("no-such-method"), None);
    }

    #[test]
    fn derivation_method_strings_are_kebab_contract() {
        assert_eq!(DerivationMethod::TypeJoin.as_str(), "type-join");
        assert_eq!(
            DerivationMethod::FunctionalDependency.as_str(),
            "functional-dependency"
        );
        assert_eq!(
            DerivationMethod::TypeDbFunction.as_str(),
            "type-db-function"
        );
        assert_eq!(DerivationMethod::LlmSynthesis.as_str(), "llm-synthesis");
    }

    #[test]
    fn supersede_mode_roundtrips_and_defaults_to_world_change() {
        for m in [SupersedeMode::WorldChange, SupersedeMode::Correction] {
            assert_eq!(SupersedeMode::from_str(m.as_str()), Some(m));
        }
        assert_eq!(SupersedeMode::default(), SupersedeMode::WorldChange);
        assert_eq!(SupersedeMode::WorldChange.as_str(), "world-change");
        assert_eq!(SupersedeMode::from_str("World-Change"), None);
    }

    #[test]
    fn supersede_mode_and_knowledge_change_serialize_kebab_case() {
        for m in [SupersedeMode::WorldChange, SupersedeMode::Correction] {
            assert_eq!(serde_json::to_value(m).unwrap(), m.as_str());
            assert_eq!(
                serde_json::from_value::<SupersedeMode>(m.as_str().into()).unwrap(),
                m
            );
        }
        assert_eq!(
            serde_json::to_value(KnowledgeChange::Dropped).unwrap(),
            "dropped"
        );
        assert_eq!(
            serde_json::to_value(KnowledgeChange::Added).unwrap(),
            "added"
        );
    }

    #[test]
    fn provable_classifier_matches_invariant_7() {
        assert!(DerivationMethod::TypeJoin.provable());
        assert!(DerivationMethod::Cardinality.provable());
        assert!(DerivationMethod::FunctionalDependency.provable());
        assert!(!DerivationMethod::LlmSynthesis.provable());
        assert!(!DerivationMethod::HumanAssertion.provable());
    }

    #[test]
    fn probabilistic_classifier_flags_llm_synthesis() {
        assert!(DerivationMethod::LlmSynthesis.probabilistic());
        assert!(!DerivationMethod::TypeJoin.probabilistic());
    }
}
