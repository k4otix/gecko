//! The run ledger's write and read contract: its request and reply types, and the
//! traits a ledger implements.
//!
//! `verification/ledger/SPEC.md` defines the behaviour; its section numbers are cited
//! here as `SPEC n`. The ledger's [`Method`], [`Tier`] and [`Audience`] are the three,
//! three and two values it distinguishes, so they are types of their own beside
//! [`DerivationMethod`](crate::DerivationMethod), [`Entrenchment`](crate::Entrenchment)
//! and [`Visibility`](crate::Visibility), which carry more. Refer to them through this
//! module: `ledger::Method`, `ledger::Tier`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::belief_edge::BeliefEdge;
use crate::error::EpistemicError;
use crate::ids::{AnomalyId, DateTime, EdgeId, MemId};
use crate::provenance::RunContext;
use crate::semantic::kebab_enum;

pub mod clauses;

type Result<T> = std::result::Result<T, EpistemicError>;

kebab_enum! {
    /// How a belief came about (SPEC 3.1). A human names it; an agent's is decided by
    /// its evidence.
    Method {
        /// A human states it.
        HumanAssertion => "human-assertion",
        /// It directly cites an observation of a call that succeeded.
        ExternalTool => "external-tool",
        /// An agent concluded it.
        LlmSynthesis => "llm-synthesis",
    }
}

impl Method {
    /// The tier of a belief that came about this way.
    pub fn tier(self) -> Tier {
        match self {
            Self::HumanAssertion => Tier::UserStated,
            Self::ExternalTool => Tier::ToolDerived,
            Self::LlmSynthesis => Tier::Llm,
        }
    }
}

kebab_enum! {
    /// How hard a belief is to end, compared with `<` and `>`: the variants are declared
    /// weakest first, and that order is the comparison.
    #[derive(PartialOrd, Ord)]
    Tier {
        /// The weakest.
        Llm => "llm",
        /// The most an agent may act on.
        ToolDerived => "tool-derived",
        /// The strongest.
        UserStated => "user-stated",
    }
}

kebab_enum! {
    /// Whose authority a run carries (SPEC 3.2). The host sets it; no caller can.
    #[derive(Default)]
    ActorClass {
        /// Names any method and acts on every belief it can see.
        Human => "human",
        /// Names no method and acts within [`ActorClass::cap`].
        #[default]
        Agent => "agent",
        /// Writes observations, and nothing else.
        Host => "host",
    }
}

impl ActorClass {
    /// The highest tier of belief a run of this class may act on; `None` is no cap.
    ///
    /// A host run writes no belief at all, which a cap cannot say: each operation
    /// refuses that class by itself. Its cap is the lowest tier, so that it never reads
    /// as unlimited.
    pub fn cap(self) -> Option<Tier> {
        match self {
            Self::Human => None,
            Self::Agent => Some(Tier::ToolDerived),
            Self::Host => Some(Tier::Llm),
        }
    }
}

kebab_enum! {
    /// Who may see a ledger item (SPEC 3.3). Its owner always may.
    Audience {
        /// The owner alone.
        Private => "private",
        /// Every actor.
        Team => "team",
    }
}

kebab_enum! {
    /// What became of a direct support of a belief (SPEC 5.6), a source it derives from or an
    /// assumption it rests on.
    Undermined {
        /// Its claim was ended as one that never held.
        Refuted => "refuted",
        /// Its claim held and holds no longer.
        Expired => "expired",
    }
}

/// A belief to write (SPEC 4.4), owned by the actor of the run that writes it.
///
/// Only the text is required of an agent, the text and the method of a human.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Draft {
    /// The claim.
    pub text: String,
    /// Required of a human's draft and refused in an agent's.
    pub method: Option<Method>,
    /// In `[0, 1]`, and below 1 when the method is [`Method::LlmSynthesis`].
    pub confidence: Option<f64>,
    /// The items it derives from: distinct ids, each stored or
    /// [pending](RunContext::observations) in the run.
    pub evidence: Vec<MemId>,
    /// Start of the world-time window. With neither bound given the operation decides
    /// the whole window; with only `valid_to`, its default start applies.
    pub valid_from: Option<DateTime>,
    /// End of the world-time window, exclusive. Beside a `valid_from`, `None` is
    /// unbounded.
    pub valid_to: Option<DateTime>,
    /// `None` is [`Audience::Private`] for a new belief, and the ended belief's for a
    /// successor.
    pub visibility: Option<Audience>,
}

/// A request to end a belief (SPEC 4.6).
///
/// With `id` alone the belief is retracted: as recorded from now on, it never held. An
/// `effective_at` lets it hold until then. A `successor` corrects it, or, with
/// `effective_at`, takes over from that instant.
#[derive(Debug, Clone, PartialEq)]
pub struct EndRequest {
    /// The belief to end.
    pub id: MemId,
    /// The belief that replaces it.
    pub successor: Option<Draft>,
    /// When the belief stops holding, in world time.
    pub effective_at: Option<DateTime>,
    /// The successor restates the same claim, so it takes over the assumptions. Needs a
    /// successor and no `effective_at`.
    pub same_claim: bool,
    /// Why, for the record.
    pub reason: Option<String>,
    /// Refuses a belief above this tier, whatever the caller's class allows.
    pub max_tier: Option<Tier>,
}

kebab_enum! {
    /// Whether a call the host executed succeeded.
    CallOutcome {
        /// It returned a result.
        Ok => "ok",
        /// It returned an error.
        Error => "error",
    }
}

/// A call the host executed, as it is recorded (SPEC 4.3). The host builds it; no
/// caller can.
#[derive(Debug, Clone, PartialEq)]
pub struct ObservationDraft {
    /// The extension called.
    pub extension: String,
    /// The function called.
    pub function: String,
    /// Digest of the arguments.
    pub args_digest: String,
    /// Digest of the whole result.
    pub result_digest: String,
    /// Size of the whole result in bytes.
    pub result_size: u64,
    /// Whether the call succeeded.
    pub outcome: CallOutcome,
    /// A few typed facts about the result. The host keeps it small: it is held in the
    /// run's memory and stored whole.
    pub summary: serde_json::Value,
}

/// What [`LedgerWriter::end`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// The belief that ended.
    pub id: MemId,
    /// The ending, by which it can be withdrawn.
    pub edge: EdgeId,
    /// The belief that replaced it.
    pub successor: Option<MemId>,
    /// The effective time as stored: `None` also when the one asked for was the start of
    /// the belief's window.
    pub effective_at: Option<DateTime>,
}

kebab_enum! {
    /// The kinds of edge that can be withdrawn (SPEC 2.2).
    WithdrawnKind {
        /// The end of a belief.
        Ending => "ending",
        /// A declared assumption.
        RestsOn => "rests-on",
        /// The contradiction of an anomaly.
        Contradiction => "contradiction",
    }
}

/// What [`LedgerWriter::withdraw`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawn {
    /// The edge that stopped counting, also when the request named its anomaly.
    pub edge: EdgeId,
    /// What that edge was.
    pub kind: WithdrawnKind,
    /// The belief brought back, when the edge was an ending.
    pub restored: Option<MemId>,
    /// The successor that ended with it, and that new ending.
    pub ended_successor: Option<(MemId, EdgeId)>,
}

/// What [`LedgerWriter::contest`] wrote. Either id withdraws the contradiction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contested {
    /// The hub of the contradiction.
    pub anomaly: AnomalyId,
    /// The contradiction.
    pub edge: EdgeId,
}

/// The one way to write to the ledger.
///
/// Every call acts for the run in its host-minted [`RunContext`], as that run's
/// [class](RunContext::class) allows, and writes one atomic batch or nothing. A refusal
/// is the first failed precondition in SPEC 4's order. A call that moves the ledger's
/// head retries when another write gets there first, and returns
/// [`EpistemicError::Contended`] when every attempt lost.
#[async_trait]
pub trait LedgerWriter: Send + Sync {
    /// Records an episode, private to the actor. `event_time` defaults to the run's
    /// time.
    async fn observe(
        &self,
        ctx: &RunContext,
        text: &str,
        event_time: Option<DateTime>,
    ) -> Result<MemId>;

    /// Writes a new belief, and with it the pending observations it cites.
    async fn assert(&self, ctx: &RunContext, draft: Draft) -> Result<MemId>;

    /// Ends a belief, with or without a successor.
    async fn end(&self, ctx: &RunContext, req: EndRequest) -> Result<Ended>;

    /// Makes an ending, a rests-on or a contradiction stop counting. `id` is its
    /// [`EdgeId`], or the [`AnomalyId`] of a contradiction, which is why it is a plain
    /// string. Withdrawing an ending also ends the successor it named.
    async fn withdraw(&self, ctx: &RunContext, id: &str, reason: Option<&str>)
    -> Result<Withdrawn>;

    /// Records that `claims`, two or more distinct beliefs, cannot all hold. It changes
    /// none of them.
    async fn contest(&self, ctx: &RunContext, claims: &[MemId]) -> Result<Contested>;

    /// Declares that belief `resting` assumes each of `assumptions`. Returns each
    /// assumption with its edge in force, new or existing, in the order given.
    async fn rests_on(
        &self,
        ctx: &RunContext,
        resting: &MemId,
        assumptions: &[MemId],
    ) -> Result<Vec<(MemId, EdgeId)>>;
}

/// A request to replace a belief and say what becomes of its extension edges (SPEC 4.6).
///
/// Every relation of an extension that the ended belief has an edge of must be one of
/// `written`, `dropped` or, with `keep_others`, the calling extension's own.
#[derive(Debug, Clone, PartialEq)]
pub struct EdgedEnd {
    /// The belief to end. It must name a successor.
    pub end: EndRequest,
    /// The edges to write with the successor, of relations the ended belief may or may not
    /// have an edge of.
    pub written: Vec<BeliefEdge>,
    /// The relations whose edges end with the belief, each named once and not also written.
    /// One the belief has no edge of changes nothing.
    pub dropped: Vec<String>,
    /// Gives the successor the same edges as the ended belief in every relation of the
    /// calling extension that is neither written nor dropped.
    pub keep_others: bool,
    /// Gives the successor the assumptions of the ended belief that the caller can see, as
    /// [`EndRequest::same_claim`] does, without saying that the claim is the same.
    pub keep_assumptions: bool,
}

/// Writes beliefs together with the relations one extension
/// [declares](crate::GeckoExtension::belief_edges). The host binds it to that extension,
/// and it refuses to write or drop a relation of any other.
///
/// A call is the plain call of [`LedgerWriter`] with the edges in its batch: the same
/// checks refuse it, and an edge is never written without its belief. The edges must fit
/// their declaration, which is checked first, and link nodes that exist, which is checked
/// last.
#[async_trait]
pub trait LedgerEdgeWriter: Send + Sync {
    /// [`LedgerWriter::assert`] with one or more `edges` of the new belief.
    async fn assert_with_edges(
        &self,
        ctx: &RunContext,
        draft: Draft,
        edges: &[BeliefEdge],
    ) -> Result<MemId>;

    /// [`LedgerWriter::end`] of a belief that may have edges of the extension.
    async fn end_with_edges(&self, ctx: &RunContext, req: EdgedEnd) -> Result<Ended>;
}

/// Reads of the ledger's beliefs (SPEC 5), each limited to what the run's actor can see.
#[async_trait]
pub trait LedgerReader: Send + Sync {
    /// The beliefs that hold at world time `t`, by all that is recorded now.
    async fn believed_at(&self, ctx: &RunContext, t: DateTime) -> Result<Vec<MemId>>;

    /// The beliefs that held at world time `t`, by what was recorded up to `c`.
    async fn believed_as_of(
        &self,
        ctx: &RunContext,
        t: DateTime,
        c: DateTime,
    ) -> Result<Vec<MemId>>;

    /// The blast radius of belief `id` (SPEC 5.4): the beliefs that depend on it,
    /// directly or through others, and hold at the run's time, sorted by id. An `id` that
    /// is hidden or missing is [`EpistemicError::NotFound`].
    async fn blast_radius(&self, ctx: &RunContext, id: &MemId) -> Result<Vec<MemId>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: a reordered enum reversing the derived `Ord`, or a class losing its cap.
    #[test]
    fn tier_orders_and_cap() {
        assert!(Tier::Llm < Tier::ToolDerived);
        assert!(Tier::ToolDerived < Tier::UserStated);
        for (method, tier) in [
            (Method::HumanAssertion, Tier::UserStated),
            (Method::ExternalTool, Tier::ToolDerived),
            (Method::LlmSynthesis, Tier::Llm),
        ] {
            assert_eq!(method.tier(), tier, "{method:?}");
        }
        for (class, cap) in [
            (ActorClass::Human, None),
            (ActorClass::Agent, Some(Tier::ToolDerived)),
            (ActorClass::Host, Some(Tier::Llm)),
        ] {
            assert_eq!(class.cap(), cap, "{class:?}");
        }
    }
}
