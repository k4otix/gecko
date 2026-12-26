//! The reads (SPEC 5), each answering from one snapshot.
//!
//! [`Ledger`] opens the snapshot of the reads that act for a run. The views are functions
//! over a [`ReadScope`], whose snapshot the caller opens, so that a caller of several can
//! have them agree. A view writes nothing and shows only what its reader can see.

use async_trait::async_trait;
use gecko_extension_api::ledger::{LedgerReader, RecallRequest};
use gecko_extension_api::{ActorId, Chunk, DateTime, GraphReader, MemId, RunContext};

use crate::tql::Read;
use crate::{Ledger, Result, row};

mod believed;
mod blast;
mod card;
mod domain_edges;
mod linked;
pub(crate) mod list;
mod observations;
mod provenance;
mod recalls;
pub(crate) mod rows;
mod runs;
pub(crate) mod scope_labels;

pub use card::{
    AssumptionView, BeliefCardView, ContradictionView, EndingView, IntervalView, ReplacedView,
    belief_card,
};
pub use domain_edges::{DomainEdge, DomainEdgePlayer, KeyHint};
pub use linked::{LinkedBelief, LinkedBeliefs, linked_beliefs};
pub use list::{BeliefPage, BeliefQuery, DEFAULT_PAGE, MAX_PAGE, belief_list};
pub use observations::{
    ObservationPage, ObservationQuery, ObservationSummary, ObservationView, observation,
    observation_list,
};
pub use provenance::{
    DerivationEdge, NodeKind, Origin, OriginLink, ProvNode, ProvenanceBounds, ProvenanceView,
    RetrievalView, provenance,
};
pub use recalls::SurfacedView;
pub use rows::{BeliefListRow, BeliefRow};
pub use runs::{
    ConceptStatus, DEFAULT_RUN_PAGE, RUN_SECTION_CAP, RunBelief, RunConcept, RunContradiction,
    RunCounts, RunEnding, RunEpisode, RunFacts, RunPage, RunQuery, RunRestsOn, RunRetrieval,
    RunRow, RunView, RunWithdrawal, ScanBounds, Section, run_list, run_list_within, run_page,
};

/// Who a view answers, at what world time, from which snapshot.
#[derive(Clone, Copy)]
pub struct ReadScope<'a> {
    pub snapshot: &'a dyn GraphReader,
    pub actor: &'a ActorId,
    pub now: DateTime,
    /// The declared key of each domain-edge player role the caller knows of.
    pub key_hints: &'a [KeyHint],
}

impl<'a> ReadScope<'a> {
    /// A scope answering `actor` at `now` from `snapshot`, which should be one read
    /// transaction: a view makes several reads.
    pub fn new(snapshot: &'a dyn GraphReader, actor: &'a ActorId, now: DateTime) -> Self {
        Self {
            snapshot,
            actor,
            now,
            key_hints: &[],
        }
    }

    /// This scope, showing the declared key of each player role in `hints`.
    pub fn with_key_hints(self, hints: &'a [KeyHint]) -> Self {
        Self {
            key_hints: hints,
            ..self
        }
    }
}

#[async_trait]
impl LedgerReader for Ledger {
    async fn believed_at(&self, ctx: &RunContext, t: DateTime) -> Result<Vec<MemId>> {
        Ledger::believed_at(self, ctx, t).await
    }

    async fn believed_as_of(
        &self,
        ctx: &RunContext,
        t: DateTime,
        c: DateTime,
    ) -> Result<Vec<MemId>> {
        Ledger::believed_as_of(self, ctx, t, c).await
    }

    async fn blast_radius(&self, ctx: &RunContext, id: &MemId) -> Result<Vec<MemId>> {
        Ledger::blast_radius(self, ctx, id).await
    }

    async fn recall(&self, ctx: &RunContext, req: RecallRequest) -> Result<Vec<Chunk>> {
        Ledger::recall(self, ctx, req).await
    }
}

/// The `id` of each document of `read`, in its order.
pub(crate) async fn ids(reader: &(impl GraphReader + ?Sized), read: Read) -> Result<Vec<MemId>> {
    read.run(reader)
        .await?
        .iter()
        .map(|doc| row::string(doc, "id").map(MemId::from))
        .collect()
}
