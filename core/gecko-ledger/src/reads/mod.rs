//! The reads (SPEC 5), each answering from one snapshot.
//!
//! [`Ledger`] opens the snapshot of the reads that act for a run. The views are functions
//! over a [`ReadScope`], whose snapshot the caller opens, so that a caller of several can
//! have them agree. A view writes nothing and shows only what its reader can see.

use std::num::NonZeroUsize;

use async_trait::async_trait;
use gecko_extension_api::ledger::{LedgerReader, RecallRequest};
use gecko_extension_api::{
    ActorId, Chunk, DateTime, EpistemicError, GraphReader, MemId, RunContext,
};

use crate::tql::Read;
use crate::{Ledger, Result, row};

mod anomalies;
mod believed;
mod blast;
mod card;
mod diff;
mod domain_edges;
mod linked;
pub(crate) mod list;
mod observations;
mod provenance;
mod recalls;
pub(crate) mod rows;
mod runs;
pub(crate) mod scope_labels;
mod timeline;
mod watermark;

pub use anomalies::{AnomalyPage, AnomalyQuery, AnomalyRow, AnomalyStatus, anomaly_list};
pub use blast::{BlastDependent, BlastPreviewView, BlastTarget, PREVIEW_CAP, blast_radius_preview};
pub use card::{
    AssumptionView, BeliefCardView, ContradictionView, EndingView, IntervalView, ReplacedView,
    belief_card,
};
pub(crate) use diff::DiffPoint;
pub use diff::{
    AddedBelief, AddedCause, BeliefDiff, DIFF_CAP, DiffQuery, RemovedBelief, RemovedCause,
    belief_diff,
};
pub use domain_edges::{DomainEdge, DomainEdgePlayer, KeyHint};
pub use linked::{LinkedBelief, LinkedBeliefs, linked_beliefs};
pub use list::{BeliefPage, BeliefQuery, Cited, DEFAULT_PAGE, MAX_PAGE, belief_list};
pub use observations::{
    ObservationPage, ObservationQuery, ObservationSummary, ObservationView, observation,
    observation_list,
};
pub use provenance::{
    DerivationEdge, NodeKind, Origin, OriginLink, ProvNode, ProvenanceBounds, ProvenanceView,
    RetrievalView, provenance,
};
pub use recalls::SurfacedView;
pub use rows::{BeliefListRow, BeliefRow, CitedMessage, belief_rows};
pub use runs::{
    ConceptStatus, DEFAULT_RUN_PAGE, RUN_SECTION_CAP, RunBelief, RunConcept, RunContradiction,
    RunCounts, RunEnding, RunEpisode, RunFacts, RunPage, RunQuery, RunRestsOn, RunRetrieval,
    RunRow, RunView, RunWithdrawal, ScanBounds, Section, run_list, run_list_within, run_page,
};
pub use timeline::{EventKind, TimelineEvent, TimelineKey, TimelinePage, TimelineQuery, timeline};
pub use watermark::{KnowledgeWatermark, Measure, knowledge_watermark};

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

    async fn recall_unrecorded(&self, ctx: &RunContext, req: RecallRequest) -> Result<Vec<Chunk>> {
        Ledger::recall_unrecorded(self, ctx, req).await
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

/// The rows one page of `what` may hold, or the refusal of more than [`MAX_PAGE`].
fn page_size(limit: NonZeroUsize, what: &str) -> Result<usize> {
    let limit = limit.get();
    if limit > MAX_PAGE {
        return Err(EpistemicError::InvalidInput(format!(
            "limit: a page has at most {MAX_PAGE} {what}, not {limit}"
        )));
    }
    Ok(limit)
}
