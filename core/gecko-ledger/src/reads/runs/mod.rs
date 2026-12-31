//! Run views: the run list and one run's page, everything a run wrote to memory as
//! the reader may see it (SPEC 5.13).
//!
//! A run is shown only when at least one of its sections holds an item visible to the
//! reader; otherwise it is absent from the list and its page is `NotFound`, exactly as for a
//! run that never existed.

use gecko_extension_api::ledger::{ActorClass, WithdrawnKind};
use gecko_extension_api::{DateTime, RunId, kebab};
use serde::{Deserialize, Serialize};

use super::{BeliefRow, DomainEdge, ObservationSummary, SurfacedView};

mod list;
mod page;

pub use list::{
    DEFAULT_RUN_PAGE, RunCounts, RunPage, RunQuery, RunRow, ScanBounds, run_list, run_list_within,
};
pub use page::run_page;

/// The most items one section of a run page holds.
pub const RUN_SECTION_CAP: usize = 100;

/// What a run recorded about itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunFacts {
    pub run_id: String,
    /// When the run id was minted, read from the ULID; `None` for an id that is not
    /// one. For an MCP session this is when the session opened.
    pub started_at: Option<DateTime>,
    pub actor: Option<String>,
    /// Whose authority the run carried.
    #[serde(default, with = "kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabActorClass>")
    )]
    pub actor_class: Option<ActorClass>,
    /// The kind of run, as `origin-kind` names it; an open set.
    pub kind: Option<String>,
    /// The concept a playbook run executed.
    pub concept_id: Option<String>,
    /// The tools an MCP session called, sorted.
    pub tools: Vec<String>,
}

/// One section of a run page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "{T}Section"))]
pub struct Section<T> {
    pub items: Vec<T>,
    /// More items are visible than the section holds.
    pub has_more: bool,
}

/// Whether the concept a playbook run executed is still in the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ConceptStatus {
    Live,
    Retired,
    /// No concept with the run's concept id is in the graph.
    Missing,
}

/// The concept a playbook run executed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunConcept {
    pub id: String,
    pub status: ConceptStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<DateTime>,
}

/// A belief the run wrote, with its domain edges.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunBelief {
    #[serde(flatten)]
    pub row: BeliefRow,
    pub domain_edges: Vec<DomainEdge>,
}

/// An episode the run observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunEpisode {
    pub id: String,
    pub title: Option<String>,
    pub event_time: Option<DateTime>,
    /// When it was recorded.
    pub ingest_time: Option<DateTime>,
}

/// A recall the run made. Its id is never shown.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunRetrieval {
    pub event_time: Option<DateTime>,
    pub method: Option<String>,
    /// Shown to the retrieval's owner only.
    pub candidate_count: Option<i64>,
    /// The visible beliefs it surfaced, sorted by id.
    pub surfaced: Vec<SurfacedView>,
    /// The visible beliefs it informed, sorted.
    pub informed: Vec<String>,
}

/// An ending the run wrote.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunEnding {
    pub edge_id: String,
    pub belief: BeliefRow,
    /// The belief that replaced it.
    pub successor: Option<String>,
    pub effective_at: Option<DateTime>,
    pub reason: Option<String>,
    pub ender: String,
    pub created_at: DateTime,
    /// Whether it has since been withdrawn, and no longer counts.
    pub withdrawn: bool,
}

/// An assumption the run declared, one for each edge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunRestsOn {
    pub edge_id: String,
    pub resting: String,
    pub assumption: String,
    pub declarer: Option<String>,
    pub created_at: DateTime,
    /// Whether it has since been withdrawn, and no longer counts.
    pub withdrawn: bool,
}

/// A contradiction the run filed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunContradiction {
    pub anomaly: String,
    pub edge_id: String,
    /// The visible claims, sorted; at least two.
    pub claims: Vec<String>,
    pub created_at: DateTime,
    /// Whether it has since been withdrawn, which dismissed the anomaly.
    pub withdrawn: bool,
}

/// A withdrawal the run wrote.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunWithdrawal {
    /// The edge withdrawn.
    pub edge_id: String,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabWithdrawnKind")
    )]
    pub edge_kind: WithdrawnKind,
    /// The visible items the edge touches, sorted.
    pub beliefs: Vec<String>,
    pub reason: Option<String>,
    pub actor: String,
    pub created_at: DateTime,
}

/// One run and everything it wrote that the reader can see.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunView {
    #[serde(flatten)]
    pub facts: RunFacts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concept: Option<RunConcept>,
    /// The scopes the playbook declares that were off when the run started, sorted: turned
    /// off by a person or, for a connection or a folder, not approved for this program or
    /// not usable with a person's authority. Absent when none was off, and when that was
    /// not recorded: the run is of an earlier version, is no playbook run, or ran on a
    /// database whose schema cannot hold it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_scopes: Vec<String>,
    pub beliefs: Section<RunBelief>,
    pub episodes: Section<RunEpisode>,
    pub observations: Section<ObservationSummary>,
    pub contradictions: Section<RunContradiction>,
    pub rests_on: Section<RunRestsOn>,
    pub ended: Section<RunEnding>,
    pub withdrawals: Section<RunWithdrawal>,
    pub retrievals: Section<RunRetrieval>,
}

/// When run id `id` was minted, if it is a ULID.
fn started_at(id: &str) -> Option<DateTime> {
    RunId::from_string(id)
        .ok()
        .map(|r| DateTime::from(r.0.datetime()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: a start time invented for an id that is not a ULID, or read wrongly.
    #[test]
    fn started_at_reads_the_ulid_time_and_skips_other_ids() {
        let id = RunId::new();
        let at = started_at(&id.to_string()).expect("a ULID");
        assert_eq!(
            at.timestamp_millis(),
            i64::try_from(id.0.timestamp_ms()).unwrap()
        );
        assert_eq!(started_at("legacy-run"), None);
    }
}
