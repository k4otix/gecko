//! Run views: the run list and one run's page, everything a run wrote to memory as
//! the reader may see it.
//!
//! A run is shown only when at least one of its sections holds an item visible to
//! the reader; otherwise it is absent from the list and its page is `None`, exactly
//! as for a run that never existed.

use gecko_extension_api::{DateTime, RunId};
use serde::{Deserialize, Serialize};

use super::edges::DomainEdge;
use super::list::BeliefRow;
use super::provenance::SurfacedView;

mod list;
mod page;
mod sections;

pub use list::{
    DEFAULT_RUN_PAGE, RunCounts, RunPage, RunQuery, RunRow, ScanBounds, run_list, run_list_within,
};
pub use page::run_page;

/// The most items one section of a run page holds.
pub const RUN_SECTION_CAP: usize = 100;

/// What the database's schema lets a run view read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunSchema {
    /// `doc-run` owns the run facts (`run-actor` and the rest).
    pub facts: bool,
    /// `concept` owns `retired-at`.
    pub retired_at: bool,
}

/// What a run recorded about itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunFacts {
    pub run_id: String,
    /// When the run id was minted, read from the ULID; `None` for an id that is not
    /// one. For an MCP session this is when the session opened.
    pub started_at: Option<DateTime>,
    pub actor: Option<String>,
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

impl<T> Default for Section<T> {
    fn default() -> Self {
        Section {
            items: Vec::new(),
            has_more: false,
        }
    }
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
    /// The visible items it surfaced, sorted by id.
    pub surfaced: Vec<SurfacedView>,
    /// The visible beliefs it informed, sorted.
    pub informed: Vec<String>,
}

/// A belief one of the run's beliefs superseded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunSupersession {
    pub superseded: BeliefRow,
    /// The run's belief that replaced it.
    pub superseded_by: String,
    pub reason: Option<String>,
    pub created_at: DateTime,
}

/// A belief the run retracted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunRetraction {
    pub belief: BeliefRow,
    pub reason: Option<String>,
    pub retractor: Option<String>,
    pub created_at: DateTime,
}

/// A dependency the run declared.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunRestsOn {
    pub resting: String,
    /// The visible assumptions, sorted.
    pub assumptions: Vec<String>,
    pub declarer: Option<String>,
    pub created_at: DateTime,
}

/// A contradiction the run raised.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunContradiction {
    pub anomaly: String,
    pub condition: Option<String>,
    /// The visible claims, sorted; at least two.
    pub claims: Vec<String>,
    /// Absent on a contradiction recorded before its time was kept.
    pub created_at: Option<DateTime>,
}

/// One run and everything it wrote that the reader can see.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunView {
    #[serde(flatten)]
    pub facts: RunFacts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concept: Option<RunConcept>,
    pub beliefs: Section<RunBelief>,
    pub episodes: Section<RunEpisode>,
    pub retrievals: Section<RunRetrieval>,
    pub superseded: Section<RunSupersession>,
    pub retracted: Section<RunRetraction>,
    pub rests_on: Section<RunRestsOn>,
    pub contradictions: Section<RunContradiction>,
}

/// When run id `id` was minted, if it is a ULID.
pub(crate) fn started_at(id: &str) -> Option<DateTime> {
    RunId::from_string(id)
        .ok()
        .map(|r| DateTime::from(r.0.datetime()))
}

#[cfg(test)]
mod tests {
    use super::*;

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
