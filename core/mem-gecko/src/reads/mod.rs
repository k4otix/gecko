//! Read-only belief views answered as one actor: the belief list, the belief card,
//! provenance and the blast-radius preview.
//!
//! Every view runs against one [`GraphReader`] (the runtime passes a reader over one
//! read transaction, so a view sees one snapshot), writes nothing, and never shows
//! the actor a belief `visible-to` would hide.

use std::collections::HashMap;

use gecko_extension_api::{
    ActorId, BeliefState, DateTime, EpistemicError, GraphReader, GraphValue, Visibility,
};
use serde_json::Value;

use crate::tql::Params;
use crate::writer::{dt_field, required_str};

mod anomalies;
mod blast;
mod card;
mod diff;
mod edges;
mod linked;
mod list;
mod provenance;
mod runs;
mod timeline;
mod watermark;

pub use anomalies::{AnomalyPage, AnomalyQuery, AnomalyRow, AnomalyStatus, anomaly_list};
pub use blast::{BlastDependent, BlastPreviewView, BlastTarget, blast_radius_preview};
pub use card::{
    BeliefCardView, ContradictionView, IntervalView, RetractionView, SupersessionLink, belief_card,
};
pub use diff::{
    AddedBelief, AddedCause, BeliefDiff, DIFF_CAP, DiffQuery, RemovedBelief, RemovedCause,
    belief_diff,
};
pub use edges::{DomainEdge, DomainEdgePlayer, KeyHint};
pub use linked::{LinkedBelief, LinkedBeliefs, linked_beliefs};
pub use list::{BeliefPage, BeliefQuery, BeliefRow, DEFAULT_PAGE, belief_list};
pub use provenance::{
    DerivationEdge, NodeKind, Origin, OriginLink, ProvNode, ProvenanceBounds, ProvenanceView,
    RetrievalView, SurfacedView, provenance,
};
pub use runs::{
    ConceptStatus, DEFAULT_RUN_PAGE, RUN_SECTION_CAP, RunBelief, RunConcept, RunContradiction,
    RunCounts, RunEpisode, RunFacts, RunPage, RunQuery, RunRestsOn, RunRetraction, RunRetrieval,
    RunRow, RunSupersession, RunView, ScanBounds, Section, run_list, run_list_within, run_page,
};
pub use timeline::{
    EventKind, SupersedeEffect, TimelineEvent, TimelineKey, TimelinePage, TimelineQuery, timeline,
};
pub use watermark::{KnowledgeWatermark, knowledge_watermark};

type Result<T> = std::result::Result<T, EpistemicError>;

/// Who a view answers as, at what time, over which reader.
pub struct ReadScope<'a> {
    pub graph: &'a dyn GraphReader,
    pub actor: &'a ActorId,
    pub now: DateTime,
    /// The declared key of each domain-edge player role the caller knows of.
    pub key_hints: &'a [KeyHint],
}

impl<'a> ReadScope<'a> {
    /// A scope answering as `actor` at `now` over `graph`.
    pub fn new(graph: &'a dyn GraphReader, actor: &'a ActorId, now: DateTime) -> Self {
        ReadScope {
            graph,
            actor,
            now,
            key_hints: &[],
        }
    }

    /// This scope, showing the declared key of each player role in `hints`.
    pub fn with_key_hints(self, hints: &'a [KeyHint]) -> Self {
        ReadScope {
            key_hints: hints,
            ..self
        }
    }

    /// Parameters with the actor id bound as `$aid`, which every visibility clause reads.
    fn params(&self) -> Params {
        let mut p = Params::new();
        p.s("aid", self.actor.0.clone());
        p
    }
}

/// Whether `id` names a belief visible to the scope's actor. A missing id, a hidden
/// belief and a non-belief all answer `false`, so a caller cannot tell them apart.
pub(crate) async fn target_visible(scope: &ReadScope<'_>, id: &str) -> Result<bool> {
    let mut p = scope.params();
    p.s("id", id.to_string());
    let body = format!(
        "match $b isa belief, has concept-id $bid; $bid == $id;\n{}fetch {{ \"id\": $bid }};",
        crate::tql::visible_to_actor("$b", "t")
    );
    let (q, v, r) = p.read(&body);
    Ok(!scope.graph.read(&q, &v, &r).await?.is_empty())
}

/// Parameters for [`per_id`]: the `$id` placeholder it fills once per row comes
/// first, and only this type's constructor can put it there.
struct IdParams(Params);

impl IdParams {
    fn new() -> Self {
        let mut p = Params::new();
        p.s("id", String::new());
        IdParams(p)
    }

    fn s(&mut self, name: &str, v: impl Into<String>) {
        self.0.s(name, v);
    }

    fn dt(&mut self, name: &str, v: DateTime) {
        self.0.dt(name, v);
    }
}

/// Runs `body` once per id in `ids` with the parameters `p`, and returns the
/// documents keyed by their `"id"` field.
async fn per_id(
    scope: &ReadScope<'_>,
    ids: &[String],
    p: IdParams,
    body: &str,
) -> Result<HashMap<String, Vec<Value>>> {
    let (query, vars, first) = p.0.read(body);
    let rows: Vec<Vec<GraphValue>> = ids
        .iter()
        .map(|id| {
            let mut row = first.clone();
            row[0] = GraphValue::String(id.clone());
            row
        })
        .collect();
    let docs = scope.graph.read_rows(&query, &vars, &rows).await?;
    let mut out: HashMap<String, Vec<Value>> = HashMap::new();
    for d in docs {
        out.entry(required_str(&d, "id")?).or_default().push(d);
    }
    Ok(out)
}

/// A required datetime field, or a storage error naming what lacks it.
pub(super) fn need_dt(d: &Value, k: &str, what: &str) -> Result<DateTime> {
    dt_field(d, k).ok_or_else(|| EpistemicError::Storage(format!("{what} lacks `{k}`: {d}")))
}

/// The earliest contradiction `created-at` (`at`) among the `claims` entries of the
/// anomaly document `d`; a storage error when an entry has none or there are none.
pub(super) fn earliest_claim_at(d: &Value) -> Result<DateTime> {
    d.get("claims")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .try_fold(None, |earliest: Option<DateTime>, c| {
            let at = need_dt(c, "at", "a contradiction")?;
            Ok(Some(earliest.map_or(at, |e| e.min(at))))
        })?
        .ok_or_else(|| EpistemicError::Storage(format!("anomaly lists no claim: {d}")))
}

/// The required field `k` of `d` parsed as a belief state.
pub(crate) fn state_of(d: &Value, k: &str) -> Result<BeliefState> {
    let s = required_str(d, k)?;
    BeliefState::from_str(&s)
        .ok_or_else(|| EpistemicError::Storage(format!("unknown belief-state `{s}`")))
}

/// The optional field `k` of `d` parsed by `parse`, refusing a value it does not know.
fn opt_parsed<T>(d: &Value, k: &str, parse: fn(&str) -> Option<T>) -> Result<Option<T>> {
    match d.get(k).and_then(Value::as_str) {
        Some(s) => parse(s)
            .map(Some)
            .ok_or_else(|| EpistemicError::Storage(format!("unknown `{k}` value `{s}`"))),
        None => Ok(None),
    }
}

/// The strings under `field` in each object of the list `d[k]`.
pub(crate) fn sub_strings(d: &Value, k: &str, field: &str) -> Vec<String> {
    d.get(k)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|i| i.get(field).and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// The datetimes under `field` in each object of the list `d[k]`.
fn sub_datetimes(d: &Value, k: &str, field: &str) -> Vec<DateTime> {
    d.get(k)
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(|i| dt_field(i, field)).collect())
        .unwrap_or_default()
}

/// The widest visibility among an item's ownerships; none recorded is private.
pub(crate) fn widest_visibility(values: &[String]) -> Result<Visibility> {
    let mut widest = Visibility::Private;
    for v in values {
        let parsed = Visibility::from_str(v)
            .ok_or_else(|| EpistemicError::Storage(format!("unknown visibility `{v}`")))?;
        widest = match (widest, parsed) {
            (_, Visibility::Shared) | (Visibility::Shared, _) => Visibility::Shared,
            (_, Visibility::Team) | (Visibility::Team, _) => Visibility::Team,
            _ => Visibility::Private,
        };
    }
    Ok(widest)
}
