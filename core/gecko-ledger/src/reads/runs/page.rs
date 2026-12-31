//! One run's page: its facts, its concept, and each section's visible items.

use std::collections::{BTreeSet, HashMap};

use gecko_extension_api::ledger::{ActorClass, WithdrawnKind};
use gecko_extension_api::{DateTime, EpistemicError, MemId};
use serde_json::Value;

use super::super::ReadScope;
use super::super::domain_edges::domain_edges_many;
use super::super::observations::summaries;
use super::super::recalls::recalls;
use super::super::rows::rows;
use super::list::keys;
use super::{
    ConceptStatus, RUN_SECTION_CAP, RunBelief, RunConcept, RunContradiction, RunEnding, RunEpisode,
    RunFacts, RunRestsOn, RunRetrieval, RunView, RunWithdrawal, Section, started_at,
};
use crate::items::{self, Kind};
use crate::run_scopes::revoked_scopes;
use crate::tql::reads::runs::{self, Section as Part};
use crate::{Result, row};

/// The page of run `run_id`. A run that does not exist or holds nothing the reader may see
/// is `NotFound`.
pub async fn run_page(scope: &ReadScope<'_>, run_id: &str) -> Result<RunView> {
    let run = [run_id.to_owned()];
    let mut found: HashMap<Part, BTreeSet<String>> = HashMap::new();
    for part in Part::ALL {
        if let Some(set) = keys(scope, part, &run).await?.remove(run_id) {
            found.insert(part, set);
        }
    }
    items::require("run_id", Kind::RUN, &[MemId::new(run_id)], |_| {
        !found.is_empty()
    })?;
    let facts = facts(scope, &run)
        .await?
        .remove(run_id)
        .unwrap_or_else(|| bare_facts(run_id));
    let concept = match &facts.concept_id {
        Some(id) => Some(concept(scope, id).await?),
        None => None,
    };
    let mut view = RunView {
        facts,
        concept,
        revoked_scopes: Vec::new(),
        beliefs: beliefs(scope, capped(found.get(&Part::Beliefs))).await?,
        episodes: episodes(scope, capped(found.get(&Part::Episodes))).await?,
        observations: observations(scope, capped(found.get(&Part::Observations))).await?,
        contradictions: contradictions(scope, capped(found.get(&Part::Contradictions))).await?,
        rests_on: rests_on(scope, run_id).await?,
        ended: ended(scope, run_id).await?,
        withdrawals: withdrawals(scope, run_id).await?,
        retrievals: retrievals(scope, capped(found.get(&Part::Retrievals))).await?,
    };
    // Last, since a database without the attribute refuses this read, and nothing says that
    // the snapshot can be read again after that.
    view.revoked_scopes = revoked_scopes(scope.snapshot, run_id).await?;
    Ok(view)
}

/// The ids of one section's page, and whether more remain.
struct Page {
    ids: Vec<String>,
    has_more: bool,
}

impl Page {
    fn mem_ids(&self) -> Vec<MemId> {
        self.ids.iter().map(|id| MemId::new(id.as_str())).collect()
    }

    fn section<T>(&self, items: Vec<T>) -> Section<T> {
        Section {
            items,
            has_more: self.has_more,
        }
    }
}

/// Up to [`RUN_SECTION_CAP`] of `keys`, newest id first.
fn capped(keys: Option<&BTreeSet<String>>) -> Page {
    Page {
        ids: keys
            .into_iter()
            .flatten()
            .rev()
            .take(RUN_SECTION_CAP)
            .cloned()
            .collect(),
        has_more: keys.is_some_and(|keys| keys.len() > RUN_SECTION_CAP),
    }
}

/// A run's facts with nothing recorded.
pub(super) fn bare_facts(run_id: &str) -> RunFacts {
    RunFacts {
        run_id: run_id.to_owned(),
        started_at: started_at(run_id),
        actor: None,
        actor_class: None,
        kind: None,
        concept_id: None,
        tools: Vec::new(),
    }
}

fn text(doc: &Value, key: &str) -> Result<Option<String>> {
    Ok(row::optional(doc, key, row::string)?.map(str::to_owned))
}

/// The recorded facts of each run in `ids`.
pub(super) async fn facts(
    scope: &ReadScope<'_>,
    ids: &[String],
) -> Result<HashMap<String, RunFacts>> {
    runs::facts_read(ids)
        .run(scope.snapshot)
        .await?
        .iter()
        .map(|doc| {
            let run = row::string(doc, "id")?.to_owned();
            let mut tools = row::list(doc, "tools")?
                .iter()
                .map(|tool| row::string(tool, "tool").map(str::to_owned))
                .collect::<Result<Vec<_>>>()?;
            tools.sort();
            let facts = RunFacts {
                actor: text(doc, "actor")?,
                actor_class: row::optional(doc, "class", |doc, key| {
                    row::parsed(doc, key, ActorClass::from_str)
                })?,
                kind: text(doc, "kind")?,
                concept_id: text(doc, "concept")?,
                tools,
                ..bare_facts(&run)
            };
            Ok((run, facts))
        })
        .collect()
}

/// The concept a playbook run executed, as the graph holds it now.
async fn concept(scope: &ReadScope<'_>, id: &str) -> Result<RunConcept> {
    let docs = runs::concept_read(id).run(scope.snapshot).await?;
    let Some(doc) = docs.first() else {
        return Ok(RunConcept {
            id: id.to_owned(),
            status: ConceptStatus::Missing,
            title: None,
            retired_at: None,
        });
    };
    let retired_at = row::optional(doc, "retired", row::datetime)?;
    Ok(RunConcept {
        id: id.to_owned(),
        status: if retired_at.is_some() {
            ConceptStatus::Retired
        } else {
            ConceptStatus::Live
        },
        title: text(doc, "title")?,
        retired_at,
    })
}

async fn beliefs(scope: &ReadScope<'_>, page: Page) -> Result<Section<RunBelief>> {
    let ids = page.mem_ids();
    let belief_rows = rows(scope, &ids, None).await?;
    let mut edges = domain_edges_many(scope, &ids).await?;
    let items = belief_rows
        .into_iter()
        .map(|row| RunBelief {
            domain_edges: edges
                .remove(&MemId::new(row.id.as_str()))
                .unwrap_or_default(),
            row,
        })
        .collect();
    Ok(page.section(items))
}

/// The documents of `read` by their `id`.
fn by_id(docs: &[Value]) -> Result<HashMap<&str, &Value>> {
    docs.iter()
        .map(|doc| Ok((row::string(doc, "id")?, doc)))
        .collect()
}

async fn episodes(scope: &ReadScope<'_>, page: Page) -> Result<Section<RunEpisode>> {
    let docs = runs::episodes_read(&page.ids).run(scope.snapshot).await?;
    let found = by_id(&docs)?;
    let items = page
        .ids
        .iter()
        .filter_map(|id| found.get(id.as_str()))
        .map(|doc| {
            Ok(RunEpisode {
                id: row::string(doc, "id")?.to_owned(),
                title: text(doc, "title")?,
                event_time: Some(row::datetime(doc, "event")?),
                ingest_time: Some(row::datetime(doc, "created")?),
            })
        })
        .collect::<Result<_>>()?;
    Ok(page.section(items))
}

async fn observations(
    scope: &ReadScope<'_>,
    page: Page,
) -> Result<Section<super::ObservationSummary>> {
    let items = summaries(scope, &page.mem_ids()).await?;
    Ok(page.section(items))
}

async fn contradictions(scope: &ReadScope<'_>, page: Page) -> Result<Section<RunContradiction>> {
    let docs = runs::contradictions_read(scope.actor, &page.ids)
        .run(scope.snapshot)
        .await?;
    let found = by_id(&docs)?;
    let items = page
        .ids
        .iter()
        .filter_map(|id| found.get(id.as_str()))
        .map(|doc| {
            Ok(RunContradiction {
                anomaly: row::string(doc, "id")?.to_owned(),
                edge_id: row::string(doc, "edge")?.to_owned(),
                claims: ids_of(doc, "claims")?,
                created_at: row::datetime(doc, "at")?,
                withdrawn: is_withdrawn(doc)?,
            })
        })
        .collect::<Result<_>>()?;
    Ok(page.section(items))
}

/// Whether the edge of `doc` has a withdrawal.
fn is_withdrawn(doc: &Value) -> Result<bool> {
    Ok(!row::list(doc, "withdrawal")?.is_empty())
}

/// The ids of the subquery `key` of `doc`, sorted.
fn ids_of(doc: &Value, key: &str) -> Result<Vec<String>> {
    let ids = row::list(doc, key)?
        .iter()
        .map(|item| row::string(item, "id").map(str::to_owned))
        .collect::<Result<BTreeSet<_>>>()?;
    Ok(ids.into_iter().collect())
}

/// The documents of the edges a run wrote, newest first by stamp and then edge id, capped,
/// and whether more remain.
fn newest(docs: Vec<Value>) -> Result<Section<(DateTime, String, Value)>> {
    let mut edges = docs
        .into_iter()
        .map(|doc| {
            let at = row::datetime(&doc, "at")?;
            let edge = row::string(&doc, "key")?.to_owned();
            Ok((at, edge, doc))
        })
        .collect::<Result<Vec<_>>>()?;
    edges.sort_by(|a, b| (b.0, &b.1).cmp(&(a.0, &a.1)));
    edges.dedup_by(|a, b| a.1 == b.1);
    let has_more = edges.len() > RUN_SECTION_CAP;
    edges.truncate(RUN_SECTION_CAP);
    Ok(Section {
        items: edges,
        has_more,
    })
}

async fn rests_on(scope: &ReadScope<'_>, run: &str) -> Result<Section<RunRestsOn>> {
    let docs = runs::rests_on_read(scope.actor, run)
        .run(scope.snapshot)
        .await?;
    let edges = newest(docs)?;
    let items = edges
        .items
        .into_iter()
        .map(|(created_at, edge_id, doc)| {
            Ok(RunRestsOn {
                edge_id,
                resting: row::string(&doc, "resting")?.to_owned(),
                assumption: row::string(&doc, "assumption")?.to_owned(),
                declarer: Some(row::string(&doc, "by")?.to_owned()),
                created_at,
                withdrawn: is_withdrawn(&doc)?,
            })
        })
        .collect::<Result<_>>()?;
    Ok(Section {
        items,
        has_more: edges.has_more,
    })
}

async fn ended(scope: &ReadScope<'_>, run: &str) -> Result<Section<RunEnding>> {
    let docs = runs::endings_read(scope.actor, run)
        .run(scope.snapshot)
        .await?;
    let edges = newest(docs)?;
    // A run can end one belief more than once, with a withdrawal between.
    let distinct = edges
        .items
        .iter()
        .map(|(_, _, doc)| row::string(doc, "belief"))
        .collect::<Result<BTreeSet<_>>>()?;
    let distinct: Vec<MemId> = distinct.into_iter().map(MemId::new).collect();
    let beliefs: HashMap<String, _> = rows(scope, &distinct, None)
        .await?
        .into_iter()
        .map(|row| (row.id.clone(), row))
        .collect();
    let items = edges
        .items
        .into_iter()
        .map(|(created_at, edge_id, doc)| {
            let id = row::string(&doc, "belief")?;
            let belief = beliefs
                .get(id)
                .cloned()
                .ok_or_else(|| EpistemicError::Storage(format!("belief `{id}` has no row")))?;
            Ok(RunEnding {
                edge_id,
                belief,
                successor: ids_of(&doc, "successor")?.pop(),
                effective_at: row::optional(&doc, "effective", row::datetime)?,
                reason: text(&doc, "reason")?,
                ender: row::string(&doc, "by")?.to_owned(),
                created_at,
                withdrawn: is_withdrawn(&doc)?,
            })
        })
        .collect::<Result<_>>()?;
    Ok(Section {
        items,
        has_more: edges.has_more,
    })
}

async fn withdrawals(scope: &ReadScope<'_>, run: &str) -> Result<Section<RunWithdrawal>> {
    let docs = runs::withdrawals_read(scope.actor, run)
        .run(scope.snapshot)
        .await?;
    let edges = newest(docs)?;
    let items = edges
        .items
        .into_iter()
        .map(|(created_at, edge_id, doc)| {
            Ok(RunWithdrawal {
                edge_id,
                edge_kind: row::parsed(&doc, "kind", WithdrawnKind::from_str)?,
                beliefs: ids_of(&doc, "items")?,
                reason: text(&doc, "reason")?,
                actor: row::string(&doc, "by")?.to_owned(),
                created_at,
            })
        })
        .collect::<Result<_>>()?;
    Ok(Section {
        items,
        has_more: edges.has_more,
    })
}

async fn retrievals(scope: &ReadScope<'_>, page: Page) -> Result<Section<RunRetrieval>> {
    let ids = page.mem_ids();
    let mut found = recalls(scope, &ids).await?;
    let items = ids
        .iter()
        .filter_map(|id| found.remove(id))
        .map(|recall| RunRetrieval {
            event_time: Some(recall.event_time),
            method: recall.method,
            candidate_count: recall.candidate_count,
            surfaced: recall.surfaced,
            informed: recall.informed,
        })
        .collect();
    Ok(page.section(items))
}
