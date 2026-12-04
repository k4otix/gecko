//! One run's page: its facts, its concept, and each section's visible items.

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

use super::super::edges::domain_edges_many;
use super::super::list::{Contested, rows};
use super::super::provenance::SurfacedView;
use super::super::{IdParams, ReadScope, Result, per_id, sub_strings};
use super::sections::{Kind, keys};
use super::{
    ConceptStatus, RUN_SECTION_CAP, RunBelief, RunConcept, RunContradiction, RunEpisode, RunFacts,
    RunRestsOn, RunRetraction, RunRetrieval, RunSchema, RunSupersession, RunView, Section,
    started_at,
};
use crate::tql::visible_to_actor;
use crate::writer::{dt_field, f64_field, required_str};
use gecko_extension_api::{DateTime, EpistemicError};

/// The page of run `run_id`; `None` when the run does not exist or holds nothing the
/// reader may see.
pub async fn run_page(
    scope: &ReadScope<'_>,
    run_id: &str,
    schema: RunSchema,
) -> Result<Option<RunView>> {
    let ids = [run_id.to_string()];
    let mut found: HashMap<Kind, BTreeSet<String>> = HashMap::new();
    for kind in Kind::ALL {
        if let Some(set) = keys(scope, kind, &ids).await?.remove(run_id) {
            found.insert(kind, set);
        }
    }
    if found.values().all(BTreeSet::is_empty) {
        return Ok(None);
    }
    let facts = facts(scope, &ids, schema)
        .await?
        .remove(run_id)
        .unwrap_or_else(|| bare_facts(run_id));
    let concept = match &facts.concept_id {
        Some(id) => Some(concept(scope, id, schema).await?),
        None => None,
    };
    let page = |kind| capped(found.get(&kind));
    let (belief_ids, more_beliefs) = page(Kind::Beliefs);
    let (episode_ids, more_episodes) = page(Kind::Episodes);
    let (anomaly_ids, more_anomalies) = page(Kind::Contradictions);
    let (retrieval_ids, more_retrievals) = page(Kind::Retrievals);
    Ok(Some(RunView {
        facts,
        concept,
        beliefs: Section {
            items: beliefs(scope, &belief_ids).await?,
            has_more: more_beliefs,
        },
        episodes: Section {
            items: episodes(scope, &episode_ids).await?,
            has_more: more_episodes,
        },
        retrievals: Section {
            items: retrievals(scope, &retrieval_ids).await?,
            has_more: more_retrievals,
        },
        superseded: superseded(scope, run_id).await?,
        retracted: retracted(scope, run_id).await?,
        rests_on: rests_on(scope, run_id).await?,
        contradictions: Section {
            items: contradictions(scope, &anomaly_ids).await?,
            has_more: more_anomalies,
        },
    }))
}

/// Up to [`RUN_SECTION_CAP`] of `keys`, newest id first, and whether more remain.
fn capped(keys: Option<&BTreeSet<String>>) -> (Vec<String>, bool) {
    let Some(keys) = keys else {
        return (Vec::new(), false);
    };
    let page = keys.iter().rev().take(RUN_SECTION_CAP).cloned().collect();
    (page, keys.len() > RUN_SECTION_CAP)
}

/// A run's facts with nothing recorded.
pub(super) fn bare_facts(run_id: &str) -> RunFacts {
    RunFacts {
        run_id: run_id.to_string(),
        started_at: started_at(run_id),
        actor: None,
        kind: None,
        concept_id: None,
        tools: Vec::new(),
    }
}

/// The recorded facts of each run in `runs`; none are read when the schema has none.
pub(super) async fn facts(
    scope: &ReadScope<'_>,
    runs: &[String],
    schema: RunSchema,
) -> Result<HashMap<String, RunFacts>> {
    if !schema.facts {
        return Ok(runs.iter().map(|r| (r.clone(), bare_facts(r))).collect());
    }
    let docs = per_id(
        scope,
        runs,
        IdParams::new(),
        "match $run isa doc-run, has run-id $rid; $rid == $id;
         fetch {
           \"id\": $rid, \"actor\": $run.run-actor, \"kind\": $run.run-kind,
           \"concept\": $run.run-concept,
           \"tools\": [ match $run has run-tool $t; fetch { \"t\": $t }; ]
         };",
    )
    .await?;
    let text = |d: &Value, k: &str| d.get(k).and_then(Value::as_str).map(str::to_string);
    let mut out = HashMap::new();
    for (run, docs) in docs {
        let Some(d) = docs.first() else { continue };
        let mut tools = sub_strings(d, "tools", "t");
        tools.sort();
        tools.dedup();
        out.insert(
            run.clone(),
            RunFacts {
                actor: text(d, "actor"),
                kind: text(d, "kind"),
                concept_id: text(d, "concept"),
                tools,
                ..bare_facts(&run)
            },
        );
    }
    Ok(out)
}

/// The concept a playbook run executed, as the graph holds it now.
async fn concept(scope: &ReadScope<'_>, id: &str, schema: RunSchema) -> Result<RunConcept> {
    let retired = if schema.retired_at {
        ", \"retired\": $c.retired-at"
    } else {
        ""
    };
    let body = format!(
        "match $c isa concept, has concept-id $cid; $cid == $id;
         fetch {{ \"id\": $cid, \"title\": $c.title{retired} }};"
    );
    let ids = [id.to_string()];
    let docs = per_id(scope, &ids, IdParams::new(), &body).await?;
    let Some(d) = docs.get(id).and_then(|d| d.first()) else {
        return Ok(RunConcept {
            id: id.to_string(),
            status: ConceptStatus::Missing,
            title: None,
            retired_at: None,
        });
    };
    let retired_at = dt_field(d, "retired");
    Ok(RunConcept {
        id: id.to_string(),
        status: if retired_at.is_some() {
            ConceptStatus::Retired
        } else {
            ConceptStatus::Live
        },
        title: d.get("title").and_then(Value::as_str).map(str::to_string),
        retired_at,
    })
}

async fn beliefs(scope: &ReadScope<'_>, ids: &[String]) -> Result<Vec<RunBelief>> {
    let belief_rows = rows(scope, ids, Contested::Read { known_at: None }).await?;
    let mut edges = domain_edges_many(scope, ids).await?;
    Ok(belief_rows
        .into_iter()
        .map(|row| RunBelief {
            domain_edges: edges.remove(&row.id).unwrap_or_default(),
            row,
        })
        .collect())
}

async fn episodes(scope: &ReadScope<'_>, ids: &[String]) -> Result<Vec<RunEpisode>> {
    let docs = per_id(
        scope,
        ids,
        IdParams::new(),
        "match $x isa episode, has concept-id $xid; $xid == $id;
         fetch { \"id\": $xid, \"title\": $x.title, \"et\": $x.event-time,
                 \"it\": $x.ingest-time };",
    )
    .await?;
    ids.iter()
        .filter_map(|id| docs.get(id).and_then(|d| d.first()))
        .map(|d| {
            Ok(RunEpisode {
                id: required_str(d, "id")?,
                title: d.get("title").and_then(Value::as_str).map(str::to_string),
                event_time: dt_field(d, "et"),
                ingest_time: dt_field(d, "it"),
            })
        })
        .collect()
}

async fn contradictions(scope: &ReadScope<'_>, ids: &[String]) -> Result<Vec<RunContradiction>> {
    let mut p = IdParams::new();
    p.s("aid", scope.actor.0.clone());
    let body = format!(
        "match $x isa anomaly, has concept-id $xid; $xid == $id;
         fetch {{
           \"id\": $xid, \"cond\": $x.condition,
           \"claims\": [ match $c isa contradiction, links (hub: $x, claim: $cl);
                         $cl has concept-id $clid;
                         {}
                         fetch {{ \"id\": $clid, \"at\": $c.created-at }}; ]
         }};",
        visible_to_actor("$cl", "cl")
    );
    let docs = per_id(scope, ids, p, &body).await?;
    ids.iter()
        .filter_map(|id| docs.get(id).and_then(|d| d.first()))
        .map(|d| {
            let listed = d.get("claims").and_then(Value::as_array);
            // An anomaly hubs one contradiction; were there more, the earliest time.
            let created_at = listed
                .into_iter()
                .flatten()
                .filter_map(|c| dt_field(c, "at"))
                .min();
            let mut claims = sub_strings(d, "claims", "id");
            claims.sort();
            claims.dedup();
            Ok(RunContradiction {
                anomaly: required_str(d, "id")?,
                condition: d.get("cond").and_then(Value::as_str).map(str::to_string),
                claims,
                created_at,
            })
        })
        .collect()
}

/// Parameters for a query that checks visibility as the scope's actor.
fn run_params(scope: &ReadScope<'_>) -> IdParams {
    let mut p = IdParams::new();
    p.s("aid", scope.actor.0.clone());
    p
}

/// Runs `body` over run `run_id`, which it binds as `$run` (and its id as `$rid`).
async fn over_run(scope: &ReadScope<'_>, run_id: &str, body: &str) -> Result<Vec<Value>> {
    let ids = [run_id.to_string()];
    let query = format!("match $run isa doc-run, has run-id $rid; $rid == $id;\n{body}");
    Ok(per_id(scope, &ids, run_params(scope), &query)
        .await?
        .remove(run_id)
        .unwrap_or_default())
}

/// A required datetime field, or a storage error naming what lacks it.
fn need_dt(d: &Value, k: &str, what: &str) -> Result<DateTime> {
    dt_field(d, k).ok_or_else(|| EpistemicError::Storage(format!("{what} lacks `{k}`: {d}")))
}

/// `items` newest first by `(created_at, id)`, ties broken by the rest of the row so the
/// order never depends on the order rows arrive in, capped, and whether more remain.
fn newest<T: Ord>(mut items: Vec<(DateTime, String, T)>) -> (Vec<(DateTime, String, T)>, bool) {
    items.sort_by(|a, b| b.cmp(a));
    let more = items.len() > RUN_SECTION_CAP;
    items.truncate(RUN_SECTION_CAP);
    (items, more)
}

async fn retrievals(scope: &ReadScope<'_>, ids: &[String]) -> Result<Vec<RunRetrieval>> {
    let body = format!(
        "match $x isa retrieval-event, has concept-id $xid; $xid == $id;
         fetch {{
           \"id\": $xid, \"et\": $x.event-time, \"method\": $x.retrieval-method,
           \"cc\": $x.candidate-count,
           \"mine\": [ match $o isa ownership, links (owned: $x, owner: $oa);
                       $oa has agent-id $oaid; $oaid == $aid;
                       fetch {{ \"y\": $oaid }}; ],
           \"surfaced\": [ match $sf isa surfaced, links (surfacer: $x, item: $it);
                           $it has concept-id $itid;
                           {}
                           fetch {{ \"id\": $itid, \"sim\": $sf.similarity-score,
                                    \"used\": $sf.was-used }}; ],
           \"informed\": [ match informs-synthesis (retrieval: $x, synthesized: $ib);
                           $ib has concept-id $ibid;
                           {}
                           fetch {{ \"id\": $ibid }}; ]
         }};",
        visible_to_actor("$it", "it"),
        visible_to_actor("$ib", "ib")
    );
    let docs = per_id(scope, ids, run_params(scope), &body).await?;
    ids.iter()
        .filter_map(|id| docs.get(id).and_then(|d| d.first()))
        .map(|d| {
            let mine = d
                .get("mine")
                .and_then(Value::as_array)
                .is_some_and(|m| !m.is_empty());
            let mut surfaced = d
                .get("surfaced")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .map(|s| {
                            Ok(SurfacedView {
                                id: required_str(s, "id")?,
                                similarity: f64_field(s, "sim"),
                                was_used: s.get("used").and_then(Value::as_bool),
                            })
                        })
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default();
            surfaced.sort_by(|a, b| a.id.cmp(&b.id));
            surfaced.dedup_by(|a, b| a.id == b.id);
            let mut informed = sub_strings(d, "informed", "id");
            informed.sort();
            informed.dedup();
            Ok(RunRetrieval {
                event_time: dt_field(d, "et"),
                method: d.get("method").and_then(Value::as_str).map(str::to_string),
                candidate_count: if mine {
                    d.get("cc").and_then(Value::as_i64)
                } else {
                    None
                },
                surfaced,
                informed,
            })
        })
        .collect()
}

async fn superseded(scope: &ReadScope<'_>, run_id: &str) -> Result<Section<RunSupersession>> {
    let body = format!(
        "source-link (memory: $n, origin: $run);
         $n isa belief, has concept-id $nid;
         {}$s isa supersession, links (superseding: $n, superseded: $x), has created-at $ca;
         $x isa belief, has concept-id $xid;
         {}fetch {{ \"id\": $rid, \"x\": $xid, \"by\": $nid,
                  \"reason\": $s.supersession-reason, \"at\": $ca }};",
        visible_to_actor("$n", "n"),
        visible_to_actor("$x", "x")
    );
    let mut found = Vec::new();
    for d in over_run(scope, run_id, &body).await? {
        let at = need_dt(&d, "at", "a supersession")?;
        let reason = d.get("reason").and_then(Value::as_str).map(str::to_string);
        found.push((
            at,
            required_str(&d, "x")?,
            (required_str(&d, "by")?, reason),
        ));
    }
    found.sort_by(|a, b| (a.0, &a.1, &a.2.0).cmp(&(b.0, &b.1, &b.2.0)));
    found.dedup_by(|a, b| (a.0, &a.1, &a.2.0) == (b.0, &b.1, &b.2.0));
    let (found, has_more) = newest(found);
    let ids: Vec<String> = found.iter().map(|f| f.1.clone()).collect();
    let belief_rows = rows(scope, &ids, Contested::Read { known_at: None }).await?;
    let items = found
        .into_iter()
        .zip(belief_rows)
        .map(|((at, _, (by, reason)), row)| RunSupersession {
            superseded: row,
            superseded_by: by,
            reason,
            created_at: at,
        })
        .collect();
    Ok(Section { items, has_more })
}

async fn retracted(scope: &ReadScope<'_>, run_id: &str) -> Result<Section<RunRetraction>> {
    let body = format!(
        "$r isa retraction, links (run: $run, retracted: $x), has created-at $ca;
         $x has concept-id $xid;
         {}fetch {{ \"id\": $rid, \"x\": $xid, \"at\": $ca,
                  \"reason\": $r.retraction-reason,
                  \"by\": [ match $r links (retractor: $ag); $ag has agent-id $agid;
                            fetch {{ \"a\": $agid }}; ] }};",
        visible_to_actor("$x", "x")
    );
    let mut found = Vec::new();
    for d in over_run(scope, run_id, &body).await? {
        let at = need_dt(&d, "at", "a retraction")?;
        let reason = d.get("reason").and_then(Value::as_str).map(str::to_string);
        let by = sub_strings(&d, "by", "a").into_iter().next();
        found.push((at, required_str(&d, "x")?, (reason, by)));
    }
    let (found, has_more) = newest(found);
    let ids: Vec<String> = found.iter().map(|f| f.1.clone()).collect();
    let belief_rows = rows(scope, &ids, Contested::Read { known_at: None }).await?;
    let items = found
        .into_iter()
        .zip(belief_rows)
        .map(|((at, _, (reason, retractor)), belief)| RunRetraction {
            belief,
            reason,
            retractor,
            created_at: at,
        })
        .collect();
    Ok(Section { items, has_more })
}

async fn rests_on(scope: &ReadScope<'_>, run_id: &str) -> Result<Section<RunRestsOn>> {
    let body = format!(
        "$ro isa rests-on, links (run: $run, resting: $x), has created-at $ca;
         $x has concept-id $xid;
         {}fetch {{ \"id\": $rid, \"x\": $xid, \"at\": $ca,
                  \"by\": [ match $ro links (declarer: $d); $d has agent-id $did;
                            fetch {{ \"a\": $did }}; ],
                  \"as\": [ match $ro links (assumption: $a); $a has concept-id $asid;
                            {}fetch {{ \"id\": $asid }}; ] }};",
        visible_to_actor("$x", "x"),
        visible_to_actor("$a", "a")
    );
    let mut found = Vec::new();
    for d in over_run(scope, run_id, &body).await? {
        let mut assumptions = sub_strings(&d, "as", "id");
        if assumptions.is_empty() {
            continue;
        }
        assumptions.sort();
        assumptions.dedup();
        let at = need_dt(&d, "at", "a rests-on edge")?;
        let declarer = sub_strings(&d, "by", "a").into_iter().next();
        found.push((at, required_str(&d, "x")?, (assumptions, declarer)));
    }
    let (found, has_more) = newest(found);
    let items = found
        .into_iter()
        .map(|(at, resting, (assumptions, declarer))| RunRestsOn {
            resting,
            assumptions,
            declarer,
            created_at: at,
        })
        .collect();
    Ok(Section { items, has_more })
}
