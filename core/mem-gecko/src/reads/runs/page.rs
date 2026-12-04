//! One run's page: its facts, its concept, and each section's visible items.

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

use super::super::edges::domain_edges_many;
use super::super::list::{Contested, rows};
use super::super::{IdParams, ReadScope, Result, per_id, sub_strings};
use super::sections::{Kind, keys};
use super::{
    ConceptStatus, RUN_SECTION_CAP, RunBelief, RunConcept, RunContradiction, RunEpisode, RunFacts,
    RunSchema, RunView, Section, started_at,
};
use crate::tql::visible_to_actor;
use crate::writer::{dt_field, required_str};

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
        retrievals: Section::default(),
        superseded: Section::default(),
        retracted: Section::default(),
        rests_on: Section::default(),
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
fn bare_facts(run_id: &str) -> RunFacts {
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
            let created_at = listed.and_then(|l| l.iter().find_map(|c| dt_field(c, "at")));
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
