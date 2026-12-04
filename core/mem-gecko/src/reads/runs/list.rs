//! The run list: the runs the reader can see, newest id first, a page at a time.

use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroUsize;

use gecko_extension_api::ActorId;
use serde::{Deserialize, Serialize};

use super::super::{ReadScope, Result};
use super::page::facts;
use super::sections::{Kind, keys};
use super::{RunFacts, RunSchema};
use crate::writer::required_str;

/// The page size of a [`RunQuery::default`].
pub const DEFAULT_RUN_PAGE: NonZeroUsize = NonZeroUsize::new(25).expect("25 is positive");

/// How many candidate runs one scan step reads before checking what the reader sees.
const SCAN_BATCH: usize = 100;

/// What to list. Each filter matches a run's recorded facts, so a run with none
/// recorded matches no filter; they combine with AND.
#[derive(Debug, Clone)]
pub struct RunQuery {
    pub actor: Option<ActorId>,
    pub kind: Option<String>,
    pub concept_id: Option<String>,
    /// The most rows to return.
    pub limit: NonZeroUsize,
    /// The last id of the previous page; this page starts below it.
    pub cursor: Option<String>,
}

impl Default for RunQuery {
    /// No filter, the first page of [`DEFAULT_RUN_PAGE`] rows.
    fn default() -> Self {
        RunQuery {
            actor: None,
            kind: None,
            concept_id: None,
            limit: DEFAULT_RUN_PAGE,
            cursor: None,
        }
    }
}

/// How many items of each section of a run the reader can see.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunCounts {
    pub beliefs: u64,
    pub episodes: u64,
    pub retrievals: u64,
    pub superseded: u64,
    pub retracted: u64,
    pub rests_on: u64,
    pub contradictions: u64,
}

impl RunCounts {
    fn set(&mut self, kind: Kind, n: u64) {
        let slot = match kind {
            Kind::Beliefs => &mut self.beliefs,
            Kind::Episodes => &mut self.episodes,
            Kind::Retrievals => &mut self.retrievals,
            Kind::Superseded => &mut self.superseded,
            Kind::Retracted => &mut self.retracted,
            Kind::RestsOn => &mut self.rests_on,
            Kind::Contradictions => &mut self.contradictions,
        };
        *slot = n;
    }

    fn any(&self) -> bool {
        *self != RunCounts::default()
    }
}

/// One run in the list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunRow {
    #[serde(flatten)]
    pub facts: RunFacts,
    pub counts: RunCounts,
}

/// One page of the list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunPage {
    pub runs: Vec<RunRow>,
    pub has_more: bool,
    /// The cursor for the next page, when there is one.
    pub next_cursor: Option<String>,
}

/// The runs visible to the scope's actor matching `q`, newest id first.
///
/// Runs are scanned in id order a batch at a time, and a batch keeps the runs with
/// at least one item the reader can see, until the page is full.
pub async fn run_list(scope: &ReadScope<'_>, q: &RunQuery, schema: RunSchema) -> Result<RunPage> {
    let filtered = q.actor.is_some() || q.kind.is_some() || q.concept_id.is_some();
    if filtered && !schema.facts {
        return Ok(RunPage {
            runs: Vec::new(),
            has_more: false,
            next_cursor: None,
        });
    }
    let want = q.limit.get().saturating_add(1);
    let mut kept: Vec<(String, RunCounts)> = Vec::new();
    let mut below = q.cursor.clone();
    loop {
        let batch = candidates(scope, q, below.as_deref()).await?;
        let mut counts: HashMap<String, RunCounts> = HashMap::new();
        for kind in Kind::ALL {
            for (run, set) in keys(scope, kind, &batch).await? {
                counts.entry(run).or_default().set(kind, set.len() as u64);
            }
        }
        for run in &batch {
            if let Some(c) = counts.remove(run).filter(RunCounts::any) {
                kept.push((run.clone(), c));
            }
        }
        if kept.len() >= want || batch.len() < SCAN_BATCH {
            break;
        }
        below = batch.last().cloned();
    }
    let has_more = kept.len() > q.limit.get();
    kept.truncate(q.limit.get());
    let ids: Vec<String> = kept.iter().map(|(id, _)| id.clone()).collect();
    let mut all_facts = facts(scope, &ids, schema).await?;
    let runs = kept
        .into_iter()
        .map(|(id, counts)| RunRow {
            facts: all_facts
                .remove(&id)
                .unwrap_or_else(|| super::page::bare_facts(&id)),
            counts,
        })
        .collect::<Vec<_>>();
    let next_cursor = if has_more {
        runs.last().map(|r| r.facts.run_id.clone())
    } else {
        None
    };
    Ok(RunPage {
        runs,
        has_more,
        next_cursor,
    })
}

/// The next [`SCAN_BATCH`] run ids below `below` that match `q`'s filters, newest
/// first.
async fn candidates(
    scope: &ReadScope<'_>,
    q: &RunQuery,
    below: Option<&str>,
) -> Result<Vec<String>> {
    let mut p = scope.params();
    let mut body = String::from("match $run isa doc-run, has run-id $rid;\n");
    for (attr, var, value) in [
        ("run-actor", "fa", q.actor.as_ref().map(|a| a.0.clone())),
        ("run-kind", "fk", q.kind.clone()),
        ("run-concept", "fc", q.concept_id.clone()),
    ] {
        if let Some(v) = value {
            p.s(var, v);
            body.push_str(&format!("$run has {attr} ${var}v; ${var}v == ${var};\n"));
        }
    }
    if let Some(cursor) = below {
        p.s("cursor", cursor.to_string());
        body.push_str("$rid < $cursor;\n");
    }
    // `SCAN_BATCH` is a constant; TypeQL takes a limit inline, not as a parameter.
    body.push_str(&format!(
        "sort $rid desc; limit {SCAN_BATCH};\nfetch {{ \"id\": $rid }};"
    ));
    let (query, vars, row) = p.read(&body);
    let docs = scope.graph.read(&query, &vars, &row).await?;
    let ids: BTreeSet<String> = docs
        .iter()
        .map(|d| required_str(d, "id"))
        .collect::<Result<_>>()?;
    Ok(ids.into_iter().rev().collect())
}
