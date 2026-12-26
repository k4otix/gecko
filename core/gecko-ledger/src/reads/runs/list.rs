//! The run list: the runs the reader can see, newest id first, a page at a time.

use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroUsize;

use gecko_extension_api::{ActorId, EpistemicError};
use serde::{Deserialize, Serialize};

use super::super::{MAX_PAGE, ReadScope, ids};
use super::RunFacts;
use super::page::{bare_facts, facts};
use crate::tql::reads::runs::Section;
use crate::{Result, row, tql};

/// The page size of a [`RunQuery::default`].
pub const DEFAULT_RUN_PAGE: NonZeroUsize = NonZeroUsize::new(25).expect("25 is positive");

/// How a list scans: the runs one step reads before checking what the reader sees,
/// and the most steps one page takes.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct ScanBounds {
    pub batch: usize,
    pub max_batches: usize,
}

/// The bounds [`run_list`] scans with.
const SCAN: ScanBounds = ScanBounds {
    batch: 100,
    max_batches: 10,
};

/// What to list. Each filter matches a run's recorded facts; they combine with AND.
#[derive(Debug, Clone)]
pub struct RunQuery {
    pub actor: Option<ActorId>,
    pub kind: Option<String>,
    pub concept_id: Option<String>,
    /// The most rows to return, at most [`MAX_PAGE`](super::super::MAX_PAGE).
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
    pub observations: u64,
    pub contradictions: u64,
    pub rests_on: u64,
    pub ended: u64,
    pub withdrawals: u64,
    pub retrievals: u64,
}

impl RunCounts {
    fn set(&mut self, section: Section, n: u64) {
        let slot = match section {
            Section::Beliefs => &mut self.beliefs,
            Section::Episodes => &mut self.episodes,
            Section::Observations => &mut self.observations,
            Section::Contradictions => &mut self.contradictions,
            Section::RestsOn => &mut self.rests_on,
            Section::Ended => &mut self.ended,
            Section::Withdrawals => &mut self.withdrawals,
            Section::Retrievals => &mut self.retrievals,
        };
        *slot = n;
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
    /// More runs may follow: the page is full, or the scan stopped at its bound, in
    /// which case the page can be short or empty.
    pub has_more: bool,
    /// The cursor for the next page, when there is one.
    pub next_cursor: Option<String>,
}

/// The runs visible to the scope's actor matching `q`, newest id first.
///
/// Runs are scanned in id order a batch at a time, and a batch keeps the runs with
/// at least one item the reader can see, until the page is full or the scan has read
/// its most batches. A scan that stops at its bound returns the page it has, possibly
/// empty, with `has_more` and a cursor below the last run it read.
pub async fn run_list(scope: &ReadScope<'_>, q: &RunQuery) -> Result<RunPage> {
    run_list_within(scope, q, SCAN).await
}

/// [`run_list`] scanning within `bounds`.
#[doc(hidden)]
pub async fn run_list_within(
    scope: &ReadScope<'_>,
    q: &RunQuery,
    bounds: ScanBounds,
) -> Result<RunPage> {
    let limit = q.limit.get();
    if limit > MAX_PAGE {
        return Err(EpistemicError::InvalidInput(format!(
            "limit: a page has at most {MAX_PAGE} runs, not {limit}"
        )));
    }
    let want = limit + 1;
    let mut kept: Vec<(String, RunCounts)> = Vec::new();
    let mut below = q.cursor.clone();
    // Set when the scan stops at its bound with runs left unread: the id it stopped at.
    let mut stopped_at = None;
    for step in 1.. {
        let batch = candidates(scope, q, below.as_deref(), bounds.batch).await?;
        if batch.is_empty() {
            break;
        }
        let mut counts: HashMap<String, RunCounts> = HashMap::new();
        for section in Section::ALL {
            for (run, set) in keys(scope, section, &batch).await? {
                counts
                    .entry(run)
                    .or_default()
                    .set(section, set.len() as u64);
            }
        }
        for run in &batch {
            if let Some(c) = counts.remove(run) {
                kept.push((run.clone(), c));
            }
        }
        if kept.len() >= want || batch.len() < bounds.batch {
            break;
        }
        below = batch.last().cloned();
        if step >= bounds.max_batches {
            stopped_at = below.clone();
            break;
        }
    }
    let has_more = kept.len() > limit || stopped_at.is_some();
    kept.truncate(limit);
    let shown: Vec<String> = kept.iter().map(|(id, _)| id.clone()).collect();
    let mut all_facts = facts(scope, &shown).await?;
    let runs = kept
        .into_iter()
        .map(|(id, counts)| RunRow {
            facts: all_facts.remove(&id).unwrap_or_else(|| bare_facts(&id)),
            counts,
        })
        .collect::<Vec<_>>();
    // A bounded scan resumes below the last run it read, past the hidden runs it skipped.
    let next_cursor = if let Some(at) = stopped_at {
        Some(at)
    } else if has_more {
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

/// The keys of `section`'s visible items in each of `runs`, by run id. A run with none is
/// absent.
pub(super) async fn keys(
    scope: &ReadScope<'_>,
    section: Section,
    runs: &[String],
) -> Result<HashMap<String, BTreeSet<String>>> {
    let read = tql::reads::runs::keys_read(scope.actor, section, runs);
    let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
    for doc in read.run(scope.snapshot).await? {
        out.entry(row::string(&doc, "id")?.to_owned())
            .or_default()
            .insert(row::string(&doc, "key")?.to_owned());
    }
    Ok(out)
}

/// The next `batch` run ids below `below` that match `q`'s filters, newest first.
async fn candidates(
    scope: &ReadScope<'_>,
    q: &RunQuery,
    below: Option<&str>,
    batch: usize,
) -> Result<Vec<String>> {
    let read = tql::reads::runs::candidates_read(
        q.actor.as_ref().map(|a| a.as_str()),
        q.kind.as_deref(),
        q.concept_id.as_deref(),
        below,
        batch,
    );
    Ok(ids(scope.snapshot, read)
        .await?
        .into_iter()
        .map(|id| id.0)
        .collect())
}
