//! The belief diff (SPEC 5.8): which beliefs came to hold, and which stopped, between two
//! recorded times, each with its cause.

use std::collections::{BTreeSet, HashMap, HashSet};

use gecko_extension_api::{DateTime, EpistemicError, MemId};
use serde::{Deserialize, Serialize};

use super::rows::{BeliefRow, rows};
use super::{ReadScope, ids};
use crate::{Result, row, tql};

/// The most entries each list of a [`BeliefDiff`] holds.
pub const DIFF_CAP: usize = 100;

/// What to compare.
#[derive(Debug, Clone)]
pub struct DiffQuery {
    /// The earlier recorded time.
    pub from: DateTime,
    /// The later recorded time, not before `from`. `None` takes everything recorded, also
    /// what was stamped after the scope's time.
    pub to: Option<DateTime>,
    /// The world time both sides are read at. Without it, each side is read at its own
    /// recorded time, and at the scope's time without a `to`.
    pub as_of: Option<DateTime>,
}

impl DiffQuery {
    /// What changed since the recorded time `c` for a reader at `now`.
    pub fn changed_since(c: DateTime, now: DateTime) -> Self {
        Self {
            from: c,
            to: None,
            as_of: Some(now),
        }
    }
}

/// One side of a diff.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DiffPoint {
    pub(crate) world: DateTime,
    /// `None` is all that is recorded.
    pub(crate) recorded: Option<DateTime>,
}

/// Why a belief came to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum AddedCause {
    /// It was written after `from`.
    Learned,
    /// An ending that was in force at `from` was withdrawn.
    Restored,
    /// Its window opened.
    BecameEffective,
}

/// Why a belief stopped holding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum RemovedCause {
    /// An ending with a successor is in force at `to`.
    Superseded,
    /// An ending without one is.
    Retracted,
    /// Its window closed, and no ending is in force.
    Expired,
}

/// A belief that held at `to` but not at `from`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AddedBelief {
    #[serde(flatten)]
    pub row: BeliefRow,
    pub cause: AddedCause,
}

/// A belief that held at `from` but not at `to`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RemovedBelief {
    #[serde(flatten)]
    pub row: BeliefRow,
    pub cause: RemovedCause,
}

/// The beliefs added and removed between two points, each list newest first by id and cut to
/// [`DIFF_CAP`]. The rows are of the present, except that `contested` is as recorded at `to`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BeliefDiff {
    pub added: Vec<AddedBelief>,
    pub removed: Vec<RemovedBelief>,
    /// How many beliefs were added, before the cut.
    pub added_total: u64,
    /// How many beliefs were removed, before the cut.
    pub removed_total: u64,
    /// Whether either list was cut.
    pub truncated: bool,
}

/// The diff `query` asks for, over the beliefs the scope's actor can see.
///
/// It starts from the records and the bounds that lie between the two points, so its cost
/// follows what changed and not how many beliefs there are.
pub async fn belief_diff(scope: &ReadScope<'_>, query: &DiffQuery) -> Result<BeliefDiff> {
    let before = DiffPoint {
        world: query.as_of.unwrap_or(query.from),
        recorded: Some(query.from),
    };
    let after = DiffPoint {
        world: query.as_of.or(query.to).unwrap_or(scope.now),
        recorded: query.to,
    };
    if query.to.is_some_and(|to| to < query.from) || after.world < before.world {
        return Err(EpistemicError::InvalidInput(
            "to: a diff runs forwards, so `to` must not be before `from`".into(),
        ));
    }
    let held = |at: &DiffPoint| {
        let read = tql::reads::diff::held_read(scope.actor, &before, &after, at);
        async move {
            Ok::<BTreeSet<MemId>, EpistemicError>(
                ids(scope.snapshot, read).await?.into_iter().collect(),
            )
        }
    };
    let (held_before, held_after) = tokio::try_join!(held(&before), held(&after))?;
    let (added_ids, added_total) = newest(held_after.difference(&held_before));
    let (removed_ids, removed_total) = newest(held_before.difference(&held_after));

    let mut both_ids = Vec::with_capacity(added_ids.len() + removed_ids.len());
    both_ids.extend(added_ids.iter().cloned());
    both_ids.extend(removed_ids.iter().cloned());

    // Whether it would have come to hold by its window alone, had nothing been recorded.
    let due_read = tql::reads::diff::held_among_read(&added_ids, after.world, query.from);
    let ended_read = tql::reads::diff::ended_read(&removed_ids, query.to);
    let (due_ids, endings, both_rows) = tokio::try_join!(
        ids(scope.snapshot, due_read),
        ended_read.run(scope.snapshot),
        rows(scope, &both_ids, query.to),
    )?;
    let due: HashSet<MemId> = due_ids.into_iter().collect();
    let mut all_rows = both_rows.into_iter();
    let added = all_rows
        .by_ref()
        .take(added_ids.len())
        .map(|row| AddedBelief {
            cause: if row
                .recorded_from
                .is_some_and(|created| created > query.from)
            {
                AddedCause::Learned
            } else if due.contains(row.id.as_str()) {
                AddedCause::BecameEffective
            } else {
                AddedCause::Restored
            },
            row,
        })
        .collect();

    let mut replaced = HashMap::new();
    for doc in &endings {
        replaced.insert(
            row::string(doc, "id")?,
            !row::list(doc, "replaced")?.is_empty(),
        );
    }
    let removed = all_rows
        .map(|row| RemovedBelief {
            cause: match replaced.get(row.id.as_str()) {
                Some(true) => RemovedCause::Superseded,
                Some(false) => RemovedCause::Retracted,
                None => RemovedCause::Expired,
            },
            row,
        })
        .collect();
    Ok(BeliefDiff {
        added,
        removed,
        added_total: added_total as u64,
        removed_total: removed_total as u64,
        truncated: added_total > DIFF_CAP || removed_total > DIFF_CAP,
    })
}

/// The greatest [`DIFF_CAP`] of `ids`, which come in ascending order, greatest first, and
/// how many there are in all.
fn newest<'a>(ids: impl Iterator<Item = &'a MemId>) -> (Vec<MemId>, usize) {
    let ids: Vec<&MemId> = ids.collect();
    let kept = ids.iter().rev().take(DIFF_CAP).map(|&id| id.clone());
    (kept.collect(), ids.len())
}
