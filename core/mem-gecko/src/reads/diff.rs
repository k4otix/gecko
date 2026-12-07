//! The belief diff: which beliefs the actor may see were added and removed between
//! two recorded times, each with its cause.

use std::collections::BTreeSet;

use gecko_extension_api::{BitemporalPoint, DateTime, EpistemicError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::list::{BeliefRow, Contested, rows};
use super::{IdParams, ReadScope, Result, per_id, sub_datetimes};
use crate::tql::{believed_source, visible_to_actor};
use crate::writer::required_str;

/// The most entries each list of a [`BeliefDiff`] holds.
pub const DIFF_CAP: usize = 100;

/// The two recorded times to compare; the caller guarantees `from <= to` (equal
/// times give an empty diff).
#[derive(Debug, Clone)]
pub struct DiffQuery {
    pub from: DateTime,
    pub to: DateTime,
    /// The world time both sides are read at; without it, each side's world time is
    /// its recorded time.
    pub as_of: Option<DateTime>,
}

/// Why a belief was added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum AddedCause {
    /// It was first recorded after `from`.
    Learned,
    /// It was recorded by `from`; its world window opened inside the window.
    BecameEffective,
}

/// Why a belief was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum RemovedCause {
    /// A supersession recorded by `to` ended it.
    Superseded,
    /// A retraction recorded by `to` ended it.
    Retracted,
    /// Its world window closed; no ending edge was recorded by `to`.
    Expired,
}

/// A belief held at `to` but not at `from`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AddedBelief {
    #[serde(flatten)]
    pub row: BeliefRow,
    pub cause: AddedCause,
}

/// A belief held at `from` but not at `to`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RemovedBelief {
    #[serde(flatten)]
    pub row: BeliefRow,
    pub cause: RemovedCause,
}

/// The beliefs added and removed between `from` and `to`, each list id descending
/// and cut to [`DIFF_CAP`]. Rows are present state (`state` and `holds_now` describe
/// now); `contested` is as of `to`.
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

/// The diff `q` as the scope's actor sees it: `added` holds at `to` and not at
/// `from`, `removed` the reverse, each side read through `believed-as-of`.
pub async fn belief_diff(scope: &ReadScope<'_>, q: &DiffQuery) -> Result<BeliefDiff> {
    let a = side(scope, q.as_of.unwrap_or(q.from), q.from).await?;
    let b = side(scope, q.as_of.unwrap_or(q.to), q.to).await?;
    let (added_ids, added_total) = kept(b.difference(&a));
    let (removed_ids, removed_total) = kept(a.difference(&b));
    let truncated = added_total > added_ids.len() || removed_total > removed_ids.len();

    let added = rows(
        scope,
        &added_ids,
        Contested::Read {
            known_at: Some(q.to),
        },
    )
    .await?
    .into_iter()
    .map(|row| {
        let recorded_from = row.recorded_from.ok_or_else(|| {
            EpistemicError::Storage(format!("belief `{}` has no recorded-from", row.id))
        })?;
        let cause = if recorded_from > q.from {
            AddedCause::Learned
        } else {
            AddedCause::BecameEffective
        };
        Ok(AddedBelief { row, cause })
    })
    .collect::<Result<Vec<_>>>()?;

    let causes = removed_causes(scope, &removed_ids, q.to).await?;
    let removed = rows(
        scope,
        &removed_ids,
        Contested::Read {
            known_at: Some(q.to),
        },
    )
    .await?
    .into_iter()
    .zip(causes)
    .map(|(row, cause)| RemovedBelief { row, cause })
    .collect();

    Ok(BeliefDiff {
        added,
        removed,
        added_total: added_total as u64,
        removed_total: removed_total as u64,
        truncated,
    })
}

/// The ids of `set`, given ascending, descending, cut to [`DIFF_CAP`], with the uncut count.
fn kept<'a>(set: impl Iterator<Item = &'a String>) -> (Vec<String>, usize) {
    let asc: Vec<&String> = set.collect();
    let ids = asc
        .iter()
        .rev()
        .take(DIFF_CAP)
        .map(|id| (*id).clone())
        .collect();
    (ids, asc.len())
}

/// The ids of the beliefs visible to the actor that, as recorded at `tt`, held at
/// world time `vt`.
async fn side(scope: &ReadScope<'_>, vt: DateTime, tt: DateTime) -> Result<BTreeSet<String>> {
    let mut p = scope.params();
    let point = BitemporalPoint::AsRecorded {
        valid_at: vt,
        recorded_at: tt,
    };
    let body = format!(
        "match {}
               $b has concept-id $bid;
               {}fetch {{ \"id\": $bid }};",
        believed_source(&point, &mut p),
        visible_to_actor("$b", "d")
    );
    let (query, vars, row) = p.read(&body);
    scope
        .graph
        .read(&query, &vars, &row)
        .await?
        .iter()
        .map(|d| required_str(d, "id"))
        .collect()
}

/// The cause of each removal in `ids`, in the order of `ids`: the earliest ending
/// edge recorded by `to`, a supersession on a tie, else expiry.
async fn removed_causes(
    scope: &ReadScope<'_>,
    ids: &[String],
    to: DateTime,
) -> Result<Vec<RemovedCause>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut p = IdParams::new();
    p.dt("to", to);
    let edges = per_id(
        scope,
        ids,
        p,
        "match $b isa belief, has concept-id $bid; $bid == $id;
         fetch {
           \"id\": $bid,
           \"sup\": [ match $s isa supersession, links (superseded: $b, superseding: $n),
                        has created-at $sca;
                      $n isa belief; $sca <= $to;
                      fetch { \"at\": $sca }; ],
           \"ret\": [ match $x isa retraction, links (retracted: $b), has created-at $rca;
                      $rca <= $to;
                      fetch { \"at\": $rca }; ]
         };",
    )
    .await?;
    Ok(ids
        .iter()
        .map(|id| {
            let docs = edges.get(id).map(Vec::as_slice).unwrap_or_default();
            let earliest = |k: &str| {
                docs.iter()
                    .flat_map(|d: &Value| sub_datetimes(d, k, "at"))
                    .min()
            };
            removed_cause(earliest("sup"), earliest("ret"))
        })
        .collect())
}

/// The cause given the earliest supersession and retraction recorded by `to`: the
/// earlier edge, a supersession on a tie, expiry with neither.
fn removed_cause(superseded: Option<DateTime>, retracted: Option<DateTime>) -> RemovedCause {
    match (superseded, retracted) {
        (Some(s), Some(r)) if r < s => RemovedCause::Retracted,
        (Some(_), _) => RemovedCause::Superseded,
        (None, Some(_)) => RemovedCause::Retracted,
        (None, None) => RemovedCause::Expired,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kept_cuts_to_the_cap_descending_and_counts_all() {
        let set: BTreeSet<String> = (0..105).map(|i| format!("id{i:03}")).collect();
        let (ids, total) = kept(set.iter());
        assert_eq!(total, 105);
        assert_eq!(ids.len(), DIFF_CAP);
        assert_eq!(ids[0], "id104");
        assert_eq!(ids[DIFF_CAP - 1], "id005");
    }

    #[test]
    fn the_earliest_edge_wins_and_a_tie_is_superseded() {
        use chrono::TimeZone;
        let t = |d| chrono::Utc.with_ymd_and_hms(2026, 3, d, 0, 0, 0).unwrap();
        assert_eq!(
            removed_cause(Some(t(2)), Some(t(1))),
            RemovedCause::Retracted
        );
        assert_eq!(
            removed_cause(Some(t(1)), Some(t(2))),
            RemovedCause::Superseded
        );
        assert_eq!(
            removed_cause(Some(t(1)), Some(t(1))),
            RemovedCause::Superseded
        );
        assert_eq!(removed_cause(None, Some(t(1))), RemovedCause::Retracted);
        assert_eq!(removed_cause(None, None), RemovedCause::Expired);
    }

    #[test]
    fn causes_serialize_kebab_case() {
        assert_eq!(
            serde_json::to_value(AddedCause::BecameEffective).unwrap(),
            "became-effective"
        );
        assert_eq!(
            serde_json::to_value(RemovedCause::Superseded).unwrap(),
            "superseded"
        );
    }
}
