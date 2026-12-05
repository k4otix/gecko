//! The audit timeline: every supersede and retract the actor may see, newest first,
//! each supersede with the effect its superseded belief's intervals record.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::num::NonZeroUsize;

use gecko_extension_api::{DateTime, EpistemicError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::card::{IntervalView, interval};
use super::{IdParams, ReadScope, Result, need_dt, per_id, sub_strings};
use crate::tql::{Params, visible_to_actor};
use crate::writer::required_str;

/// What a supersede did to the world, read from the superseded belief's intervals.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum SupersedeEffect {
    /// The fact changed in the world; `effective_at` is when the world changed, or
    /// `None` when the intervals do not say.
    WorldChange { effective_at: Option<DateTime> },
    /// The earlier record was wrong; nothing changed in the world.
    Correction,
}

/// Classifies the supersede made at `created_at` from all of the superseded
/// belief's interval rows, open and closed.
pub fn supersede_effect(rows: &[IntervalView], created_at: DateTime) -> SupersedeEffect {
    if let Some(vt) = rows
        .iter()
        .filter(|r| r.recorded_from == created_at)
        .filter_map(|r| r.valid_to)
        .min()
    {
        return SupersedeEffect::WorldChange {
            effective_at: Some(vt),
        };
    }
    if rows.iter().any(|r| r.recorded_to.is_none()) {
        let start = rows
            .iter()
            .filter(|r| r.recorded_to == Some(created_at))
            .map(|r| r.valid_from)
            .min();
        return SupersedeEffect::WorldChange {
            effective_at: start,
        };
    }
    SupersedeEffect::Correction
}

/// One event on the timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum TimelineEvent {
    /// `superseding` replaced `superseded`.
    Supersede {
        created_at: DateTime,
        superseded: String,
        superseding: String,
        effect: SupersedeEffect,
        reason: Option<String>,
        /// The least run the superseding belief is sourced from, when it has one.
        run_id: Option<String>,
    },
    /// `retractor` withdrew `belief` in run `run_id`.
    Retract {
        created_at: DateTime,
        belief: String,
        retractor: String,
        reason: Option<String>,
        run_id: String,
    },
}

impl TimelineEvent {
    /// The event's position on the timeline.
    pub fn key(&self) -> TimelineKey {
        match self {
            TimelineEvent::Supersede {
                created_at,
                superseded,
                ..
            } => TimelineKey {
                created_at: *created_at,
                kind: EventKind::Supersede,
                belief: superseded.clone(),
            },
            TimelineEvent::Retract {
                created_at, belief, ..
            } => TimelineKey {
                created_at: *created_at,
                kind: EventKind::Retract,
                belief: belief.clone(),
            },
        }
    }
}

/// The kind of a timeline event; at one `created_at`, supersedes come first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    Supersede,
    Retract,
}

/// An event's position: `created_at` descending, then kind, then the superseded or
/// retracted belief's id descending. A belief is superseded or retracted at most
/// once, so a key names one event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineKey {
    pub created_at: DateTime,
    pub kind: EventKind,
    pub belief: String,
}

impl TimelineKey {
    /// The key as self-delimiting JSON.
    pub fn encode(&self) -> String {
        serde_json::to_string(self).expect("a timeline key serializes")
    }

    /// The key [`TimelineKey::encode`] wrote, or `None` for anything else.
    pub fn decode(s: &str) -> Option<TimelineKey> {
        serde_json::from_str(s).ok()
    }

    /// Timeline order: newest first.
    fn order(&self, other: &Self) -> Ordering {
        other
            .created_at
            .cmp(&self.created_at)
            .then(self.kind.cmp(&other.kind))
            .then_with(|| other.belief.cmp(&self.belief))
    }
}

/// Which page of the timeline to read.
#[derive(Debug, Clone)]
pub struct TimelineQuery {
    pub limit: NonZeroUsize,
    /// The key of the previous page's last event; this page starts after it.
    pub after: Option<TimelineKey>,
}

/// One page of the timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TimelinePage {
    pub events: Vec<TimelineEvent>,
    pub has_more: bool,
    /// The encoded key of the page's last event, when more follow.
    pub next_cursor: Option<String>,
}

/// What an event carries besides its key, before a supersede's effect is read.
enum Found {
    Supersede {
        superseding: String,
        reason: Option<String>,
        run_id: Option<String>,
    },
    Retract {
        retractor: String,
        reason: Option<String>,
        run_id: String,
    },
}

/// The supersedes and retracts visible to the scope's actor, newest first, from
/// after `q.after`. A supersede is shown when both its beliefs are visible, a
/// retract when its belief is.
pub async fn timeline(scope: &ReadScope<'_>, q: &TimelineQuery) -> Result<TimelinePage> {
    let limit = q.limit.get();
    let mut found = supersedes(scope, q).await?;
    found.extend(retracts(scope, q).await?);
    found.sort_by(|a, b| a.0.order(&b.0));
    let has_more = found.len() > limit;
    found.truncate(limit);
    let superseded: Vec<String> = found
        .iter()
        .filter(|(k, _)| k.kind == EventKind::Supersede)
        .map(|(k, _)| k.belief.clone())
        .collect();
    let rows = interval_rows(scope, &superseded).await?;
    let next_cursor = if has_more {
        found.last().map(|(k, _)| k.encode())
    } else {
        None
    };
    let events = found
        .into_iter()
        .map(|(key, f)| {
            Ok(match f {
                Found::Supersede {
                    superseding,
                    reason,
                    run_id,
                } => {
                    // The schema requires every belief to have an interval row.
                    let rows =
                        rows.get(&key.belief)
                            .filter(|r| !r.is_empty())
                            .ok_or_else(|| {
                                EpistemicError::Storage(format!(
                                    "belief `{}` has no interval",
                                    key.belief
                                ))
                            })?;
                    TimelineEvent::Supersede {
                        created_at: key.created_at,
                        effect: supersede_effect(rows, key.created_at),
                        superseded: key.belief,
                        superseding,
                        reason,
                        run_id,
                    }
                }
                Found::Retract {
                    retractor,
                    reason,
                    run_id,
                } => TimelineEvent::Retract {
                    created_at: key.created_at,
                    belief: key.belief,
                    retractor,
                    reason,
                    run_id,
                },
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(TimelinePage {
        events,
        has_more,
        next_cursor,
    })
}

/// The keyset predicate over `$ca` and `$bid` for events of `kind` after `after`,
/// binding the cursor's time, and its id when the kinds match, into `p`.
fn after_clause(kind: EventKind, after: Option<&TimelineKey>, p: &mut Params) -> String {
    let Some(c) = after else {
        return String::new();
    };
    p.dt("cat", c.created_at);
    match kind.cmp(&c.kind) {
        Ordering::Less => "$ca < $cat;\n".into(),
        Ordering::Equal => {
            p.s("cbid", c.belief.clone());
            "{ $ca < $cat; } or { $ca == $cat; $bid < $cbid; };\n".into()
        }
        Ordering::Greater => "$ca <= $cat;\n".into(),
    }
}

/// The sort and limit of one kind's query: one row past the page says whether more
/// follow. `limit` is a validated integer; TypeQL takes it inline.
fn page_tail(q: &TimelineQuery) -> String {
    format!(
        "sort $ca desc, $bid desc; limit {};\n",
        q.limit.get().saturating_add(1).min(i64::MAX as usize)
    )
}

/// Runs `body` with the parameters `p`.
async fn read(scope: &ReadScope<'_>, p: Params, body: &str) -> Result<Vec<Value>> {
    let (query, vars, row) = p.read(body);
    scope.graph.read(&query, &vars, &row).await
}

fn opt_str(d: &Value, k: &str) -> Option<String> {
    d.get(k).and_then(Value::as_str).map(str::to_string)
}

async fn supersedes(scope: &ReadScope<'_>, q: &TimelineQuery) -> Result<Vec<(TimelineKey, Found)>> {
    let mut p = scope.params();
    let after = after_clause(EventKind::Supersede, q.after.as_ref(), &mut p);
    let body = format!(
        "match $s isa supersession, links (superseded: $o, superseding: $n), has created-at $ca;
               $o isa belief, has concept-id $bid;
               $n isa belief, has concept-id $nid;
               {}{}{after}{}
         fetch {{
           \"at\": $ca, \"o\": $bid, \"n\": $nid, \"reason\": $s.supersession-reason,
           \"runs\": [ match source-link (memory: $n, origin: $r);
                       $r isa doc-run, has run-id $rid;
                       fetch {{ \"r\": $rid }}; ]
         }};",
        visible_to_actor("$o", "o"),
        visible_to_actor("$n", "n"),
        page_tail(q)
    );
    read(scope, p, &body)
        .await?
        .iter()
        .map(|d| {
            Ok((
                TimelineKey {
                    created_at: need_dt(d, "at", "a supersession")?,
                    kind: EventKind::Supersede,
                    belief: required_str(d, "o")?,
                },
                Found::Supersede {
                    superseding: required_str(d, "n")?,
                    reason: opt_str(d, "reason"),
                    run_id: sub_strings(d, "runs", "r").into_iter().min(),
                },
            ))
        })
        .collect()
}

async fn retracts(scope: &ReadScope<'_>, q: &TimelineQuery) -> Result<Vec<(TimelineKey, Found)>> {
    let mut p = scope.params();
    let after = after_clause(EventKind::Retract, q.after.as_ref(), &mut p);
    let body = format!(
        "match $x isa retraction, links (retracted: $b, retractor: $ra, run: $run),
                 has created-at $ca;
               $b isa belief, has concept-id $bid;
               {}{after}$ra has agent-id $raid;
               $run has run-id $rid;
               {}
         fetch {{ \"at\": $ca, \"b\": $bid, \"by\": $raid, \"run\": $rid,
                  \"reason\": $x.retraction-reason }};",
        visible_to_actor("$b", "b"),
        page_tail(q)
    );
    read(scope, p, &body)
        .await?
        .iter()
        .map(|d| {
            Ok((
                TimelineKey {
                    created_at: need_dt(d, "at", "a retraction")?,
                    kind: EventKind::Retract,
                    belief: required_str(d, "b")?,
                },
                Found::Retract {
                    retractor: required_str(d, "by")?,
                    reason: opt_str(d, "reason"),
                    run_id: required_str(d, "run")?,
                },
            ))
        })
        .collect()
}

/// Every `belief-validity` row of each belief in `ids`.
async fn interval_rows(
    scope: &ReadScope<'_>,
    ids: &[String],
) -> Result<HashMap<String, Vec<IntervalView>>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let docs = per_id(
        scope,
        ids,
        IdParams::new(),
        "match $b isa belief, has concept-id $bid; $bid == $id;
         fetch {
           \"id\": $bid,
           \"iv\": [ match $iv isa belief-validity, links (subject: $b),
                       has valid-from $vf, has recorded-from $rf;
                     fetch { \"vf\": $vf, \"vt\": $iv.valid-to, \"rf\": $rf,
                             \"rt\": $iv.recorded-to }; ]
         };",
    )
    .await?;
    docs.into_iter()
        .map(|(id, docs)| {
            let rows = docs
                .iter()
                .flat_map(|d| d.get("iv").and_then(Value::as_array).into_iter().flatten())
                .map(interval)
                .collect::<Result<Vec<_>>>()?;
            Ok((id, rows))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn d(m: u32, day: u32) -> DateTime {
        chrono::Utc.with_ymd_and_hms(2026, m, day, 0, 0, 0).unwrap()
    }

    fn row(vf: DateTime, vt: Option<DateTime>, rf: DateTime, rt: Option<DateTime>) -> IntervalView {
        IntervalView {
            valid_from: vf,
            valid_to: vt,
            recorded_from: rf,
            recorded_to: rt,
        }
    }

    #[test]
    fn a_truncated_row_gives_its_valid_to() {
        let ca = d(3, 1);
        let rows = [
            row(d(1, 1), None, d(1, 1), Some(ca)),
            row(d(1, 1), Some(d(2, 15)), ca, None),
        ];
        assert_eq!(
            supersede_effect(&rows, ca),
            SupersedeEffect::WorldChange {
                effective_at: Some(d(2, 15))
            }
        );
    }

    #[test]
    fn a_start_aligned_world_change_gives_the_earliest_closed_start() {
        let ca = d(3, 1);
        let rows = [
            row(d(1, 1), Some(d(2, 1)), d(1, 1), None),
            row(d(2, 10), Some(d(2, 20)), d(1, 1), Some(ca)),
            row(d(2, 25), None, d(1, 1), Some(ca)),
        ];
        assert_eq!(
            supersede_effect(&rows, ca),
            SupersedeEffect::WorldChange {
                effective_at: Some(d(2, 10))
            }
        );
    }

    #[test]
    fn a_truncated_row_wins_over_rows_closed_at_the_same_stamp() {
        let ca = d(3, 1);
        let rows = [
            row(d(1, 1), None, d(1, 1), Some(ca)),
            row(d(2, 20), None, d(1, 1), Some(ca)),
            row(d(1, 1), Some(d(2, 15)), ca, None),
        ];
        assert_eq!(
            supersede_effect(&rows, ca),
            SupersedeEffect::WorldChange {
                effective_at: Some(d(2, 15))
            }
        );
    }

    #[test]
    fn the_earliest_truncation_wins_whatever_the_row_order() {
        let ca = d(3, 1);
        let late = row(d(1, 1), Some(d(2, 20)), ca, None);
        let early = row(d(1, 1), Some(d(2, 15)), ca, None);
        let want = SupersedeEffect::WorldChange {
            effective_at: Some(d(2, 15)),
        };
        assert_eq!(supersede_effect(&[late.clone(), early.clone()], ca), want);
        assert_eq!(supersede_effect(&[early, late], ca), want);
    }

    #[test]
    fn an_open_row_with_nothing_at_ca_is_a_legacy_world_change() {
        let rows = [row(d(1, 1), Some(d(2, 1)), d(1, 1), None)];
        assert_eq!(
            supersede_effect(&rows, d(3, 1)),
            SupersedeEffect::WorldChange { effective_at: None }
        );
    }

    #[test]
    fn no_open_row_is_a_correction() {
        let ca = d(3, 1);
        assert_eq!(
            supersede_effect(&[row(d(1, 1), None, d(1, 1), Some(ca))], ca),
            SupersedeEffect::Correction
        );
        assert_eq!(
            supersede_effect(&[row(d(1, 1), None, d(1, 1), Some(d(1, 1)))], ca),
            SupersedeEffect::Correction
        );
    }

    #[test]
    fn effects_serialize_by_mode() {
        assert_eq!(
            serde_json::to_value(SupersedeEffect::Correction).unwrap(),
            serde_json::json!({"mode": "correction"})
        );
        let v = serde_json::to_value(SupersedeEffect::WorldChange {
            effective_at: Some(d(2, 15)),
        })
        .unwrap();
        assert_eq!(v["mode"], "world-change");
        assert!(v["effective_at"].is_string());
    }
}
