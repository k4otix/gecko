//! The audit timeline: every supersede and retract the actor may see, newest first,
//! each supersede with the mode and effective time its supersession records.

use std::cmp::Ordering;
use std::num::NonZeroUsize;

use gecko_extension_api::{DateTime, EpistemicError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{ReadScope, Result, need_dt, sub_strings};
use crate::tql::{Params, visible_to_actor};
use crate::writer::{dt_field, required_str};

/// What a supersede did to the world, as its supersession records it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum SupersedeEffect {
    /// The fact changed in the world at `effective_at`.
    WorldChange { effective_at: DateTime },
    /// The earlier record was wrong; nothing changed in the world.
    Correction,
}

/// The effect a fetched supersession row `d` records in its `mode` and `eff` fields;
/// a storage error for a combination the schema's writer never stores.
fn stored_effect(d: &Value) -> Result<SupersedeEffect> {
    let eff = match d.get("eff") {
        None | Some(Value::Null) => None,
        Some(_) => Some(dt_field(d, "eff").ok_or_else(|| {
            EpistemicError::Storage(format!(
                "a supersession has an unreadable `effective-at`: {d}"
            ))
        })?),
    };
    match (d.get("mode").and_then(Value::as_str), eff) {
        (Some("world-change"), Some(effective_at)) => {
            Ok(SupersedeEffect::WorldChange { effective_at })
        }
        (Some("correction"), None) => Ok(SupersedeEffect::Correction),
        (None, _) => Err(EpistemicError::Storage(format!(
            "a supersession has no readable mode: {d}"
        ))),
        (Some(other), _) if other != "world-change" && other != "correction" => Err(
            EpistemicError::Storage(format!("unknown supersession-mode '{other}': {d}")),
        ),
        _ => Err(EpistemicError::Storage(format!(
            "a supersession's mode and effective time disagree: {d}"
        ))),
    }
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

/// What an event carries besides its key.
enum Found {
    Supersede {
        superseding: String,
        effect: SupersedeEffect,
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
    let next_cursor = if has_more {
        found.last().map(|(k, _)| k.encode())
    } else {
        None
    };
    let events = found
        .into_iter()
        .map(|(key, f)| match f {
            Found::Supersede {
                superseding,
                effect,
                reason,
                run_id,
            } => TimelineEvent::Supersede {
                created_at: key.created_at,
                superseded: key.belief,
                superseding,
                effect,
                reason,
                run_id,
            },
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
        .collect();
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
           \"mode\": $s.supersession-mode, \"eff\": $s.effective-at,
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
                    effect: stored_effect(d)?,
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

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde_json::json;

    fn d(m: u32, day: u32) -> DateTime {
        chrono::Utc.with_ymd_and_hms(2026, m, day, 0, 0, 0).unwrap()
    }

    #[test]
    fn a_stored_world_change_reads_its_effective_time() {
        let row = json!({"mode": "world-change", "eff": "2026-02-15T00:00:00Z"});
        assert_eq!(
            stored_effect(&row).unwrap(),
            SupersedeEffect::WorldChange {
                effective_at: d(2, 15)
            }
        );
        let row = json!({"mode": "correction", "eff": null});
        assert_eq!(stored_effect(&row).unwrap(), SupersedeEffect::Correction);
    }

    #[test]
    fn an_unknown_mode_is_named_as_unknown() {
        let row = json!({"mode": "sideways", "eff": null});
        match stored_effect(&row) {
            Err(EpistemicError::Storage(m)) => {
                assert!(m.contains("unknown supersession-mode 'sideways'"), "{m}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_impossible_stored_combination_is_a_storage_error() {
        for row in [
            json!({"mode": "world-change", "eff": null}),
            json!({"mode": "world-change"}),
            json!({"mode": "correction", "eff": "2026-02-15T00:00:00Z"}),
            json!({"mode": "sideways", "eff": null}),
            json!({"eff": null}),
        ] {
            assert!(
                matches!(stored_effect(&row), Err(EpistemicError::Storage(_))),
                "{row}"
            );
        }
    }

    #[test]
    fn effects_serialize_by_mode() {
        assert_eq!(
            serde_json::to_value(SupersedeEffect::Correction).unwrap(),
            serde_json::json!({"mode": "correction"})
        );
        let v = serde_json::to_value(SupersedeEffect::WorldChange {
            effective_at: d(2, 15),
        })
        .unwrap();
        assert_eq!(v["mode"], "world-change");
        assert!(v["effective_at"].is_string());
    }

    /// The row the schema's writer stores for `res`: its applied mode, and an
    /// effective time only for a world change.
    fn stored_row(res: crate::tql::SupersedeResolution) -> Value {
        use gecko_extension_api::SupersedeMode;
        match (res.applied_mode(), res) {
            (SupersedeMode::WorldChange, crate::tql::SupersedeResolution::WorldChange { eff }) => {
                json!({"mode": "world-change", "eff": eff.to_rfc3339()})
            }
            (SupersedeMode::Correction, _) => json!({"mode": "correction", "eff": null}),
            (mode, res) => panic!("{res:?} applies {mode:?}"),
        }
    }

    proptest::proptest! {
        #![proptest_config(crate::prop::prop_config(256))]

        #[test]
        fn stored_effects_round_trip(secs in 0i64..4_000_000_000, which in 0usize..4) {
            use crate::tql::SupersedeResolution as R;
            let eff = chrono::Utc.timestamp_opt(secs, 0).unwrap();
            let res = [
                R::WorldChange { eff },
                R::DowngradedCorrection { eff },
                R::Correction { inherit: true, same_claim: false },
                R::Correction { inherit: false, same_claim: false },
            ][which];
            let want = match res {
                R::WorldChange { eff } => SupersedeEffect::WorldChange { effective_at: eff },
                _ => SupersedeEffect::Correction,
            };
            let row = stored_row(res);
            proptest::prop_assert_eq!(stored_effect(&row).unwrap(), want.clone());
            // A correction's absent `eff` reads as its null one.
            if row["eff"].is_null() {
                let bare = json!({ "mode": row["mode"] });
                proptest::prop_assert_eq!(stored_effect(&bare).unwrap(), want);
            }
        }
    }

    #[test]
    fn stored_effect_refuses_inconsistent_pairs() {
        for row in [
            json!({"mode": "correction", "eff": "2026-02-15T00:00:00Z"}),
            json!({"mode": "world-change"}),
            json!({"mode": "world-change", "eff": null}),
            json!({"mode": "sideways", "eff": null}),
            json!({"mode": 7, "eff": null}),
            json!({"eff": null}),
            json!({"mode": "world-change", "eff": "not a time"}),
            json!({"mode": "world-change", "eff": 12}),
        ] {
            assert!(
                matches!(stored_effect(&row), Err(EpistemicError::Storage(_))),
                "{row}"
            );
        }
    }
}
