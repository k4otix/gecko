//! `believed_at` and `believed_as_of` (SPEC 5.1 to 5.3).

use std::cmp::Reverse;
use std::collections::BTreeSet;

use chrono::TimeDelta;
use gecko_extension_api::ledger::{ActorClass, Audience, LedgerReader};
use gecko_extension_api::{DateTime, MemId};

use crate::common::seed::{Belief, By, Row, by, mem};
use crate::common::{RUN_TIME, agent, at, draft, fresh, human, with_ledger};

// World times. All lie before every recorded time below, so a read that confuses the two
// axes answers wrongly.
const EARLY: &str = "2026-01-20T00:00:00Z";
const FROM: &str = "2026-02-01T00:00:00Z";
const EFFECTIVE: &str = "2026-03-01T00:00:00Z";
const LATER: &str = "2026-03-15T00:00:00Z";
const TO: &str = "2026-04-01T00:00:00Z";
const PAST_TO: &str = "2026-04-15T00:00:00Z";

// Recorded times: the belief, its first ending, that ending's withdrawal, a second ending.
const WRITTEN: &str = "2026-05-01T00:00:00Z";
const ENDED: &str = "2026-05-02T00:00:00Z";
const WITHDRAWN: &str = "2026-05-03T00:00:00Z";
const ENDED_AGAIN: &str = "2026-05-04T00:00:00Z";

/// One ending: when it was recorded, its effective time, and when it was withdrawn.
struct End {
    created: &'static str,
    effective: Option<&'static str>,
    withdrawn: Option<&'static str>,
}

const fn end(created: &'static str, effective: Option<&'static str>) -> End {
    End {
        created,
        effective,
        withdrawn: None,
    }
}

const fn withdrawn(effective: Option<&'static str>) -> End {
    End {
        created: ENDED,
        effective,
        withdrawn: Some(WITHDRAWN),
    }
}

/// While the recorded time is in `[since, until)`, the belief holds over the world window
/// `[from, to)`. A missing end is unbounded.
struct Held {
    since: &'static str,
    until: Option<&'static str>,
    from: &'static str,
    to: Option<&'static str>,
}

const fn held(
    since: &'static str,
    until: Option<&'static str>,
    from: &'static str,
    to: Option<&'static str>,
) -> Held {
    Held {
        since,
        until,
        from,
        to,
    }
}

struct Case {
    id: &'static str,
    from: &'static str,
    to: Option<&'static str>,
    ends: &'static [End],
    held: &'static [Held],
}

/// Ids are in neither the order of the rows nor that of the starts.
const CASES: &[Case] = &[
    Case {
        id: "m-open",
        from: FROM,
        to: None,
        ends: &[],
        held: &[held(WRITTEN, None, FROM, None)],
    },
    Case {
        id: "k-bounded",
        from: FROM,
        to: Some(TO),
        ends: &[],
        held: &[held(WRITTEN, None, FROM, Some(TO))],
    },
    Case {
        id: "a-early",
        from: EARLY,
        to: Some(TO),
        ends: &[],
        held: &[held(WRITTEN, None, EARLY, Some(TO))],
    },
    Case {
        id: "l-undated",
        from: FROM,
        to: None,
        ends: &[end(ENDED, None)],
        held: &[held(WRITTEN, Some(ENDED), FROM, None)],
    },
    Case {
        id: "c-dated",
        from: FROM,
        to: None,
        ends: &[end(ENDED, Some(EFFECTIVE))],
        held: &[
            held(WRITTEN, Some(ENDED), FROM, None),
            held(ENDED, None, FROM, Some(EFFECTIVE)),
        ],
    },
    Case {
        id: "j-dated-inside-the-window",
        from: EARLY,
        to: Some(TO),
        ends: &[end(ENDED, Some(EFFECTIVE))],
        held: &[
            held(WRITTEN, Some(ENDED), EARLY, Some(TO)),
            held(ENDED, None, EARLY, Some(EFFECTIVE)),
        ],
    },
    Case {
        id: "d-dated-past-the-window",
        from: FROM,
        to: Some(TO),
        ends: &[end(ENDED, Some(PAST_TO))],
        held: &[held(WRITTEN, None, FROM, Some(TO))],
    },
    Case {
        id: "i-undated-withdrawn",
        from: FROM,
        to: None,
        ends: &[withdrawn(None)],
        held: &[
            held(WRITTEN, Some(ENDED), FROM, None),
            held(WITHDRAWN, None, FROM, None),
        ],
    },
    Case {
        id: "e-dated-withdrawn",
        from: FROM,
        to: None,
        ends: &[withdrawn(Some(EFFECTIVE))],
        held: &[
            held(WRITTEN, Some(ENDED), FROM, None),
            held(ENDED, Some(WITHDRAWN), FROM, Some(EFFECTIVE)),
            held(WITHDRAWN, None, FROM, None),
        ],
    },
    Case {
        id: "h-undated-withdrawn-then-dated",
        from: FROM,
        to: None,
        ends: &[withdrawn(None), end(ENDED_AGAIN, Some(LATER))],
        held: &[
            held(WRITTEN, Some(ENDED), FROM, None),
            held(WITHDRAWN, Some(ENDED_AGAIN), FROM, None),
            held(ENDED_AGAIN, None, FROM, Some(LATER)),
        ],
    },
    Case {
        id: "f-dated-withdrawn-then-dated-later",
        from: FROM,
        to: None,
        ends: &[withdrawn(Some(EFFECTIVE)), end(ENDED_AGAIN, Some(LATER))],
        held: &[
            held(WRITTEN, Some(ENDED), FROM, None),
            held(ENDED, Some(WITHDRAWN), FROM, Some(EFFECTIVE)),
            held(WITHDRAWN, Some(ENDED_AGAIN), FROM, None),
            held(ENDED_AGAIN, None, FROM, Some(LATER)),
        ],
    },
    Case {
        id: "g-dated-withdrawn-then-undated",
        from: FROM,
        to: None,
        ends: &[withdrawn(Some(EFFECTIVE)), end(ENDED_AGAIN, None)],
        held: &[
            held(WRITTEN, Some(ENDED), FROM, None),
            held(ENDED, Some(WITHDRAWN), FROM, Some(EFFECTIVE)),
            held(WITHDRAWN, Some(ENDED_AGAIN), FROM, None),
        ],
    },
];

/// Whether `x` is in `[from, to)`.
fn within(x: DateTime, from: &str, to: Option<&str>) -> bool {
    at(from) <= x && to.is_none_or(|to| x < at(to))
}

/// The cases with a held window `holds` accepts, in the order a read returns them.
fn expected(holds: impl Fn(&Held) -> bool) -> Vec<MemId> {
    let mut cases: Vec<&Case> = CASES
        .iter()
        .filter(|case| case.held.iter().any(&holds))
        .collect();
    cases.sort_by_key(|case| (Reverse(at(case.from)), case.id));
    cases.iter().map(|case| mem(case.id)).collect()
}

/// Each of `bounds`, one microsecond before it and one after.
fn around(bounds: &[&str]) -> BTreeSet<DateTime> {
    let step = TimeDelta::microseconds(1);
    bounds
        .iter()
        .flat_map(|bound| [at(bound) - step, at(bound), at(bound) + step])
        .collect()
}

/// catches: a bound that is open where it should be closed or the reverse, an ending that
/// counts after its withdrawal or before it was recorded, an undated ending taken for one
/// still to come, and a present read that hides what was recorded after the instant.
#[tokio::test]
async fn believed_reads_follow_the_rules() {
    with_ledger(async |db| {
        let recorded = |stamp| By::default().created(at(stamp));
        let edges: Vec<(String, &Case, &End)> = CASES
            .iter()
            .flat_map(|case| {
                let edge = move |(i, end)| (format!("{}-{i}", case.id), case, end);
                case.ends.iter().enumerate().map(edge)
            })
            .collect();
        let mut rows: Vec<Row<'_>> = CASES
            .iter()
            .map(|case| {
                Row::Belief(Belief {
                    id: case.id,
                    by: recorded(WRITTEN),
                    from: at(case.from),
                    to: case.to.map(at),
                    ..Belief::default()
                })
            })
            .collect();
        for (edge, case, end) in &edges {
            rows.push(Row::Ending {
                edge,
                by: recorded(end.created),
                ended: case.id,
                successor: None,
                effective_at: end.effective.map(at),
                same_claim: false,
            });
            if let Some(stamp) = end.withdrawn {
                rows.push(Row::Withdrawal {
                    edge,
                    by: recorded(stamp),
                });
            }
        }
        db.seed(&rows).await;

        let ledger = db.ledger();
        let reader: &dyn LedgerReader = &ledger;
        let ctx = human("reader");
        for t in around(&[EARLY, FROM, EFFECTIVE, LATER, TO, PAST_TO]) {
            assert_eq!(
                reader.believed_at(&ctx, t).await.unwrap(),
                expected(|held| held.until.is_none() && within(t, held.from, held.to)),
                "believed at {t}"
            );
            for c in around(&[WRITTEN, ENDED, WITHDRAWN, ENDED_AGAIN]) {
                assert_eq!(
                    reader.believed_as_of(&ctx, t, c).await.unwrap(),
                    expected(
                        |held| within(c, held.since, held.until) && within(t, held.from, held.to)
                    ),
                    "believed at {t} as of {c}"
                );
            }
        }
    })
    .await;
}

/// catches: a present read cut at the recorded time, which hides from a run what it has
/// just written, since its own time is fixed before its first stamp.
#[tokio::test]
async fn own_writes_are_visible_when_the_run_is_behind_its_stamp() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let ctx = agent("writer");
        let id = ledger
            .assert(&ctx, draft(&ctx, "just written", &[]))
            .await
            .unwrap();
        let stamp = db.created(&id).await;
        let now = at(RUN_TIME);
        assert!(now < stamp, "the run is behind its stamp {stamp}");

        assert_eq!(
            ledger.believed_at(&ctx, now).await.unwrap(),
            std::slice::from_ref(&id),
            "at the run's own time"
        );
        assert!(
            ledger
                .believed_as_of(&ctx, now, now)
                .await
                .unwrap()
                .is_empty(),
            "nothing was recorded by the run's own time"
        );
        assert_eq!(
            ledger.believed_as_of(&ctx, now, stamp).await.unwrap(),
            std::slice::from_ref(&id),
            "as of its stamp"
        );
    })
    .await;
}

/// catches: a private belief shown to another actor, and a visibility clause that binds the
/// reader's node, which answers nothing for an actor that has none.
#[tokio::test]
async fn reads_apply_visibility_for_an_actor_without_a_node() {
    with_ledger(async |db| {
        let belief = |id, visibility| {
            Row::Belief(Belief {
                id,
                by: by("owner"),
                visibility,
                ..Belief::default()
            })
        };
        db.seed(&[
            belief("root", Audience::Team),
            belief("private", Audience::Private),
            belief("team", Audience::Team),
            Row::Derivation {
                derived: "private",
                sources: &["root"],
            },
            Row::Derivation {
                derived: "team",
                sources: &["root"],
            },
        ])
        .await;

        let ledger = db.ledger();
        let now = at(RUN_TIME);
        for (ctx, believed) in [
            (fresh(ActorClass::Agent), &["root", "team"][..]),
            (human("owner"), &["private", "root", "team"]),
        ] {
            let actor = &ctx.actor;
            let ids: Vec<MemId> = believed.iter().map(|id| mem(id)).collect();
            assert_eq!(
                ledger.believed_at(&ctx, now).await.unwrap(),
                ids,
                "at, {actor}"
            );
            assert_eq!(
                ledger.believed_as_of(&ctx, now, now).await.unwrap(),
                ids,
                "as of, {actor}"
            );
            let dependents: Vec<MemId> =
                ids.into_iter().filter(|id| id.as_str() != "root").collect();
            assert_eq!(
                ledger.blast_radius(&ctx, &mem("root")).await.unwrap(),
                dependents,
                "blast radius, {actor}"
            );
        }
    })
    .await;
}
