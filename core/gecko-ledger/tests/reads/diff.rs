//! `belief_diff` (SPEC 5.8), against a table by hand and against the model.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::ledger::Audience;
use gecko_extension_api::{ActorId, DateTime, EpistemicError, GraphSnapshots, MemId};
use gecko_ledger::reads::{
    self, AddedCause, BeliefDiff, DIFF_CAP, DiffQuery, ReadScope, RemovedCause,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngSeed, TestRunner};
use serde_json::to_value;

use crate::common::seed::{Belief, By, Row, by};
use crate::common::{Db, RUN_TIME, at, with_ledger};
use crate::model::{Link, Model};
use crate::ops::{self, READERS, sequence};
use crate::views::{History, READER};

/// Why a belief holds at one point and not at another (SPEC 5.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Change {
    Learned,
    Restored,
    BecameEffective,
    Superseded,
    Retracted,
    Expired,
}

/// Beliefs by id, each with why it changed.
type Changes<'a> = &'a [(&'a str, Change)];

async fn try_diff(
    db: &Db,
    actor: &str,
    now: DateTime,
    query: &DiffQuery,
) -> Result<BeliefDiff, EpistemicError> {
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let actor = ActorId::new(actor);
    reads::belief_diff(&ReadScope::new(&*snapshot, &actor, now), query).await
}

/// The changes `diff` lists, whose lists must be whole, distinct and newest first.
fn changes(diff: &BeliefDiff) -> BTreeMap<MemId, Change> {
    let added: Vec<_> = (diff.added.iter())
        .map(|b| {
            let change = match b.cause {
                AddedCause::Learned => Change::Learned,
                AddedCause::Restored => Change::Restored,
                AddedCause::BecameEffective => Change::BecameEffective,
            };
            (MemId::new(b.row.id.as_str()), change)
        })
        .collect();
    let removed: Vec<_> = (diff.removed.iter())
        .map(|b| {
            let change = match b.cause {
                RemovedCause::Superseded => Change::Superseded,
                RemovedCause::Retracted => Change::Retracted,
                RemovedCause::Expired => Change::Expired,
            };
            (MemId::new(b.row.id.as_str()), change)
        })
        .collect();
    assert!(!diff.truncated);
    for (list, total) in [(&added, diff.added_total), (&removed, diff.removed_total)] {
        assert_eq!(list.len() as u64, total);
        assert!(list.is_sorted_by(|(a, _), (b, _)| a > b), "{list:?}");
    }
    added.into_iter().chain(removed).collect()
}

/// catches: a wrong cause or its name, a hidden belief in a list or a total, a window's bound
/// taken for a record or missed, an ending that reads otherwise now than at `to`, and a
/// record stamped after the reader's time missing from what changed.
#[tokio::test]
async fn a_diff_names_what_changed_and_why() {
    const C1: &str = "2026-02-01T00:00:00Z";
    const MIDDLE: &str = "2026-02-10T00:00:00Z";
    const C2: &str = "2026-02-20T00:00:00Z";
    const LATE: &str = "2026-02-25T00:00:00Z";
    const AFTER_NOW: &str = "2026-03-11T00:00:00Z";
    with_ledger(async |db| {
        let mut h = History::default();
        let stamped = |created| By::default().created(at(created));
        h.beliefs(&[
            "retracted",
            "replaced",
            "restored",
            "untouched",
            "scheduled",
            "dispute",
        ]);
        h.beliefs(&["ended-late", "ended-after-now"]);
        for (id, created) in [("learned", MIDDLE), ("learned-late", LATE)] {
            h.belief(Belief {
                id,
                by: stamped(created),
                ..Belief::default()
            });
        }
        // Recorded by `C1`, so it was no news when it opened.
        h.belief(Belief {
            id: "opened",
            by: stamped(C1),
            from: at(MIDDLE),
            ..Belief::default()
        });
        h.windowed("closed", "2026-01-01T00:00:00Z", Some(MIDDLE));
        for (id, created) in [
            ("hidden-new", MIDDLE),
            ("hidden-old", C1),
            ("hidden-next", MIDDLE),
        ] {
            h.belief(Belief {
                id,
                by: by("stranger").created(at(created)),
                visibility: Audience::Private,
                ..Belief::default()
            });
        }
        let restored = h.end("restored", None);
        h.ending(stamped(C1), "scheduled", None, Some(MIDDLE), false);
        h.ending(stamped(MIDDLE), "retracted", None, None, false);
        h.ending(
            stamped(MIDDLE),
            "replaced",
            Some("hidden-next"),
            None,
            false,
        );
        h.ending(stamped(MIDDLE), "hidden-old", None, None, false);
        h.ending(stamped(LATE), "ended-late", None, None, false);
        h.ending(stamped(AFTER_NOW), "ended-after-now", None, None, false);
        h.withdraw_by(stamped(MIDDLE), restored);
        h.contradict(stamped(LATE), &["learned", "dispute"]);
        db.seed(&h.rows).await;

        let query = |from, to: Option<&str>, as_of: Option<&str>| DiffQuery {
            from: at(from),
            to: to.map(at),
            as_of: as_of.map(at),
        };
        use Change::*;
        let recorded: Changes<'_> = &[
            ("learned", Learned),
            ("restored", Restored),
            ("retracted", Retracted),
            ("replaced", Superseded),
        ];
        let passed: Changes<'_> = &[
            ("opened", BecameEffective),
            ("closed", Expired),
            ("scheduled", Retracted),
        ];
        let late: Changes<'_> = &[("learned-late", Learned), ("ended-late", Retracted)];
        let cases: [(&str, DiffQuery, Vec<Changes<'_>>); 6] = [
            ("audit", query(C1, Some(C2), None), vec![recorded, passed]),
            (
                "one world time",
                query(C1, Some(C2), Some(C2)),
                vec![recorded],
            ),
            // At a stamp the record is already there.
            ("from the stamp", query(MIDDLE, Some(C2), None), vec![]),
            (
                "to the stamp",
                query(C1, Some(MIDDLE), None),
                vec![recorded, passed],
            ),
            (
                "to now",
                query(C1, Some(RUN_TIME), Some(RUN_TIME)),
                vec![recorded, late],
            ),
            (
                "changed since",
                DiffQuery::changed_since(at(C1), at(RUN_TIME)),
                vec![recorded, late, &[("ended-after-now", Retracted)]],
            ),
        ];
        for (case, query, expected) in cases {
            let diff = try_diff(db, READER, at(RUN_TIME), &query).await.unwrap();
            let expected: BTreeMap<MemId, Change> = expected
                .concat()
                .into_iter()
                .map(|(id, change)| (MemId::new(id), change))
                .collect();
            assert_eq!(changes(&diff), expected, "{case}");
            // The contradiction was recorded after `C2`.
            if let Some(learned) = diff.added.iter().find(|b| b.row.id == "learned") {
                let later = query.to.is_none_or(|to| to > at(C2));
                assert_eq!(learned.row.contested, later, "{case}");
            }
        }

        let audit = try_diff(db, READER, at(RUN_TIME), &query(C1, Some(C2), None)).await;
        let json = to_value(audit.unwrap()).unwrap();
        let causes = |list: &str| -> BTreeSet<String> {
            let rows = json[list].as_array().unwrap().iter();
            rows.map(|row| row["cause"].as_str().unwrap().into())
                .collect()
        };
        let named = |names: [&str; 3]| BTreeSet::from(names.map(String::from));
        assert_eq!(
            causes("added"),
            named(["learned", "restored", "became-effective"])
        );
        assert_eq!(
            causes("removed"),
            named(["superseded", "retracted", "expired"])
        );

        for backwards in [
            query(C2, Some(C1), None),
            query(C2, Some(C1), Some(C1)),
            query(AFTER_NOW, None, None),
        ] {
            let refused = try_diff(db, READER, at(RUN_TIME), &backwards).await;
            assert!(
                matches!(&refused, Err(EpistemicError::InvalidInput(m)) if m.starts_with("to:")),
                "{backwards:?}: {refused:?}"
            );
        }

        let ids: Vec<&'static str> = (0..=DIFF_CAP)
            .map(|i| &*format!("many-{i:03}").leak())
            .collect();
        let created = "2026-04-01T00:00:00Z";
        let rows: Vec<Row<'_>> = (ids.iter())
            .map(|id| {
                Row::Belief(Belief {
                    id,
                    by: stamped(created),
                    ..Belief::default()
                })
            })
            .collect();
        db.seed(&rows).await;
        let many = query("2026-03-31T00:00:00Z", Some(created), Some(created));
        let diff = try_diff(db, READER, at(RUN_TIME), &many).await.unwrap();
        let listed: Vec<&str> = diff.added.iter().map(|b| b.row.id.as_str()).collect();
        let newest: Vec<&str> = ids[1..].iter().rev().copied().collect();
        assert_eq!(listed, newest);
        assert_eq!((diff.added_total, diff.truncated), (101, true));
    })
    .await;
}

/// The beliefs `reader` sees whose holding differs between world time `t1` by what was
/// recorded up to `c1`, and `t2` up to `c2`, or by all that is recorded without a `c2`.
fn expected(
    model: &Model,
    reader: &str,
    (t1, c1): (DateTime, DateTime),
    (t2, c2): (DateTime, Option<DateTime>),
) -> BTreeMap<MemId, Change> {
    let mut changes = BTreeMap::new();
    for (b, belief) in &model.beliefs {
        if !model.sees_belief(reader, b) {
            continue;
        }
        let after = c2.map_or_else(|| model.holds(b, t2), |c2| model.held(b, t2, c2));
        let change = match (model.held(b, t1, c1), after) {
            (false, true) if belief.created > c1 => Change::Learned,
            (false, true) if !model.held(b, t2, c1) => Change::Restored,
            (false, true) => Change::BecameEffective,
            (true, false) => match model.ending(b, c2) {
                Some((_, ending)) if ending.successor.is_some() => Change::Superseded,
                Some(_) => Change::Retracted,
                None => Change::Expired,
            },
            _ => continue,
        };
        changes.insert(b.clone(), change);
    }
    changes
}

const SEED: u64 = 0x6469_6666;
const HISTORIES: usize = 12;
const COMPARISONS: usize = 60;

fn runner() -> TestRunner {
    TestRunner::new(Config {
        rng_seed: RngSeed::Fixed(SEED),
        failure_persistence: None,
        ..Config::default()
    })
}

/// The beliefs, endings and withdrawals of `model`, each id behind `prefix`.
fn rows(model: &Model, prefix: &str) -> Vec<Row<'static>> {
    let named = |id: &str| -> &'static str { format!("{prefix}{id}").leak() };
    let mut rows = Vec::new();
    for (id, belief) in &model.beliefs {
        rows.push(Row::Belief(Belief {
            id: named(id.as_str()),
            by: by(belief.owner).created(belief.created),
            visibility: belief.visibility,
            method: belief.method,
            from: belief.valid_from,
            to: belief.valid_to,
            ..Belief::default()
        }));
    }
    for edge in &model.edges {
        let Link::Ending {
            ended,
            successor,
            effective,
            same_claim,
        } = &edge.link
        else {
            continue;
        };
        rows.push(Row::Ending {
            edge: named(edge.id.as_str()),
            by: by(edge.actor).created(edge.created),
            ended: named(ended.as_str()),
            successor: successor.as_ref().map(|s| named(s.as_str())),
            effective_at: *effective,
            same_claim: *same_claim,
        });
        if let Some(withdrawn) = edge.withdrawn {
            rows.push(Row::Withdrawal {
                edge: named(edge.id.as_str()),
                by: By::default().created(withdrawn),
            });
        }
    }
    rows
}

/// Generated histories, side by side in one graph, are compared at instants on, just before
/// and just after the bounds and the stamps of all of them.
/// catches: any answer of the diff, a cause included, that the specification does not give.
#[tokio::test]
async fn a_diff_is_that_of_the_model() {
    let mut runner = runner();
    let models: Vec<(String, Model)> = (0..HISTORIES)
        .map(|n| {
            let plans = sequence(20..=30).new_tree(&mut runner).unwrap().current();
            let mut model = Model::default();
            let mut stamp = ops::at(1_000);
            for plan in plans {
                let step = plan.resolve(&model, stamp);
                stamp = step.stamp;
                // A refused step changes nothing.
                let _ = model.apply(&step);
            }
            (format!("h{n:02}-"), model)
        })
        .collect();
    let instants: BTreeSet<DateTime> = (models.iter())
        .flat_map(|(_, model)| model.boundaries().all())
        .collect();
    let instants = Vec::from_iter(instants);

    with_ledger(async |db| {
        let seeded: Vec<_> = models.iter().flat_map(|(p, m)| rows(m, p)).collect();
        db.seed(&seeded).await;
        let mut met: BTreeMap<(usize, Change), usize> = BTreeMap::new();
        let picks = proptest::collection::vec(0..instants.len(), 4);
        for i in 0..COMPARISONS {
            let mut picked = picks.new_tree(&mut runner).unwrap().current();
            picked[..2].sort_unstable();
            let [from, to, as_of, now] = [0, 1, 2, 3].map(|k| instants[picked[k]]);
            let form = i % 3;
            let (query, before, after) = match form {
                0 => (
                    DiffQuery {
                        from,
                        to: Some(to),
                        as_of: None,
                    },
                    (from, from),
                    (to, Some(to)),
                ),
                1 => (
                    DiffQuery {
                        from,
                        to: Some(to),
                        as_of: Some(as_of),
                    },
                    (as_of, from),
                    (as_of, Some(to)),
                ),
                _ => (
                    DiffQuery::changed_since(from, now),
                    (now, from),
                    (now, None),
                ),
            };
            for reader in READERS {
                let changed: BTreeMap<MemId, Change> = (models.iter())
                    .flat_map(|(prefix, model)| {
                        (expected(model, reader, before, after).into_iter())
                            .map(move |(id, change)| (MemId::new(format!("{prefix}{id}")), change))
                    })
                    .collect();
                for change in changed.values() {
                    *met.entry((form, *change)).or_default() += 1;
                }
                let diff = try_diff(db, reader, now, &query).await.unwrap();
                assert_eq!(changes(&diff), changed, "{reader}: {query:?} at {now}");
            }
        }
        use Change::*;
        let by_record = [Learned, Restored, Superseded, Retracted];
        let all = [
            Learned,
            Restored,
            BecameEffective,
            Superseded,
            Retracted,
            Expired,
        ];
        for (form, wanted) in [(0, all.as_slice()), (1, &by_record), (2, &by_record)] {
            for change in wanted {
                assert!(
                    met.contains_key(&(form, *change)),
                    "never met {change:?} in form {form}"
                );
            }
        }
    })
    .await;
}
