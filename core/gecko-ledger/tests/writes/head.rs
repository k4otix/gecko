//! The head and the protocol of the batches that move it (SPEC 4.1).

use std::sync::Arc;

use chrono::Duration;
use gecko_engine::db::write_stamp::{FixedClock, WriteClock};
use gecko_extension_api::ledger::{ActorClass, CallOutcome};
use gecko_extension_api::{DateTime, EpistemicError, MemId};
use gecko_ledger::Ledger;

use crate::common::rival::{Moment, Rival, RivalClock, RivalStore, rival};
use crate::common::seed::{Row, by, mem};
use crate::common::{
    CountingEmbedder, Db, agent, at, call, draft, fresh, human, with_ledger, with_schema,
};

/// catches: a second head, a repeated init that moves the head back, or a process that
/// fails to start because another one started with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_inits_leave_one_head_and_later_ones_leave_it_alone() {
    with_schema(async |db| {
        let inits: Vec<_> = (0..6)
            .map(|_| {
                let ledger = Ledger::new(db.other_store(), None);
                tokio::spawn(async move { ledger.init().await })
            })
            .collect();
        for init in inits {
            init.await.unwrap().expect("every init succeeds");
        }
        assert_eq!(db.head().await, Some(DateTime::UNIX_EPOCH));

        let ctx = human("a");
        db.ledger()
            .assert(&ctx, draft(&ctx, "t", &[]))
            .await
            .unwrap();
        let moved = db.head().await;
        assert!(moved > Some(DateTime::UNIX_EPOCH));
        db.ledger().init().await.unwrap();
        assert_eq!(db.head().await, moved);
    })
    .await;
}

/// catches: a missing head reported as a busy database, or created on the way.
#[tokio::test]
async fn a_write_without_a_head_is_a_schema_mismatch() {
    with_schema(async |db| {
        let before = db.counts().await;
        let ctx = human("a");
        let err = db
            .ledger()
            .assert(&ctx, draft(&ctx, "t", &[]))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, EpistemicError::SchemaMismatch { label: Some(label), message }
                if label == "ledger-head" && message.contains("not initialised")),
            "{err:?}"
        );
        assert_eq!(db.counts().await, before);
        assert_eq!(before.head, None);
    })
    .await;
}

/// A rival that asserts one belief on a connection of its own.
fn asserting(db: &Db) -> Rival {
    let other = Arc::new(Ledger::new(db.other_store(), None));
    rival(move || {
        let other = Arc::clone(&other);
        async move {
            let ctx = human("rival");
            other.assert(&ctx, draft(&ctx, "rival", &[])).await.unwrap();
        }
    })
}

/// catches: a retry that writes a second belief, repeats the embedding or loses the cited
/// observation, whether the rival's commit is found by the head match or by the database.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_conflicted_assert_retries_once_and_embeds_once() {
    with_ledger(async |db| {
        let before_batch = RivalStore::new(db.other_store(), Moment::BeforeBatch, 1, asserting(db));
        let in_transaction = db.store_with_clock(RivalClock::new(asserting(db))).await;
        // Without a rival, so the count of batches is known.
        let counted = RivalStore::new(in_transaction, Moment::BeforeBatch, 0, asserting(db));
        for (case, store) in [
            ("before the batch", before_batch),
            ("in its transaction", counted),
        ] {
            let embedder = CountingEmbedder::new();
            let ledger = Ledger::new(store.clone(), Some(embedder.clone()));
            let ctx = agent("a");
            let ok = ctx.push_observation(call(CallOutcome::Ok));
            let before = db.counts().await;
            let id = ledger
                .assert(&ctx, draft(&ctx, "mine", &[&ok]))
                .await
                .unwrap_or_else(|e| panic!("{case}: {e}"));
            let after = db.counts().await;
            assert_eq!(
                after.items,
                before.items + 3,
                "{case}: mine, its source, the rival's"
            );
            assert_eq!(after.derivations, before.derivations + 1, "{case}");
            assert_eq!(after.head, Some(db.created(&id).await), "{case}");
            assert_eq!(store.batches(), 2, "{case}");
            assert_eq!(embedder.embedded(), 1, "{case}");
            assert!(ctx.observations().is_empty(), "{case}");
        }
    })
    .await;
}

/// catches: a writer that retries for ever, or one that hands its caller the store's words
/// for a single lost attempt.
#[tokio::test]
async fn a_batch_that_never_wins_is_contended() {
    with_ledger(async |db| {
        let store = RivalStore::new(
            db.other_store(),
            Moment::BeforeBatch,
            usize::MAX,
            asserting(db),
        );
        let ledger = Ledger::new(store.clone(), None);
        let ctx = fresh(ActorClass::Human);
        let err = ledger
            .assert(&ctx, draft(&ctx, "mine", &[]))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, EpistemicError::Contended(m) if m.contains("on every attempt")),
            "{err:?}"
        );
        assert_eq!(store.batches(), 8);
        assert_eq!(db.counts().await.items, 8, "the rival's alone");
    })
    .await;
}

/// catches: a precondition read outside the snapshot the head came from, which a write
/// between the two reads would slip through.
#[tokio::test]
async fn preconditions_come_from_the_heads_snapshot() {
    with_ledger(async |db| {
        let seeder = db.clone();
        let late = rival(move || {
            let db = seeder.clone();
            async move { db.seed_beliefs(&["late"]).await }
        });
        let store = RivalStore::new(db.other_store(), Moment::SnapshotOpen, 1, late);
        let ledger = Ledger::new(store, None);
        let ctx = agent("a");
        let cites_late = || draft(&ctx, "t", &[&mem("late")]);
        let err = ledger.assert(&ctx, cites_late()).await.unwrap_err();
        assert!(matches!(err, EpistemicError::NotFound { .. }), "{err:?}");
        ledger
            .assert(&ctx, cites_late())
            .await
            .expect("a later snapshot has it");
    })
    .await;
}

/// catches: an observation refused as missing because, between the snapshot and the look
/// into the run, another call of the run stored it and stopped holding it.
#[tokio::test]
async fn an_observation_another_call_of_the_run_just_stored_can_be_cited() {
    with_ledger(async |db| {
        for moment in [Moment::SnapshotOpen, Moment::BeforeBatch] {
            let ctx = agent("a");
            let ok = ctx.push_observation(call(CallOutcome::Ok));
            let before = db.counts().await;
            let other = Arc::new(Ledger::new(db.other_store(), None));
            let (sibling, cited) = (ctx.clone(), ok.clone());
            let citing = rival(move || {
                let (other, ctx, cited) = (Arc::clone(&other), sibling.clone(), cited.clone());
                async move {
                    other
                        .assert(&ctx, draft(&ctx, "sibling", &[&cited]))
                        .await
                        .unwrap();
                }
            });
            let store = RivalStore::new(db.other_store(), moment, 1, citing);
            Ledger::new(store, None)
                .assert(&ctx, draft(&ctx, "mine", &[&ok]))
                .await
                .unwrap_or_else(|e| panic!("{moment:?}: {e}"));
            let after = db.counts().await;
            assert_eq!(
                after.items,
                before.items + 3,
                "{moment:?}: two beliefs, one source"
            );
        }
    })
    .await;
}

/// The wall clock, `behind` late.
struct Late(Duration);

impl WriteClock for Late {
    fn now(&self) -> DateTime {
        chrono::Utc::now() - self.0
    }
}

/// catches: stamps that increase within a process only, so that a process whose clock is
/// behind writes into a past that was already read.
#[tokio::test]
async fn two_processes_stamp_in_commit_order() {
    with_ledger(async |db| {
        let behind = db
            .store_with_clock(Arc::new(Late(Duration::hours(1))))
            .await;
        let ledgers = [db.ledger(), Ledger::new(behind, None)];
        let mut ids: Vec<MemId> = Vec::new();
        for round in 0..20 {
            for (ledger, actor) in ledgers.iter().zip(["on-time", "behind"]) {
                let ctx = human(actor);
                let text = format!("{actor} {round}");
                ids.push(ledger.assert(&ctx, draft(&ctx, &text, &[])).await.unwrap());
            }
        }
        let mut last = DateTime::UNIX_EPOCH;
        for id in &ids {
            let created = db.created(id).await;
            assert!(created > last, "{id}: {created} is not after {last}");
            last = created;
        }
        assert_eq!(db.head().await, Some(last));
    })
    .await;
}

/// catches: a head compared after its nanoseconds were cut off, which no batch could then
/// ever match on a platform whose clock has them.
#[tokio::test]
async fn a_head_with_nanoseconds_is_matched() {
    with_ledger(async |db| {
        let fine = at("2026-03-01T00:00:00.123456789Z");
        let store = db.store_with_clock(Arc::new(FixedClock(fine))).await;
        let ledger = Ledger::new(store, None);
        let ctx = human("a");
        ledger.assert(&ctx, draft(&ctx, "one", &[])).await.unwrap();
        assert_eq!(db.head().await, Some(fine));
        ledger.assert(&ctx, draft(&ctx, "two", &[])).await.unwrap();
        assert_eq!(db.head().await, Some(fine + Duration::microseconds(1)));
    })
    .await;
}

/// catches: a schema that refuses an edge no operation of these tests writes: two endings of
/// one belief, a withdrawal of each kind of edge, or a second withdrawal let through.
#[tokio::test]
async fn the_schema_takes_every_kind_of_edge() {
    with_ledger(async |db| {
        db.seed_beliefs(&["old", "new"]).await;
        let by = by("a");
        let ending = |edge, successor| Row::Ending {
            edge,
            by,
            ended: "old",
            successor,
            effective_at: successor.map(|_| at("2026-02-01T00:00:00Z")),
            same_claim: successor.is_none(),
        };
        let withdrawal = |edge| Row::Withdrawal { edge, by };
        db.seed(&[
            Row::Episode { id: "ep", by },
            Row::Observation {
                id: "obs",
                by,
                outcome: CallOutcome::Error,
            },
            Row::Derivation {
                derived: "new",
                sources: &["old", "ep", "obs"],
            },
            Row::Retrieval {
                id: "recall",
                by,
                surfaced: &["old", "new"],
            },
            ending("e1", Some("new")),
            withdrawal("e1"),
            ending("e2", None),
            Row::RestsOn {
                edge: "r1",
                by,
                resting: "new",
                assumption: "obs",
            },
            Row::RestsOn {
                edge: "r2",
                by,
                resting: "new",
                assumption: "old",
            },
            withdrawal("r1"),
            Row::Contradiction {
                edge: "c1",
                by,
                anomaly: "an",
                claims: &["old", "new"],
            },
            withdrawal("c1"),
        ])
        .await;
        let counts = db.counts().await;
        assert_eq!((counts.items, counts.edges, counts.withdrawals), (6, 5, 3));

        let again = db.try_seed(&[withdrawal("r1")]).await;
        assert!(
            matches!(again, Err(EpistemicError::Storage(_))),
            "{again:?}"
        );
    })
    .await;
}
