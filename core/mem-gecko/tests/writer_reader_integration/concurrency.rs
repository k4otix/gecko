//! Concurrent reads, gated writes, strictly increasing write stamps, and racing writers that commit exactly one replacement.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_extension_api::{
    ContextBudget, DateTime, DerivationMethod, EpistemicReader, EpistemicWriter, MemId,
    RecallQuery, SupersedeMode,
};
use mem_gecko::MemWriter;

use super::support::{Fixture, assert_at, belief, ctx_at, dt};

// ─────────────────────────────────────────────────────────────────────────────
// One store fans reads out concurrently and serializes writers through the gate:
// many parallel recalls all succeed, and many parallel writes all commit atomically.
// ─────────────────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_reads_run_concurrently_and_writes_are_gated() {
    let fx = Fixture::new().await;
    let ctx = ctx_at("agent-1", dt("2026-01-01T00:00:00Z"));

    // Seed a few beliefs so recalls have current-state content to return.
    let seed = fx.writer(None, None);
    const N_SEED: usize = 5;
    for i in 0..N_SEED {
        seed.assert_belief(
            &ctx,
            belief(&format!("seed belief {i}"), 0.7),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .expect("seed commits");
    }

    // Many concurrent recalls through one shared store must all succeed and see the
    // committed state — the read path opens independent transactions with no lock.
    let reader = Arc::new(fx.writer(None, None));
    let reads: Vec<_> = (0..24)
        .map(|_| {
            let r = reader.clone();
            let c = ctx.clone();
            tokio::spawn(async move {
                r.recall(
                    &c,
                    RecallQuery::now("seed"),
                    ContextBudget { max_chunks: 10 },
                )
                .await
            })
        })
        .collect();
    for h in reads {
        let chunks = h.await.expect("read task joins").expect("recall ok");
        assert_eq!(
            chunks.len(),
            N_SEED,
            "each concurrent recall sees every seed"
        );
    }

    // Many concurrent writers through one shared store must all commit. The
    // single-permit gate serializes them, so none conflict and each persists.
    let writer = Arc::new(fx.writer(None, None));
    const N_WRITES: usize = 12;
    let writes: Vec<_> = (0..N_WRITES)
        .map(|i| {
            let w = writer.clone();
            let c = ctx.clone();
            tokio::spawn(async move {
                w.assert_belief(
                    &c,
                    belief(&format!("concurrent write {i}"), 0.6),
                    &[],
                    DerivationMethod::HumanAssertion,
                )
                .await
            })
        })
        .collect();
    let mut ids = std::collections::HashSet::new();
    for h in writes {
        let id = h.await.expect("write task joins").expect("assert commits");
        ids.insert(id.0);
    }
    assert_eq!(
        ids.len(),
        N_WRITES,
        "every concurrent write committed a distinct belief"
    );

    // All seed + concurrent writes are durably present (no lost updates from overlap).
    let all = fx
        .raw_fetch(r#"match $b isa belief, has concept-id $c; fetch { "c": $c };"#)
        .await;
    assert_eq!(
        all.len(),
        N_SEED + N_WRITES,
        "all concurrently-written beliefs persisted alongside the seeds"
    );

    fx.drop_db().await;
}

/// One `bundle` row whose `synced-at` is the write stamp.
fn stamped_bundle(name: &str) -> gecko_extension_api::GraphWrite {
    gecko_extension_api::GraphWrite::single(
        "given $n: string, $t: datetime; insert $b isa bundle, has bundle-name == $n, has synced-at == $t;",
        vec!["n".to_string(), "t".to_string()],
        vec![
            gecko_extension_api::GraphValue::from(name),
            gecko_extension_api::GraphValue::WriteStamp,
        ],
    )
}

#[tokio::test]
async fn stamps_strictly_increase_per_database_in_commit_order() {
    use gecko_engine::db::write_stamp::StepClock;
    use gecko_extension_api::GraphStore;

    let fx = Fixture::new().await;
    // A clock that runs backwards after its first reading.
    let t = dt("2026-03-08T07:30:00Z");
    let clock = Arc::new(StepClock::new(vec![
        t + chrono::Duration::seconds(10),
        t,
        t + chrono::Duration::seconds(5),
    ]));
    let handle = fx
        .shared
        .lock()
        .await
        .graph_handle()
        .await
        .expect("graph handle")
        .with_clock(clock);
    let (a, b) = (
        RouterGraphStore::from_handle(handle.clone()),
        RouterGraphStore::from_handle(handle),
    );

    let mut returned = Vec::new();
    for (store, name) in [(&a, "b0"), (&b, "b1"), (&a, "b2"), (&b, "b3")] {
        let stamp = store
            .write(&[stamped_bundle(name)])
            .await
            .expect("stamped write")
            .expect("a stamp was used");
        returned.push(stamp);
    }
    assert!(
        returned.windows(2).all(|w| w[0] < w[1]),
        "stamps follow commit order: {returned:?}"
    );

    let rows = fx
        .raw_fetch(
            "match $b isa bundle, has bundle-name $n, has synced-at $t; \
             fetch { \"n\": $n, \"t\": $t };",
        )
        .await;
    let mut stored: Vec<(String, String)> = rows
        .iter()
        .map(|r| {
            (
                r["n"].as_str().unwrap().to_string(),
                r["t"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    stored.sort();
    assert_eq!(stored.len(), 4);
    for (i, (name, text)) in stored.iter().enumerate() {
        assert_eq!(name, &format!("b{i}"));
        let parsed = chrono::NaiveDateTime::parse_from_str(
            text.trim_end_matches('Z'),
            "%Y-%m-%dT%H:%M:%S%.f",
        )
        .expect("a stored datetime")
        .and_utc();
        assert_eq!(parsed, returned[i], "the stored stamp is the returned one");
    }
    fx.drop_db().await;
}

/// How long a racer waits for the other, and the racers for their outcomes, before the
/// test fails instead of hanging.
const RACE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A rendezvous of `parties` threads that panics when they do not all arrive within
/// [`RACE_TIMEOUT`].
struct Rendezvous {
    parties: usize,
    arrived: std::sync::Mutex<usize>,
    all_arrived: std::sync::Condvar,
}

impl Rendezvous {
    fn new(parties: usize) -> Self {
        Self {
            parties,
            arrived: std::sync::Mutex::new(0),
            all_arrived: std::sync::Condvar::new(),
        }
    }

    fn wait(&self) {
        let mut arrived = self.arrived.lock().unwrap_or_else(|e| e.into_inner());
        *arrived += 1;
        self.all_arrived.notify_all();
        let (_arrived, waited) = self
            .all_arrived
            .wait_timeout_while(arrived, RACE_TIMEOUT, |n| *n < self.parties)
            .unwrap_or_else(|e| e.into_inner());
        assert!(
            !waited.timed_out(),
            "a racer never opened its write transaction"
        );
    }
}

/// A write clock whose first reading waits until every racer has opened its write
/// transaction. The stamp is read after a store opens its transaction and before it
/// writes, so each racer's transaction is open before any racer writes or commits.
struct RendezvousClock {
    rendezvous: Arc<Rendezvous>,
    waited: AtomicBool,
}

impl gecko_engine::db::write_stamp::WriteClock for RendezvousClock {
    fn now(&self) -> DateTime {
        if !self.waited.swap(true, Ordering::SeqCst) {
            self.rendezvous.wait();
        }
        chrono::Utc::now()
    }
}

/// Two writers over the database of `fx`, each on its own router, so they share no
/// write gate, and whose write transactions overlap.
async fn racing_writers(fx: &Fixture) -> (MemWriter, MemWriter) {
    let rendezvous = Arc::new(Rendezvous::new(2));
    let mut writers = Vec::new();
    for _ in 0..2 {
        let mut router = TypeDbRouter::new(DbConfig {
            address: "localhost:1729".to_string(),
            database: fx.name.clone(),
            username: "admin".to_string(),
            password: "password".to_string(),
            tls: TlsMode::Disabled,
        });
        let handle = router
            .graph_handle()
            .await
            .expect("graph handle")
            .with_clock(Arc::new(RendezvousClock {
                rendezvous: rendezvous.clone(),
                waited: AtomicBool::new(false),
            }));
        writers.push(MemWriter::new(
            Arc::new(RouterGraphStore::from_handle(handle)),
            None,
            None,
        ));
    }
    let second = writers.pop().expect("second writer");
    (writers.pop().expect("first writer"), second)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_racing_supersedes_commit_one() {
    let fx = Fixture::new().await;
    let setup = fx.writer(None, None);
    let old = assert_at(&setup, "agent-1", "2026-01-01T00:00:00Z", "contested").await;
    let (a, b) = racing_writers(&fx).await;
    let supersede = |w: MemWriter, text: &'static str, old: MemId| {
        tokio::spawn(async move {
            w.supersede(
                &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
                old,
                belief(text, 0.8),
                "revised",
                SupersedeMode::WorldChange,
            )
            .await
            .map(|s| s.id)
        })
    };
    let (ra, rb) = tokio::time::timeout(RACE_TIMEOUT * 2, async {
        tokio::join!(
            supersede(a, "left", old.clone()),
            supersede(b, "right", old.clone())
        )
    })
    .await
    .expect("both racers finish");
    let outcomes = [ra.expect("task"), rb.expect("task")];
    assert_eq!(
        outcomes.iter().filter(|r| r.is_ok()).count(),
        1,
        "exactly one racing supersede commits: {outcomes:?}"
    );
    let rows = fx
        .raw_fetch(&format!(
            "match $o isa belief, has concept-id \"{}\", has concept-id $oid; \
             $s isa supersession, links (superseded: $o); \
             fetch {{ \"id\": $oid }};",
            old.0
        ))
        .await;
    assert_eq!(rows.len(), 1, "exactly one supersession of the belief");
    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_racing_supersede_and_retract_commit_one() {
    let fx = Fixture::new().await;
    let setup = fx.writer(None, None);
    let old = assert_at(&setup, "agent-1", "2026-01-01T00:00:00Z", "contested").await;
    let (a, b) = racing_writers(&fx).await;
    let ctx = ctx_at("agent-1", dt("2026-03-01T00:00:00Z"));
    let supersede = {
        let (ctx, old) = (ctx.clone(), old.clone());
        tokio::spawn(async move {
            a.supersede(
                &ctx,
                old,
                belief("revised", 0.8),
                "revised",
                SupersedeMode::WorldChange,
            )
            .await
            .map(|s| s.id)
            .map(|_| ())
        })
    };
    let retract = {
        let old = old.clone();
        tokio::spawn(async move { b.retract(&ctx, old, Some("withdrawn")).await.map(|_| ()) })
    };
    let (rs, rr) =
        tokio::time::timeout(RACE_TIMEOUT * 2, async { tokio::join!(supersede, retract) })
            .await
            .expect("both racers finish");
    let outcomes = [rs.expect("task"), rr.expect("task")];
    assert_eq!(
        outcomes.iter().filter(|r| r.is_ok()).count(),
        1,
        "exactly one of a racing supersede and retract commits: {outcomes:?}"
    );
    let ending_edges = fx
        .raw_fetch(&format!(
            "match $o isa belief, has concept-id \"{}\", has concept-id $oid; \
             {{ $e isa supersession, links (superseded: $o); }} or \
             {{ $e isa retraction, links (retracted: $o); }}; \
             fetch {{ \"id\": $oid }};",
            old.0
        ))
        .await;
    assert_eq!(ending_edges.len(), 1, "exactly one ending edge");
    fx.drop_db().await;
}

#[tokio::test]
async fn a_second_supersession_of_one_belief_is_refused_at_commit() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let old = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "old").await;
    let first = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "first").await;
    let second = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "second").await;
    let supersede_by = |by: &MemId| {
        format!(
            "match $o isa belief, has concept-id \"{}\"; $n isa belief, has concept-id \"{}\"; \
             insert supersession (superseded: $o, superseding: $n), \
                    has created-at 2026-03-01T00:00:00, has supersession-mode \"correction\";",
            old.0, by.0
        )
    };
    let commit = |tql: String| {
        let shared = fx.shared.clone();
        async move {
            let mut router = shared.lock().await;
            let tx = router.begin_write().await.expect("write tx");
            tx.query(&tql).await.map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())
        }
    };
    commit(supersede_by(&first))
        .await
        .expect("the first supersession commits");
    let err = commit(supersede_by(&second))
        .await
        .expect_err("a second supersession of the same belief is refused");
    assert!(
        err.contains("superseded") || err.contains("supersession"),
        "the refusal names the superseded role: {err}"
    );
    let rows = fx
        .raw_fetch(&format!(
            "match $o isa belief, has concept-id \"{}\", has concept-id $oid; \
             $s isa supersession, links (superseded: $o); \
             fetch {{ \"id\": $oid }};",
            old.0
        ))
        .await;
    assert_eq!(rows.len(), 1, "exactly one supersession of the belief");
    fx.drop_db().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// A sync deleting a concept races a belief write linking a memory item to it, on
// two connections, both transactions open before either commits. TypeDB's answer
// to each commit order is what `verification/quint/sync_vs_beliefs.qnt` assumes.
// ─────────────────────────────────────────────────────────────────────────────

/// What a delete-vs-link race left behind.
#[derive(Debug)]
struct RaceOutcome {
    delete: Result<(), String>,
    link: Result<(), String>,
    /// `source-link`s of the belief that have no origin.
    dangling: usize,
    /// Whether the concept still exists.
    concept_survives: bool,
}

/// Runs `delete $c` for concept `race/c` on one connection and inserts a
/// `source-link` from a belief to it on another, both queries before either commit,
/// then commits the delete first when `delete_first`, else the link first.
async fn race_delete_and_link(delete_first: bool) -> RaceOutcome {
    let fx = Fixture::new().await;
    fx.raw_write("insert $c isa concept, has concept-id \"race/c\";")
        .await;
    let b = assert_at(
        &fx.writer(None, None),
        "agent-1",
        "2026-01-01T00:00:00Z",
        "race",
    )
    .await;
    let connect = || {
        TypeDbRouter::new(DbConfig {
            address: "localhost:1729".to_string(),
            database: fx.name.clone(),
            username: "admin".to_string(),
            password: "password".to_string(),
            tls: TlsMode::Disabled,
        })
    };
    let (mut a, mut l) = (connect(), connect());
    let delete_tx = a.begin_write().await.expect("delete tx");
    delete_tx
        .query("match $c isa concept, has concept-id \"race/c\"; delete $c;")
        .await
        .expect("delete query");
    let link_tx = l.begin_write().await.expect("link tx");
    link_tx
        .query(&format!(
            "match $m isa memory-item, has concept-id \"{}\";
                   $c isa concept, has concept-id \"race/c\";
             insert source-link (memory: $m, origin: $c);",
            b.0
        ))
        .await
        .expect("link query");
    let commit = |tx: gecko_engine::db::router::WriteTransaction| async move {
        tx.commit().await.map_err(|e| e.to_string())
    };
    let (delete, link) = if delete_first {
        let d = commit(delete_tx).await;
        (d, commit(link_tx).await)
    } else {
        let l = commit(link_tx).await;
        (commit(delete_tx).await, l)
    };
    let dangling = fx
        .raw_fetch(&format!(
            "match $m isa memory-item, has concept-id \"{}\";
                   $s isa source-link, links (memory: $m);
                   not {{ $s links (origin: $o); }};
             fetch {{ \"s\": iid($s) }};",
            b.0
        ))
        .await
        .len();
    let concept_survives = !fx
        .raw_fetch("match $c isa concept, has concept-id \"race/c\"; fetch { \"c\": iid($c) };")
        .await
        .is_empty();
    fx.drop_db().await;
    RaceOutcome {
        delete,
        link,
        dangling,
        concept_survives,
    }
}

/// Regression (pins TypeDB 3.15 and 3.16): the delete commits; the link, which matched the
/// concept the delete removed, is refused with `[STC2]`, and nothing dangles.
#[tokio::test]
async fn a_concept_delete_committed_before_a_racing_source_link() {
    let o = race_delete_and_link(true).await;
    assert!(o.delete.is_ok(), "{o:?}");
    let err = o.link.as_ref().expect_err(
        "the link must be refused; if it commits, TypeDB stopped conflicting a delete with \
         a write that matched the deleted concept, and the link may dangle",
    );
    assert!(err.contains("[STC2]"), "{err}");
    assert_eq!((o.dangling, o.concept_survives), (0, false), "{o:?}");
}

/// Regression (pins TypeDB 3.15 and 3.16): the link commits; the delete, which removes the
/// concept the link now requires, is refused with `[STC2]`, so a sync racing a belief
/// write fails rather than leaving the edge on a deleted concept.
#[tokio::test]
async fn a_source_link_committed_before_a_racing_concept_delete() {
    let o = race_delete_and_link(false).await;
    assert!(o.link.is_ok(), "{o:?}");
    let err = o.delete.as_ref().expect_err(
        "the delete must be refused; if it commits, TypeDB stopped conflicting a delete \
         with a concurrent commit that requires the concept, and the link may dangle",
    );
    assert!(err.contains("[STC2]"), "{err}");
    assert_eq!((o.dangling, o.concept_survives), (0, true), "{o:?}");
}
