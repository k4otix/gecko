//! How [`RouterGraphStore`] reports a write that loses to a concurrent one, against a
//! live TypeDB on `localhost:1729`.

use std::future::Future;
use std::panic::{AssertUnwindSafe, resume_unwind};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::FutureExt;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_extension_api::{
    DateTime, EpistemicError, GraphReader, GraphStore, GraphValue, GraphWrite, RowCountMismatch,
    RunId, WriteClock,
};
use tokio::runtime::Handle;
use tokio::task::block_in_place;

const SCHEMA: &str = "define
attribute box-id value string;
attribute last-stamp value datetime;
entity box, owns box-id @key, owns last-stamp @card(1);";

const SET_STAMP: &str = "given $at: datetime; match $b isa box; update $b has last-stamp == $at;";

fn stamp_box() -> GraphWrite {
    GraphWrite::single(SET_STAMP, vec!["at".into()], vec![GraphValue::WriteStamp]).expecting(1)
}

fn at(s: &str) -> DateTime {
    s.parse().expect("an instant")
}

fn router(database: &str) -> TypeDbRouter {
    TypeDbRouter::new(DbConfig {
        address: "localhost:1729".to_string(),
        database: database.to_string(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    })
}

/// Deletes the database, polling while the transactions a test left are closing.
async fn delete(database: &str) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match router(database).delete_database(database).await {
            Ok(()) => return Ok(()),
            Err(e) if tokio::time::Instant::now() >= deadline => {
                return Err(format!("`{database}` was not deleted: {e}"));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

/// Runs `test` on a throwaway database holding one box, and deletes the database
/// whether the test passed or panicked.
async fn with_box<F: Future<Output = ()>>(test: impl FnOnce(String) -> F) {
    let database = format!("ledgertest_{}", RunId::new().to_string().to_lowercase());
    let outcome = AssertUnwindSafe(async {
        let mut router = router(&database);
        router.ensure_database().await.expect("create the database");
        router
            .apply_schema(SCHEMA)
            .await
            .expect("define the schema");
        store(&database)
            .write(&[GraphWrite::plain(
                "insert $b isa box, has box-id \"b\", has last-stamp 2026-01-01T00:00:00;",
            )])
            .await
            .expect("insert the box");
        test(database.clone()).await;
    })
    .catch_unwind()
    .await;
    let deleted = delete(&database).await;
    if let Err(panic) = outcome {
        if let Err(undeleted) = &deleted {
            eprintln!("{undeleted}");
        }
        resume_unwind(panic);
    }
    deleted.unwrap();
}

/// A store on a connection and write gate of its own, as another process has.
fn store(database: &str) -> RouterGraphStore {
    RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(router(database))))
}

/// A clock reading `now` that first commits `rival`, once. A store reads its clock with
/// its transaction already open, so the rival's commit always falls between that
/// transaction's snapshot and its own commit.
struct RivalClock {
    now: DateTime,
    rival: Mutex<Option<RouterGraphStore>>,
}

impl WriteClock for RivalClock {
    fn now(&self) -> DateTime {
        if let Some(rival) = self.rival.lock().unwrap().take() {
            block_in_place(|| Handle::current().block_on(rival.write(&[stamp_box()])))
                .expect("the rival commits");
        }
        self.now
    }
}

/// A store whose next stamped write loses to a rival's.
async fn losing_store(database: &str, now: DateTime) -> RouterGraphStore {
    let handle = router(database).graph_handle().await.expect("connect");
    RouterGraphStore::from_handle(handle.with_clock(Arc::new(RivalClock {
        now,
        rival: Mutex::new(Some(store(database))),
    })))
}

async fn stored_stamps(database: &str) -> Vec<serde_json::Value> {
    store(database)
        .read(
            "match $b isa box, has last-stamp $at; fetch { \"at\": $at };",
            &[],
            &[],
        )
        .await
        .expect("read the stamp")
}

/// catches: matching the wrong driver code, or `write` changing the error it gives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_conflicting_commit_is_contended() {
    with_box(|database| async move {
        let floor = at("2026-01-01T00:00:00Z");
        let now = at("2026-02-01T00:00:00Z");

        let losing = losing_store(&database, now).await;
        let err = losing.write_above(&[stamp_box()], floor).await.unwrap_err();
        assert!(matches!(err, EpistemicError::Contended(_)), "{err:?}");

        // The same store, with no rival left: the retry goes through, above its floor.
        let floor = at("2026-03-01T00:00:00Z");
        let stamp = losing
            .write_above(&[stamp_box()], floor)
            .await
            .expect("the retry commits");
        assert_eq!(stamp, at("2026-03-01T00:00:00.000001Z"));
        assert_eq!(
            stored_stamps(&database).await,
            [serde_json::json!({ "at": "2026-03-01T00:00:00.000001000" })]
        );

        let err = losing_store(&database, now)
            .await
            .write(&[stamp_box()])
            .await
            .unwrap_err();
        assert!(matches!(err, EpistemicError::Storage(_)), "{err:?}");
    })
    .await;
}

/// catches: a lost race taken for a broken database, which nobody tries again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_batch_that_loses_can_say_so() {
    with_box(|database| async move {
        let losing = losing_store(&database, at("2026-02-01T00:00:00Z")).await;
        let err = losing.write_or_contend(&[stamp_box()]).await.unwrap_err();
        assert!(matches!(err, EpistemicError::Contended(_)), "{err:?}");

        losing
            .write_or_contend(&[stamp_box()])
            .await
            .expect("with no rival left the same batch commits");
    })
    .await;
}

/// catches: calling every refused batch a conflict, so that a writer retries one that
/// can never commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_refused_for_itself_is_not_contended() {
    with_box(|database| async move {
        let store = store(&database);
        let floor = at("2026-01-01T00:00:00Z");
        let stamped = |query: &str| {
            GraphWrite::single(query, vec!["at".into()], vec![GraphValue::WriteStamp])
        };

        let no_match = stamped(
            "given $at: datetime; match $b isa box, has box-id \"none\"; \
             update $b has last-stamp == $at;",
        )
        .expecting(1);
        let err = store.write_above(&[no_match], floor).await.unwrap_err();
        assert_eq!(
            RowCountMismatch::from_error(&err),
            Some(RowCountMismatch {
                op: 0,
                expected: 1,
                got: 0
            }),
            "{err:?}"
        );

        // A box without its required stamp is refused at the commit.
        let bare = GraphWrite::plain("insert $b isa box, has box-id \"bare\";");
        let err = store
            .write_above(&[stamp_box(), bare], floor)
            .await
            .unwrap_err();
        assert!(matches!(err, EpistemicError::Storage(_)), "{err:?}");

        let unstamped = GraphWrite::plain("match $b isa box, has box-id \"none\"; delete $b;");
        let err = store.write_above(&[unstamped], floor).await.unwrap_err();
        assert!(
            matches!(&err, EpistemicError::Storage(m) if m.contains("holds no write stamp")),
            "{err:?}"
        );
    })
    .await;
}

/// catches: a writer let in before the one ahead of it has committed, so that writers
/// sharing a store conflict instead of queueing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writers_sharing_a_store_queue_and_all_commit() {
    with_box(|database| async move {
        let store = Arc::new(store(&database));
        let writes: Vec<_> = (0..12)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move { store.write(&[stamp_box()]).await })
            })
            .collect();
        let mut stamps = Vec::new();
        for write in writes {
            let stamp = write.await.expect("the writer joins");
            stamps.push(stamp.expect("the write commits").expect("a stamp"));
        }
        stamps.sort();
        assert!(stamps.is_sorted_by(|a, b| a < b), "{stamps:?}");

        let last = stamps.last().unwrap().format("%Y-%m-%dT%H:%M:%S%.9f");
        assert_eq!(
            stored_stamps(&database).await,
            [serde_json::json!({ "at": last.to_string() })]
        );
    })
    .await;
}
