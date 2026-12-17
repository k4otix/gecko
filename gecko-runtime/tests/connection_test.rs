//! The runtime's shared TypeDB connection against live TypeDB (`localhost:1729`):
//! one driver serves every operation and outlives each router, losing the server
//! discards it so the next request reconnects, and a dropped database's index
//! handle is evicted when the delete reached the server, and a database's write
//! stamps keep increasing across routers that never overlap until the database is
//! deleted, after which a recreated one starts a fresh stamper. Each test uses throwaway
//! databases; the real `gecko` database is never reached.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, DbError, SharedConnection, TlsMode};
use gecko_engine::db::write_stamp::StepClock;
use gecko_engine::db::{CORE_SCHEMA, RouterGraphStore, TransactionReader};
use gecko_extension_api::{
    EpistemicError, GraphReader, GraphSnapshots, GraphStore, GraphValue, GraphWrite,
};
use gecko_runtime::config::SemanticIndexConfig;
use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const LIVE: &str = "127.0.0.1:1729";

/// A database name no other test run uses.
fn unique(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{ts}_{}", std::process::id())
}

fn server(address: &str) -> DbConfig {
    DbConfig {
        address: address.to_string(),
        database: String::new(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    }
}

/// A TCP relay onto the live server that can be cut, standing in for a server
/// that goes away and comes back at the same address.
struct Relay {
    port: u16,
    accept: JoinHandle<()>,
    links: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Relay {
    /// Starts relaying `port` (any free port for 0) to the live server.
    async fn start(port: u16) -> Relay {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("bind the relay port");
        let port = listener.local_addr().unwrap().port();
        let links: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();
        let held = Arc::clone(&links);
        let accept = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let link = tokio::spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(LIVE).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                held.lock().unwrap().push(link);
            }
        });
        Relay {
            port,
            accept,
            links,
        }
    }

    fn address(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// Closes the port and every relayed connection.
    async fn cut(self) {
        self.accept.abort();
        let _ = self.accept.await;
        for link in self.links.lock().unwrap().drain(..) {
            link.abort();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Every router over one connection uses its one driver, which no router's drop
/// closes; a disconnect leaves a handle already taken working.
#[tokio::test(flavor = "multi_thread")]
async fn shared_routers_reuse_one_driver_that_outlives_each_router() {
    let conn = Arc::new(SharedConnection::new(server(LIVE)));
    let db = unique("gecko_conn_shared");
    let _cleanup = Cleanup(db.clone());
    let mut router = conn.router(&db);
    router.ensure_database().await.expect("create the database");
    let handle = router.graph_handle().await.expect("graph handle");
    drop(router);
    assert!(
        conn.is_connected(),
        "dropping a router keeps the driver open"
    );
    handle.begin_read().await.expect("the handle still reads");

    let names = conn.router("").list_databases().await.expect("list");
    assert!(names.contains(&db));

    let mut holder = conn.router(&db);
    let tx = holder.begin_read().await.expect("read transaction");
    conn.disconnect();
    assert!(!conn.is_connected());
    handle
        .begin_read()
        .await
        .expect("a handle taken before the disconnect keeps its driver");
    tx.query("match entity $t;")
        .await
        .expect("a transaction opened before the disconnect keeps its driver");
    drop((tx, holder));

    conn.router(&db)
        .delete_database(&db)
        .await
        .expect("delete the database");
    assert!(conn.is_connected(), "the next request reconnects");
}

/// A request that finds the server gone is unreachable and discards the driver,
/// so the request after the server returns reconnects.
#[tokio::test(flavor = "multi_thread")]
async fn losing_the_server_discards_the_driver_and_the_next_request_reconnects() {
    let relay = Relay::start(0).await;
    let port = relay.port;
    let conn = Arc::new(SharedConnection::new(server(&relay.address())));
    conn.router("")
        .list_databases()
        .await
        .expect("list through the relay");
    assert!(conn.is_connected());

    relay.cut().await;
    let lost = tokio::time::timeout(Duration::from_secs(60), conn.router("").list_databases())
        .await
        .expect("a lost server fails the request in time")
        .expect_err("the server is gone");
    assert!(matches!(lost, DbError::Unreachable(_)), "{lost:?}");
    assert!(!conn.is_connected(), "the lost driver is discarded");

    let relay = Relay::start(port).await;
    conn.router("")
        .list_databases()
        .await
        .expect("the next request reconnects");
    assert!(conn.is_connected());
    relay.cut().await;
}

/// A query on an open transaction does not pass through the router, so the
/// router is asked what its error means: a lost server is unreachable and
/// discards the driver without waiting for a later request to fail.
#[tokio::test(flavor = "multi_thread")]
async fn losing_the_server_mid_transaction_discards_the_driver() {
    let relay = Relay::start(0).await;
    let conn = Arc::new(SharedConnection::new(server(&relay.address())));
    let db = unique("gecko_conn_midtx");
    let _cleanup = Cleanup(db.clone());
    let mut router = conn.router(&db);
    router.ensure_database().await.expect("create the database");
    let tx = router.begin_read().await.expect("read transaction");
    tx.query("match entity $t;")
        .await
        .expect("the transaction works while the server is there");
    assert!(conn.is_connected());

    relay.cut().await;
    let answer = tokio::time::timeout(Duration::from_secs(60), tx.query("match entity $t;"))
        .await
        .expect("a lost server fails the query in time");
    let Err(err) = answer else {
        panic!("the server is gone");
    };
    let failure = router.connection_failure(&err);
    assert!(
        matches!(failure, Some(DbError::Unreachable(_))),
        "{err:?} classified as {failure:?}"
    );
    assert!(!conn.is_connected(), "the lost driver is discarded");
}

/// A graph store whose server goes away reports the loss as unreachable, records
/// it and raises its stop flag.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_connection_mid_store_is_unreachable_and_flagged() {
    let relay = Relay::start(0).await;
    let conn = Arc::new(SharedConnection::new(server(&relay.address())));
    let db = unique("gecko_conn_store_cut");
    let _cleanup = Cleanup(db.clone());
    let mut router = conn.router(&db);
    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    let store = RouterGraphStore::from_handle(router.graph_handle().await.expect("handle"));
    let read = "match $c isa concept; fetch { \"c\": $c.concept-id };";
    store
        .read(read, &[], &[])
        .await
        .expect("the store reads while the server is there");

    relay.cut().await;
    let err = tokio::time::timeout(Duration::from_secs(60), store.read(read, &[], &[]))
        .await
        .expect("a lost server fails the read in time")
        .expect_err("the server is gone");
    assert!(matches!(err, EpistemicError::Unreachable(_)), "{err:?}");
    assert!(store.stop_flag().load(Ordering::SeqCst));
    assert!(matches!(
        store.take_unreachable(),
        Some(DbError::Unreachable(_))
    ));
}

/// A core-schema database `db` reached through a relay: the shared connection, a
/// store over it, and the relay to cut.
async fn relayed_store(db: &str) -> (Arc<SharedConnection>, RouterGraphStore, Relay) {
    let relay = Relay::start(0).await;
    let conn = Arc::new(SharedConnection::new(server(&relay.address())));
    let mut router = conn.router(db);
    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    let store = RouterGraphStore::from_handle(router.graph_handle().await.expect("handle"));
    (conn, store, relay)
}

/// The loss a store's snapshot reports: unreachable, the dead driver dropped, the
/// store's flag raised and its record taken.
fn assert_loss_reported(err: EpistemicError, conn: &SharedConnection, store: &RouterGraphStore) {
    assert!(matches!(err, EpistemicError::Unreachable(_)), "{err:?}");
    assert!(!conn.is_connected(), "the lost driver is discarded");
    assert!(store.stop_flag().load(Ordering::SeqCst));
    assert!(matches!(
        store.take_unreachable(),
        Some(DbError::Unreachable(_))
    ));
}

const CONCEPT_READ: &str = "match $c isa concept; fetch { \"c\": $c.concept-id };";

/// A store snapshot whose server goes away mid-read reports the loss to its store.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_connection_mid_snapshot_read_is_unreachable_and_flagged() {
    let db = unique("gecko_conn_snapshot_read_cut");
    let _cleanup = Cleanup(db.clone());
    let (conn, store, relay) = relayed_store(&db).await;
    let snap = store.snapshot().await.expect("a snapshot opens");
    snap.read(CONCEPT_READ, &[], &[])
        .await
        .expect("the snapshot reads while the server is there");

    relay.cut().await;
    let err = tokio::time::timeout(Duration::from_secs(60), snap.read(CONCEPT_READ, &[], &[]))
        .await
        .expect("a lost server fails the read in time")
        .expect_err("the server is gone");
    drop(snap);
    assert_loss_reported(err, &conn, &store);
}

/// A store snapshot whose server goes away mid-read reports the loss of a batched
/// read to its store.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_connection_mid_snapshot_read_rows_is_unreachable_and_flagged() {
    let db = unique("gecko_conn_snapshot_rows_cut");
    let _cleanup = Cleanup(db.clone());
    let (conn, store, relay) = relayed_store(&db).await;
    let snap = store.snapshot().await.expect("a snapshot opens");
    snap.read(CONCEPT_READ, &[], &[])
        .await
        .expect("the snapshot reads while the server is there");

    relay.cut().await;
    let rows_read = "given $l: string; match $c isa concept, has concept-id $cid; $cid == $l; \
                     fetch { \"c\": $cid };";
    let err = tokio::time::timeout(
        Duration::from_secs(60),
        snap.read_rows(
            rows_read,
            &["l".to_string()],
            &[vec![GraphValue::from("x")]],
        ),
    )
    .await
    .expect("a lost server fails the read in time")
    .expect_err("the server is gone");
    drop(snap);
    assert_loss_reported(err, &conn, &store);
}

/// A store whose server goes away before a snapshot opens reports the loss to the
/// store, as a run's store does when its server is lost between two detect calls.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_connection_before_a_snapshot_is_unreachable_and_flagged() {
    let db = unique("gecko_conn_snapshot_open_cut");
    let _cleanup = Cleanup(db.clone());
    let (conn, store, relay) = relayed_store(&db).await;
    store
        .read(CONCEPT_READ, &[], &[])
        .await
        .expect("the store reads while the server is there");

    relay.cut().await;
    let err = tokio::time::timeout(Duration::from_secs(60), store.snapshot())
        .await
        .expect("a lost server fails the snapshot in time")
        .err()
        .expect("the server is gone");
    assert_loss_reported(err, &conn, &store);
}

/// A batched read on a store snapshot is one query over every row, so a `limit`
/// applies across the rows; an empty batch reads nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_batch_is_one_query_and_an_empty_one_reads_nothing() {
    let db = unique("gecko_conn_snapshot_rows");
    let _cleanup = Cleanup(db.clone());
    let (_conn, store, _relay) = relayed_store(&db).await;
    let snap = store.snapshot().await.expect("a snapshot opens");
    let vars = ["l".to_string()];
    let query = "given $l: string; limit 1; fetch { \"l\": $l };";
    let rows: Vec<Vec<GraphValue>> = ["a", "b", "c"]
        .into_iter()
        .map(|l| vec![GraphValue::from(l)])
        .collect();
    let docs = snap
        .read_rows(query, &vars, &rows)
        .await
        .expect("the batch reads");
    assert_eq!(docs.len(), 1, "one query, one limit: {docs:?}");
    // A query the server would refuse: only a batch that never reaches it is Ok.
    let none = snap
        .read_rows("not a query", &vars, &[])
        .await
        .expect("an empty batch sends no query");
    assert!(none.is_empty());
}

/// A transaction reader whose server goes away mid-view reports the loss as
/// unreachable and drops the dead connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_connection_mid_view_is_unreachable_and_drops_it() {
    let relay = Relay::start(0).await;
    let conn = Arc::new(SharedConnection::new(server(&relay.address())));
    let db = unique("gecko_conn_view_cut");
    let _cleanup = Cleanup(db.clone());
    let mut router = conn.router(&db);
    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    let reader = TransactionReader::open(router.graph_handle().await.expect("handle"))
        .await
        .expect("a read transaction opens");
    let read = "match $c isa concept; fetch { \"c\": $c.concept-id };";
    reader
        .read(read, &[], &[])
        .await
        .expect("the reader reads while the server is there");

    relay.cut().await;
    let err = tokio::time::timeout(Duration::from_secs(60), reader.read(read, &[], &[]))
        .await
        .expect("a lost server fails the read in time")
        .expect_err("the server is gone");
    assert!(matches!(err, EpistemicError::Unreachable(_)), "{err:?}");
    assert!(!conn.is_connected(), "the lost driver is discarded");
}

/// A sensor check and an index reconciliation over a store whose server went away
/// both fail as unreachable.
#[cfg(feature = "cyber")]
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_store_fails_a_sensor_check_and_reconcile_as_unreachable() {
    use cyber_gecko::sensors::{self, SensorError};
    use gecko_extension_api::{Embedder, SemanticIndex};
    use gecko_semantic_index::{HnswIndex, StubEmbedder};

    let relay = Relay::start(0).await;
    let conn = Arc::new(SharedConnection::new(server(&relay.address())));
    let db = unique("gecko_conn_cut_checks");
    let _cleanup = Cleanup(db.clone());
    let mut router = conn.router(&db);
    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    let store = Arc::new(RouterGraphStore::from_handle(
        router.graph_handle().await.expect("handle"),
    ));
    relay.cut().await;

    let graph: Arc<dyn GraphReader> = store.clone();
    let err = tokio::time::timeout(Duration::from_secs(60), sensors::check_attack(&graph))
        .await
        .expect("a cut connection fails promptly")
        .expect_err("the server is gone");
    assert!(
        matches!(err, SensorError::GraphRead(EpistemicError::Unreachable(_))),
        "{err:?}"
    );

    let dir = tempfile::tempdir().expect("temp dir");
    let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(8));
    let index: Arc<dyn SemanticIndex> =
        Arc::new(HnswIndex::open(dir.path().join("index"), embedder.model_id(), 8).expect("index"));
    let writer = mem_gecko::MemWriter::new(store, Some(embedder), Some(index));
    let err = tokio::time::timeout(Duration::from_secs(60), writer.reconcile_index())
        .await
        .expect("a cut connection fails promptly")
        .expect_err("the server is gone");
    assert!(matches!(err, EpistemicError::Unreachable(_)), "{err:?}");
}

/// One `bundle` row whose `synced-at` is the write stamp.
fn stamped_bundle(name: &str) -> GraphWrite {
    GraphWrite::single(
        "given $n: string, $t: datetime; insert $b isa bundle, has bundle-name == $n, has synced-at == $t;",
        vec!["n".to_string(), "t".to_string()],
        vec![GraphValue::from(name), GraphValue::WriteStamp],
    )
}

/// A database's stamper outlives every router and handle onto it: a write made
/// after all of them are dropped is stamped after the one before, even when the
/// clock went backwards in between.
#[tokio::test(flavor = "multi_thread")]
async fn stamps_keep_increasing_after_every_router_onto_the_database_is_dropped() {
    let t = chrono::DateTime::parse_from_rfc3339("2026-03-08T07:30:00Z")
        .unwrap()
        .to_utc();
    let clock = Arc::new(StepClock::new(vec![t + chrono::Duration::seconds(10), t]));
    let conn = Arc::new(SharedConnection::new(server(LIVE)).with_clock(clock));
    let db = unique("gecko_conn_stamps");
    let _cleanup = Cleanup(db.clone());
    {
        let mut router = conn.router(&db);
        router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    }

    let mut stamps = Vec::new();
    for name in ["first", "second"] {
        let mut router = conn.router(&db);
        let handle = router.graph_handle().await.expect("graph handle");
        let store = RouterGraphStore::from_handle(handle);
        drop(router);
        let stamp = store
            .write(&[stamped_bundle(name)])
            .await
            .expect("stamped write")
            .expect("a stamp was used");
        stamps.push(stamp);
        drop(store);
    }
    assert!(
        stamps[1] > stamps[0],
        "the second write is stamped after the first: {stamps:?}"
    );
}

/// Deleting a database ends its stamper: the database recreated under the same name
/// is stamped by a fresh one that reads the clock, not continued from the last stamp
/// before the delete.
#[tokio::test(flavor = "multi_thread")]
async fn a_recreated_database_starts_a_fresh_stamper() {
    let t = chrono::DateTime::parse_from_rfc3339("2026-03-08T07:30:00Z")
        .unwrap()
        .to_utc();
    let clock = Arc::new(StepClock::new(vec![t + chrono::Duration::seconds(10), t]));
    let conn = Arc::new(SharedConnection::new(server(LIVE)).with_clock(clock));
    let db = unique("gecko_conn_recreate");
    let _cleanup = Cleanup(db.clone());

    let mut stamps = Vec::new();
    for name in ["before", "after"] {
        let mut router = conn.router(&db);
        router.apply_schema(CORE_SCHEMA).await.expect("core schema");
        let store = RouterGraphStore::from_handle(router.graph_handle().await.expect("handle"));
        let stamp = store
            .write(&[stamped_bundle(name)])
            .await
            .expect("stamped write")
            .expect("a stamp was used");
        stamps.push(stamp);
        drop(store);
        router.delete_database(&db).await.expect("delete");
    }
    assert_eq!(
        stamps,
        vec![t + chrono::Duration::seconds(10), t],
        "the recreated database's first stamp reads the clock"
    );
}

/// Deletes the database `0` when dropped, so a failing test leaves none behind.
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let name = self.0.clone();
        // A fresh runtime on its own thread: this may drop inside a test runtime.
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async {
                let conn = Arc::new(SharedConnection::new(server(LIVE)));
                let _ = conn.router(&name).delete_database(&name).await;
            });
        })
        .join();
    }
}

/// A runtime on the live server with the semantic index under `dir`.
fn indexed_runtime(dir: &std::path::Path) -> GeckoRuntime {
    let cfg = GeckoConfig {
        semantic_index: SemanticIndexConfig {
            enabled: true,
            dir: Some(dir.join("idx").display().to_string()),
            ..SemanticIndexConfig::default()
        },
        cache_dir: Some(dir.join("cache").display().to_string()),
        ..GeckoConfig::default()
    };
    GeckoRuntime::new(
        cfg,
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
}

/// Writes a one-playbook OKF bundle under `dir` and returns its path.
fn bundle(dir: &std::path::Path) -> std::path::PathBuf {
    let okf = dir.join("okf");
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{"name":"conn-rig"}"#).unwrap();
    std::fs::write(
        okf.join("playbooks/hello.md"),
        "---\ntype: playbook\ntitle: Hello\nengine: quickjs\n---\n\n# Hello\n\n\
         ```javascript\n({ ok: true })\n```\n",
    )
    .unwrap();
    okf
}

/// Operations on one runtime share its connection; a drop that reached the server
/// evicts the database's index handle, and `evict_index` reports whether one was
/// open.
#[tokio::test(flavor = "multi_thread")]
async fn a_runtime_reuses_its_connection_and_a_reached_drop_evicts_the_index() {
    let tmp = tempfile::tempdir().unwrap();
    let rt = indexed_runtime(tmp.path());
    let name = unique("gecko_conn_rt");
    let _cleanup = Cleanup(name.clone());
    let db = rt.database(&name);
    assert!(!rt.is_connected(), "construction connects nothing");

    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    assert!(rt.is_connected());
    let run = db.run_playbook("playbooks/hello", None).await.expect("run");
    assert!(run.execution.success(), "{run:?}");
    assert!(rt.evict_index(&name), "the run opened the index");
    assert!(!rt.evict_index(&name), "nothing is left to evict");

    db.run_playbook("playbooks/hello", None).await.expect("run");
    rt.drop_database(&name).await.expect("drop");
    assert!(!rt.evict_index(&name), "the drop evicted the index");

    rt.disconnect();
    assert!(!rt.is_connected());
    rt.databases().await.expect("the next operation reconnects");
    assert!(rt.is_connected());
}

/// A belief read whose server goes away fails as unreachable, and the runtime
/// drops the dead connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_belief_read_after_the_server_is_lost_is_unreachable() {
    let relay = Relay::start(0).await;
    let rt = GeckoRuntime::new(
        GeckoConfig::default(),
        ConnectionOpts {
            address: Some(relay.address()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    );
    let name = unique("gecko_conn_beliefs_cut");
    let _cleanup = Cleanup(name.clone());
    let db = rt.database(&name);
    db.schema_init(None).await.expect("schema");
    db.belief_list(Default::default())
        .await
        .expect("the list reads while the server is there");

    relay.cut().await;
    let err = tokio::time::timeout(Duration::from_secs(60), db.belief_list(Default::default()))
        .await
        .expect("a lost server fails the read in time")
        .expect_err("the server is gone");
    assert_eq!(
        err.to_envelope().code,
        gecko_runtime::ErrorCode::TypedbUnreachable,
        "{err:?}"
    );
    assert!(!rt.is_connected(), "the lost driver is discarded");
}

/// A read naming a type the schema lacks is a schema mismatch naming the label,
/// through the store and through a snapshot reader alike.
#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_type_is_a_schema_mismatch_in_the_store_and_a_snapshot() {
    let conn = Arc::new(SharedConnection::new(server(LIVE)));
    let db = unique("gecko_conn_unknown_type");
    let _cleanup = Cleanup(db.clone());
    let mut router = conn.router(&db);
    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    let read = "match $x isa no-such-type; fetch { \"x\": $x };";
    let is_mismatch = |err: &EpistemicError| {
        matches!(err, EpistemicError::SchemaMismatch { label: Some(l), message }
            if l == "no-such-type" && message.contains("[INF2]"))
    };

    let store = RouterGraphStore::from_handle(router.graph_handle().await.expect("handle"));
    let err = store.read(read, &[], &[]).await.expect_err("no such type");
    assert!(is_mismatch(&err), "{err:?}");

    let reader = TransactionReader::open(router.graph_handle().await.expect("handle"))
        .await
        .expect("a read transaction opens");
    let err = reader.read(read, &[], &[]).await.expect_err("no such type");
    assert!(is_mismatch(&err), "{err:?}");
}
