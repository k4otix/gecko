//! Two runtimes on one database's index file, against live TypeDB
//! (`localhost:1729`): only the one holding `<db>.hnsw.lock` saves the file; the
//! other commits its beliefs and says its index changes stayed in memory, but only
//! when its run changed the index. Each test uses a throwaway database; the real
//! `gecko` database is never reached.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_runtime::config::SemanticIndexConfig;
use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, Observer, RuntimeEvent};

const LIVE: &str = "127.0.0.1:1729";

/// A database name no other test run uses.
fn unique(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{ts}_{}", std::process::id())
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
                let conn = Arc::new(SharedConnection::new(DbConfig {
                    address: LIVE.to_string(),
                    database: String::new(),
                    username: "admin".to_string(),
                    password: "password".to_string(),
                    tls: TlsMode::Disabled,
                }));
                let _ = conn.router(&name).delete_database(&name).await;
            });
        })
        .join();
    }
}

/// Keeps every event it receives, in order.
#[derive(Default)]
struct Recorder(Mutex<Vec<RuntimeEvent>>);

impl Recorder {
    fn events(&self) -> Vec<RuntimeEvent> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Observer for Recorder {
    fn event(&self, event: RuntimeEvent) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(event);
    }
}

/// A runtime whose semantic index files live in `dir`.
fn runtime(dir: &std::path::Path) -> GeckoRuntime {
    GeckoRuntime::new(
        GeckoConfig {
            semantic_index: SemanticIndexConfig {
                enabled: true,
                dir: Some(dir.display().to_string()),
                ..SemanticIndexConfig::default()
            },
            ..GeckoConfig::default()
        },
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
}

/// Writes an OKF bundle with a belief-deriving and a recalling playbook under `dir`.
fn bundle(dir: &std::path::Path) -> std::path::PathBuf {
    let okf = dir.join("okf");
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{"name":"lock-rig"}"#).unwrap();
    let playbook = |file: &str, scope: &str, code: &str| {
        std::fs::write(
            okf.join("playbooks").join(file),
            format!(
                "---\ntype: playbook\ntitle: {file}\nengine: quickjs\nscopes: [{scope}]\n---\n\n\
                 # {file}\n\n```javascript\n{code}\n```\n"
            ),
        )
        .unwrap();
    };
    playbook(
        "derive.md",
        "mem:derive",
        r#"console.log("deriving"); const b = mem.derive("host " + Math.random(), []); ({ id: b.id })"#,
    );
    playbook(
        "recall.md",
        "mem:recall",
        r#"const c = mem.recall("host", { maxChunks: 5 }); ({ n: c.length })"#,
    );
    okf
}

fn not_saved(events: &[RuntimeEvent]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, RuntimeEvent::IndexNotSaved { .. }))
        .count()
}

/// The number of beliefs in the database.
async fn beliefs(db: &gecko_runtime::Database) -> usize {
    let outcome = db
        .query("match $b isa belief;", gecko_runtime::QueryOpts::default())
        .await
        .expect("count beliefs");
    match outcome.payload {
        gecko_runtime::QueryPayload::Rows { rows } => rows.len(),
        other => panic!("rows expected: {other:?}"),
    }
}

/// The entries of the index file `<dir>/<db>.hnsw`.
fn saved_entries(dir: &std::path::Path, name: &str) -> usize {
    let bytes = std::fs::read(dir.join(format!("{name}.hnsw"))).expect("index file");
    let snap: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    snap["entries"].as_array().unwrap().len()
}

async fn derive(db: &gecko_runtime::Database) {
    let run = db
        .run_playbook("playbooks/derive", None)
        .await
        .expect("run");
    assert!(run.execution.success(), "{run:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_lock_holder_saves_and_the_other_run_says_so() {
    let (tmp, idx) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let name = unique("gecko_lock_two");
    let _cleanup = Cleanup(name.clone());
    let (r1, r2) = (Arc::new(Recorder::default()), Arc::new(Recorder::default()));
    let (rt1, rt2) = (runtime(idx.path()), runtime(idx.path()));
    let db1 = rt1.database(&name).with_observer(r1.clone());
    let db2 = rt2.database(&name).with_observer(r2.clone());

    db1.sync_okf(&bundle(tmp.path())).await.expect("sync");
    derive(&db1).await;
    let file = idx.path().join(format!("{name}.hnsw"));
    let saved = std::fs::read(&file).expect("the holder saved");

    derive(&db2).await;
    assert_eq!(beliefs(&db1).await, 2, "both runs committed");
    assert_eq!(
        std::fs::read(&file).unwrap(),
        saved,
        "only the holder saves"
    );
    assert_eq!(not_saved(&r1.events()), 0);
    let events = r2.events();
    assert_eq!(not_saved(&events), 1, "{events:?}");
    let log = events
        .iter()
        .position(|e| matches!(e, RuntimeEvent::PlaybookLog { line } if line == "deriving"));
    let note = events
        .iter()
        .position(|e| matches!(e, RuntimeEvent::IndexNotSaved { .. }));
    assert!(
        matches!((log, note), (Some(l), Some(n)) if l < n),
        "the run's log comes before its index note: {events:?}"
    );
    assert!(events.iter().any(|e| matches!(
        e,
        RuntimeEvent::IndexNotSaved { database, reason }
            if *database == name && reason == "another runtime holds its lock"
    )));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_that_changes_no_index_says_nothing() {
    let (tmp, idx) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let name = unique("gecko_lock_recall");
    let _cleanup = Cleanup(name.clone());
    let r2 = Arc::new(Recorder::default());
    let (rt1, rt2) = (runtime(idx.path()), runtime(idx.path()));
    let db1 = rt1.database(&name);
    let db2 = rt2.database(&name).with_observer(r2.clone());

    db1.sync_okf(&bundle(tmp.path())).await.expect("sync");
    derive(&db1).await;
    let run = db2
        .run_playbook("playbooks/recall", None)
        .await
        .expect("run");
    assert!(run.execution.success(), "{run:?}");
    assert_eq!(not_saved(&r2.events()), 0, "{:?}", r2.events());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_promoted_runtime_saves_every_belief() {
    let (tmp, idx) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let name = unique("gecko_lock_promote");
    let _cleanup = Cleanup(name.clone());
    let r2 = Arc::new(Recorder::default());
    let (rt1, rt2) = (runtime(idx.path()), runtime(idx.path()));
    let db1 = rt1.database(&name);
    let db2 = rt2.database(&name).with_observer(r2.clone());

    db1.sync_okf(&bundle(tmp.path())).await.expect("sync");
    derive(&db1).await;
    derive(&db2).await;
    assert_eq!(not_saved(&r2.events()), 1);

    assert!(rt1.evict_index(&name));
    derive(&db2).await;
    assert_eq!(not_saved(&r2.events()), 1, "the promoted run saved");
    assert_eq!(beliefs(&db2).await, 3);
    assert_eq!(
        saved_entries(idx.path(), &name),
        3,
        "the file holds every belief"
    );
}
