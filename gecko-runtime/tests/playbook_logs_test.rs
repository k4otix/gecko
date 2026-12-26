//! A run against live TypeDB (`localhost:1729`) returns its playbook's
//! `console.log` lines on the outcome and announces them to the handle's observer
//! before `run_playbook` returns, for a failed run as for a successful one. Each test
//! uses a throwaway database; the real `gecko` database is never reached.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, Observer, RuntimeEvent};
use serde_json::json;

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

fn runtime() -> GeckoRuntime {
    GeckoRuntime::new(
        GeckoConfig::default(),
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
}

/// Writes an OKF bundle with the `say` and `fail` playbooks under `dir`.
fn bundle(dir: &std::path::Path) -> std::path::PathBuf {
    let okf = dir.join("okf");
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{"name":"logs-rig"}"#).unwrap();
    let playbook = |file: &str, code: &str| {
        std::fs::write(
            okf.join("playbooks").join(file),
            format!(
                "---\ntype: playbook\ntitle: {file}\nengine: quickjs\n---\n\n# {file}\n\n\
                 ```javascript\n{code}\n```\n"
            ),
        )
        .unwrap();
    };
    playbook("say.md", r#"console.log("hello"); ({ ok: true })"#);
    playbook(
        "fail.md",
        r#"console.log("before"); throw new Error("boom")"#,
    );
    okf
}

/// Whether `events` ends with a [`RuntimeEvent::PlaybookLog`] of `line`.
fn ends_with_log(events: &[RuntimeEvent], line: &str) -> bool {
    matches!(events.last(), Some(RuntimeEvent::PlaybookLog { line: l }) if l == line)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_returns_and_announces_its_logs() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_logs_ok");
    let _cleanup = Cleanup(name.clone());
    let recorder = Arc::new(Recorder::default());
    let db = runtime().database(&name).with_observer(recorder.clone());

    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    let run = db
        .run_playbook("playbooks/say", gecko_runtime::RunOpts::cli(false))
        .await
        .expect("run");
    assert!(run.execution.success(), "{run:?}");
    assert_eq!(run.execution.output, json!({"ok": true}));
    assert_eq!(run.execution.logs, vec!["hello".to_string()]);
    assert!(
        ends_with_log(&recorder.events(), "hello"),
        "{:?}",
        recorder.events()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_run_returns_and_announces_its_logs() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_logs_fail");
    let _cleanup = Cleanup(name.clone());
    let recorder = Arc::new(Recorder::default());
    let db = runtime().database(&name).with_observer(recorder.clone());

    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    let run = db
        .run_playbook("playbooks/fail", gecko_runtime::RunOpts::cli(false))
        .await
        .expect("run");
    assert!(!run.execution.success(), "{run:?}");
    assert_eq!(run.execution.logs, vec!["before".to_string()]);
    assert!(
        ends_with_log(&recorder.events(), "before"),
        "{:?}",
        recorder.events()
    );
}

/// The `PlaybookLog` lines among `events`, in order.
fn logged(events: &[RuntimeEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            RuntimeEvent::PlaybookLog { line } => Some(line.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_runs_streamed_lines_equal_its_logs_once() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_logs_once");
    let _cleanup = Cleanup(name.clone());
    let recorder = Arc::new(Recorder::default());
    let db = runtime().database(&name).with_observer(recorder.clone());

    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    let run = db
        .run_playbook("playbooks/fail", gecko_runtime::RunOpts::cli(false))
        .await
        .expect("run");
    assert_eq!(run.execution.logs, vec!["before".to_string()]);
    assert_eq!(logged(&recorder.events()), run.execution.logs);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_runs_stream_only_their_own_lines() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_logs_two");
    let _cleanup = Cleanup(name.clone());
    let rt = runtime();
    rt.database(&name)
        .sync_okf(&bundle(tmp.path()))
        .await
        .expect("sync");
    let (r1, r2) = (Arc::new(Recorder::default()), Arc::new(Recorder::default()));
    let db1 = rt.database(&name).with_observer(r1.clone());
    let db2 = rt.database(&name).with_observer(r2.clone());

    let (a, b) = tokio::join!(
        db1.run_playbook("playbooks/say", gecko_runtime::RunOpts::cli(false)),
        db2.run_playbook("playbooks/fail", gecko_runtime::RunOpts::cli(false))
    );
    a.expect("say");
    b.expect("fail");
    assert_eq!(logged(&r1.events()), vec!["hello".to_string()]);
    assert_eq!(logged(&r2.events()), vec!["before".to_string()]);
}

/// Records every event, but says it wants none.
#[derive(Default)]
struct Uninterested(Recorder);

impl Observer for Uninterested {
    fn event(&self, event: RuntimeEvent) {
        self.0.event(event);
    }

    fn wants_events(&self) -> bool {
        false
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_observer_that_wants_no_events_gets_no_logs() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_logs_quiet");
    let _cleanup = Cleanup(name.clone());
    let quiet = Arc::new(Uninterested::default());
    let db = runtime().database(&name).with_observer(quiet.clone());

    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    let run = db
        .run_playbook("playbooks/say", gecko_runtime::RunOpts::cli(false))
        .await
        .expect("run");
    assert_eq!(run.execution.logs, vec!["hello".to_string()]);
    assert!(
        logged(&quiet.0.events()).is_empty(),
        "{:?}",
        quiet.0.events()
    );
}
