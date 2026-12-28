//! The check route and the observation reads against live TypeDB (`localhost:1729`),
//! each test in its own throwaway database, over checks of a throwaway config.
#![cfg(unix)]

mod common;

use std::io;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::http::{Method, Request, header};
use common::{accepted, cancel, created, finished, send, state_with};
use gecko_runtime::{GeckoConfig, GeckoRuntime};
use gecko_server::config::ServerConfig;
use gecko_server::jobs::{JobId, JobState};
use gecko_server::locks::{HoldKind, Holder};
use gecko_server::state::AppState;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

/// What the checks print, as a secret would be.
const PRINTED: &str = "xylophone-4711";

/// Everything the process logs, at every level.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    fn text(&self) -> String {
        let bytes = self.0.lock().unwrap_or_else(|e| e.into_inner());
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl io::Write for Logs {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The logs of this process, captured from the first use on. A job's task has the global
/// subscriber only.
static LOGS: LazyLock<Logs> = LazyLock::new(|| {
    let logs = Logs::default();
    let writer = logs.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();
    logs
});

/// A runtime whose config has a check for each way one can end, all run in `cwd`.
fn checking(cwd: &Path) -> GeckoRuntime {
    use std::os::unix::fs::PermissionsExt;
    let program = cwd.join("broken");
    std::fs::write(&program, "#!/gecko/no/such/interpreter\n").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let print = format!("echo {PRINTED}; echo {PRINTED} >&2");
    let mut toml = String::new();
    for (name, command, timeout) in [
        ("passes", vec!["sh", "-c", &print], 30),
        ("fails", vec!["sh", "-c", &format!("{print}; exit 3")], 30),
        ("stalls", vec!["sh", "-c", &format!("{print}; sleep 60")], 1),
        (
            "waits",
            vec!["sh", "-c", &format!("{print}; touch started; sleep 60")],
            60,
        ),
        ("broken", vec!["./broken"], 30),
    ] {
        toml += &format!(
            "[check.{name}]\ncommand = {command:?}\ncwd = {cwd:?}\nenv = [\"PATH\"]\n\
             timeout_secs = {timeout}\n"
        );
    }
    let cfg = GeckoConfig::parse(&toml, "gecko.toml".as_ref()).expect("a config");
    GeckoRuntime::new(cfg, common::conn())
}

async fn check(state: &AppState, db: &str, body: Value) -> (u16, Value) {
    let path = format!("/api/v1/db/{db}/check");
    send(state.clone(), Method::POST, &path, Some(body)).await
}

/// Starts the check `name`; its job.
async fn start(state: &AppState, db: &str, name: &str) -> JobId {
    let (status, body) = check(state, db, json!({ "name": name })).await;
    assert_eq!(body["database"], db, "{body}");
    accepted(status, &body, "check")
}

async fn get(state: &AppState, path: &str) -> (u16, Value) {
    send(state.clone(), Method::GET, &format!("/api/v1/{path}"), None).await
}

/// The whole event stream of a finished job, as sent.
async fn events(state: &AppState, id: JobId) -> String {
    let req = Request::builder()
        .uri(format!("/api/v1/jobs/{id}/events"))
        .header(header::HOST, format!("127.0.0.1:{}", common::PORT))
        .header(header::AUTHORIZATION, format!("Bearer {}", common::TOKEN))
        .body(axum::body::Body::empty())
        .unwrap();
    let res = gecko_server::app(state.clone()).oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).expect("UTF-8 frames")
}

/// catches: what a command printed kept in the job, sent to its followers or logged, or
/// lost to the owner, who reads it from the receipt.
#[tokio::test(flavor = "multi_thread")]
async fn a_checks_output_is_only_in_its_receipt() {
    let logs = LOGS.clone();
    let guard = created().await;
    let db = &guard.0;
    let cwd = tempfile::tempdir().unwrap();
    let state = state_with(checking(cwd.path()), ServerConfig::default());
    for (name, outcome, exit_code, timed_out) in [
        ("passes", "ok", json!(0), false),
        ("fails", "error", json!(3), false),
        ("stalls", "error", Value::Null, true),
    ] {
        let id = start(&state, db, name).await;
        finished(&state, id).await;
        let (status, record) = get(&state, &format!("jobs/{id}")).await;
        assert_eq!(status, 200, "{record}");
        assert_eq!(record["status"], "succeeded", "{name}: {record}");
        assert_eq!(record["result"]["kind"], "check", "{name}: {record}");
        let result = &record["result"]["value"];
        assert_eq!(result["name"], name, "{record}");
        assert_eq!(result["outcome"], outcome, "{record}");
        assert_eq!(result["exit_code"], exit_code, "{record}");
        assert_eq!(result["timed_out"], timed_out, "{record}");
        assert_eq!(result["actor"], "system", "{record}");

        let receipt = result["observation"].as_str().expect("a receipt");
        let (status, own) = get(&state, &format!("db/{db}/memory/observation?id={receipt}")).await;
        assert_eq!(status, 200, "{own}");
        let tail = own["output_tail"].as_str().expect("the owner's output");
        assert_eq!(tail.matches(PRINTED).count(), 2, "{own}");

        let (_, stopped) = cancel(&state, id).await;
        let (_, listed) = get(&state, "jobs").await;
        for (place, text) in [
            ("record", record.to_string()),
            ("cancel", stopped.to_string()),
            ("list", listed.to_string()),
            ("events", events(&state, id).await),
        ] {
            assert!(text.contains(&id.to_string()), "{name}: no {place}: {text}");
            assert!(!text.contains(PRINTED), "{name}: in the {place}: {text}");
        }
        let run = result["run_id"].as_str().expect("a run");
        let logged = logs.text();
        assert!(logged.contains(run), "{name}: the check is not logged");
        assert!(!logged.contains(PRINTED), "{name}: in the logs");
    }
}

/// Starts the check `waits` and waits until its command runs.
async fn waiting(state: &AppState, db: &str, cwd: &Path) -> JobId {
    let id = start(state, db, "waits").await;
    let started = async {
        while !cwd.join("started").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), started)
        .await
        .expect("the command starts");
    id
}

/// catches: a check that writes to a database another request may replace, or that keeps
/// other writes out.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_check_holds_its_database_shared() {
    let guard = created().await;
    let db = &guard.0;
    let cwd = tempfile::tempdir().unwrap();
    let state = state_with(checking(cwd.path()), ServerConfig::default());
    let id = waiting(&state, db, cwd.path()).await;

    let holder = Holder::job(HoldKind::Check, id.to_string());
    let init = format!("/api/v1/databases/{db}/schema-init");
    let (status, body) = send(state.clone(), Method::POST, &init, None).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "CONFLICT", "{body}");
    assert_eq!(
        body["error"]["details"]["holders"],
        json!([holder]),
        "{body}"
    );
    let write = format!("/api/v1/db/{db}/memory/episodes");
    let body = json!({ "text": "meanwhile" });
    let (status, body) = send(state.clone(), Method::POST, &write, Some(body)).await;
    assert_eq!(status, 200, "{body}");

    cancel(&state, id).await;
    finished(&state, id).await;
    assert!(state.locks.holders(None).is_empty(), "the hold is released");
}

/// catches: a cancelled check reported as done, or one that leaves a receipt.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_check_is_a_cancelled_job_without_a_receipt() {
    let guard = created().await;
    let db = &guard.0;
    let cwd = tempfile::tempdir().unwrap();
    let state = state_with(checking(cwd.path()), ServerConfig::default());
    let id = waiting(&state, db, cwd.path()).await;

    let (status, body) = cancel(&state, id).await;
    assert_eq!(status, 202, "{body}");
    let record = finished(&state, id).await;
    assert!(
        matches!(record.state, JobState::Cancelled { .. }),
        "{record:?}"
    );
    let sent = events(&state, id).await;
    assert!(sent.contains("event: cancelled"), "{sent}");
    let (status, list) = get(&state, &format!("db/{db}/memory/observations")).await;
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["observations"], json!([]), "{list}");
}

/// catches: a check that cannot start reported as one that failed, with a receipt.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_that_cannot_start_fails_its_job() {
    let guard = created().await;
    let db = &guard.0;
    let cwd = tempfile::tempdir().unwrap();
    let state = state_with(checking(cwd.path()), ServerConfig::default());
    let id = start(&state, db, "broken").await;
    finished(&state, id).await;
    let (_, record) = get(&state, &format!("jobs/{id}")).await;
    assert_eq!(record["status"], "failed", "{record}");
    assert_eq!(record["error"]["code"], "ORCHESTRATOR_ERROR", "{record}");
    let (_, list) = get(&state, &format!("db/{db}/memory/observations")).await;
    assert_eq!(list["observations"], json!([]), "{list}");
}

/// catches: the directory, the program or the host's `PATH` of a check that cannot start shown
/// to every client of the API, and an owner left with no word of them.
#[tokio::test(flavor = "multi_thread")]
async fn why_a_check_cannot_start_is_for_the_hosts_log() {
    LazyLock::force(&LOGS);
    let guard = created().await;
    let cwd = tempfile::tempdir().unwrap();
    let cwd = cwd.path().to_str().unwrap();
    let path = std::env::var("PATH").unwrap();
    let toml = format!(
        "[check.lost]\ncommand = [\"sh\"]\ncwd = \"{cwd}/hush-lost\"\n\
         [check.absent]\ncommand = [\"./hush-absent\"]\ncwd = \"{cwd}\"\n\
         [check.unknown]\ncommand = [\"hush-unknown\"]\ncwd = \"{cwd}\"\nenv = [\"PATH\"]\n"
    );
    let cfg = GeckoConfig::parse(&toml, "gecko.toml".as_ref()).expect("a config");
    let state = state_with(
        GeckoRuntime::new(cfg, common::conn()),
        ServerConfig::default(),
    );
    for (name, key, detail) in [
        ("lost", "cwd", "hush-lost"),
        ("absent", "command", "hush-absent"),
        ("unknown", "command", "hush-unknown"),
    ] {
        let id = start(&state, &guard.0, name).await;
        finished(&state, id).await;
        let (_, record) = get(&state, &format!("jobs/{id}")).await;
        assert_eq!(record["error"]["code"], "CONFIG_ERROR", "{record}");
        assert_eq!(record["error"]["field"], format!("check.{name}.{key}"));
        let shown = record.to_string();
        for hidden in ["hush", cwd, path.as_str()] {
            assert!(!shown.contains(hidden), "{name}: {shown}");
        }
        assert!(LOGS.text().contains(detail), "{name} is not in the log");
    }
}

/// catches: a job for a check that can never run, or a caller that chooses more than the
/// name: the command, its directory, or whose authority it has.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_is_refused_before_a_job_exists() {
    let guard = created().await;
    let db = guard.0.as_str();
    let cwd = tempfile::tempdir().unwrap();
    let state = state_with(checking(cwd.path()), ServerConfig::default());

    let gone = json!({"resource": "check", "id": "rm -rf", "ids": ["rm -rf"]});
    for (db, body, status, code, field) in [
        (db, json!({"name": "rm -rf"}), 404, "NOT_FOUND", "name"),
        (db, json!({"name": " "}), 400, "INVALID_INPUT", "name"),
        (db, json!({}), 400, "INVALID_JSON", ""),
        (
            "gecko_no_such_db",
            json!({"name": "passes"}),
            404,
            "DATABASE_NOT_FOUND",
            "database",
        ),
    ] {
        let (got, out) = check(&state, db, body.clone()).await;
        let error = &out["error"];
        assert_eq!(got, status, "{body}: {out}");
        assert_eq!(error["code"], code, "{body}: {out}");
        assert_eq!(
            error["field"].as_str().unwrap_or_default(),
            field,
            "{body}: {out}"
        );
        if code == "NOT_FOUND" {
            assert_eq!(error["details"], gone, "{out}");
        }
    }
    for key in ["command", "cwd", "env", "actor", "run_id", "as_human"] {
        let (status, out) = check(&state, db, json!({"name": "passes", key: "x"})).await;
        assert_eq!(status, 400, "{key}: {out}");
        assert_eq!(out["error"]["code"], "INVALID_JSON", "{key}: {out}");
    }
    let path = format!("/api/v1/db/{db}/check?view_as=alice");
    let body = Some(json!({"name": "passes"}));
    let (status, out) = send(state.clone(), Method::POST, &path, body).await;
    assert_eq!(status, 400, "{out}");
    assert_eq!(out["error"]["field"], "view_as", "{out}");

    let held = state
        .locks
        .try_exclusive(db, Holder::request(HoldKind::SyncOkf))
        .unwrap();
    let (status, out) = check(&state, db, json!({"name": "passes"})).await;
    assert_eq!(status, 409, "{out}");
    assert_eq!(out["error"]["code"], "CONFLICT", "{out}");
    drop(held);
    assert!(
        state.jobs.list(None, None).is_empty(),
        "no job was recorded"
    );
}

/// catches: an observation shown to an actor who may not see it, or what a check printed
/// to one who may; a list that ignores its filters.
#[tokio::test(flavor = "multi_thread")]
async fn observations_are_their_owners() {
    let guard = created().await;
    let db = &guard.0;
    let cwd = tempfile::tempdir().unwrap();
    let state = state_with(checking(cwd.path()), ServerConfig::default());
    let mut receipts = Vec::new();
    for name in ["passes", "fails"] {
        let id = start(&state, db, name).await;
        finished(&state, id).await;
        let (_, record) = get(&state, &format!("jobs/{id}")).await;
        let result = &record["result"]["value"];
        let text = |key: &str| result[key].as_str().expect(key).to_string();
        receipts.push((text("observation"), text("run_id")));
    }
    let [(passed, run), (failed, _)] = &receipts[..] else {
        unreachable!("two receipts")
    };
    let list = async |query: &str| {
        let path = format!("db/{db}/memory/observations{query}");
        let (status, out) = get(&state, &path).await;
        assert_eq!(status, 200, "{query}: {out}");
        let ids: Vec<String> = out["observations"]
            .as_array()
            .expect("observations")
            .iter()
            .map(|o| o["id"].as_str().expect("an id").to_string())
            .collect();
        (ids, out)
    };
    let (ids, out) = list("").await;
    assert_eq!(ids, [failed.clone(), passed.clone()], "newest first: {out}");
    assert!(!out.to_string().contains(PRINTED), "{out}");
    assert_eq!(list(&format!("?run_id={run}")).await.0, [passed.as_str()]);
    let (first, page) = list("?limit=1").await;
    let cursor = page["next_cursor"].as_str().expect("a cursor");
    let (second, _) = list(&format!("?limit=1&cursor={cursor}")).await;
    assert_eq!([first, second].concat(), ids);
    assert_eq!(list("?view_as=bob").await.0, Vec::<String>::new());

    let one = async |query: &str| get(&state, &format!("db/{db}/memory/observation{query}")).await;
    let as_bob = format!("?id={passed}&view_as=bob");
    let (status, out) = one(&as_bob).await;
    assert_eq!(status, 404, "{out}");
    assert_eq!(out["error"]["code"], "NOT_FOUND", "{out}");
    let (status, out) = one("?id=%20").await;
    assert_eq!(
        (status, &out["error"]["field"]),
        (400, &json!("id")),
        "{out}"
    );

    let write = format!("/api/v1/db/{db}/memory/beliefs");
    let body = json!({"text": "the tests pass", "method": "external-tool",
                      "evidence": [passed], "visibility": "team"});
    let (status, belief) = send(state.clone(), Method::POST, &write, Some(body)).await;
    assert_eq!(status, 200, "{belief}");
    let (status, out) = one(&as_bob).await;
    assert_eq!(status, 200, "a belief bob sees cites it: {out}");
    assert_eq!(out["cited_by"], json!([belief["id"]]), "{out}");
    assert_eq!(out["observation"]["owner"], "system", "{out}");
    assert!(out.get("output_tail").is_none(), "{out}");
    assert!(!out.to_string().contains(PRINTED), "{out}");
}

/// The body of `GET /checks` over the config `toml`.
async fn listed(toml: &str) -> Value {
    let cfg = GeckoConfig::parse(toml, "gecko.toml".as_ref()).expect("a config");
    let state = state_with(
        GeckoRuntime::new(cfg, common::conn()),
        ServerConfig::default(),
    );
    let (status, body) = send(state, Method::GET, "/api/v1/checks", None).await;
    assert_eq!(status, 200, "{body}");
    body
}

/// catches: a check that can be run and is not listed, a client told nothing where the owner
/// wrote no description, and a secret in a command, a directory or a variable's name shown to
/// every client of the API.
#[tokio::test]
async fn the_configured_checks_are_listed_without_what_they_run() {
    assert_eq!(listed("").await, json!({ "checks": [] }));
    let body = listed(
        "[check.unit]\ncommand = [\"/opt/hush-a\", \"--token=hush-b\"]\ncwd = \"/hush-c\"\n\
         env = [\"HUSH-D\"]\nmax_output_bytes = 4711\n\
         [check.lint]\ndescription = \"No warnings\"\ncommand = [\"lint\"]\ncwd = \"/\"\n\
         timeout_secs = 5\n",
    )
    .await;
    assert_eq!(
        body,
        json!({ "checks": [
            { "name": "lint", "description": "No warnings", "timeout_secs": 5 },
            { "name": "unit", "description": null, "timeout_secs": 300 },
        ] })
    );
}
