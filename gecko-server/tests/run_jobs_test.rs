//! The playbook run route against live TypeDB (`localhost:1729`), each test running
//! playbooks from a small bundle synced into its own throwaway database.

mod common;

use std::num::NonZeroUsize;
use std::path::Path;
use std::time::Duration;

use axum::http::Method;
use gecko_runtime::MAX_RUN_ARGS_LEN;
use gecko_runtime::policy::AllowedRoots;
use serde_json::{Value, json};

use common::{END, Throwaway, cancel, finished, runtime, send, state, throwaway_name};
use gecko_runtime::RuntimeEventView;
use gecko_server::config::{DEFAULT_MAX_CONCURRENT_RUNS, ServerConfig};
use gecko_server::jobs::{JobFrame, JobId, JobRecord, JobResult, JobState, SubscribeOutcome};
use gecko_server::locks::{HoldKind, Holder};
use gecko_server::state::AppState;

/// A playbook that answers with the argument `k` it was given.
const ECHO: &str = "---\ntype: playbook\ntitle: echo\nengine: quickjs\n---\n\n# echo\n\n\
                    ```javascript\n({ echoed: gecko.args.k })\n```\n";

/// A playbook whose program throws.
const FAIL: &str = "---\ntype: playbook\ntitle: fail\nengine: quickjs\n---\n\n# fail\n\n\
                    ```javascript\nthrow new Error(\"boom\");\n```\n";

/// A playbook that logs, writes one episode, then spins until it is stopped.
const OBSERVE_THEN_LOOP: &str = "---\ntype: playbook\ntitle: observe_then_loop\nengine: quickjs\n\
                                  scopes: [mem:observe]\ntimeout-ms: 60000\n---\n\n\
                                  # observe_then_loop\n\n```javascript\n\
                                  console.log(\"looping\"); mem.observe(\"before the cancel\"); \
                                  while (true) {}\n```\n";

/// A playbook that states a belief as a person, and concludes it as an agent when it is
/// refused a person's authority.
const STATE: &str = "---\ntype: playbook\ntitle: state\nengine: quickjs\nscopes: [mem:assert]\n\
                     ---\n\n# state\n\n```javascript\nlet out;\ntry { \
                     out = mem.assert(\"it holds\", [], { method: \"human-assertion\" }); } \
                     catch (e) { out = mem.assert(\"it holds\", []); }\nout\n```\n";

/// A throwaway database holding the `playbooks/echo`, `playbooks/fail`,
/// `playbooks/state` and `playbooks/observe_then_loop` playbooks.
async fn synced() -> Throwaway {
    let guard = Throwaway(throwaway_name());
    let dir = tempfile::tempdir().unwrap();
    let okf = dir.path();
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(
        okf.join("bundle.json"),
        json!({ "name": guard.0 }).to_string(),
    )
    .unwrap();
    std::fs::write(okf.join("playbooks/echo.md"), ECHO).unwrap();
    std::fs::write(okf.join("playbooks/fail.md"), FAIL).unwrap();
    std::fs::write(okf.join("playbooks/state.md"), STATE).unwrap();
    std::fs::write(
        okf.join("playbooks/observe_then_loop.md"),
        OBSERVE_THEN_LOOP,
    )
    .unwrap();
    runtime()
        .database(guard.0.clone())
        .sync_okf(okf)
        .await
        .expect("sync the playbooks");
    guard
}

async fn run(state: &AppState, db: &str, id: &str, body: Value) -> (u16, Value) {
    send(
        state.clone(),
        Method::POST,
        &format!("/api/v1/db/{db}/playbooks/run?id={id}"),
        Some(body),
    )
    .await
}

/// The job a `202` answered with.
fn accepted(status: u16, body: &Value) -> JobId {
    common::accepted(status, body, "playbook_run")
}

/// The run outcome of a job that must have succeeded.
fn run_outcome(record: JobRecord) -> gecko_runtime::RunOutcome {
    match record.state {
        JobState::Succeeded {
            result: JobResult::PlaybookRun(outcome),
            ..
        } => *outcome,
        other => panic!("expected a succeeded run, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_job_returns_the_run_outcome() {
    let db = synced().await;
    let state = state(ServerConfig::default());
    let (status, body) = run(
        &state,
        &db.0,
        "playbooks/echo",
        json!({ "args": { "k": "hi" } }),
    )
    .await;
    let id = accepted(status, &body);
    assert_eq!(body["database"], db.0.as_str(), "{body}");

    let outcome = run_outcome(finished(&state, id).await);
    assert_eq!(outcome.database, db.0);
    assert_eq!(outcome.concept_id, "playbooks/echo");
    assert!(outcome.execution.success(), "{:?}", outcome.execution);
    assert_eq!(outcome.execution.output, json!({ "echoed": "hi" }));
    assert!(state.locks.holders(None).is_empty(), "the hold is released");
    assert_eq!(
        state.runs.available_permits(),
        DEFAULT_MAX_CONCURRENT_RUNS,
        "the permit is returned"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_program_is_a_succeeded_job() {
    let db = synced().await;
    let state = state(ServerConfig::default());
    let (status, body) = run(&state, &db.0, "playbooks/fail", json!({})).await;
    let id = accepted(status, &body);

    let outcome = run_outcome(finished(&state, id).await);
    assert!(!outcome.execution.success(), "{:?}", outcome.execution);
}

/// catches: a run that takes a person's authority without being told to, or one that was
/// told to and does not.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_writes_as_a_person_only_when_asked() {
    let db = synced().await;
    let state = state(ServerConfig::default());
    for (body, class, tier) in [
        (json!({}), "agent", "llm"),
        (json!({ "as_human": false }), "agent", "llm"),
        (json!({ "as_human": true }), "human", "user-stated"),
    ] {
        let (status, answer) = run(&state, &db.0, "playbooks/state", body.clone()).await;
        let outcome = run_outcome(finished(&state, accepted(status, &answer)).await);
        assert!(outcome.execution.success(), "{:?}", outcome.execution);
        let path = format!("/api/v1/db/{}/runs/{}", db.0, outcome.run_id);
        let (status, page) = send(state.clone(), Method::GET, &path, None).await;
        assert_eq!(status, 200, "{body}: {page}");
        assert_eq!(page["run"]["actor_class"], class, "{body}: {page}");
        let beliefs = &page["run"]["beliefs"]["items"];
        assert_eq!(beliefs[0]["entrenchment"], tier, "{body}: {page}");
        assert_eq!(beliefs[0]["owners"], json!(["system"]), "{body}: {page}");
    }
}

/// catches: a switch that is parsed and not passed on, or whose mistakes answer with the
/// wrong status.
#[tokio::test(flavor = "multi_thread")]
async fn a_scope_is_turned_off_over_http() {
    let db = synced().await;
    let state = state(ServerConfig::default());
    let set = async |id: &str, body: Value| {
        let path = format!("/api/v1/db/{}/playbook/permission?id={id}", db.0);
        send(state.clone(), Method::POST, &path, Some(body)).await
    };
    let off = json!({ "scope": "mem:assert", "allowed": false });

    let (status, answer) = set("playbooks/state", off.clone()).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["concept_id"], "playbooks/state", "{answer}");
    let path = format!("/api/v1/db/{}/playbook?id=playbooks/state", db.0);
    let (status, detail) = send(state.clone(), Method::GET, &path, None).await;
    assert_eq!(status, 200, "{detail}");
    assert_eq!(answer["permissions"], detail["permissions"]);
    let switches = detail["permissions"].as_array().expect("a list");
    assert!(
        switches
            .iter()
            .any(|p| p["scope"] == "mem:assert" && p["allowed"] == false),
        "{detail}"
    );
    assert!(state.locks.holders(None).is_empty(), "the hold is released");

    let (status, body) = run(&state, &db.0, "playbooks/state", json!({})).await;
    let outcome = run_outcome(finished(&state, accepted(status, &body)).await);
    assert_eq!(outcome.revoked_scopes, ["mem:assert"]);

    let undeclared = json!({ "scope": "mem:contest", "allowed": false });
    let (status, answer) = set("playbooks/state", undeclared).await;
    assert_eq!(status, 400, "{answer}");
    assert_eq!(answer["error"]["field"], "scope", "{answer}");
    let (status, answer) = set("playbooks/none", off).await;
    assert_eq!(status, 404, "{answer}");
    assert_eq!(answer["error"]["code"], "NOT_FOUND", "{answer}");
}

/// catches: a review that is not passed on, so that nothing can be turned on or anything is;
/// a stale one that answers as a broken request.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_or_a_folder_is_turned_on_with_the_review_that_was_shown() {
    let db = synced().await;
    let dir = tempfile::tempdir().unwrap();
    let okf = dir.path().join("web");
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{ "name": "web" }"#).unwrap();
    std::fs::write(
        okf.join("playbooks/web.md"),
        ECHO.replace(
            "engine: quickjs",
            "engine: quickjs\nscopes: [files:notes, http:web]",
        ),
    )
    .unwrap();
    let config = dir.path().join("gecko.toml");
    let notes = dir.path().join("notes");
    std::fs::create_dir(&notes).unwrap();
    let tables = format!(
        "[connection.web]\nurl = \"https://a.example/\"\n[folder.notes]\npath = {notes:?}\n"
    );
    std::fs::write(&config, tables).unwrap();
    let source = gecko_runtime::OwnerFiles::Files {
        config,
        dir: Ok(dir.path().join("own")),
    };
    let rt = gecko_runtime::GeckoRuntime::builder(Default::default(), common::conn())
        .with_owner_files(source)
        .build();
    rt.database(db.0.clone())
        .sync_okf(&okf)
        .await
        .expect("sync");
    let state = common::state_with(rt, ServerConfig::default());
    let set = async |body: Value| {
        let path = format!("/api/v1/db/{}/playbook/permission?id=playbooks/web", db.0);
        send(state.clone(), Method::POST, &path, Some(body)).await
    };

    let path = format!("/api/v1/db/{}/playbook?id=playbooks/web", db.0);
    let (_, detail) = send(state.clone(), Method::GET, &path, None).await;
    let permissions = &detail["permissions"];
    assert_eq!(detail["program"], "({ echoed: gecko.args.k })", "{detail}");
    let real = notes.canonicalize().unwrap();
    let real = json!(real.to_str().unwrap());
    assert_eq!(permissions[0]["folder"]["path"], real, "{detail}");
    let url = &permissions[1]["connection"]["url"];
    assert_eq!(url, "https://a.example/", "{detail}");

    for (at, scope) in ["files:notes", "http:web"].into_iter().enumerate() {
        let on = |review: &Value| json!({ "scope": scope, "allowed": true, "review": review });
        let (status, answer) = set(on(&json!("sha256:0"))).await;
        assert_eq!(status, 409, "{answer}");
        assert_eq!(answer["error"]["code"], "PERMISSION_STALE", "{answer}");
        let (_, detail) = send(state.clone(), Method::GET, &path, None).await;
        let shown = &detail["permissions"][at];
        assert_eq!(shown["allowed"], false, "nothing is approved: {detail}");
        let (status, answer) = set(on(&shown["review"])).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["permissions"][at]["allowed"], true, "{answer}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_args_are_refused_before_a_job_exists() {
    let db = synced().await;
    let state = state(ServerConfig::default());
    let body = json!({ "args": { "blob": "x".repeat(MAX_RUN_ARGS_LEN) } });
    let (status, answer) = run(&state, &db.0, "playbooks/echo", body).await;
    assert_eq!(status, 400, "{answer}");
    assert_eq!(answer["error"]["code"], "INVALID_INPUT", "{answer}");
    assert_eq!(answer["error"]["field"], "args", "{answer}");
    assert!(
        state.jobs.list(None, None).is_empty(),
        "no job was recorded"
    );
    assert!(state.locks.holders(None).is_empty(), "no hold was taken");
}

#[tokio::test(flavor = "multi_thread")]
async fn two_runs_on_one_database_proceed_together() {
    let db = synced().await;
    let state = state(ServerConfig::default());
    let (s1, b1) = run(
        &state,
        &db.0,
        "playbooks/echo",
        json!({ "args": { "k": 1 } }),
    )
    .await;
    let (s2, b2) = run(
        &state,
        &db.0,
        "playbooks/echo",
        json!({ "args": { "k": 2 } }),
    )
    .await;
    let first = accepted(s1, &b1);
    let second = accepted(s2, &b2);

    let one = run_outcome(finished(&state, first).await);
    let two = run_outcome(finished(&state, second).await);
    assert_eq!(one.execution.output, json!({ "echoed": 1 }));
    assert_eq!(two.execution.output, json!({ "echoed": 2 }));
}

#[tokio::test(flavor = "multi_thread")]
async fn runs_beyond_the_permits_stay_queued() {
    let db = synced().await;
    let state = state(ServerConfig {
        max_concurrent_runs: NonZeroUsize::new(1).unwrap(),
        ..ServerConfig::default()
    });
    let taken = state.runs.clone().acquire_owned().await.unwrap();

    let (status, body) = run(
        &state,
        &db.0,
        "playbooks/echo",
        json!({ "args": { "k": 1 } }),
    )
    .await;
    let id = accepted(status, &body);
    // Proving the job has not started needs real time for its task to run, were it
    // to skip the permit; the release below is what gates the rest.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        state.runs.available_permits(),
        0,
        "the test holds the permit"
    );
    let record = state.jobs.get(&id).expect("the job exists");
    assert!(
        matches!(record.state, JobState::Queued { .. }),
        "{:?}",
        record.state
    );
    let holders = state.locks.holders(Some(&db.0));
    assert_eq!(
        holders,
        vec![Holder::job(HoldKind::PlaybookRun, id.to_string())],
        "a queued run already holds its database"
    );

    drop(taken);
    let outcome = run_outcome(finished(&state, id).await);
    assert_eq!(outcome.execution.output, json!({ "echoed": 1 }));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sync_during_a_run_is_409() {
    let db = synced().await;
    let root = tempfile::tempdir().unwrap();
    let bundle = root.path().join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(
        bundle.join("bundle.json"),
        json!({ "name": db.0 }).to_string(),
    )
    .unwrap();
    let roots = AllowedRoots::new("allowed_roots", &[root.path().to_path_buf()]).unwrap();
    let state = state(ServerConfig {
        max_concurrent_runs: NonZeroUsize::new(1).unwrap(),
        ..ServerConfig::default()
    })
    .with_roots(roots);
    // Hold the one permit so the run keeps its database hold until released.
    let taken = state.runs.clone().acquire_owned().await.unwrap();

    let (status, body) = run(
        &state,
        &db.0,
        "playbooks/echo",
        json!({ "args": { "k": 1 } }),
    )
    .await;
    let id = accepted(status, &body);
    let (status, answer) = send(
        state.clone(),
        Method::POST,
        "/api/v1/sync/okf",
        Some(json!({ "path": path_str(&bundle) })),
    )
    .await;
    assert_eq!(status, 409, "{answer}");
    assert_eq!(answer["error"]["code"], "CONFLICT", "{answer}");
    assert_eq!(
        answer["error"]["details"]["holders"],
        json!([Holder::job(HoldKind::PlaybookRun, id.to_string())]),
        "{answer}"
    );
    assert_eq!(state.jobs.list(None, None).len(), 1, "only the run exists");

    drop(taken);
    run_outcome(finished(&state, id).await);
}

fn path_str(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// How many episodes `db` holds.
async fn episodes(db: &str) -> usize {
    let out = runtime()
        .database(db)
        .query(
            "match $e isa episode; select $e;",
            gecko_runtime::QueryOpts::default(),
        )
        .await
        .expect("query episodes");
    match out.payload {
        gecko_runtime::QueryPayload::Rows { rows } => rows.len(),
        other => panic!("expected rows, got {other:?}"),
    }
}

/// Starts `observe_then_loop` on `db` and waits until it has written its episode,
/// so it is inside the sandbox.
async fn running_loop(state: &AppState, db: &str) -> JobId {
    let (status, body) = run(state, db, "playbooks/observe_then_loop", json!({})).await;
    let id = accepted(status, &body);
    let marked = async {
        while episodes(db).await == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), marked)
        .await
        .expect("the playbook wrote its marker episode");
    id
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_a_running_playbook_ends_it_and_frees_its_hold() {
    let db = synced().await;
    let state = state(ServerConfig::default());
    let id = running_loop(&state, &db.0).await;
    let (status, body) = cancel(&state, id).await;
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["status"], "running");
    let record = finished(&state, id).await;
    assert!(
        matches!(record.state, JobState::Cancelled { .. }),
        "{record:?}"
    );
    assert!(state.locks.holders(Some(&db.0)).is_empty());
    assert_eq!(
        state.runs.available_permits(),
        DEFAULT_MAX_CONCURRENT_RUNS,
        "the permit is returned"
    );
    let (status, body) = send(
        state.clone(),
        Method::POST,
        &format!("/api/v1/databases/{}/schema-init", db.0),
        None,
    )
    .await;
    assert_ne!(status, 409, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_a_running_playbook_keeps_what_it_committed() {
    let db = synced().await;
    let state = state(ServerConfig::default());
    let id = running_loop(&state, &db.0).await;
    cancel(&state, id).await;
    let record = finished(&state, id).await;
    assert!(
        matches!(record.state, JobState::Cancelled { .. }),
        "{record:?}"
    );
    assert_eq!(episodes(&db.0).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_stream_of_a_cancelled_run_ends_with_cancelled() {
    let db = synced().await;
    let state = state(ServerConfig::default());
    let id = running_loop(&state, &db.0).await;
    cancel(&state, id).await;
    finished(&state, id).await;
    let backlog = state
        .jobs
        .subscribe(&id, None)
        .and_then(SubscribeOutcome::into_stream)
        .expect("the job's frames")
        .backlog;
    assert!(matches!(
        backlog.last().unwrap().frame,
        JobFrame::Cancelled { .. }
    ));
    let logged = backlog.iter().any(|e| {
        matches!(
            &e.frame,
            JobFrame::Progress { event: RuntimeEventView::PlaybookLog { line } } if line == "looping"
        )
    });
    assert!(logged, "{backlog:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_after_a_run_finished_is_200_unchanged() {
    let db = synced().await;
    let state = state(ServerConfig::default());
    let (status, body) = run(
        &state,
        &db.0,
        "playbooks/echo",
        json!({ "args": { "k": 1 } }),
    )
    .await;
    let id = accepted(status, &body);
    let before = serde_json::to_value(finished(&state, id).await).unwrap();
    let (status, body) = cancel(&state, id).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, before);
}

/// The complete SSE blocks in `body`, as (event name, data).
fn sse_blocks(body: &str) -> Vec<(String, Value)> {
    let complete = match body.rfind("\n\n") {
        Some(end) => &body[..end],
        None => return Vec::new(),
    };
    complete
        .split("\n\n")
        .filter_map(|block| {
            let mut event = None;
            let mut data = None;
            for line in block.lines() {
                if let Some(v) = line.strip_prefix("event:") {
                    event = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("data:") {
                    data = Some(serde_json::from_str(v.trim()).expect("JSON data"));
                }
            }
            Some((event?, data?))
        })
        .collect()
}

/// Whether `value` holds, at any depth, a `playbook_log` event of `line`.
fn holds_log(value: &Value, line: &str) -> bool {
    match value {
        Value::Object(map) => {
            (map.get("name") == Some(&json!("playbook_log"))
                && map.get("line") == Some(&json!(line)))
                || map.values().any(|v| holds_log(v, line))
        }
        Value::Array(items) => items.iter().any(|v| holds_log(v, line)),
        _ => false,
    }
}

/// Reads `body` until `done` holds for its complete blocks, or it ends.
async fn read_until(
    body: &mut axum::body::Body,
    text: &mut String,
    done: impl Fn(&[(String, Value)]) -> bool,
) -> bool {
    use http_body_util::BodyExt;
    loop {
        if done(&sse_blocks(text)) {
            return true;
        }
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    text.push_str(std::str::from_utf8(&data).expect("UTF-8 frames"));
                }
            }
            Some(Err(e)) => panic!("the event stream failed: {e}"),
            None => return done(&sse_blocks(text)),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_running_playbooks_log_reaches_its_stream_before_it_ends() {
    use axum::http::{Request, header};
    use tower::ServiceExt;

    let db = synced().await;
    let state = state(ServerConfig::default());
    let (status, body) = run(&state, &db.0, "playbooks/observe_then_loop", json!({})).await;
    let id = accepted(status, &body);

    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/jobs/{id}/events"))
        .header(header::HOST, format!("127.0.0.1:{}", common::PORT))
        .header(header::AUTHORIZATION, format!("Bearer {}", common::TOKEN))
        .body(axum::body::Body::empty())
        .unwrap();
    let res = gecko_server::app(state.clone()).oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    let content_type = res.headers()[header::CONTENT_TYPE].to_str().unwrap();
    assert!(
        content_type.starts_with("text/event-stream"),
        "{content_type}"
    );
    let mut body = res.into_body();
    let mut text = String::new();

    let logged = tokio::time::timeout(
        Duration::from_secs(20),
        read_until(&mut body, &mut text, |blocks| {
            blocks
                .iter()
                .any(|(event, data)| event == "progress" && holds_log(data, "looping"))
        }),
    )
    .await
    .expect("a playbook_log frame within 20 s");
    assert!(logged, "{text}");
    let record = state.jobs.get(&id).expect("the job exists");
    assert!(
        matches!(record.state, JobState::Running { .. }),
        "{record:?}"
    );

    cancel(&state, id).await;
    let record = finished(&state, id).await;
    assert!(
        matches!(record.state, JobState::Cancelled { .. }),
        "{record:?}"
    );
    let ended = tokio::time::timeout(
        END,
        read_until(&mut body, &mut text, |blocks| {
            blocks.last().is_some_and(|(event, _)| event == "cancelled")
        }),
    )
    .await
    .expect("the stream ends");
    assert!(ended, "{text}");
}
