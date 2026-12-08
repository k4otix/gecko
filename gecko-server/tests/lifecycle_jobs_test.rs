//! The TypeDB lifecycle and model-fetch jobs: their holds, refusals and one real
//! `up` in external mode, which returns guidance without starting anything.
//!
//! Every other test drives `lifecycle_job` with work gated on a `Notify`, so no test
//! starts or stops a TypeDB server or downloads the model.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::http::Method;
use gecko_runtime::config::{TypedbConfig, TypedbMode};
use gecko_runtime::{
    GeckoConfig, GeckoRuntime, ModelFetchOutcome, ModelFetchStatus, Observer, RuntimeError,
    UpStatus,
};
use serde_json::json;
use tokio::sync::Notify;

use common::{conn, send, state, state_with};
use gecko_server::config::ServerConfig;
use gecko_server::error::{ApiError, ApiErrorCode, ServerErrorCode};
use gecko_server::jobs::{JobId, JobKind, JobRecord, JobResult, JobState, JobStatus};
use gecko_server::locks::{HoldKind, Holder};
use gecko_server::routes::lifecycle::{hold_down, hold_model, hold_up, lifecycle_job};
use gecko_server::state::AppState;

/// How long a job may take to finish once its gate opens; generous, since it only
/// bounds a hang.
const END: Duration = Duration::from_secs(10);

fn fetched() -> JobResult {
    JobResult::ModelFetch(ModelFetchOutcome {
        model_id: "m".into(),
        dest: "/models/m".into(),
        source: "https://example.invalid".into(),
        outcome: ModelFetchStatus::CacheHit,
        files: Vec::new(),
    })
}

/// A job's work, boxed so the tests' helpers can name it.
type Work = Pin<Box<dyn Future<Output = Result<JobResult, RuntimeError>> + Send>>;

/// Work that waits for `gate` and then succeeds with `result`.
fn gated(
    gate: &Arc<Notify>,
    result: JobResult,
) -> impl FnOnce(Arc<dyn Observer>) -> Work + Send + 'static {
    let gate = gate.clone();
    move |_| {
        Box::pin(async move {
            gate.notified().await;
            Ok(result)
        })
    }
}

/// Work that must never run, recording it if it does.
fn never(ran: &Arc<AtomicBool>) -> impl FnOnce(Arc<dyn Observer>) -> Work + Send + 'static {
    let ran = ran.clone();
    move |_| {
        Box::pin(async move {
            ran.store(true, Ordering::SeqCst);
            Ok(fetched())
        })
    }
}

/// Waits for job `id` to finish and returns its final record.
async fn finished(state: &AppState, id: JobId) -> JobRecord {
    let wait = async {
        let mut rx = {
            let sub = state
                .jobs
                .subscribe(&id, None)
                .expect("the job exists")
                .into_stream()
                .expect("a stream");
            if sub.backlog.last().is_some_and(|e| e.is_terminal()) {
                return state.jobs.get(&id).expect("the job exists");
            }
            sub.live.expect("the job is active")
        };
        loop {
            match rx.recv().await {
                Ok(event) if event.is_terminal() => break,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(e) => panic!("the job's events closed early: {e}"),
            }
        }
        state.jobs.get(&id).expect("the job exists")
    };
    tokio::time::timeout(END, wait)
        .await
        .expect("the job finishes")
}

/// Asserts `err` is a `409 CONFLICT` naming exactly `holders`.
fn assert_conflict(err: &ApiError, holders: &[Holder]) {
    assert_eq!(err.code, ApiErrorCode::Server(ServerErrorCode::Conflict));
    assert_eq!(
        err.details,
        Some(json!({ "holders": holders })),
        "the conflict names the holding job"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn up_while_down_runs_is_409_naming_the_job() {
    let state = state(ServerConfig::default());
    let gate = Arc::new(Notify::new());
    let down = lifecycle_job(
        &state,
        JobKind::TypedbDown,
        hold_down,
        gated(&gate, fetched()),
    )
    .expect("down starts");
    let ran = Arc::new(AtomicBool::new(false));
    let err = lifecycle_job(&state, JobKind::TypedbUp, hold_up, never(&ran))
        .expect_err("up waits for down");
    assert_conflict(
        &err,
        &[Holder::job(HoldKind::TypedbDown, down.id.to_string())],
    );
    gate.notify_one();
    assert_eq!(
        finished(&state, down.id).await.status(),
        JobStatus::Succeeded
    );
    assert!(!ran.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread")]
async fn model_fetch_twice_is_409() {
    let state = state(ServerConfig::default());
    let gate = Arc::new(Notify::new());
    let first = lifecycle_job(
        &state,
        JobKind::ModelFetch,
        hold_model,
        gated(&gate, fetched()),
    )
    .expect("the first fetch starts");
    let ran = Arc::new(AtomicBool::new(false));
    let err = lifecycle_job(&state, JobKind::ModelFetch, hold_model, never(&ran))
        .expect_err("one fetch at a time");
    assert_conflict(
        &err,
        &[Holder::job(HoldKind::ModelFetch, first.id.to_string())],
    );
    gate.notify_one();
    assert_eq!(
        finished(&state, first.id).await.status(),
        JobStatus::Succeeded
    );
    assert!(!ran.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread")]
async fn model_fetch_during_up_is_allowed() {
    let state = state(ServerConfig::default());
    let up_gate = Arc::new(Notify::new());
    let fetch_gate = Arc::new(Notify::new());
    let up = lifecycle_job(
        &state,
        JobKind::TypedbUp,
        hold_up,
        gated(&up_gate, fetched()),
    )
    .expect("up starts");
    let fetch = lifecycle_job(
        &state,
        JobKind::ModelFetch,
        hold_model,
        gated(&fetch_gate, fetched()),
    )
    .expect("a fetch does not wait for up");
    let mut holders = state.locks.holders(None);
    holders.sort_by_key(|h| h.kind.as_str());
    assert_eq!(
        holders,
        vec![
            Holder::job(HoldKind::ModelFetch, fetch.id.to_string()),
            Holder::job(HoldKind::TypedbUp, up.id.to_string()),
        ]
    );
    up_gate.notify_one();
    fetch_gate.notify_one();
    assert_eq!(finished(&state, up.id).await.status(), JobStatus::Succeeded);
    assert_eq!(
        finished(&state, fetch.id).await.status(),
        JobStatus::Succeeded
    );
    assert!(state.locks.holders(None).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_job_leaves_no_record() {
    let state = state(ServerConfig::default());
    let gate = Arc::new(Notify::new());
    let up = lifecycle_job(&state, JobKind::TypedbUp, hold_up, gated(&gate, fetched()))
        .expect("up starts");
    let ran = Arc::new(AtomicBool::new(false));
    lifecycle_job(&state, JobKind::TypedbDown, hold_down, never(&ran))
        .expect_err("down waits for up");
    let ids: Vec<JobId> = state.jobs.list(None, None).iter().map(|r| r.id).collect();
    assert_eq!(ids, vec![up.id], "only the accepted job is recorded");
    assert_eq!(
        state.locks.holders(None),
        vec![Holder::job(HoldKind::TypedbUp, up.id.to_string())],
        "the refused job holds nothing"
    );
    gate.notify_one();
    finished(&state, up.id).await;
    assert!(!ran.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread")]
async fn typedb_up_in_external_mode_succeeds_as_a_job() {
    let cfg = GeckoConfig {
        typedb: TypedbConfig {
            mode: TypedbMode::External,
            ..TypedbConfig::default()
        },
        ..GeckoConfig::default()
    };
    let state = state_with(GeckoRuntime::new(cfg, conn()), ServerConfig::default());
    let (status, body) = send(state.clone(), Method::POST, "/api/v0/typedb/up", None).await;
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["kind"], "typedb_up");
    assert_eq!(body.get("database"), None);
    let jobs = state.jobs.list(None, None);
    assert_eq!(jobs.len(), 1);
    assert_eq!(body["id"], jobs[0].id.to_string());
    let done = finished(&state, jobs[0].id).await;
    match done.state {
        JobState::Succeeded {
            result: JobResult::TypedbUp(report),
            ..
        } => {
            assert_eq!(report.mode, TypedbMode::External);
            assert_eq!(report.outcome, UpStatus::ExternalManaged);
            assert_eq!(report.pid, None);
            assert!(report.guidance.is_some());
        }
        other => panic!("expected a succeeded up, got {other:?}"),
    }
    assert!(state.locks.holders(None).is_empty());
}
