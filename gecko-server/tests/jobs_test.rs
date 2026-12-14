//! The job routes and their event streams, over jobs driven directly through the
//! store, so no test needs TypeDB or waits on timing.

mod common;

use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, header};
use gecko_runtime::{
    ErrorCode, ErrorEnvelope, ModelFetchOutcome, ModelFetchStatus, RuntimeEventView,
};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use common::{PORT, TOKEN, send, state};
use gecko_server::config::ServerConfig;
use gecko_server::jobs::{JobHandle, JobId, JobKind, JobOutcome, JobResult};
use gecko_server::state::AppState;

/// How long a stream may take to end once its job has; generous, since it only
/// bounds a hang.
const END: Duration = Duration::from_secs(10);

fn app_state() -> AppState {
    state(ServerConfig::default())
}

fn job(state: &AppState, database: Option<&str>) -> JobHandle {
    state
        .jobs
        .create(
            JobId::new(),
            JobKind::ModelFetch,
            database.map(str::to_string),
            Vec::new(),
            false,
        )
        .unwrap()
        .0
}

fn result() -> JobResult {
    JobResult::ModelFetch(ModelFetchOutcome {
        model_id: "m".into(),
        dest: "/models/m".into(),
        source: "https://example.invalid".into(),
        outcome: ModelFetchStatus::CacheHit,
        files: Vec::new(),
    })
}

fn failure() -> ErrorEnvelope {
    ErrorEnvelope {
        code: ErrorCode::Internal,
        field: None,
        message: "it broke".into(),
        details: None,
    }
}

fn warn(handle: &JobHandle, n: usize) {
    handle.progress(RuntimeEventView::BundleWarning {
        message: format!("warning {n}"),
    });
}

/// One parsed SSE frame.
#[derive(Debug)]
struct Frame {
    id: u64,
    event: String,
    data: Value,
}

fn parse(body: &str) -> Vec<Frame> {
    body.split("\n\n")
        .filter_map(|block| {
            let mut id = None;
            let mut event = None;
            let mut data = None;
            for line in block.lines() {
                if let Some(v) = line.strip_prefix("id:") {
                    id = Some(v.trim().parse::<u64>().expect("a numeric id"));
                } else if let Some(v) = line.strip_prefix("event:") {
                    event = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("data:") {
                    data = Some(serde_json::from_str(v.trim()).expect("JSON data"));
                }
            }
            let data = data?;
            Some(Frame {
                id: id.expect("every frame has an id"),
                event: event.expect("every frame has an event name"),
                data,
            })
        })
        .collect()
}

/// An open event stream whose body is read to its end on its own task.
struct Stream {
    status: u16,
    content_type: String,
    body: tokio::task::JoinHandle<String>,
}

impl Stream {
    /// The frames sent, once the stream has ended; fails if it never ends.
    async fn frames(self) -> Vec<Frame> {
        let body = tokio::time::timeout(END, self.body)
            .await
            .expect("the stream ended")
            .unwrap();
        parse(&body)
    }
}

async fn open(state: &AppState, path: &str, last_event_id: Option<&str>) -> Stream {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::HOST, format!("127.0.0.1:{PORT}"))
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    if let Some(id) = last_event_id {
        builder = builder.header("last-event-id", id);
    }
    let res = gecko_server::app(state.clone())
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status().as_u16();
    let content_type = res
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let body = tokio::spawn(async move {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    });
    Stream {
        status,
        content_type,
        body,
    }
}

fn events_path(handle: &JobHandle) -> String {
    format!("/api/v0/jobs/{}/events", handle.id())
}

fn seqs(frames: &[Frame]) -> Vec<u64> {
    frames.iter().map(|f| f.id).collect()
}

#[tokio::test]
async fn lists_and_gets_jobs() {
    let state = app_state();
    let first = job(&state, Some("alpha"));
    first.try_start();
    first.finish(Ok(result()));
    let second = job(&state, Some("beta"));

    let (status, body) = send(state.clone(), Method::GET, "/api/v0/jobs", None).await;
    assert_eq!(status, 200, "{body}");
    let ids: Vec<&str> = body["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|j| j["id"].as_str().unwrap())
        .collect();
    let (first_id, second_id) = (first.id().to_string(), second.id().to_string());
    assert_eq!(ids, [second_id.as_str(), first_id.as_str()], "newest first");
    let done = &body["jobs"][1];
    assert_eq!(done["status"], "succeeded", "{body}");
    assert_eq!(done["database"], "alpha", "{body}");
    for field in ["created_at", "started_at", "finished_at"] {
        assert!(done[field].is_string(), "{field}: {body}");
    }
    assert!(
        done.get("result").is_none(),
        "a summary has no result: {body}"
    );
    let queued = &body["jobs"][0];
    assert_eq!(queued["status"], "queued", "{body}");
    assert!(queued.get("started_at").is_none(), "{body}");
    assert!(queued.get("finished_at").is_none(), "{body}");

    let (status, body) = send(
        state.clone(),
        Method::GET,
        "/api/v0/jobs?database=alpha",
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["jobs"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["jobs"][0]["id"], first_id.as_str());

    let (status, body) = send(
        state.clone(),
        Method::GET,
        "/api/v0/jobs?status=queued",
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["jobs"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["jobs"][0]["id"], second_id.as_str());

    let (status, body) = send(
        state.clone(),
        Method::GET,
        "/api/v0/jobs?status=bogus",
        None,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT");
    assert_eq!(body["error"]["field"], "status");

    let (status, body) = send(
        state.clone(),
        Method::GET,
        &format!("/api/v0/jobs/{first_id}"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["id"], first_id.as_str());
    assert_eq!(body["status"], "succeeded");
    assert_eq!(body["database"], "alpha");
    assert_eq!(body["result"]["kind"], "model_fetch");
}

#[tokio::test]
async fn unknown_job_is_404() {
    let state = app_state();
    let id = JobId::new();
    for path in [
        format!("/api/v0/jobs/{id}"),
        format!("/api/v0/jobs/{id}/events"),
    ] {
        let (status, body) = send(state.clone(), Method::GET, &path, None).await;
        assert_eq!(status, 404, "{path}: {body}");
        assert_eq!(body["error"]["code"], "NOT_FOUND", "{path}: {body}");
    }
}

#[tokio::test]
async fn bad_job_id_is_400() {
    let state = app_state();
    for path in ["/api/v0/jobs/not-a-uuid", "/api/v0/jobs/not-a-uuid/events"] {
        let (status, body) = send(state.clone(), Method::GET, path, None).await;
        assert_eq!(status, 400, "{path}: {body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{path}: {body}");
        assert_eq!(body["error"]["field"], "id", "{path}: {body}");
    }
}

#[tokio::test]
async fn events_stream_replays_then_ends_with_result() {
    let state = app_state();
    let handle = job(&state, None);
    handle.try_start();
    warn(&handle, 1);
    warn(&handle, 2);
    let stream = open(&state, &events_path(&handle), None).await;
    assert_eq!(stream.status, 200);
    warn(&handle, 3);
    handle.finish(Ok(result()));

    let frames = stream.frames().await;
    assert_eq!(seqs(&frames), [1, 2, 3, 4, 5], "{frames:?}");
    let names: Vec<&str> = frames.iter().map(|f| f.event.as_str()).collect();
    assert_eq!(
        names,
        ["state", "progress", "progress", "progress", "result"]
    );
    assert_eq!(frames[3].data["event"]["message"], "warning 3");
    assert_eq!(frames[4].data["record"]["status"], "succeeded");
}

#[tokio::test]
async fn events_resume_after_last_event_id() {
    let state = app_state();
    let handle = job(&state, None);
    handle.try_start();
    warn(&handle, 1);
    warn(&handle, 2);
    let stream = open(&state, &events_path(&handle), Some("2")).await;
    assert_eq!(stream.status, 200);
    warn(&handle, 3);
    handle.finish(Ok(result()));

    let frames = stream.frames().await;
    assert_eq!(seqs(&frames), [3, 4, 5], "{frames:?}");
}

#[tokio::test]
async fn odd_last_event_ids_are_tolerated() {
    let state = app_state();
    let handle = job(&state, None);
    handle.try_start();
    warn(&handle, 1);
    let mut streams = Vec::new();
    for id in ["abc", "-1", "99999999999999999999999", "1000000"] {
        let stream = open(&state, &events_path(&handle), Some(id)).await;
        assert_eq!(stream.status, 200, "Last-Event-ID {id}");
        streams.push((id, stream));
    }
    handle.finish(Ok(result()));

    for (id, stream) in streams {
        let frames = stream.frames().await;
        assert_eq!(seqs(&frames), [1, 2, 3], "Last-Event-ID {id}: {frames:?}");
        assert_eq!(frames[2].event, "result", "Last-Event-ID {id}");
    }
}

#[tokio::test]
async fn events_for_a_finished_job_replay_and_close() {
    let state = app_state();
    let handle = job(&state, None);
    handle.try_start();
    warn(&handle, 1);
    handle.finish(Err(failure()));

    let frames = open(&state, &events_path(&handle), None)
        .await
        .frames()
        .await;
    assert_eq!(seqs(&frames), [1, 2, 3], "{frames:?}");
    assert_eq!(frames[2].event, "error");
    assert_eq!(frames[2].data["record"]["error"]["message"], "it broke");

    let resumed = open(&state, &events_path(&handle), Some("3")).await;
    assert_eq!(
        resumed.status, 204,
        "a client with every frame is told to stop"
    );
    assert_eq!(resumed.body.await.unwrap(), "");

    let frames = open(&state, &events_path(&handle), Some("2"))
        .await
        .frames()
        .await;
    assert_eq!(seqs(&frames), [3], "{frames:?}");
}

#[tokio::test]
async fn sse_frames_carry_id_and_event_name() {
    let state = app_state();
    for (finish, terminal) in [
        (JobOutcome::Succeeded(result()), "result"),
        (JobOutcome::Failed(failure()), "error"),
        (JobOutcome::Cancelled, "cancelled"),
    ] {
        let handle = job(&state, None);
        handle.try_start();
        warn(&handle, 1);
        handle.finish(finish);
        let stream = open(&state, &events_path(&handle), None).await;
        assert_eq!(stream.status, 200);
        assert!(
            stream.content_type.starts_with("text/event-stream"),
            "{}",
            stream.content_type
        );
        let frames = stream.frames().await;
        assert_eq!(frames.len(), 3, "{frames:?}");
        for frame in &frames {
            assert_eq!(frame.data["seq"], frame.id, "{frame:?}");
            assert_eq!(frame.data["type"], frame.event.as_str(), "{frame:?}");
        }
        assert_eq!(frames.last().unwrap().event, terminal);
    }
}

#[tokio::test]
async fn events_need_the_bearer_token() {
    let state = app_state();
    let handle = job(&state, None);
    let req = Request::builder()
        .method(Method::GET)
        .uri(events_path(&handle))
        .header(header::HOST, format!("127.0.0.1:{PORT}"))
        .body(Body::empty())
        .unwrap();
    let res = gecko_server::app(state.clone()).oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 401, "no token");
    let req = Request::builder()
        .method(Method::GET)
        .uri(events_path(&handle))
        .header(header::HOST, format!("127.0.0.1:{PORT}"))
        .header(header::AUTHORIZATION, "Bearer wrong-token")
        .body(Body::empty())
        .unwrap();
    let res = gecko_server::app(state.clone()).oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 401, "a wrong token");
}

#[tokio::test]
async fn streams_end_when_shutdown_is_signalled() {
    let state = app_state();
    let handle = job(&state, None);
    handle.try_start();
    warn(&handle, 1);
    let stream = open(&state, &events_path(&handle), None).await;
    assert_eq!(stream.status, 200);
    state.shutdown.cancel();

    let frames = stream.frames().await;
    assert!(
        frames
            .iter()
            .all(|f| f.event != "result" && f.event != "error"),
        "{frames:?}"
    );
    assert!(state.jobs.get(&handle.id()).unwrap().state.is_active());
}

/// A job created straight in the store, cancellable while running when `cancellable`.
fn job_in(state: &AppState, cancellable: bool) -> JobHandle {
    state
        .jobs
        .create(
            JobId::new(),
            JobKind::PlaybookRun,
            None,
            Vec::new(),
            cancellable,
        )
        .unwrap()
        .0
}

async fn cancel(state: &AppState, id: JobId) -> (u16, Value) {
    send(
        state.clone(),
        Method::POST,
        &format!("/api/v0/jobs/{id}/cancel"),
        None,
    )
    .await
}

#[tokio::test]
async fn cancel_of_an_unknown_job_is_404() {
    let state = app_state();
    let (status, body) = cancel(&state, JobId::new()).await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"]["code"], "NOT_FOUND");
}

#[tokio::test]
async fn cancel_of_a_queued_job_is_200_cancelled() {
    let state = app_state();
    let h = job_in(&state, false);
    let (status, body) = cancel(&state, h.id()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "cancelled");
    assert!(body.get("started_at").is_none(), "{body}");
}

#[tokio::test]
async fn cancel_of_a_running_non_cancellable_job_is_409() {
    let state = app_state();
    let h = job_in(&state, false);
    let _started = h.try_start().expect("started");
    let (status, body) = cancel(&state, h.id()).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "NOT_CANCELLABLE");
    assert_eq!(
        state.jobs.get(&h.id()).unwrap().status(),
        gecko_server::jobs::JobStatus::Running
    );
}

#[tokio::test]
async fn cancel_of_a_running_cancellable_job_is_202_running() {
    let state = app_state();
    let h = job_in(&state, true);
    let started = h.try_start().expect("started");
    for _ in 0..2 {
        let (status, body) = cancel(&state, h.id()).await;
        assert_eq!(status, 202, "{body}");
        assert_eq!(body["status"], "running");
    }
    assert!(started.cancel.unwrap().is_requested());
}

#[tokio::test]
async fn cancel_of_a_finished_job_is_200_unchanged() {
    let state = app_state();
    let h = job_in(&state, false);
    let _started = h.try_start().expect("started");
    h.finish(Ok::<_, ErrorEnvelope>(result()));
    let before = serde_json::to_value(state.jobs.get(&h.id()).unwrap()).unwrap();
    let (status, body) = cancel(&state, h.id()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, before);
}
