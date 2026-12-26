//! Job listing, lookup and the per-job SSE event stream.

use std::collections::VecDeque;
use std::convert::Infallible;

use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::response::sse::{Event, KeepAlive, KeepAliveStream, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream::{self, BoxStream, StreamExt};
use gecko_runtime::RuntimeError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio_util::sync::CancellationToken;

use crate::error::{ApiError, ServerErrorCode};
use crate::extract::{ApiJson, ApiQuery, ApiResult};
use crate::jobs::{
    Accepted, CancelOutcome, JobEvent, JobFrame, JobId, JobKind, JobRecord, JobStatus, JobStore,
    JobSummary, SubscribeOutcome,
};
use crate::openapi::{ApiRouter, DescribeInput, DescribeOutput, Op, Operation, ParamIn, Schemas};
use crate::state::AppState;

const TAG: &str = "jobs";

/// The header a reconnecting `EventSource`-style client names its last seen event in.
const LAST_EVENT_ID: &str = "last-event-id";

/// The filters of a job list.
#[derive(Deserialize, JsonSchema)]
pub struct JobListQuery {
    /// Only the jobs working on this database.
    pub database: Option<String>,
    /// Only the jobs at this stage.
    pub status: Option<JobStatus>,
}

/// The jobs the server holds, newest first, each without its result or error; read
/// one job for its outcome.
#[derive(Serialize, JsonSchema)]
pub struct JobList {
    pub jobs: Vec<JobSummary>,
}

/// The `{id}` path segment, parsed as a job id; anything else is `400 INVALID_INPUT`.
pub struct JobIdPath(pub JobId);

impl FromRequestParts<AppState> for JobIdPath {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let Path(raw) = Path::<String>::from_request_parts(parts, state)
            .await
            .map_err(|e| ApiError::invalid_input("id", e.body_text()))?;
        raw.parse()
            .map(JobIdPath)
            .map_err(|_| ApiError::invalid_input("id", "id must be a job id (a UUID)"))
    }
}

impl DescribeInput for JobIdPath {
    fn describe(op: &mut Operation, _schemas: &mut Schemas) {
        op.add_parameter(
            "id",
            ParamIn::Path,
            true,
            json!({"type": "string", "format": "uuid"}),
        );
    }
}

/// The `Last-Event-ID` header as a seq. An absent or unparsable value is `None`, so a
/// stale or foreign id replays from the start instead of failing.
pub struct LastEventId(pub Option<u64>);

impl<S: Send + Sync> FromRequestParts<S> for LastEventId {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Infallible> {
        let seq = parts
            .headers
            .get(LAST_EVENT_ID)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        Ok(LastEventId(seq))
    }
}

impl DescribeInput for LastEventId {
    fn describe(op: &mut Operation, _schemas: &mut Schemas) {
        op.add_parameter(
            "Last-Event-ID",
            ParamIn::Header,
            false,
            json!({
                "type": "string",
                "description": "Resume after the event with this seq. When the job \
                                has finished and this is its last seq, the answer is \
                                204. A value beyond the job's last seq, or one that \
                                is not a number, replays from the start.",
            }),
        );
    }
}

/// A job's events as `text/event-stream`: each frame's `id` is its seq, its `event`
/// its type and its `data` the [`JobEvent`].
pub struct JobEventStream(Sse<KeepAliveStream<BoxStream<'static, Result<Event, axum::Error>>>>);

/// The answer to an events request: the stream, or `204 No Content` when the client
/// already has every frame of a finished job, which tells an `EventSource` to stop
/// reconnecting.
pub enum JobEventsResponse {
    /// The frames after the client's cursor.
    Stream(JobEventStream),
    /// Nothing is left to send.
    NoContent,
}

impl IntoResponse for JobEventsResponse {
    fn into_response(self) -> Response {
        match self {
            JobEventsResponse::Stream(stream) => stream.into_response(),
            JobEventsResponse::NoContent => axum::http::StatusCode::NO_CONTENT.into_response(),
        }
    }
}

impl DescribeOutput for Result<JobEventsResponse, ApiError> {
    fn describe(op: &mut Operation, schemas: &mut Schemas) {
        let schema = schemas.response::<JobEvent>();
        op.set_response(200, "OK", "text/event-stream", schema);
        op.set_empty_response(
            204,
            "The job has finished and the client already has every frame, including the \
             terminal one.",
        );
    }
}

/// The answer to a cancel: the job's record, `200` when it has ended and `202` while
/// a running job stops.
pub enum CancelResponse {
    Ended(JobRecord),
    Stopping(JobRecord),
}

impl IntoResponse for CancelResponse {
    fn into_response(self) -> Response {
        match self {
            CancelResponse::Ended(record) => ApiJson(record).into_response(),
            CancelResponse::Stopping(record) => Accepted(record).into_response(),
        }
    }
}

impl DescribeOutput for Result<CancelResponse, ApiError> {
    fn describe(op: &mut Operation, schemas: &mut Schemas) {
        let schema = schemas.response::<JobRecord>();
        op.set_response(
            200,
            "The job has ended: it was queued and is now cancelled, or it had already \
             finished, and its record is unchanged.",
            "application/json",
            schema.clone(),
        );
        op.set_response(
            202,
            "The job is running and stops at its next checkpoint; its terminal frame \
             follows on its event stream. It ends `cancelled`, unless its work returned \
             first: then it keeps that outcome, `succeeded` or `failed`.",
            "application/json",
            schema,
        );
    }
}

impl IntoResponse for JobEventStream {
    fn into_response(self) -> Response {
        self.0.into_response()
    }
}

/// Adds the job routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.get(
        "/api/v1/jobs",
        Op {
            id: "listJobs",
            summary: "The jobs the server holds, newest first, without their results",
            tag: TAG,
            errors: &["INVALID_INPUT"],
        },
        list,
    )
    .get(
        "/api/v1/jobs/{id}",
        Op {
            id: "getJob",
            summary: "One job's record",
            tag: TAG,
            errors: &["INVALID_INPUT", "NOT_FOUND"],
        },
        get,
    )
    .post(
        "/api/v1/jobs/{id}/cancel",
        Op {
            id: "cancelJob",
            summary: "Cancel a job: a queued job ends at once, a running playbook run stops \
                      at its next checkpoint and a running check has its command ended; \
                      other running jobs cannot be cancelled",
            tag: TAG,
            errors: &["INVALID_INPUT", "NOT_FOUND", "NOT_CANCELLABLE"],
        },
        cancel,
    )
    .get(
        "/api/v1/jobs/{id}/events",
        Op {
            id: "jobEvents",
            summary: "A job's events as server-sent events, ending with its outcome",
            tag: TAG,
            errors: &["INVALID_INPUT", "NOT_FOUND"],
        },
        events,
    )
}

async fn list(
    State(state): State<AppState>,
    ApiQuery(q): ApiQuery<JobListQuery>,
) -> ApiResult<JobList> {
    Ok(ApiJson(JobList {
        jobs: state.jobs.list(q.database.as_deref(), q.status),
    }))
}

async fn get(State(state): State<AppState>, JobIdPath(id): JobIdPath) -> ApiResult<JobRecord> {
    state
        .jobs
        .get(&id)
        .map(ApiJson)
        .ok_or_else(|| not_found(id))
}

async fn events(
    State(state): State<AppState>,
    JobIdPath(id): JobIdPath,
    LastEventId(after): LastEventId,
) -> Result<JobEventsResponse, ApiError> {
    match job_events(state.jobs.clone(), id, after, state.shutdown.clone()) {
        None => Err(not_found(id)),
        Some(JobEvents::Finished) => Ok(JobEventsResponse::NoContent),
        Some(JobEvents::Stream(events)) => {
            let frames = events.map(|event| sse_frame(&event));
            Ok(JobEventsResponse::Stream(JobEventStream(
                Sse::new(frames.boxed()).keep_alive(KeepAlive::default()),
            )))
        }
    }
}

async fn cancel(
    State(state): State<AppState>,
    JobIdPath(id): JobIdPath,
) -> Result<CancelResponse, ApiError> {
    match state.jobs.cancel(&id) {
        CancelOutcome::Ended(record) => Ok(CancelResponse::Ended(record)),
        CancelOutcome::Requested(record) => Ok(CancelResponse::Stopping(record)),
        CancelOutcome::NotCancellable(kind) => Err(ApiError::server(
            ServerErrorCode::NotCancellable,
            format!("a running {} job cannot be cancelled", kind_name(kind)),
        )),
        CancelOutcome::NotFound => Err(not_found(id)),
    }
}

/// `kind` as it is named on the wire.
fn kind_name(kind: JobKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{kind:?}"))
}

fn not_found(id: JobId) -> ApiError {
    RuntimeError::NotFound {
        resource: "job".into(),
        id: id.to_string(),
        message: format!("no job {id}"),
    }
    .into()
}

/// `event` as an SSE frame; a frame that cannot be serialized fails the response body
/// instead of sending something else under its id.
fn sse_frame(event: &JobEvent) -> Result<Event, axum::Error> {
    let name = match event.frame {
        JobFrame::Progress { .. } => "progress",
        JobFrame::State { .. } => "state",
        JobFrame::Result { .. } => "result",
        JobFrame::Error { .. } => "error",
        JobFrame::Cancelled { .. } => "cancelled",
    };
    Event::default()
        .id(event.seq.to_string())
        .event(name)
        .json_data(event)
}

/// Where one subscriber's stream stands.
struct Cursor {
    store: JobStore,
    id: JobId,
    /// Where the first subscription started, as the store applied the client's
    /// `Last-Event-ID`; the resume point until a frame is sent.
    resume: u64,
    last_sent: Option<u64>,
    backlog: VecDeque<JobEvent>,
    live: Option<broadcast::Receiver<JobEvent>>,
    shutdown: CancellationToken,
    /// Set once the shutdown is seen: the backlog is all that is left to send.
    closing: bool,
    done: bool,
}

impl Cursor {
    /// Whether to send `event`, or `None` to end the stream. A frame at or below the
    /// last one sent is skipped; a terminal frame is sent unless already sent, and
    /// ends the stream either way.
    fn admit(&mut self, event: &JobEvent) -> Option<bool> {
        let terminal = event.is_terminal();
        if self.last_sent.is_some_and(|last| event.seq <= last) {
            return (!terminal).then_some(false);
        }
        self.last_sent = Some(event.seq);
        self.done = terminal;
        Some(true)
    }

    /// Replaces the backlog and channel with a fresh subscription after the last
    /// frame sent; `false` when the store no longer holds the job.
    fn resubscribe(&mut self) -> bool {
        match self
            .store
            .subscribe(&self.id, Some(self.last_sent.unwrap_or(self.resume)))
        {
            Some(SubscribeOutcome::Stream(sub)) => {
                self.backlog = sub.backlog.into();
                self.live = sub.live;
                true
            }
            Some(SubscribeOutcome::Finished) | None => false,
        }
    }

    /// Switches the stream to closing once the shutdown is signalled: when the job has
    /// finished, its unsent frames through the terminal one become the backlog, with
    /// no live channel; otherwise `false`, and the stream ends.
    fn close_at_shutdown(&mut self) -> bool {
        self.closing = true;
        self.live = None;
        let after = self.last_sent.unwrap_or(self.resume);
        match self.store.subscribe(&self.id, Some(after)) {
            Some(SubscribeOutcome::Stream(sub))
                if sub.backlog.iter().any(JobEvent::is_terminal) =>
            {
                self.backlog = sub.backlog.into();
                true
            }
            _ => {
                self.done = true;
                false
            }
        }
    }

    async fn next(&mut self) -> Option<JobEvent> {
        loop {
            if self.done {
                return None;
            }
            if !self.closing && self.shutdown.is_cancelled() && !self.close_at_shutdown() {
                return None;
            }
            let event = match self.backlog.pop_front() {
                Some(event) => event,
                None => {
                    let live = self.live.as_mut()?;
                    let received = tokio::select! {
                        biased;
                        _ = self.shutdown.cancelled() => {
                            if self.close_at_shutdown() {
                                continue;
                            }
                            return None;
                        }
                        received = live.recv() => received,
                    };
                    match received {
                        Ok(event) => event,
                        Err(RecvError::Closed) => return None,
                        Err(RecvError::Lagged(_)) => {
                            if !self.resubscribe() {
                                return None;
                            }
                            continue;
                        }
                    }
                }
            };
            if self.admit(&event)? {
                return Some(event);
            }
        }
    }
}

/// What [`job_events`] finds for a job the store holds.
pub enum JobEvents {
    /// The job's events after the cursor.
    Stream(BoxStream<'static, JobEvent>),
    /// The job has finished and the cursor is at its terminal frame.
    Finished,
}

/// The events of job `id` after `after`: the buffered ones, then the live ones, ending
/// with the job's terminal frame, when the job is evicted, or when `shutdown` is
/// cancelled (after the unsent frames of a job that had finished by then, through its
/// terminal frame). [`JobEvents::Finished`] when the job has finished and `after` is
/// its terminal frame's seq; `None` when the store does not hold the job.
pub fn job_events(
    store: JobStore,
    id: JobId,
    after: Option<u64>,
    shutdown: CancellationToken,
) -> Option<JobEvents> {
    let sub = match store.subscribe(&id, after)? {
        SubscribeOutcome::Stream(sub) => sub,
        SubscribeOutcome::Finished => return Some(JobEvents::Finished),
    };
    let cursor = Cursor {
        store,
        id,
        resume: sub.after,
        last_sent: None,
        backlog: sub.backlog.into(),
        live: sub.live,
        shutdown,
        closing: false,
        done: false,
    };
    Some(JobEvents::Stream(
        stream::unfold(cursor, |mut cursor| async move {
            let event = cursor.next().await?;
            Some((event, cursor))
        })
        .boxed(),
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};

    use chrono::{TimeZone, Utc};
    use gecko_runtime::{ModelFetchOutcome, ModelFetchStatus, RuntimeEventView};

    use super::*;
    use crate::jobs::{DEFAULT_BROADCAST_CAPACITY, JobHandle, JobKind, JobResult};
    use futures_util::Stream;

    fn job(store: &JobStore) -> JobHandle {
        store
            .create(JobId::new(), JobKind::ModelFetch, None, Vec::new(), false)
            .unwrap()
            .0
    }

    fn warn(handle: &JobHandle, n: usize) {
        handle.progress(RuntimeEventView::BundleWarning {
            message: format!("warning {n}"),
        });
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

    /// The stream `events` names; fails when the job is unknown or already sent.
    fn stream_of(events: Option<JobEvents>) -> BoxStream<'static, JobEvent> {
        match events.expect("the job exists") {
            JobEvents::Stream(stream) => stream,
            JobEvents::Finished => panic!("expected a stream, the job had finished"),
        }
    }

    async fn seqs(stream: impl Stream<Item = JobEvent>) -> Vec<u64> {
        stream.map(|e| e.seq).collect().await
    }

    #[tokio::test]
    async fn a_lagging_stream_resubscribes_without_gap_or_repeat() {
        let store = JobStore::new(4);
        let handle = job(&store);
        handle.try_start();
        let stream = stream_of(job_events(
            store.clone(),
            handle.id(),
            None,
            CancellationToken::new(),
        ));
        for n in 0..50 {
            warn(&handle, n);
        }
        handle.finish(Ok(result()));
        assert_eq!(seqs(stream).await, (1..=52).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn a_resumed_stream_that_lags_before_sending_does_not_repeat() {
        let store = JobStore::new(4);
        let handle = job(&store);
        handle.try_start();
        warn(&handle, 0);
        let stream = stream_of(job_events(
            store.clone(),
            handle.id(),
            Some(2),
            CancellationToken::new(),
        ));
        for n in 1..50 {
            warn(&handle, n);
        }
        handle.finish(Ok(result()));
        assert_eq!(seqs(stream).await, (3..=52).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn a_foreign_last_event_id_on_a_queued_job_that_lags_skips_nothing() {
        let store = JobStore::new(4);
        let handle = job(&store);
        let stream = stream_of(job_events(
            store.clone(),
            handle.id(),
            Some(5),
            CancellationToken::new(),
        ));
        handle.try_start();
        for n in 0..49 {
            warn(&handle, n);
        }
        handle.finish(Ok(result()));
        assert_eq!(seqs(stream).await, (1..=51).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn a_stream_parked_on_its_channel_ends_when_shutdown_is_signalled() {
        let store = JobStore::new(4);
        let handle = job(&store);
        handle.try_start();
        let shutdown = CancellationToken::new();
        let mut stream = Box::pin(stream_of(job_events(
            store.clone(),
            handle.id(),
            None,
            shutdown.clone(),
        )));
        assert_eq!(stream.next().await.map(|e| e.seq), Some(1));
        let mut next = stream.next();
        assert!(
            futures_util::poll!(&mut next).is_pending(),
            "the stream waits on its live channel"
        );
        shutdown.cancel();
        assert!(next.await.is_none());
        assert!(store.get(&handle.id()).unwrap().state.is_active());
    }

    #[tokio::test]
    async fn a_stream_ends_when_its_job_is_evicted_while_it_lags() {
        let now = Arc::new(AtomicI64::new(1_800_000_000));
        let clock = now.clone();
        let store = JobStore::with_clock(Arc::new(move || {
            Utc.timestamp_opt(clock.load(Ordering::SeqCst), 0).unwrap()
        }));
        let handle = job(&store);
        handle.try_start();
        let stream = stream_of(job_events(
            store.clone(),
            handle.id(),
            None,
            CancellationToken::new(),
        ));
        for n in 0..(DEFAULT_BROADCAST_CAPACITY + 10) {
            warn(&handle, n);
        }
        handle.finish(Ok(result()));
        now.fetch_add(2 * 3600, Ordering::SeqCst);
        job(&store);
        assert!(
            store.get(&handle.id()).is_none(),
            "the finished job was evicted"
        );
        // The state frame was buffered; the lagged channel then finds no job.
        assert_eq!(seqs(stream).await, [1]);
    }

    #[tokio::test]
    async fn a_job_finished_before_the_shutdown_still_sends_its_unsent_frames() {
        let store = JobStore::new(4);
        let handle = job(&store);
        handle.try_start();
        let shutdown = CancellationToken::new();
        let mut stream = Box::pin(stream_of(job_events(
            store.clone(),
            handle.id(),
            None,
            shutdown.clone(),
        )));
        assert_eq!(stream.next().await.map(|e| e.seq), Some(1));
        warn(&handle, 0);
        handle.finish(Ok(result()));
        shutdown.cancel();
        let rest: Vec<u64> = stream.map(|e| e.seq).collect().await;
        assert_eq!(
            rest,
            [2, 3],
            "the unsent frames through the terminal one are sent, then the stream ends"
        );
    }

    #[tokio::test]
    async fn a_stream_opened_after_the_shutdown_replays_a_finished_job() {
        let store = JobStore::new(4);
        let handle = job(&store);
        handle.try_start();
        warn(&handle, 0);
        handle.finish(Ok(result()));
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let stream = stream_of(job_events(store.clone(), handle.id(), None, shutdown));
        assert_eq!(seqs(stream).await, [1, 2, 3]);
    }

    #[tokio::test]
    async fn a_stream_ends_at_once_when_shutdown_was_already_signalled() {
        let store = JobStore::new(4);
        let handle = job(&store);
        handle.try_start();
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let stream = stream_of(job_events(store.clone(), handle.id(), None, shutdown));
        assert_eq!(seqs(stream).await, Vec::<u64>::new());
    }
}

#[cfg(test)]
mod prop_tests {
    use futures_util::FutureExt;
    use gecko_runtime::{ErrorCode, ErrorEnvelope, RuntimeEventView};
    use proptest::prelude::*;

    use super::*;
    use crate::jobs::{JobKind, JobResult};

    #[derive(Clone, Debug)]
    enum Step {
        Emit { coalesce: bool },
        Poll,
        Cancel,
        Finish,
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            8 => any::<bool>().prop_map(|coalesce| Step::Emit { coalesce }),
            6 => Just(Step::Poll),
            2 => Just(Step::Cancel),
            1 => Just(Step::Finish),
        ]
    }

    /// Reads every frame that is ready without waiting; `true` once the stream ended.
    fn poll_ready(stream: &mut BoxStream<'static, JobEvent>, out: &mut Vec<JobEvent>) -> bool {
        loop {
            match stream.next().now_or_never() {
                Some(Some(event)) => out.push(event),
                Some(None) => return true,
                None => return false,
            }
        }
    }

    fn progress(coalesce: bool, n: u64) -> RuntimeEventView {
        if coalesce {
            RuntimeEventView::ModelFileProgress {
                filename: "m".into(),
                received: n,
                total: None,
            }
        } else {
            RuntimeEventView::BundleWarning {
                message: "w".into(),
            }
        }
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(64))]

        #[test]
        fn event_stream_delivers_each_event_once(
            capacity in 1usize..=4,
            prefix in proptest::collection::vec(any::<bool>(), 0..=6),
            after in proptest::option::of(0u64..=10),
            steps in proptest::collection::vec(step(), 0..=30),
            succeed in any::<bool>(),
        ) {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let _guard = rt.enter();
            let store = JobStore::new(capacity);
            let (h, _) = store.create(JobId::new(), JobKind::ModelFetch, None, Vec::new(), false).unwrap();
            h.try_start();
            // Each emitted seq, and whether it was a coalescing progress frame.
            let mut emitted: Vec<(u64, bool)> = vec![(1, false)];
            let emit = |emitted: &mut Vec<(u64, bool)>, coalesce: bool| {
                h.progress(progress(coalesce, emitted.len() as u64));
                emitted.push((emitted.len() as u64 + 1, coalesce));
            };
            for &coalesce in &prefix {
                emit(&mut emitted, coalesce);
            }
            // The cursor the stream resumes after: a cursor past the last frame
            // replays from the start.
            let resume = after.filter(|&a| a <= emitted.len() as u64).unwrap_or(0);
            let shutdown = CancellationToken::new();
            let Some(JobEvents::Stream(mut stream)) =
                job_events(store.clone(), h.id(), after, shutdown.clone())
            else {
                return Err(TestCaseError::fail("a running job streams"));
            };
            let finish = || {
                h.finish(if succeed {
                    Ok(JobResult::ModelFetch(gecko_runtime::ModelFetchOutcome {
                        model_id: "m".into(),
                        dest: "/m".into(),
                        source: "s".into(),
                        outcome: gecko_runtime::ModelFetchStatus::CacheHit,
                        files: Vec::new(),
                    }))
                } else {
                    Err(ErrorEnvelope {
                        code: ErrorCode::Internal,
                        field: None,
                        message: "boom".into(),
                        details: None,
                    })
                })
            };
            let mut delivered = Vec::new();
            let mut ended = false;
            let mut finished = false;
            // Whether the job finished before the shutdown was signalled.
            let mut finished_first = false;
            for s in steps {
                match s {
                    Step::Emit { coalesce } if !finished => emit(&mut emitted, coalesce),
                    Step::Emit { .. } => {}
                    Step::Poll if !ended => {
                        ended = poll_ready(&mut stream, &mut delivered);
                        // Before the job finishes, only a shutdown ends the stream.
                        prop_assert!(
                            !ended || finished || shutdown.is_cancelled(),
                            "the stream ended on a running job"
                        );
                    }
                    Step::Poll => {}
                    Step::Cancel => shutdown.cancel(),
                    Step::Finish if !finished => {
                        finished = true;
                        finished_first = !shutdown.is_cancelled();
                        finish();
                    }
                    Step::Finish => {}
                }
            }
            if !finished {
                finished_first = !shutdown.is_cancelled();
                finish();
            }
            let terminal = emitted.len() as u64 + 1;
            if !ended {
                ended = poll_ready(&mut stream, &mut delivered);
            }
            // The stream must report its end, not merely go quiet.
            prop_assert!(ended, "the stream never ended: {:?}", delivered.iter().map(|e| e.seq).collect::<Vec<_>>());

            let seqs: Vec<u64> = delivered.iter().map(|e| e.seq).collect();
            prop_assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{:?}", seqs);
            prop_assert!(seqs.iter().all(|&s| s > resume && s <= terminal), "resume {} {:?}", resume, seqs);
            let got_terminal = seqs.last() == Some(&terminal);
            prop_assert_eq!(
                delivered.iter().filter(|e| e.is_terminal()).count(),
                usize::from(got_terminal)
            );
            // A job that finished before the shutdown is streamed through its terminal
            // frame; only a shutdown before the finish ends a stream early.
            if finished_first {
                prop_assert!(got_terminal, "a finished job's stream ended early: {:?}", seqs);
            }
            // After the cursor and up to the last frame sent, a frame is missing only
            // when it is a model-file progress frame a later one superseded.
            let last = seqs.last().copied().unwrap_or(0);
            for &(seq, coalesce) in &emitted {
                if seq <= resume || seq > last || seqs.contains(&seq) {
                    continue;
                }
                let superseded = coalesce && emitted.iter().any(|&(s, c)| c && s > seq);
                prop_assert!(superseded, "frame {} was dropped: {:?}", seq, seqs);
            }
        }
    }
}
