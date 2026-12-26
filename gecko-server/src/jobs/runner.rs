//! Starts a job's work on its own task and carries it to exactly one terminal frame.

use std::future::Future;
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use gecko_runtime::{ErrorCode, ErrorEnvelope, Observer, RuntimeError};
use serde::Serialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::AbortHandle;

use super::cancel::JobCancel;
use super::model::{JobId, JobKind, JobOutcome, JobRecord, JobResult};
use super::observer::JobObserver;
use super::store::JobHandle;
use crate::error::ApiError;
use crate::extract::ApiJson;
use crate::locks::HoldGuard;
use crate::state::AppState;

/// Everything a job route settled before the job exists.
///
/// A job route validates its request, mints the [`JobId`], takes its holds in that
/// id's name (a conflict is `409` and nothing else exists), then passes the plan to
/// [`start_job`].
pub struct JobPlan {
    pub id: JobId,
    pub kind: JobKind,
    pub database: Option<String>,
    /// The holds taken in the job's name; released before its terminal frame.
    pub holds: Vec<HoldGuard>,
    /// A semaphore the job takes one permit from before it starts; the job stays
    /// queued until it has one.
    pub permit: Option<Arc<Semaphore>>,
}

/// A `202 Accepted` JSON response.
pub struct Accepted<T>(pub T);

impl<T: Serialize> IntoResponse for Accepted<T> {
    fn into_response(self) -> Response {
        ApiJson(self.0).into_response_with_status(StatusCode::ACCEPTED)
    }
}

/// Registers the job and starts `work` on its own task; returns the queued record.
///
/// The task waits for a permit when the plan names a semaphore, marks the job
/// running, and runs `work` on a nested task so a panic is caught as `INTERNAL`.
/// It then releases the permit and the holds, and only after that publishes the
/// terminal frame, so a client acting on the outcome never meets the finished job's
/// own holds. Closing every subscriber does not cancel the work. When the store
/// refuses the job, the holds are released as the error returns.
pub fn start_job<F, Fut>(state: &AppState, plan: JobPlan, work: F) -> Result<JobRecord, ApiError>
where
    F: FnOnce(Arc<dyn Observer>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<JobResult, RuntimeError>> + Send + 'static,
{
    spawn_job(state, plan, false, |observer, _| async move {
        match work(observer).await {
            Ok(result) => JobOutcome::Succeeded(result),
            Err(error) => JobOutcome::Failed(error.to_envelope()),
        }
    })
}

/// What a cancellable job's work is given: its progress observer and its cancel.
pub struct JobContext {
    pub observer: Arc<dyn Observer>,
    pub cancel: JobCancel,
}

/// How a cancellable job's work ended.
#[derive(Debug)]
pub enum JobExit {
    Done(Box<JobResult>),
    /// The work stopped because the job's cancel was requested.
    Cancelled,
}

/// [`start_job`] for work that can stop when cancelled while it runs: a cancel of
/// the running job requests its [`JobContext::cancel`], and the job ends
/// `cancelled` when the work returns [`JobExit::Cancelled`].
pub fn start_cancellable_job<F, Fut>(
    state: &AppState,
    plan: JobPlan,
    work: F,
) -> Result<JobRecord, ApiError>
where
    F: FnOnce(JobContext) -> Fut + Send + 'static,
    Fut: Future<Output = Result<JobExit, RuntimeError>> + Send + 'static,
{
    spawn_job(state, plan, true, |observer, cancel| async move {
        let Some(cancel) = cancel else {
            return JobOutcome::Failed(internal("a cancellable job started without its cancel"));
        };
        match work(JobContext { observer, cancel }).await {
            Ok(JobExit::Done(result)) => JobOutcome::Succeeded(*result),
            Ok(JobExit::Cancelled) => JobOutcome::Cancelled,
            Err(error) => JobOutcome::Failed(error.to_envelope()),
        }
    })
}

/// Registers the job and spawns [`run_job`] over `work`.
fn spawn_job<W, Fut>(
    state: &AppState,
    plan: JobPlan,
    cancellable: bool,
    work: W,
) -> Result<JobRecord, ApiError>
where
    W: FnOnce(Arc<dyn Observer>, Option<JobCancel>) -> Fut + Send + 'static,
    Fut: Future<Output = JobOutcome> + Send + 'static,
{
    let JobPlan {
        id,
        kind,
        database,
        holds,
        permit,
    } = plan;
    let (handle, record) = state.jobs.create(id, kind, database, holds, cancellable)?;
    let run = Finisher {
        handle,
        holds: Vec::new(),
        permit: None,
        work: None,
        finished: false,
    };
    tokio::spawn(run_job(run, permit, work));
    Ok(record)
}

async fn run_job<W, Fut>(mut run: Finisher, permit: Option<Arc<Semaphore>>, work: W)
where
    W: FnOnce(Arc<dyn Observer>, Option<JobCancel>) -> Fut + Send + 'static,
    Fut: Future<Output = JobOutcome> + Send + 'static,
{
    if let Some(semaphore) = permit {
        let Some(ended) = run.handle.notify() else {
            run.finished = true;
            return;
        };
        // The store's signal first: a job it ended before this task first ran never
        // takes a permit, even a free one.
        tokio::select! {
            biased;
            () = ended.notified() => {
                run.finished = true;
                return;
            }
            acquired = semaphore.acquire_owned() => match acquired {
                Ok(permit) => run.permit = Some(permit),
                Err(_) => {
                    run.finish(JobOutcome::Failed(internal(
                        "the job's permits were closed before it started",
                    )));
                    return;
                }
            },
        }
    }
    let Some(started) = run.handle.try_start() else {
        // The store has ended the job, or will as it drains: its work never starts.
        run.permit.take();
        run.finished = true;
        return;
    };
    run.holds = started.holds;
    let id = run.handle.id();
    let observer: Arc<dyn Observer> = Arc::new(JobObserver(run.handle.clone()));
    let cancel = started.cancel;
    let task = tokio::spawn(async move { work(observer, cancel).await });
    run.work = Some(task.abort_handle());
    let outcome = match task.await {
        Ok(outcome) => outcome,
        Err(error) if error.is_panic() => {
            tracing::error!(job = %id, %error, "job work panicked");
            JobOutcome::Failed(internal("the job's work panicked"))
        }
        Err(error) => {
            tracing::error!(job = %id, %error, "job work was aborted");
            JobOutcome::Failed(internal("the job's work was aborted"))
        }
    };
    run.finish(outcome);
}

fn internal(message: &str) -> ErrorEnvelope {
    ErrorEnvelope {
        code: ErrorCode::Internal,
        field: None,
        message: message.to_string(),
        details: None,
    }
}

/// A started job's handle with the holds and permit it keeps until it finishes.
///
/// Nothing cancels a job's task while the server runs (`start_job` keeps no handle to
/// it), so the task is dropped without [`Finisher::finish`] only when the runtime
/// shuts down. The drop then asks the job's work to abort, releases the holds and
/// permit, and fails the job; no request can take those holds by then. The abort
/// cannot stop work inside `spawn_blocking` or `block_in_place`, which runs to its end
/// while the process exits.
struct Finisher {
    handle: JobHandle,
    holds: Vec<HoldGuard>,
    permit: Option<OwnedSemaphorePermit>,
    /// The task running the job's work, once it has started.
    work: Option<AbortHandle>,
    finished: bool,
}

impl Finisher {
    /// Releases the permit and holds, then records `outcome` and emits the
    /// terminal frame.
    fn finish(&mut self, outcome: JobOutcome) {
        self.permit.take();
        self.holds.clear();
        self.handle.finish(outcome);
        self.finished = true;
    }
}

impl Drop for Finisher {
    fn drop(&mut self) {
        if !self.finished {
            if let Some(work) = self.work.take() {
                work.abort();
            }
            self.finish(JobOutcome::Failed(internal(
                "the job was abandoned before it finished",
            )));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use chrono::Utc;
    use gecko_runtime::doctor::{DoctorCheck, DoctorOpts};
    use gecko_runtime::{
        ConnectionOpts, GeckoConfig, GeckoRuntime, ModelFetchOutcome, ModelFetchStatus,
        RuntimeEvent, RuntimeEventView, TlsMode,
    };
    use http_body_util::BodyExt;
    use tokio::sync::Notify;

    use super::*;
    use crate::config::ServerConfig;
    use crate::jobs::{
        CancelOutcome, JobEvent, JobFrame, JobState, JobStatus, JobStore, SubscribeOutcome,
    };
    use crate::locks::Holder;
    use crate::token::resolve_token;

    const DB: &str = "jobs_db";

    /// State over a runtime whose TypeDB address nothing listens on.
    fn state() -> AppState {
        let conn = ConnectionOpts {
            address: Some("127.0.0.1:1".into()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        };
        let rt = GeckoRuntime::new(GeckoConfig::default(), conn.clone());
        let cfg = ServerConfig::default();
        let (token, _) =
            resolve_token(Some("0123456789abcdef0123456789abcdef"), &cfg, None, 0).unwrap();
        let doctor = DoctorOpts {
            config_path: PathBuf::from("/nonexistent/gecko.toml"),
            conn,
            only: Some(DoctorCheck::Config),
        };
        AppState::new(rt, cfg, token, 7434, doctor)
    }

    fn outcome() -> JobResult {
        JobResult::ModelFetch(ModelFetchOutcome {
            model_id: "m".into(),
            dest: "/models/m".into(),
            source: "https://example.invalid".into(),
            outcome: ModelFetchStatus::CacheHit,
            files: Vec::new(),
        })
    }

    /// A plan for a sync job on [`DB`] that holds its database exclusively.
    fn sync_plan(state: &AppState) -> JobPlan {
        let id = JobId::new();
        let kind = JobKind::SyncOkf;
        let hold = state
            .locks
            .try_exclusive(DB, Holder::job(kind.into(), id.to_string()))
            .unwrap();
        JobPlan {
            id,
            kind,
            database: Some(DB.into()),
            holds: vec![hold],
            permit: None,
        }
    }

    /// Follows the job's stream to its terminal frame and returns every frame sent,
    /// checking the holds on [`DB`] as the terminal frame arrives.
    async fn follow(state: &AppState, id: JobId) -> (Vec<JobEvent>, Vec<Holder>) {
        let run = async {
            let sub = state
                .jobs
                .subscribe(&id, None)
                .expect("job exists")
                .into_stream()
                .expect("a stream");
            let mut events = sub.backlog;
            if events.last().is_some_and(JobEvent::is_terminal) {
                return (events, state.locks.holders(Some(DB)));
            }
            let mut rx = sub.live.expect("the job is active");
            loop {
                let event = rx
                    .recv()
                    .await
                    .expect("live events up to the terminal frame");
                if events.last().is_some_and(|last| event.seq <= last.seq) {
                    continue;
                }
                let terminal = event.is_terminal();
                events.push(event);
                if terminal {
                    return (events, state.locks.holders(Some(DB)));
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .expect("the job finishes")
    }

    fn terminal_record(events: &[JobEvent]) -> &JobRecord {
        match &events.last().expect("a terminal frame").frame {
            JobFrame::Result { record } | JobFrame::Error { record } => record,
            other => panic!("expected a terminal frame, got {other:?}"),
        }
    }

    fn failure(record: &JobRecord) -> &ErrorEnvelope {
        match &record.state {
            JobState::Failed { error, .. } => error,
            other => panic!("expected failed, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_job_runs_to_success_and_releases_its_holds_before_finishing() {
        let mut state = state();
        // The store reads its clock inside each update, so the clock sees the holds
        // on DB at the moment each frame is published.
        let locks = state.locks.clone();
        let seen: Arc<StdMutex<Vec<usize>>> = Arc::default();
        let log = seen.clone();
        state.jobs = JobStore::with_clock(Arc::new(move || {
            log.lock().unwrap().push(locks.holders(Some(DB)).len());
            Utc::now()
        }));
        let plan = sync_plan(&state);
        let id = plan.id;
        let gate = Arc::new(Notify::new());
        let open = gate.clone();
        let record = start_job(&state, plan, move |_| async move {
            open.notified().await;
            Ok(outcome())
        })
        .unwrap();
        assert_eq!(record.id, id);
        assert_eq!(record.kind, JobKind::SyncOkf);
        assert_eq!(record.database.as_deref(), Some(DB));
        assert_eq!(record.status(), JobStatus::Queued);
        assert_eq!(
            state.locks.holders(Some(DB)),
            vec![Holder::job(JobKind::SyncOkf.into(), id.to_string())]
        );
        // Subscribed before the work can finish, so the finish is the last clock
        // read before the stream ends.
        let mut rx = state
            .jobs
            .subscribe(&id, None)
            .and_then(SubscribeOutcome::into_stream)
            .and_then(|sub| sub.live)
            .expect("the job is active");
        gate.notify_one();
        let terminal = loop {
            let event = rx.recv().await.expect("events up to the terminal frame");
            if event.is_terminal() {
                break event;
            }
        };
        assert!(matches!(terminal.frame, JobFrame::Result { .. }));
        // Created, running and the subscribe see the hold; the finish is stamped after
        // the holds were released.
        assert_eq!(*seen.lock().unwrap(), vec![1, 1, 1, 0]);
        assert!(state.locks.holders(Some(DB)).is_empty());
        let done = state.jobs.get(&id).unwrap();
        match done.state {
            JobState::Succeeded { result, .. } => assert_eq!(result, outcome()),
            other => panic!("expected succeeded, got {other:?}"),
        }
        assert_eq!(state.jobs.active_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failing_job_records_the_envelope() {
        let state = state();
        let plan = sync_plan(&state);
        let id = plan.id;
        start_job(&state, plan, |_| async {
            Err(RuntimeError::io_message("the bundle went away"))
        })
        .unwrap();
        let (events, holders) = follow(&state, id).await;
        assert!(holders.is_empty());
        let record = terminal_record(&events);
        assert!(matches!(
            events.last().unwrap().frame,
            JobFrame::Error { .. }
        ));
        let expected = RuntimeError::io_message("the bundle went away").to_envelope();
        assert_eq!(failure(record), &expected);
        match &record.state {
            JobState::Failed { started_at, .. } => assert!(started_at.is_some()),
            other => panic!("expected failed, got {other:?}"),
        }
        assert_eq!(state.jobs.get(&id).unwrap(), *record);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_panicking_job_fails_with_internal() {
        let state = state();
        let plan = sync_plan(&state);
        let id = plan.id;
        start_job(&state, plan, |_| async {
            if true {
                panic!("the work fell over");
            }
            Ok(outcome())
        })
        .unwrap();
        let (events, holders) = follow(&state, id).await;
        assert!(holders.is_empty());
        let error = failure(terminal_record(&events));
        assert_eq!(error.code, ErrorCode::Internal);
        assert!(
            !error.message.contains("fell over"),
            "the panic payload stays in the log: {}",
            error.message
        );
        assert_eq!(state.jobs.active_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn observer_events_become_progress_frames() {
        let state = state();
        let plan = sync_plan(&state);
        let id = plan.id;
        let gate = Arc::new(Notify::new());
        let open = gate.clone();
        start_job(&state, plan, move |observer| async move {
            open.notified().await;
            for message in ["first", "second"] {
                observer.event(RuntimeEvent::BundleWarning {
                    message: message.into(),
                });
            }
            Ok(outcome())
        })
        .unwrap();
        let sub = state
            .jobs
            .subscribe(&id, None)
            .unwrap()
            .into_stream()
            .unwrap();
        gate.notify_one();
        drop(sub);
        let (events, _) = follow(&state, id).await;
        let seqs: Vec<u64> = events.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![1, 2, 3, 4]);
        match &events[0].frame {
            JobFrame::State { record } => assert_eq!(record.status(), JobStatus::Running),
            other => panic!("expected a state frame, got {other:?}"),
        }
        for (event, message) in events[1..3].iter().zip(["first", "second"]) {
            assert_eq!(
                event.frame,
                JobFrame::Progress {
                    event: RuntimeEventView::BundleWarning {
                        message: message.into()
                    }
                }
            );
        }
        assert!(matches!(events[3].frame, JobFrame::Result { .. }));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_permit_job_stays_queued_until_a_permit_frees() {
        let state = state();
        let runs = Arc::new(Semaphore::new(1));
        let taken = runs.clone().acquire_owned().await.unwrap();
        let id = JobId::new();
        let kind = JobKind::PlaybookRun;
        let hold = state
            .locks
            .try_shared(DB, Holder::job(kind.into(), id.to_string()))
            .unwrap();
        let gate = Arc::new(Notify::new());
        let open = gate.clone();
        let plan = JobPlan {
            id,
            kind,
            database: Some(DB.into()),
            holds: vec![hold],
            permit: Some(runs.clone()),
        };
        start_job(&state, plan, move |_| async move {
            open.notified().await;
            Ok(outcome())
        })
        .unwrap();
        // Proving the job has not started needs real time for its task to run, were
        // it to skip the permit; the release below is what gates the rest.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(runs.available_permits(), 0, "the test holds the permit");
        assert!(
            matches!(state.jobs.get(&id).unwrap().state, JobState::Queued { .. }),
            "the job has not started"
        );
        let mut rx = state
            .jobs
            .subscribe(&id, None)
            .unwrap()
            .into_stream()
            .unwrap()
            .live
            .unwrap();
        drop(taken);
        let event = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("the job starts")
            .unwrap();
        assert!(matches!(event.frame, JobFrame::State { .. }));
        assert_eq!(state.jobs.get(&id).unwrap().status(), JobStatus::Running);
        assert_eq!(runs.available_permits(), 0, "the job holds the permit");
        gate.notify_one();
        let (events, holders) = follow(&state, id).await;
        assert!(holders.is_empty());
        assert!(matches!(
            events.last().unwrap().frame,
            JobFrame::Result { .. }
        ));
        assert_eq!(runs.available_permits(), 1, "the permit is returned");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn closing_every_subscriber_does_not_cancel_the_work() {
        let state = state();
        let plan = sync_plan(&state);
        let id = plan.id;
        let gate = Arc::new(Notify::new());
        let open = gate.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        start_job(&state, plan, move |_| async move {
            open.notified().await;
            let _ = done_tx.send(());
            Ok(outcome())
        })
        .unwrap();
        let first = state
            .jobs
            .subscribe(&id, None)
            .unwrap()
            .into_stream()
            .unwrap();
        let second = state
            .jobs
            .subscribe(&id, None)
            .unwrap()
            .into_stream()
            .unwrap();
        drop(first);
        drop(second);
        gate.notify_one();
        tokio::time::timeout(Duration::from_secs(10), done_rx)
            .await
            .expect("the work ran to the end")
            .unwrap();
        let (events, holders) = follow(&state, id).await;
        assert!(holders.is_empty());
        assert_eq!(terminal_record(&events).status(), JobStatus::Succeeded);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_job_releases_its_holds() {
        let state = state();
        state.jobs.begin_draining();
        let plan = sync_plan(&state);
        let id = plan.id;
        let err = start_job(&state, plan, |_| async { Ok(outcome()) }).expect_err("refused");
        assert_eq!(
            err.code,
            crate::error::ApiErrorCode::Server(crate::error::ServerErrorCode::ShuttingDown)
        );
        assert!(state.locks.holders(Some(DB)).is_empty());
        assert!(state.jobs.get(&id).is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_closed_permit_semaphore_fails_the_queued_job() {
        let state = state();
        let runs = Arc::new(Semaphore::new(0));
        let mut plan = sync_plan(&state);
        plan.permit = Some(runs.clone());
        let id = plan.id;
        start_job(&state, plan, |_| async { Ok(outcome()) }).unwrap();
        runs.close();
        let (events, holders) = follow(&state, id).await;
        assert!(holders.is_empty());
        let record = terminal_record(&events);
        assert_eq!(failure(record).code, gecko_runtime::ErrorCode::Internal);
        match &record.state {
            JobState::Failed { started_at, .. } => assert!(started_at.is_none()),
            other => panic!("expected failed, got {other:?}"),
        }
        assert_eq!(state.jobs.active_count(), 0);
    }

    /// A finisher over a fresh job on [`DB`] holding the plan's holds.
    /// Waits, up to 5 s, until `alive` has no clone but this one: the job's task,
    /// which owned the work closure holding the other, has exited.
    async fn task_exited(alive: &Arc<()>) {
        let exited = async {
            while Arc::strong_count(alive) > 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), exited)
            .await
            .expect("the job's task exited");
    }

    /// Work that records whether it was ever called and keeps `alive` until dropped.
    fn watched_work(
        alive: &Arc<()>,
        called: &Arc<AtomicBool>,
    ) -> impl FnOnce(Arc<dyn Observer>) -> std::future::Ready<Result<JobResult, RuntimeError>>
    + Send
    + 'static {
        let (alive, called) = (Arc::clone(alive), Arc::clone(called));
        move |_| {
            let _alive = alive;
            called.store(true, Ordering::SeqCst);
            std::future::ready(Ok(outcome()))
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancelled_queued_run_never_runs_its_work() {
        let state = state();
        let mut plan = sync_plan(&state);
        plan.permit = Some(Arc::new(Semaphore::new(0)));
        let id = plan.id;
        let (alive, called) = (Arc::new(()), Arc::new(AtomicBool::new(false)));
        start_job(&state, plan, watched_work(&alive, &called)).unwrap();
        assert!(matches!(state.jobs.cancel(&id), CancelOutcome::Ended(_)));
        task_exited(&alive).await;
        assert!(!called.load(Ordering::SeqCst));
        assert!(state.locks.holders(Some(DB)).is_empty());
        assert_eq!(state.jobs.get(&id).unwrap().status(), JobStatus::Cancelled);
    }

    #[tokio::test]
    async fn a_permitless_job_cancelled_before_it_is_polled_never_runs() {
        let state = state();
        let plan = sync_plan(&state);
        let id = plan.id;
        let (alive, called) = (Arc::new(()), Arc::new(AtomicBool::new(false)));
        start_job(&state, plan, watched_work(&alive, &called)).unwrap();
        // A current-thread runtime: the job's task has not run yet.
        assert!(matches!(state.jobs.cancel(&id), CancelOutcome::Ended(_)));
        task_exited(&alive).await;
        assert!(!called.load(Ordering::SeqCst));
        assert!(state.locks.holders(Some(DB)).is_empty());
    }

    #[tokio::test]
    async fn a_cancel_before_the_first_poll_is_not_lost() {
        let state = state();
        let mut plan = sync_plan(&state);
        plan.permit = Some(Arc::new(Semaphore::new(0)));
        let id = plan.id;
        let (alive, called) = (Arc::new(()), Arc::new(AtomicBool::new(false)));
        start_job(&state, plan, watched_work(&alive, &called)).unwrap();
        // Cancelled before the task first waits; with no permit ever free, only the
        // stored signal lets it exit.
        assert!(matches!(state.jobs.cancel(&id), CancelOutcome::Ended(_)));
        tokio::time::timeout(Duration::from_secs(5), task_exited(&alive))
            .await
            .expect("the job's task exited");
        assert!(!called.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancelled_queued_run_leaves_the_permit_to_the_next() {
        let state = state();
        let runs = Arc::new(Semaphore::new(1));
        let gate = Arc::new(Notify::new());
        let plan_with_permit = || {
            let id = JobId::new();
            JobPlan {
                id,
                kind: JobKind::PlaybookRun,
                database: None,
                holds: Vec::new(),
                permit: Some(Arc::clone(&runs)),
            }
        };
        let first = plan_with_permit();
        let first_id = first.id;
        let open = Arc::clone(&gate);
        start_job(&state, first, move |_| async move {
            open.notified().await;
            Ok(outcome())
        })
        .unwrap();
        while runs.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
        let cancelled = plan_with_permit();
        let cancelled_id = cancelled.id;
        start_job(&state, cancelled, |_| async { Ok(outcome()) }).unwrap();
        let next = plan_with_permit();
        let next_id = next.id;
        start_job(&state, next, |_| async { Ok(outcome()) }).unwrap();
        assert!(matches!(
            state.jobs.cancel(&cancelled_id),
            CancelOutcome::Ended(_)
        ));
        gate.notify_one();
        let wait = async {
            for id in [first_id, next_id] {
                while state.jobs.get(&id).unwrap().state.is_active() {
                    tokio::task::yield_now().await;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("both runs finished");
        assert_eq!(
            state.jobs.get(&next_id).unwrap().status(),
            JobStatus::Succeeded
        );
        assert_eq!(
            state.jobs.get(&cancelled_id).unwrap().status(),
            JobStatus::Cancelled
        );
        assert_eq!(runs.available_permits(), 1);
    }

    /// Cancellable work that waits until its cancel is requested, then returns
    /// `exit`.
    fn stopping_work(
        exit: JobExit,
    ) -> impl FnOnce(
        JobContext,
    ) -> futures_util::future::BoxFuture<'static, Result<JobExit, RuntimeError>>
    + Send
    + 'static {
        move |ctx: JobContext| {
            Box::pin(async move {
                while !ctx.cancel.is_requested() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Ok(exit)
            })
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancellable_work_returning_cancelled_ends_cancelled() {
        let mut state = state();
        let locks = state.locks.clone();
        let seen: Arc<StdMutex<Vec<usize>>> = Arc::default();
        let log = seen.clone();
        state.jobs = JobStore::with_clock(Arc::new(move || {
            log.lock().unwrap().push(locks.holders(Some(DB)).len());
            Utc::now()
        }));
        let plan = sync_plan(&state);
        let id = plan.id;
        start_cancellable_job(&state, plan, stopping_work(JobExit::Cancelled)).unwrap();
        while state.jobs.get(&id).unwrap().status() != JobStatus::Running {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let mut rx = state
            .jobs
            .subscribe(&id, None)
            .and_then(SubscribeOutcome::into_stream)
            .and_then(|sub| sub.live)
            .expect("the job is active");
        assert!(matches!(
            state.jobs.cancel(&id),
            CancelOutcome::Requested(_)
        ));
        let terminal = loop {
            let event = rx.recv().await.expect("events up to the terminal frame");
            if event.is_terminal() {
                break event;
            }
        };
        assert!(matches!(terminal.frame, JobFrame::Cancelled { .. }));
        // The finish is the last clock read, and it saw no hold.
        assert_eq!(seen.lock().unwrap().last(), Some(&0));
        assert!(state.locks.holders(Some(DB)).is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancellable_work_that_returns_done_after_a_cancel_succeeds() {
        let state = state();
        let plan = sync_plan(&state);
        let id = plan.id;
        start_cancellable_job(
            &state,
            plan,
            stopping_work(JobExit::Done(Box::new(outcome()))),
        )
        .unwrap();
        while state.jobs.get(&id).unwrap().status() != JobStatus::Running {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(matches!(
            state.jobs.cancel(&id),
            CancelOutcome::Requested(_)
        ));
        let (events, _) = follow(&state, id).await;
        assert!(matches!(
            events.last().unwrap().frame,
            JobFrame::Result { .. }
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_cancels_of_one_run_end_it_once() {
        let state = state();
        let plan = sync_plan(&state);
        let id = plan.id;
        let gate = Arc::new(Notify::new());
        let open = Arc::clone(&gate);
        start_cancellable_job(&state, plan, move |ctx: JobContext| async move {
            open.notified().await;
            assert!(ctx.cancel.is_requested());
            Ok(JobExit::Cancelled)
        })
        .unwrap();
        while state.jobs.get(&id).unwrap().status() != JobStatus::Running {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(matches!(
            state.jobs.cancel(&id),
            CancelOutcome::Requested(_)
        ));
        assert!(matches!(
            state.jobs.cancel(&id),
            CancelOutcome::Requested(_)
        ));
        gate.notify_one();
        let (events, _) = follow(&state, id).await;
        assert_eq!(events.iter().filter(|e| e.is_terminal()).count(), 1);
        assert_eq!(state.jobs.get(&id).unwrap().status(), JobStatus::Cancelled);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cancelling_a_running_job_started_by_start_job_is_not_cancellable() {
        let state = state();
        let plan = sync_plan(&state);
        let id = plan.id;
        let gate = Arc::new(Notify::new());
        let open = Arc::clone(&gate);
        start_job(&state, plan, move |_| async move {
            open.notified().await;
            Ok(outcome())
        })
        .unwrap();
        while state.jobs.get(&id).unwrap().status() != JobStatus::Running {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(matches!(
            state.jobs.cancel(&id),
            CancelOutcome::NotCancellable(JobKind::SyncOkf)
        ));
        assert_eq!(state.locks.holders(Some(DB)).len(), 1);
        gate.notify_one();
        let (events, _) = follow(&state, id).await;
        assert!(matches!(
            events.last().unwrap().frame,
            JobFrame::Result { .. }
        ));
    }

    fn finisher(state: &AppState) -> (JobId, Finisher) {
        let plan = sync_plan(state);
        let (handle, _) = state
            .jobs
            .create(plan.id, plan.kind, plan.database, plan.holds, false)
            .unwrap();
        let run = Finisher {
            handle,
            holds: Vec::new(),
            permit: None,
            work: None,
            finished: false,
        };
        (plan.id, run)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_finisher_dropped_unfinished_fails_the_job_and_releases_its_holds() {
        let state = state();
        let (id, run) = finisher(&state);
        assert_eq!(state.locks.holders(Some(DB)).len(), 1);
        drop(run);
        assert!(state.locks.holders(Some(DB)).is_empty());
        let record = state.jobs.get(&id).unwrap();
        assert_eq!(failure(&record).code, gecko_runtime::ErrorCode::Internal);
        match &record.state {
            JobState::Failed { started_at, .. } => assert!(started_at.is_none()),
            other => panic!("expected failed, got {other:?}"),
        }
        assert_eq!(state.jobs.active_count(), 0);
    }

    /// Signals when the future holding it is dropped.
    struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancelled_job_task_aborts_its_work() {
        let state = state();
        let (id, run) = finisher(&state);
        let started = Arc::new(Notify::new());
        let signal_started = started.clone();
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let outer = tokio::spawn(run_job(run, None, move |_, _| async move {
            let _signal = DropSignal(Some(dropped_tx));
            signal_started.notify_one();
            std::future::pending::<()>().await;
            JobOutcome::Succeeded(outcome())
        }));
        tokio::time::timeout(Duration::from_secs(10), started.notified())
            .await
            .expect("the work starts");
        outer.abort();
        assert!(outer.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(10), dropped_rx)
            .await
            .expect("the work is aborted")
            .unwrap();
        assert!(state.locks.holders(Some(DB)).is_empty());
        let record = state.jobs.get(&id).unwrap();
        assert_eq!(failure(&record).code, gecko_runtime::ErrorCode::Internal);
        assert_eq!(state.jobs.active_count(), 0);
    }

    /// A value whose serialization always fails.
    struct Unserializable;

    impl Serialize for Unserializable {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("refused"))
        }
    }

    #[tokio::test]
    async fn accepted_keeps_a_serialization_failure_at_500() {
        let response = Accepted(Unserializable).into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"]["code"], "INTERNAL", "{body}");
    }

    #[tokio::test]
    async fn accepted_answers_202_with_json() {
        let response = Accepted(serde_json::json!({"a": 1})).into_response();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(
            response.headers()[axum::http::header::CONTENT_TYPE],
            "application/json"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], br#"{"a":1}"#);
    }
}
