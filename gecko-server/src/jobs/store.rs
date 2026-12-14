//! The in-memory job store: records, bounded per-job event buffers and live broadcasts.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use gecko_runtime::{ErrorCode, RunCancel, RuntimeEventView};
use tokio::sync::{Notify, broadcast};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::model::{
    JobEvent, JobFrame, JobId, JobKind, JobOutcome, JobRecord, JobState, JobStatus, JobSummary,
};
use crate::error::{ApiError, ApiErrorCode, ServerErrorCode};
use crate::locks::HoldGuard;

/// The most events a job's stream replays, its terminal frame included; the terminal
/// frame is never trimmed.
pub const BUFFER_CAPACITY: usize = 1_000;
/// The most jobs that may be queued or running at once.
pub const MAX_ACTIVE_JOBS: usize = 16;
/// The most finished jobs kept.
pub const MAX_FINISHED_JOBS: usize = 128;
/// The most bytes of finished jobs' results and errors kept, each measured as its
/// serialized JSON size.
pub const MAX_FINISHED_BYTES: usize = 256 * 1024 * 1024;
/// How long a finished job is kept; a read, a create, a finish or the sweep then
/// removes it.
pub const FINISHED_RETENTION: TimeDelta = TimeDelta::hours(1);
/// How often the server's sweeper removes expired finished jobs.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
/// The live channel capacity per job before a slow receiver lags.
pub const DEFAULT_BROADCAST_CAPACITY: usize = 256;

type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Every job the server holds. Cloning it is cheap; clones share the store.
#[derive(Clone)]
pub struct JobStore {
    inner: Arc<Mutex<Inner>>,
    /// Woken when a finish, a cancel or the drain leaves no job queued or running.
    idle: Arc<Notify>,
}

/// What a subscriber starts from: the buffered events after its cursor, then the live
/// channel unless the job has already finished.
pub struct Subscription {
    /// The cursor the backlog starts after: the requested one, or 0 when that was
    /// beyond the job's last seq and the backlog replays from the start.
    pub after: u64,
    pub backlog: Vec<JobEvent>,
    pub live: Option<broadcast::Receiver<JobEvent>>,
}

/// What [`JobStore::subscribe`] finds for a job it holds.
pub enum SubscribeOutcome {
    /// The frames after the cursor, then the live ones while the job runs.
    Stream(Subscription),
    /// The job has finished and the cursor is at its terminal frame: there is
    /// nothing left to send.
    Finished,
}

impl SubscribeOutcome {
    /// The subscription, or `None` when there is nothing left to send.
    pub fn into_stream(self) -> Option<Subscription> {
        match self {
            SubscribeOutcome::Stream(sub) => Some(sub),
            SubscribeOutcome::Finished => None,
        }
    }
}

/// The writer side of one job: each call is one critical section of the store.
#[derive(Clone)]
pub struct JobHandle {
    store: JobStore,
    id: JobId,
}

struct Inner {
    clock: Clock,
    broadcast_capacity: usize,
    max_finished_bytes: usize,
    draining: bool,
    created: u64,
    jobs: HashMap<JobId, Job>,
}

struct Job {
    ordinal: u64,
    record: JobRecord,
    last_seq: u64,
    /// The events before the terminal frame. A finished job's terminal frame is built
    /// from its record, so the outcome is kept once.
    buffer: VecDeque<JobEvent>,
    /// The serialized size of the job's result or error; 0 while it is active.
    result_bytes: usize,
    latest_progress: Option<u64>,
    /// The live channel while the job is active; dropped as it finishes, so its
    /// receivers see the terminal frame and then the channel close.
    tx: Option<broadcast::Sender<JobEvent>>,
    /// The holds taken in the job's name, kept here while it is queued and handed
    /// to its runner by [`JobHandle::try_start`].
    holds: Vec<HoldGuard>,
    /// Raised when the store ends the job while it is queued, waking its runner.
    notify: Arc<Notify>,
    /// The job's cancel when it was started cancellable.
    cancel: Option<Arc<RunCancel>>,
}

/// What a job's runner takes over when the job starts.
pub struct Started {
    pub holds: Vec<HoldGuard>,
    /// The job's cancel when it was started cancellable.
    pub cancel: Option<Arc<RunCancel>>,
}

/// What [`JobStore::cancel`] did.
#[derive(Debug)]
pub enum CancelOutcome {
    /// The job has ended: it was queued and is now cancelled, or it had already
    /// finished.
    Ended(JobRecord),
    /// The job is running and its cancel is requested; it ends when its work stops.
    Requested(JobRecord),
    /// The job is running and cannot be cancelled.
    NotCancellable(JobKind),
    /// The store holds no such job.
    NotFound,
}

impl Default for JobStore {
    fn default() -> Self {
        JobStore::new(DEFAULT_BROADCAST_CAPACITY)
    }
}

impl JobStore {
    /// An empty store whose live channels hold `broadcast_capacity` events, at least
    /// one.
    pub fn new(broadcast_capacity: usize) -> Self {
        JobStore::build(broadcast_capacity, Arc::new(Utc::now))
    }

    /// An empty store with the default capacity that reads the time from `clock`.
    pub fn with_clock(clock: Clock) -> Self {
        JobStore::build(DEFAULT_BROADCAST_CAPACITY, clock)
    }

    fn build(broadcast_capacity: usize, clock: Clock) -> Self {
        JobStore {
            inner: Arc::new(Mutex::new(Inner {
                clock,
                broadcast_capacity: broadcast_capacity.max(1),
                max_finished_bytes: MAX_FINISHED_BYTES,
                draining: false,
                created: 0,
                jobs: HashMap::new(),
            })),
            idle: Arc::new(Notify::new()),
        }
    }

    /// The same store, keeping at most `max` bytes of finished results and errors.
    pub fn with_finished_bytes(self, max: usize) -> Self {
        self.lock().max_finished_bytes = max;
        self
    }

    /// Registers a queued job, after evicting expired and surplus finished jobs, and
    /// returns its handle and queued record. Refused with `503 SHUTTING_DOWN` while
    /// draining and `429 TOO_MANY_JOBS` when [`MAX_ACTIVE_JOBS`] are already queued or
    /// running.
    pub fn create(
        &self,
        id: JobId,
        kind: JobKind,
        database: Option<String>,
        holds: Vec<HoldGuard>,
        cancellable: bool,
    ) -> Result<(JobHandle, JobRecord), ApiError> {
        let mut inner = self.lock();
        let now = match inner.admit(&id) {
            Ok(now) => now,
            Err(e) => {
                // The holds are released after the store's lock, as the error returns.
                drop(inner);
                drop(holds);
                return Err(e);
            }
        };
        inner.created += 1;
        let job = Job {
            ordinal: inner.created,
            record: JobRecord {
                id,
                kind,
                database,
                state: JobState::Queued { created_at: now },
            },
            last_seq: 0,
            buffer: VecDeque::new(),
            result_bytes: 0,
            latest_progress: None,
            tx: Some(broadcast::channel(inner.broadcast_capacity).0),
            holds,
            notify: Arc::new(Notify::new()),
            cancel: cancellable.then(|| Arc::new(RunCancel::default())),
        };
        let record = job.record.clone();
        inner.jobs.insert(id, job);
        let handle = JobHandle {
            store: self.clone(),
            id,
        };
        Ok((handle, record))
    }

    /// The job's record, if the store holds it.
    pub fn get(&self, id: &JobId) -> Option<JobRecord> {
        let mut inner = self.lock();
        inner.expire();
        inner.jobs.get(id).map(|job| job.record.clone())
    }

    /// The summaries of the jobs matching both filters, newest first; no result or
    /// error is copied.
    pub fn list(&self, database: Option<&str>, status: Option<JobStatus>) -> Vec<JobSummary> {
        let mut inner = self.lock();
        inner.expire();
        let mut jobs: Vec<&Job> = inner
            .jobs
            .values()
            .filter(|job| database.is_none_or(|db| job.record.database.as_deref() == Some(db)))
            .filter(|job| status.is_none_or(|s| job.record.status() == s))
            .collect();
        jobs.sort_by_key(|job| std::cmp::Reverse(job.ordinal));
        jobs.into_iter().map(|job| job.record.summary()).collect()
    }

    /// The job's buffered events after `after`, and its live channel while it runs;
    /// [`SubscribeOutcome::Finished`] when the job has finished and `after` is its
    /// last seq, the terminal frame's, so the caller already has every frame.
    ///
    /// An `after` beyond the job's last seq replays from the start. A finished job's
    /// backlog always ends with its terminal frame, built from its record, and has no
    /// live channel; a running job's channel is subscribed before the buffer is
    /// copied, so nothing falls between the two.
    pub fn subscribe(&self, id: &JobId, after: Option<u64>) -> Option<SubscribeOutcome> {
        let mut inner = self.lock();
        inner.expire();
        let job = inner.jobs.get(id)?;
        let finished = !job.record.state.is_active();
        if finished && after == Some(job.last_seq) {
            return Some(SubscribeOutcome::Finished);
        }
        let after = after.filter(|&a| a <= job.last_seq).unwrap_or(0);
        let live = job.tx.as_ref().map(broadcast::Sender::subscribe);
        let mut backlog: Vec<JobEvent> = job
            .buffer
            .iter()
            .filter(|event| event.seq > after)
            .cloned()
            .collect();
        backlog.extend(job.terminal());
        Some(SubscribeOutcome::Stream(Subscription {
            after,
            backlog,
            live,
        }))
    }

    /// Removes the finished jobs older than [`FINISHED_RETENTION`].
    pub fn sweep(&self) {
        self.lock().expire();
    }

    /// Runs [`JobStore::sweep`] every `interval` until `stop` is cancelled.
    pub fn spawn_sweeper(&self, interval: Duration, stop: CancellationToken) -> JoinHandle<()> {
        let store = self.clone();
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(interval);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    () = stop.cancelled() => return,
                    _ = ticks.tick() => store.sweep(),
                }
            }
        })
    }

    /// Refuses every later [`JobStore::create`] and cancels every queued job, in one
    /// critical section, so no queued job can start once the server is draining.
    pub fn begin_draining(&self) {
        let mut inner = self.lock();
        inner.draining = true;
        let queued: Vec<JobId> = inner
            .jobs
            .values()
            .filter(|job| matches!(job.record.state, JobState::Queued { .. }))
            .map(|job| job.record.id)
            .collect();
        for id in queued {
            inner.end(id, JobOutcome::Cancelled, 0);
        }
        let idle = inner.active_count() == 0;
        drop(inner);
        if idle {
            self.idle.notify_waiters();
        }
    }

    /// Cancels the job `id`: a queued job ends at once, with its holds released before
    /// its terminal frame; a running job started cancellable has its cancel
    /// requested and ends when its work stops; a running job of any other kind is
    /// left alone. A finished job is returned unchanged.
    pub fn cancel(&self, id: &JobId) -> CancelOutcome {
        let mut inner = self.lock();
        inner.expire();
        let Some(job) = inner.jobs.get(id) else {
            return CancelOutcome::NotFound;
        };
        match &job.record.state {
            JobState::Queued { .. } => {
                let Some(record) = inner.end(*id, JobOutcome::Cancelled, 0) else {
                    return CancelOutcome::NotFound;
                };
                let idle = inner.active_count() == 0;
                drop(inner);
                if idle {
                    self.idle.notify_waiters();
                }
                CancelOutcome::Ended(record)
            }
            JobState::Running { .. } => match &job.cancel {
                Some(cancel) => {
                    cancel.request();
                    CancelOutcome::Requested(job.record.clone())
                }
                None => CancelOutcome::NotCancellable(job.record.kind),
            },
            JobState::Succeeded { .. } | JobState::Failed { .. } | JobState::Cancelled { .. } => {
                CancelOutcome::Ended(job.record.clone())
            }
        }
    }

    /// How many jobs are queued or running.
    pub fn active_count(&self) -> usize {
        self.lock().active_count()
    }

    /// Resolves once no job is queued or running: at once when none is, otherwise
    /// when the last active job finishes.
    pub async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            // Registered before the check, so a finish between the two still wakes it.
            notified.as_mut().enable();
            if self.active_count() == 0 {
                return;
            }
            notified.await;
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Inner {
    fn active_count(&self) -> usize {
        self.jobs
            .values()
            .filter(|job| job.record.state.is_active())
            .count()
    }

    /// Checks a new job may be created, after evicting expired and surplus finished
    /// jobs, and returns the time it is created at.
    fn admit(&mut self, id: &JobId) -> Result<DateTime<Utc>, ApiError> {
        if self.draining {
            return Err(ApiError::server(
                ServerErrorCode::ShuttingDown,
                "the server is shutting down and accepts no new jobs",
            ));
        }
        let now = (self.clock)();
        self.evict_expired(now);
        self.evict_over_budget(None);
        if self.active_count() >= MAX_ACTIVE_JOBS {
            return Err(ApiError::server(
                ServerErrorCode::TooManyJobs,
                format!("at most {MAX_ACTIVE_JOBS} jobs may be queued or running at once"),
            ));
        }
        if self.jobs.contains_key(id) {
            return Err(ApiError {
                code: ApiErrorCode::Runtime(ErrorCode::Internal),
                field: None,
                message: format!("job {id} already exists"),
                details: None,
            });
        }
        Ok(now)
    }

    /// Ends the job `id` with `outcome`, unless it has already ended. Any holds it
    /// kept while queued are released first, under the store's lock (`DbLocks`
    /// never calls into the store), so the finish time is read after they are gone.
    /// The terminal frame is then emitted, the job's queued wait is woken, and the
    /// store evicts what it now must, never this job. Returns the ended record, or
    /// `None` when the job had already ended or is unknown.
    fn end(&mut self, id: JobId, outcome: JobOutcome, result_bytes: usize) -> Option<JobRecord> {
        let job = self.jobs.get_mut(&id)?;
        let (created_at, started_at) = match job.record.state {
            JobState::Queued { created_at } => (created_at, None),
            JobState::Running {
                created_at,
                started_at,
            } => (created_at, Some(started_at)),
            JobState::Succeeded { .. } | JobState::Failed { .. } | JobState::Cancelled { .. } => {
                return None;
            }
        };
        drop(std::mem::take(&mut job.holds));
        let now = (self.clock)();
        debug_assert!(
            !matches!(outcome, JobOutcome::Succeeded(_)) || started_at.is_some(),
            "job {id} succeeded without running"
        );
        job.result_bytes = result_bytes;
        job.record.state = match outcome {
            JobOutcome::Succeeded(result) => JobState::Succeeded {
                created_at,
                started_at: started_at.unwrap_or(now),
                finished_at: now,
                result,
            },
            JobOutcome::Failed(error) => JobState::Failed {
                created_at,
                started_at,
                finished_at: now,
                error,
            },
            JobOutcome::Cancelled => JobState::Cancelled {
                created_at,
                started_at,
                finished_at: now,
            },
        };
        if let Some(terminal) = job.terminal() {
            job.emit(terminal.frame);
        }
        // One waiter at most, the job's runner; a permit stored before it waits is
        // kept for it.
        job.notify.notify_one();
        let record = job.record.clone();
        self.evict_expired(now);
        self.evict_over_budget(Some(id));
        Some(record)
    }

    /// [`Inner::evict_expired`] at the store's current time.
    fn expire(&mut self) {
        let now = (self.clock)();
        self.evict_expired(now);
    }

    /// Removes finished jobs older than [`FINISHED_RETENTION`]. Active jobs are never
    /// removed.
    fn evict_expired(&mut self, now: DateTime<Utc>) {
        self.jobs.retain(|_, job| {
            job.record
                .state
                .finished_at()
                .is_none_or(|finished| now - finished <= FINISHED_RETENTION)
        });
    }

    /// Removes the oldest finished jobs while more than [`MAX_FINISHED_JOBS`] are
    /// kept or their results and errors exceed the byte budget. `exempt` counts toward
    /// both totals but is never removed. Active jobs are never removed.
    fn evict_over_budget(&mut self, exempt: Option<JobId>) {
        let mut finished: Vec<(DateTime<Utc>, u64, JobId, usize)> = self
            .jobs
            .values()
            .filter_map(|job| {
                let at = job.record.state.finished_at()?;
                Some((at, job.ordinal, job.record.id, job.result_bytes))
            })
            .collect();
        finished.sort_by_key(|&(at, ordinal, _, _)| (at, ordinal));
        let mut count = finished.len();
        let mut bytes = finished
            .iter()
            .fold(0usize, |sum, &(_, _, _, b)| sum.saturating_add(b));
        for (_, _, id, size) in finished {
            if count <= MAX_FINISHED_JOBS && bytes <= self.max_finished_bytes {
                break;
            }
            if Some(id) == exempt {
                continue;
            }
            self.jobs.remove(&id);
            count -= 1;
            bytes = bytes.saturating_sub(size);
        }
    }
}

impl Job {
    /// Numbers `frame`, buffers it and broadcasts it; the caller holds the store's lock,
    /// so live events leave in seq order. A terminal frame is not buffered, since
    /// [`Job::terminal`] rebuilds it from the record: it is sent only when the live
    /// channel has receivers, and the channel is then dropped.
    fn emit(&mut self, frame: JobFrame) {
        self.last_seq += 1;
        let event = JobEvent {
            seq: self.last_seq,
            frame,
        };
        let capacity = if event.is_terminal() {
            BUFFER_CAPACITY - 1
        } else {
            self.buffer.push_back(event.clone());
            BUFFER_CAPACITY
        };
        while self.buffer.len() > capacity {
            if let Some(dropped) = self.buffer.pop_front()
                && self.latest_progress == Some(dropped.seq)
            {
                self.latest_progress = None;
            }
        }
        // No receivers is not an error: the buffer or the record still has the event.
        if event.is_terminal() {
            if let Some(tx) = self.tx.take()
                && tx.receiver_count() > 0
            {
                let _ = tx.send(event);
            }
        } else if let Some(tx) = &self.tx {
            let _ = tx.send(event);
        }
    }

    /// A finished job's terminal frame, built from its record; it is the job's last
    /// seq.
    fn terminal(&self) -> Option<JobEvent> {
        let record = self.record.clone();
        let frame = match self.record.state {
            JobState::Queued { .. } | JobState::Running { .. } => return None,
            JobState::Succeeded { .. } => JobFrame::Result { record },
            JobState::Failed { .. } => JobFrame::Error { record },
            JobState::Cancelled { .. } => JobFrame::Cancelled { record },
        };
        Some(JobEvent {
            seq: self.last_seq,
            frame,
        })
    }
}

/// The serialized JSON size of `value`, counted without building the JSON.
fn serialized_len(value: &impl serde::Serialize) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    // Serializing these runtime types to a writer that never fails cannot fail.
    let _ = serde_json::to_writer(&mut count, value);
    count.0
}

impl JobHandle {
    /// The job's id.
    pub fn id(&self) -> JobId {
        self.id
    }

    /// Emits a progress frame. A model-file progress event replaces the job's previous
    /// one in the buffer instead of adding to it. Ignored once the job has finished.
    pub fn progress(&self, event: RuntimeEventView) {
        self.with_job(|job, _| {
            if !job.record.state.is_active() {
                return;
            }
            let coalesce = matches!(event, RuntimeEventView::ModelFileProgress { .. });
            if coalesce
                && let Some(old) = job.latest_progress.take()
                && let Some(pos) = job.buffer.iter().rposition(|e| e.seq == old)
            {
                job.buffer.remove(pos);
            }
            job.emit(JobFrame::Progress { event });
            if coalesce {
                job.latest_progress = Some(job.last_seq);
            }
        });
    }

    /// Writes the job's outcome into its record and emits the terminal frame. Ignored
    /// once the job has finished. Success comes only after [`JobHandle::try_start`];
    /// a job may fail or be cancelled while still queued, and then has no
    /// `started_at`, and any holds it still keeps are released before the terminal
    /// frame. The outcome is measured before the store is locked, and a finish that
    /// leaves no job active wakes [`JobStore::wait_idle`].
    pub fn finish(&self, outcome: impl Into<JobOutcome>) {
        let outcome = outcome.into();
        let result_bytes = match &outcome {
            JobOutcome::Succeeded(result) => serialized_len(result),
            JobOutcome::Failed(error) => serialized_len(error),
            JobOutcome::Cancelled => 0,
        };
        let mut inner = self.store.lock();
        inner.end(self.id, outcome, result_bytes);
        let idle = inner.active_count() == 0;
        drop(inner);
        if idle {
            self.store.idle.notify_waiters();
        }
    }

    /// Moves a queued job to running, emits its `state` frame, and hands over the
    /// holds it kept while queued and its cancel. `None` when the store is draining or
    /// the job is no longer queued: the store has ended it, or is about to, and its
    /// work must not start.
    pub fn try_start(&self) -> Option<Started> {
        let mut inner = self.store.lock();
        if inner.draining {
            return None;
        }
        let now = (inner.clock)();
        let job = inner.jobs.get_mut(&self.id)?;
        let JobState::Queued { created_at } = job.record.state else {
            return None;
        };
        job.record.state = JobState::Running {
            created_at,
            started_at: now,
        };
        let record = job.record.clone();
        job.emit(JobFrame::State { record });
        Some(Started {
            holds: std::mem::take(&mut job.holds),
            cancel: job.cancel.clone(),
        })
    }

    /// The signal raised when the store ends this job while it is queued; `None`
    /// once the store no longer holds it.
    pub fn notify(&self) -> Option<Arc<Notify>> {
        self.store
            .lock()
            .jobs
            .get(&self.id)
            .map(|job| Arc::clone(&job.notify))
    }

    /// Runs `f` on this job inside one critical section of the store, if the store
    /// still holds the job.
    fn with_job(&self, f: impl FnOnce(&mut Job, DateTime<Utc>)) {
        let mut inner = self.store.lock();
        let now = (inner.clock)();
        if let Some(job) = inner.jobs.get_mut(&self.id) {
            f(job, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use crate::locks::{DbLocks, Holder};

    use crate::jobs::JobResult;
    use chrono::TimeZone;
    use gecko_runtime::{ErrorEnvelope, ModelFetchOutcome, ModelFetchStatus};
    use tokio::sync::broadcast::error::TryRecvError;

    use super::*;

    fn log(i: usize) -> RuntimeEventView {
        RuntimeEventView::BundleWarning {
            message: format!("event {i}"),
        }
    }

    fn model_progress(received: u64) -> RuntimeEventView {
        RuntimeEventView::ModelFileProgress {
            filename: "model.safetensors".into(),
            received,
            total: Some(1_000),
        }
    }

    fn ok() -> Result<JobResult, ErrorEnvelope> {
        Ok(JobResult::ModelFetch(ModelFetchOutcome {
            model_id: "m".into(),
            dest: "/models/m".into(),
            source: "https://example.invalid".into(),
            outcome: ModelFetchStatus::CacheHit,
            files: Vec::new(),
        }))
    }

    fn failed() -> Result<JobResult, ErrorEnvelope> {
        Err(ErrorEnvelope {
            code: ErrorCode::Internal,
            field: None,
            message: "boom".into(),
            details: None,
        })
    }

    fn seqs(events: &[JobEvent]) -> Vec<u64> {
        events.iter().map(|e| e.seq).collect()
    }

    /// A clock the test moves by hand.
    fn manual_clock() -> (JobStore, Arc<StdMutex<DateTime<Utc>>>) {
        let now = Arc::new(StdMutex::new(Utc.timestamp_opt(1_800_000_000, 0).unwrap()));
        let read = now.clone();
        let store = JobStore::with_clock(Arc::new(move || *read.lock().unwrap()));
        (store, now)
    }

    fn advance(now: &StdMutex<DateTime<Utc>>, by: TimeDelta) {
        *now.lock().unwrap() += by;
    }

    fn start(store: &JobStore, kind: JobKind, database: Option<&str>) -> JobHandle {
        store
            .create(
                JobId::new(),
                kind,
                database.map(str::to_owned),
                Vec::new(),
                false,
            )
            .unwrap()
            .0
    }

    /// Follows a job's stream the way an SSE stream does, from events already sent:
    /// drops any frame at or below the last sent seq, ends on a terminal frame, on a
    /// closed channel or when the job is gone, and resubscribes after a lag.
    fn follow(store: &JobStore, id: &JobId, after: Option<u64>) -> Vec<JobEvent> {
        let mut sent: Vec<JobEvent> = Vec::new();
        let mut sub = stream(store.subscribe(id, after));
        loop {
            for event in sub.backlog.drain(..) {
                let last = sent.last().map_or(0, |e| e.seq);
                let terminal = event.is_terminal();
                if event.seq > last {
                    sent.push(event);
                }
                if terminal {
                    return sent;
                }
            }
            let Some(mut rx) = sub.live.take() else {
                return sent;
            };
            loop {
                match rx.try_recv() {
                    Ok(event) => {
                        let last = sent.last().map_or(0, |e| e.seq);
                        let terminal = event.is_terminal();
                        if event.seq > last {
                            sent.push(event);
                        }
                        if terminal {
                            return sent;
                        }
                    }
                    Err(TryRecvError::Lagged(_)) => {
                        let last = sent.last().map(|e| e.seq);
                        match store.subscribe(id, last) {
                            Some(SubscribeOutcome::Stream(next)) => {
                                sub = next;
                                break;
                            }
                            _ => return sent,
                        }
                    }
                    Err(TryRecvError::Closed) => return sent,
                    Err(TryRecvError::Empty) => panic!("the stream would wait for more"),
                }
            }
        }
    }

    #[test]
    fn seqs_are_monotonic_per_job() {
        let store = JobStore::default();
        let a = start(&store, JobKind::SyncOkf, Some("a"));
        let b = start(&store, JobKind::SyncOkf, Some("b"));
        a.try_start();
        b.try_start();
        for i in 0..3 {
            a.progress(log(i));
            b.progress(log(i));
        }
        a.finish(ok());
        b.finish(failed());
        for h in [&a, &b] {
            let events = stream(store.subscribe(&h.id(), None)).backlog;
            assert_eq!(seqs(&events), vec![1, 2, 3, 4, 5]);
        }
    }

    #[test]
    fn subscribe_mid_job_sees_backlog_then_live_without_gap_or_repeat() {
        let store = JobStore::default();
        let h = start(&store, JobKind::PlaybookRun, Some("db"));
        h.try_start();
        h.progress(log(0));
        h.progress(log(1));
        let sub = stream(store.subscribe(&h.id(), None));
        assert_eq!(seqs(&sub.backlog), vec![1, 2, 3]);
        assert!(sub.live.is_some());
        h.progress(log(2));
        h.progress(log(3));
        h.finish(ok());
        let events = follow(&store, &h.id(), None);
        assert_eq!(seqs(&events), (1..=6).collect::<Vec<_>>());
        let mut rx = sub.live.unwrap();
        let mut live = Vec::new();
        while let Ok(event) = rx.try_recv() {
            live.push(event);
        }
        assert_eq!(seqs(&live), vec![4, 5, 6]);
        assert!(live.last().unwrap().is_terminal());
    }

    #[test]
    fn subscribe_after_last_event_id_skips_earlier() {
        let store = JobStore::default();
        let h = start(&store, JobKind::SyncOkf, None);
        h.try_start();
        for i in 0..4 {
            h.progress(log(i));
        }
        let sub = stream(store.subscribe(&h.id(), Some(3)));
        assert_eq!(seqs(&sub.backlog), vec![4, 5]);
    }

    #[test]
    fn concurrent_progress_from_threads_arrives_in_seq_order() {
        let store = JobStore::new(1024);
        let h = start(&store, JobKind::PlaybookRun, Some("db"));
        h.try_start();
        let mut rx = stream(store.subscribe(&h.id(), None)).live.unwrap();
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let h = h.clone();
                std::thread::spawn(move || {
                    for i in 0..100 {
                        h.progress(log(t * 100 + i));
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        h.finish(ok());
        let mut got = Vec::new();
        while let Ok(event) = rx.try_recv() {
            got.push(event.seq);
        }
        assert_eq!(got.len(), 801);
        assert!(got.windows(2).all(|w| w[0] < w[1]), "out of order: {got:?}");
    }

    #[test]
    fn a_last_event_id_beyond_the_end_replays_from_the_start() {
        let store = JobStore::default();
        let h = start(&store, JobKind::SyncOkf, None);
        h.try_start();
        h.progress(log(0));
        h.progress(log(1));
        let sub = stream(store.subscribe(&h.id(), Some(999)));
        assert_eq!(seqs(&sub.backlog), vec![1, 2, 3]);
        assert!(sub.live.is_some());
        h.finish(ok());
        let sub = stream(store.subscribe(&h.id(), Some(999)));
        assert_eq!(seqs(&sub.backlog), vec![1, 2, 3, 4]);
    }

    #[test]
    fn a_finished_job_subscription_has_no_live_receiver_and_ends_with_the_terminal_frame() {
        let store = JobStore::default();
        let h = start(&store, JobKind::SyncStix, Some("db"));
        h.try_start();
        h.progress(log(0));
        h.finish(failed());
        for after in [None, Some(1), Some(2)] {
            let sub = stream(store.subscribe(&h.id(), after));
            assert!(sub.live.is_none());
            let last = sub.backlog.last().expect("terminal frame");
            assert_eq!(last.seq, 3);
            match &last.frame {
                JobFrame::Error { record } => assert_eq!(record.status(), JobStatus::Failed),
                other => panic!("expected an error frame, got {other:?}"),
            }
        }
        assert!(matches!(
            store.subscribe(&h.id(), Some(3)),
            Some(SubscribeOutcome::Finished)
        ));
    }

    #[test]
    fn a_running_job_caught_up_is_still_a_stream() {
        let store = JobStore::default();
        let h = start(&store, JobKind::SyncOkf, None);
        h.try_start();
        h.progress(log(0));
        let sub = stream(store.subscribe(&h.id(), Some(2)));
        assert!(sub.backlog.is_empty());
        assert!(sub.live.is_some());
    }

    /// The stream `outcome` names; fails on a finished-and-caught-up outcome.
    fn stream(outcome: Option<SubscribeOutcome>) -> Subscription {
        outcome
            .expect("the job exists")
            .into_stream()
            .expect("a stream, not a finished job")
    }

    #[test]
    fn two_lagging_subscribers_both_get_the_terminal_frame() {
        let store = JobStore::default();
        let h = start(&store, JobKind::ModelFetch, None);
        h.try_start();
        let subs = [
            stream(store.subscribe(&h.id(), None)),
            stream(store.subscribe(&h.id(), None)),
        ];
        for i in 0..2_000 {
            h.progress(log(i));
        }
        // Both overflow while the job runs, and resubscribe from what they sent.
        let resubscribed: Vec<(u64, broadcast::Receiver<JobEvent>)> = subs
            .into_iter()
            .map(|sub| {
                let mut last_sent = sub.backlog.last().unwrap().seq;
                let mut rx = sub.live.unwrap();
                assert!(matches!(rx.try_recv(), Err(TryRecvError::Lagged(_))));
                let again = stream(store.subscribe(&h.id(), Some(last_sent)));
                for event in &again.backlog {
                    assert!(event.seq > last_sent);
                    last_sent = event.seq;
                }
                assert_eq!(last_sent, 2_001);
                (last_sent, again.live.expect("the job is still running"))
            })
            .collect();
        h.progress(log(2_000));
        h.finish(ok());
        for (mut last_sent, mut rx) in resubscribed {
            let terminal = loop {
                let event = rx.try_recv().expect("live events up to the terminal frame");
                if event.seq <= last_sent {
                    continue;
                }
                assert_eq!(event.seq, last_sent + 1);
                last_sent = event.seq;
                if event.is_terminal() {
                    break event;
                }
            };
            assert_eq!(terminal.seq, 2_003);
            assert!(matches!(terminal.frame, JobFrame::Result { .. }));
        }
    }

    #[test]
    fn a_duplicate_job_id_is_refused_and_keeps_the_first_job() {
        let store = JobStore::default();
        let h = start(&store, JobKind::SyncOkf, Some("a"));
        h.try_start();
        let err = store
            .create(
                h.id(),
                JobKind::SyncStix,
                Some("b".into()),
                Vec::new(),
                false,
            )
            .err()
            .expect("refused");
        assert_eq!(err.code, ApiErrorCode::Runtime(ErrorCode::Internal));
        let record = store.get(&h.id()).unwrap();
        assert_eq!(record.kind, JobKind::SyncOkf);
        assert_eq!(record.status(), JobStatus::Running);
        assert_eq!(store.active_count(), 1);
    }

    #[test]
    fn model_progress_is_coalesced() {
        let store = JobStore::default();
        let h = start(&store, JobKind::ModelFetch, None);
        h.progress(RuntimeEventView::FetchingModelFile {
            filename: "model.safetensors".into(),
            url: "https://example.invalid/m".into(),
        });
        for received in 1..=5 {
            h.progress(model_progress(received * 100));
        }
        h.progress(RuntimeEventView::ModelFileVerified {
            filename: "model.safetensors".into(),
        });
        let backlog = stream(store.subscribe(&h.id(), None)).backlog;
        assert_eq!(seqs(&backlog), vec![1, 6, 7]);
        assert_eq!(
            backlog[1].frame,
            JobFrame::Progress {
                event: model_progress(500)
            }
        );
        h.progress(model_progress(600));
        let backlog = stream(store.subscribe(&h.id(), None)).backlog;
        assert_eq!(seqs(&backlog), vec![1, 7, 8]);
    }

    #[test]
    fn buffer_is_bounded_at_1000_and_keeps_the_terminal_frame() {
        let store = JobStore::default();
        let h = start(&store, JobKind::PlaybookRun, Some("db"));
        h.try_start();
        for i in 0..1_500 {
            h.progress(log(i));
        }
        let backlog = stream(store.subscribe(&h.id(), None)).backlog;
        assert_eq!(backlog.len(), BUFFER_CAPACITY);
        assert_eq!(backlog.first().unwrap().seq, 502);
        h.finish(ok());
        let backlog = stream(store.subscribe(&h.id(), None)).backlog;
        assert_eq!(backlog.len(), BUFFER_CAPACITY);
        assert_eq!(backlog.first().unwrap().seq, 503);
        assert_eq!(backlog.last().unwrap().seq, 1_502);
        assert!(backlog.last().unwrap().is_terminal());
    }

    #[test]
    fn finished_job_with_trimmed_buffer_still_ends_the_stream() {
        let store = JobStore::default();
        let h = start(&store, JobKind::PlaybookRun, Some("db"));
        h.try_start();
        for i in 0..1_500 {
            h.progress(log(i));
        }
        h.finish(failed());
        assert!(matches!(
            store.subscribe(&h.id(), Some(1_502)),
            Some(SubscribeOutcome::Finished)
        ));
        for after in [None, Some(10), Some(1_200)] {
            let events = follow(&store, &h.id(), after);
            let last = events.last().expect("the terminal frame");
            assert!(matches!(last.frame, JobFrame::Error { .. }));
            assert_eq!(last.seq, 1_502);
        }
    }

    #[test]
    fn sixteen_active_jobs_then_429() {
        let store = JobStore::default();
        let handles: Vec<_> = (0..MAX_ACTIVE_JOBS)
            .map(|i| {
                let h = start(&store, JobKind::PlaybookRun, Some("db"));
                if i % 2 == 0 {
                    h.try_start();
                }
                h
            })
            .collect();
        assert_eq!(store.active_count(), 16);
        let err = store
            .create(JobId::new(), JobKind::SyncOkf, None, Vec::new(), false)
            .err()
            .expect("refused");
        assert_eq!(err.code, ApiErrorCode::Server(ServerErrorCode::TooManyJobs));
        handles[0].finish(ok());
        assert_eq!(store.active_count(), 15);
        assert!(
            store
                .create(JobId::new(), JobKind::SyncOkf, None, Vec::new(), false)
                .is_ok()
        );
    }

    #[test]
    fn finished_jobs_expire_after_an_hour() {
        let (store, now) = manual_clock();
        let old = start(&store, JobKind::SyncOkf, None);
        old.try_start();
        old.finish(ok());
        advance(&now, TimeDelta::minutes(30));
        let recent = start(&store, JobKind::SyncOkf, None);
        recent.try_start();
        recent.finish(ok());
        advance(&now, TimeDelta::minutes(31));
        assert!(store.get(&old.id()).is_none(), "a read expires it");
        assert!(store.subscribe(&old.id(), None).is_none());
        assert!(store.get(&recent.id()).is_some());
    }

    /// A store holding one finished job that has just expired, read by nothing yet.
    fn one_expired_job() -> (JobStore, JobId) {
        let (store, now) = manual_clock();
        let h = start(&store, JobKind::SyncOkf, None);
        h.finish(failed());
        advance(&now, TimeDelta::minutes(61));
        assert_eq!(store.lock().jobs.len(), 1);
        (store, h.id())
    }

    #[test]
    fn each_read_expires_the_job_as_the_first_read() {
        let (store, id) = one_expired_job();
        assert!(store.get(&id).is_none(), "get");
        let (store, _) = one_expired_job();
        assert!(store.list(None, None).is_empty(), "list");
        let (store, id) = one_expired_job();
        assert!(store.subscribe(&id, None).is_none(), "subscribe");
    }

    #[tokio::test]
    async fn cancelling_the_last_queued_job_wakes_wait_idle() {
        let store = JobStore::default();
        let h = start(&store, JobKind::PlaybookRun, None);
        let waiting = tokio::spawn({
            let store = store.clone();
            async move { store.wait_idle().await }
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        assert!(matches!(store.cancel(&h.id()), CancelOutcome::Ended(_)));
        tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
            .await
            .expect("wait_idle woke")
            .unwrap();
    }

    #[tokio::test]
    async fn the_drain_cancelling_the_last_queued_job_wakes_wait_idle() {
        let store = JobStore::default();
        start(&store, JobKind::PlaybookRun, None);
        let waiting = tokio::spawn({
            let store = store.clone();
            async move { store.wait_idle().await }
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        store.begin_draining();
        tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
            .await
            .expect("wait_idle woke")
            .unwrap();
    }

    #[test]
    fn sweep_removes_expired_jobs_with_no_read() {
        let (store, now) = manual_clock();
        let h = start(&store, JobKind::SyncOkf, None);
        h.try_start();
        h.finish(ok());
        advance(&now, TimeDelta::minutes(61));
        assert_eq!(store.lock().jobs.len(), 1);
        store.sweep();
        assert_eq!(store.lock().jobs.len(), 0);
    }

    #[test]
    fn a_129th_finish_leaves_128() {
        let (store, now) = manual_clock();
        let ids: Vec<JobId> = (0..=MAX_FINISHED_JOBS)
            .map(|_| finished_job(&store, &now))
            .collect();
        assert_eq!(store.lock().jobs.len(), MAX_FINISHED_JOBS);
        assert!(!store.lock().jobs.contains_key(&ids[0]), "the oldest goes");
        assert!(store.lock().jobs.contains_key(ids.last().unwrap()));
    }

    #[test]
    fn two_jobs_over_the_byte_budget_together_leave_one() {
        let (store, now) = manual_clock();
        let store = store.with_finished_bytes(ok_bytes() + 1);
        let first = finished_job(&store, &now);
        let second = finished_job(&store, &now);
        let inner = store.lock();
        assert!(!inner.jobs.contains_key(&first));
        assert!(inner.jobs.contains_key(&second));
    }

    #[test]
    fn an_oversized_job_survives_its_finish_and_reads() {
        let (store, now) = manual_clock();
        let store = store.with_finished_bytes(10);
        let id = finished_job(&store, &now);
        assert!(store.get(&id).is_some());
        assert_eq!(store.list(None, None).len(), 1);
        assert!(store.subscribe(&id, None).is_some());
        start(&store, JobKind::SyncOkf, None);
        assert!(store.get(&id).is_none(), "the next create evicts it");
    }

    #[tokio::test]
    async fn spawn_sweeper_sweeps_and_stops_when_cancelled() {
        let (store, now) = manual_clock();
        let h = start(&store, JobKind::SyncOkf, None);
        h.try_start();
        h.finish(ok());
        advance(&now, TimeDelta::minutes(61));
        let stop = tokio_util::sync::CancellationToken::new();
        let sweeper = store.spawn_sweeper(std::time::Duration::from_millis(10), stop.clone());
        let swept = async {
            while !store.lock().jobs.is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(1), swept)
            .await
            .expect("the sweeper removed the expired job");
        stop.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), sweeper)
            .await
            .expect("the sweeper stopped")
            .unwrap();
    }

    #[test]
    fn at_most_128_finished_jobs_kept() {
        let (store, now) = manual_clock();
        let ids: Vec<JobId> = (0..MAX_FINISHED_JOBS + 2)
            .map(|_| {
                advance(&now, TimeDelta::seconds(1));
                let h = start(&store, JobKind::SyncOkf, None);
                h.try_start();
                h.finish(ok());
                h.id()
            })
            .collect();
        start(&store, JobKind::SyncOkf, None);
        let finished = store.list(None, Some(JobStatus::Succeeded));
        assert_eq!(finished.len(), MAX_FINISHED_JOBS);
        assert!(store.get(&ids[0]).is_none());
        assert!(store.get(&ids[1]).is_none());
        assert!(store.get(&ids[2]).is_some());
    }

    #[test]
    fn active_jobs_are_never_evicted() {
        let (store, now) = manual_clock();
        let queued = start(&store, JobKind::PlaybookRun, Some("db"));
        let running = start(&store, JobKind::SyncOkf, Some("db"));
        running.try_start();
        for _ in 0..MAX_FINISHED_JOBS + 5 {
            let done = start(&store, JobKind::SyncOkf, None);
            done.try_start();
            done.finish(ok());
        }
        advance(&now, TimeDelta::hours(5));
        start(&store, JobKind::SyncOkf, None);
        assert_eq!(store.get(&queued.id()).unwrap().status(), JobStatus::Queued);
        assert_eq!(
            store.get(&running.id()).unwrap().status(),
            JobStatus::Running
        );
        assert!(store.list(None, Some(JobStatus::Succeeded)).is_empty());
    }

    /// The serialized size of the result [`ok`] finishes a job with.
    fn ok_bytes() -> usize {
        serde_json::to_vec(&ok().unwrap()).unwrap().len()
    }

    fn finished_job(store: &JobStore, now: &StdMutex<DateTime<Utc>>) -> JobId {
        advance(now, TimeDelta::seconds(1));
        let h = start(store, JobKind::SyncOkf, None);
        h.try_start();
        h.finish(ok());
        h.id()
    }

    #[test]
    fn finished_jobs_beyond_the_byte_budget_are_evicted_oldest_first() {
        let (store, now) = manual_clock();
        let store = store.with_finished_bytes(2 * ok_bytes() + ok_bytes() / 2);
        let ids: Vec<JobId> = (0..3).map(|_| finished_job(&store, &now)).collect();
        assert!(
            store.get(&ids[0]).is_none(),
            "the finish that crossed the budget evicted the oldest"
        );
        assert!(store.get(&ids[1]).is_some());
        assert!(store.get(&ids[2]).is_some());
    }

    #[test]
    fn a_failed_job_counts_its_error_against_the_byte_budget() {
        let (store, now) = manual_clock();
        let error_bytes = serde_json::to_vec(&failed().unwrap_err()).unwrap().len();
        let store = store.with_finished_bytes(error_bytes);
        advance(&now, TimeDelta::seconds(1));
        let first = start(&store, JobKind::ModelFetch, None);
        first.finish(failed());
        advance(&now, TimeDelta::seconds(1));
        let second = start(&store, JobKind::ModelFetch, None);
        second.finish(failed());
        start(&store, JobKind::SyncOkf, None);
        assert!(store.get(&first.id()).is_none());
        assert!(store.get(&second.id()).is_some());
    }

    #[test]
    fn active_jobs_are_never_evicted_for_the_byte_budget() {
        let (store, now) = manual_clock();
        let store = store.with_finished_bytes(0);
        let queued = start(&store, JobKind::PlaybookRun, Some("db"));
        let running = start(&store, JobKind::SyncOkf, Some("db"));
        running.try_start();
        let done: Vec<JobId> = (0..3).map(|_| finished_job(&store, &now)).collect();
        start(&store, JobKind::SyncOkf, None);
        assert!(done.iter().all(|id| store.get(id).is_none()));
        assert_eq!(store.get(&queued.id()).unwrap().status(), JobStatus::Queued);
        assert_eq!(
            store.get(&running.id()).unwrap().status(),
            JobStatus::Running
        );
    }

    #[test]
    fn a_finished_job_keeps_its_outcome_once() {
        let store = JobStore::default();
        let h = start(&store, JobKind::SyncOkf, None);
        h.try_start();
        h.progress(log(0));
        h.finish(ok());
        let inner = store.lock();
        let job = &inner.jobs[&h.id()];
        assert!(
            job.buffer.iter().all(|e| !e.is_terminal()),
            "the buffer holds no copy of the outcome"
        );
        assert_eq!(job.result_bytes, ok_bytes());
        drop(inner);
        let backlog = stream(store.subscribe(&h.id(), None)).backlog;
        assert_eq!(seqs(&backlog), vec![1, 2, 3]);
        match &backlog[2].frame {
            JobFrame::Result { record } => assert_eq!(Some(record), store.get(&h.id()).as_ref()),
            other => panic!("expected a result frame, got {other:?}"),
        }
    }

    #[test]
    fn list_filters_by_database_and_status() {
        let store = JobStore::default();
        let a = start(&store, JobKind::SyncOkf, Some("x"));
        a.try_start();
        let b = start(&store, JobKind::SyncStix, Some("y"));
        let c = start(&store, JobKind::PlaybookRun, Some("x"));
        c.try_start();
        c.finish(ok());
        let d = start(&store, JobKind::ModelFetch, None);
        d.finish(failed());
        let ids = |jobs: Vec<JobSummary>| jobs.into_iter().map(|j| j.id).collect::<Vec<_>>();
        assert_eq!(
            ids(store.list(None, None)),
            vec![d.id(), c.id(), b.id(), a.id()]
        );
        assert_eq!(ids(store.list(Some("x"), None)), vec![c.id(), a.id()]);
        assert_eq!(
            ids(store.list(None, Some(JobStatus::Running))),
            vec![a.id()]
        );
        assert_eq!(
            ids(store.list(Some("y"), Some(JobStatus::Queued))),
            vec![b.id()]
        );
        assert!(store.list(Some("x"), Some(JobStatus::Failed)).is_empty());
        match store.get(&d.id()).unwrap().state {
            JobState::Failed { started_at, .. } => assert!(started_at.is_none()),
            other => panic!("expected failed, got {other:?}"),
        }
    }

    #[test]
    fn a_cancelled_finish_is_terminal_with_no_result() {
        let store = JobStore::default();
        let h = start(&store, JobKind::PlaybookRun, Some("db"));
        h.try_start();
        h.finish(JobOutcome::Cancelled);
        let record = store.get(&h.id()).unwrap();
        match record.state {
            JobState::Cancelled { started_at, .. } => assert!(started_at.is_some()),
            ref other => panic!("expected cancelled, got {other:?}"),
        }
        assert_eq!(record.status(), JobStatus::Cancelled);
        assert_eq!(store.active_count(), 0);
        let backlog = stream(store.subscribe(&h.id(), None)).backlog;
        match &backlog.last().unwrap().frame {
            JobFrame::Cancelled { record: last } => assert_eq!(last, &record),
            other => panic!("expected a cancelled frame, got {other:?}"),
        }
        assert!(backlog.last().unwrap().is_terminal());
    }

    #[test]
    fn subscribe_at_a_cancelled_jobs_last_seq_is_finished() {
        let store = JobStore::default();
        let h = start(&store, JobKind::PlaybookRun, None);
        h.finish(JobOutcome::Cancelled);
        let last = stream(store.subscribe(&h.id(), None))
            .backlog
            .last()
            .unwrap()
            .seq;
        assert!(matches!(
            store.subscribe(&h.id(), Some(last)),
            Some(SubscribeOutcome::Finished)
        ));
    }

    #[test]
    fn list_filters_cancelled_apart_from_failed() {
        let store = JobStore::default();
        let failed_job = start(&store, JobKind::SyncOkf, None);
        failed_job.finish(failed());
        let cancelled = start(&store, JobKind::PlaybookRun, None);
        cancelled.finish(JobOutcome::Cancelled);
        let ids = |jobs: Vec<JobSummary>| jobs.into_iter().map(|j| j.id).collect::<Vec<_>>();
        assert_eq!(
            ids(store.list(None, Some(JobStatus::Cancelled))),
            vec![cancelled.id()]
        );
        assert_eq!(
            ids(store.list(None, Some(JobStatus::Failed))),
            vec![failed_job.id()]
        );
    }

    #[test]
    fn finishing_with_a_live_subscriber_sends_the_terminal_frame_then_closes() {
        let store = JobStore::default();
        let h = start(&store, JobKind::SyncOkf, None);
        h.try_start();
        let mut rx = stream(store.subscribe(&h.id(), None)).live.unwrap();
        h.finish(ok());
        let event = rx.try_recv().expect("the terminal frame");
        assert!(event.is_terminal());
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Closed)));
        assert!(
            store.lock().jobs[&h.id()].tx.is_none(),
            "the channel is dropped"
        );
    }

    #[test]
    fn a_zero_broadcast_capacity_is_raised_to_one() {
        let store = JobStore::new(0);
        let h = start(&store, JobKind::SyncOkf, None);
        h.try_start();
        h.progress(log(0));
        h.finish(ok());
        assert_eq!(
            seqs(&stream(store.subscribe(&h.id(), None)).backlog),
            [1, 2, 3]
        );
    }

    #[test]
    fn finished_byte_sizes_that_overflow_still_evict() {
        let (store, now) = manual_clock();
        let ids: Vec<JobId> = (0..2).map(|_| finished_job(&store, &now)).collect();
        for id in &ids {
            store.lock().jobs.get_mut(id).unwrap().result_bytes = usize::MAX / 2 + 1;
        }
        start(&store, JobKind::SyncOkf, None);
        assert!(ids.iter().all(|id| store.get(id).is_none()));
    }

    #[test]
    fn create_returns_the_queued_record() {
        let store = JobStore::default();
        let id = JobId::new();
        let (handle, record) = store
            .create(id, JobKind::SyncOkf, Some("db".into()), Vec::new(), false)
            .unwrap();
        assert_eq!(handle.id(), id);
        assert_eq!(record.status(), JobStatus::Queued);
        assert_eq!(Some(record), store.get(&id));
    }

    #[tokio::test]
    async fn wait_idle_returns_at_once_when_no_job_is_active() {
        let store = JobStore::default();
        let done = start(&store, JobKind::SyncOkf, None);
        done.finish(failed());
        tokio::time::timeout(std::time::Duration::from_secs(1), store.wait_idle())
            .await
            .expect("idle at once");
    }

    #[tokio::test]
    async fn wait_idle_returns_when_the_last_active_job_finishes() {
        let store = JobStore::default();
        let a = start(&store, JobKind::SyncOkf, None);
        let b = start(&store, JobKind::PlaybookRun, Some("db"));
        b.try_start();
        let idle = store.wait_idle();
        tokio::pin!(idle);
        assert!(futures_util::poll!(&mut idle).is_pending());
        a.finish(failed());
        assert!(futures_util::poll!(&mut idle).is_pending(), "b is running");
        b.finish(ok());
        tokio::time::timeout(std::time::Duration::from_secs(1), idle)
            .await
            .expect("idle once the last job finishes");
    }

    #[test]
    fn draining_refuses_new_jobs_and_cancels_the_queued() {
        let store = JobStore::default();
        let running = start(&store, JobKind::PlaybookRun, Some("db"));
        assert!(running.try_start().is_some());
        let queued = start(&store, JobKind::PlaybookRun, Some("db"));
        store.begin_draining();
        let err = store
            .create(JobId::new(), JobKind::SyncOkf, None, Vec::new(), false)
            .err()
            .expect("refused");
        assert_eq!(
            err.code,
            ApiErrorCode::Server(ServerErrorCode::ShuttingDown)
        );
        assert_eq!(
            store.get(&queued.id()).unwrap().status(),
            JobStatus::Cancelled
        );
        assert_eq!(store.active_count(), 1);
        running.finish(ok());
        assert_eq!(
            store.get(&running.id()).unwrap().status(),
            JobStatus::Succeeded
        );
    }

    /// A store whose clock records how many holds `locks` has on `"db"` at each read.
    fn probed_store(locks: &DbLocks) -> (JobStore, Arc<StdMutex<Vec<usize>>>) {
        let seen: Arc<StdMutex<Vec<usize>>> = Arc::default();
        let (log, locks) = (seen.clone(), locks.clone());
        let store = JobStore::with_clock(Arc::new(move || {
            log.lock().unwrap().push(locks.holders(Some("db")).len());
            Utc::now()
        }));
        (store, seen)
    }

    /// A queued job on `"db"` holding one shared hold in its name.
    fn start_held(store: &JobStore, locks: &DbLocks, cancellable: bool) -> JobHandle {
        let id = JobId::new();
        let hold = locks
            .try_shared(
                "db",
                Holder::job(JobKind::PlaybookRun.into(), id.to_string()),
            )
            .unwrap();
        store
            .create(
                id,
                JobKind::PlaybookRun,
                Some("db".into()),
                vec![hold],
                cancellable,
            )
            .unwrap()
            .0
    }

    #[test]
    fn cancelling_a_queued_job_releases_its_holds_before_the_terminal_frame() {
        let locks = DbLocks::default();
        let (store, seen) = probed_store(&locks);
        let h = start_held(&store, &locks, false);
        assert_eq!(locks.holders(Some("db")).len(), 1);
        let record = match store.cancel(&h.id()) {
            CancelOutcome::Ended(record) => record,
            other => panic!("expected ended, got {other:?}"),
        };
        match record.state {
            JobState::Cancelled { started_at, .. } => assert!(started_at.is_none()),
            ref other => panic!("expected cancelled, got {other:?}"),
        }
        assert_eq!(
            seen.lock().unwrap().last(),
            Some(&0),
            "stamped after release"
        );
        assert!(locks.holders(Some("db")).is_empty());
        assert_eq!(store.active_count(), 0);
    }

    #[test]
    fn try_start_after_a_cancel_is_none() {
        let store = JobStore::default();
        let h = start(&store, JobKind::SyncOkf, None);
        assert!(matches!(store.cancel(&h.id()), CancelOutcome::Ended(_)));
        assert!(h.try_start().is_none());
        assert_eq!(store.get(&h.id()).unwrap().status(), JobStatus::Cancelled);
    }

    #[test]
    fn try_start_while_draining_is_none() {
        let store = JobStore::default();
        let h = start(&store, JobKind::SyncOkf, None);
        store.lock().draining = true;
        assert!(h.try_start().is_none());
        assert_eq!(store.get(&h.id()).unwrap().status(), JobStatus::Queued);
    }

    #[test]
    fn try_start_hands_over_the_holds() {
        let locks = DbLocks::default();
        let store = JobStore::default();
        let h = start_held(&store, &locks, true);
        let started = h.try_start().expect("started");
        assert_eq!(started.holds.len(), 1);
        assert!(started.cancel.is_some());
        assert_eq!(store.get(&h.id()).unwrap().status(), JobStatus::Running);
        drop(started);
        assert!(locks.holders(Some("db")).is_empty());
    }

    #[test]
    fn cancel_twice_and_cancel_a_finished_job_change_nothing() {
        let store = JobStore::default();
        let h = start(&store, JobKind::SyncOkf, None);
        let CancelOutcome::Ended(first) = store.cancel(&h.id()) else {
            panic!("ended")
        };
        let CancelOutcome::Ended(second) = store.cancel(&h.id()) else {
            panic!("ended")
        };
        assert_eq!(first, second);
        let done = start(&store, JobKind::SyncOkf, None);
        assert!(done.try_start().is_some());
        done.finish(ok());
        let before = store.get(&done.id()).unwrap();
        let CancelOutcome::Ended(after) = store.cancel(&done.id()) else {
            panic!("ended")
        };
        assert_eq!(after, before);
        assert!(matches!(
            store.cancel(&JobId::new()),
            CancelOutcome::NotFound
        ));
    }

    #[test]
    fn cancelling_a_running_job_not_started_cancellable_is_not_cancellable() {
        let locks = DbLocks::default();
        let store = JobStore::default();
        let h = start_held(&store, &locks, false);
        let started = h.try_start().expect("started");
        assert!(matches!(
            store.cancel(&h.id()),
            CancelOutcome::NotCancellable(JobKind::PlaybookRun)
        ));
        assert_eq!(store.get(&h.id()).unwrap().status(), JobStatus::Running);
        assert_eq!(locks.holders(Some("db")).len(), 1);
        drop(started);
    }

    #[test]
    fn cancelling_a_running_cancellable_job_requests_it() {
        let locks = DbLocks::default();
        let store = JobStore::default();
        let h = start_held(&store, &locks, true);
        let started = h.try_start().expect("started");
        for _ in 0..2 {
            match store.cancel(&h.id()) {
                CancelOutcome::Requested(record) => {
                    assert_eq!(record.status(), JobStatus::Running)
                }
                other => panic!("expected requested, got {other:?}"),
            }
        }
        assert!(started.cancel.as_ref().unwrap().is_requested());
        assert_eq!(locks.holders(Some("db")).len(), 1);
    }

    #[test]
    fn cancel_and_finish_of_one_queued_job_end_it_once() {
        for cancel_first in [true, false] {
            let locks = DbLocks::default();
            let store = JobStore::default();
            let h = start_held(&store, &locks, false);
            if cancel_first {
                store.cancel(&h.id());
                h.finish(failed());
            } else {
                h.finish(failed());
                store.cancel(&h.id());
            }
            let backlog = stream(store.subscribe(&h.id(), None)).backlog;
            assert_eq!(backlog.iter().filter(|e| e.is_terminal()).count(), 1);
            let want = if cancel_first {
                JobStatus::Cancelled
            } else {
                JobStatus::Failed
            };
            assert_eq!(store.get(&h.id()).unwrap().status(), want);
            assert!(locks.holders(Some("db")).is_empty());
        }
    }

    #[test]
    fn a_refused_create_drops_its_holds() {
        let locks = DbLocks::default();
        let store = JobStore::default();
        for _ in 0..MAX_ACTIVE_JOBS {
            start(&store, JobKind::SyncOkf, None);
        }
        let id = JobId::new();
        let hold = locks
            .try_shared("db", Holder::job(JobKind::SyncOkf.into(), id.to_string()))
            .unwrap();
        let err = store
            .create(id, JobKind::SyncOkf, Some("db".into()), vec![hold], false)
            .err()
            .expect("refused");
        assert_eq!(err.code, ApiErrorCode::Server(ServerErrorCode::TooManyJobs));
        assert!(locks.holders(Some("db")).is_empty());
    }

    #[test]
    fn cancel_of_an_expired_job_is_not_found() {
        let (store, now) = manual_clock();
        let h = start(&store, JobKind::SyncOkf, None);
        h.finish(failed());
        advance(&now, TimeDelta::minutes(61));
        assert!(matches!(store.cancel(&h.id()), CancelOutcome::NotFound));
    }

    #[test]
    fn the_drain_leaves_every_cancelled_job_readable() {
        let (store, now) = manual_clock();
        for _ in 0..MAX_FINISHED_JOBS {
            finished_job(&store, &now);
        }
        advance(&now, TimeDelta::seconds(1));
        let queued: Vec<JobHandle> = (0..MAX_ACTIVE_JOBS)
            .map(|_| start(&store, JobKind::PlaybookRun, None))
            .collect();
        store.begin_draining();
        for h in &queued {
            assert_eq!(store.get(&h.id()).unwrap().status(), JobStatus::Cancelled);
        }
    }
}

#[cfg(test)]
mod prop_tests {
    use std::collections::VecDeque;
    use std::sync::Mutex as StdMutex;

    use crate::jobs::JobResult;
    use chrono::TimeZone;
    use gecko_runtime::{ErrorEnvelope, ModelFetchOutcome, ModelFetchStatus};
    use proptest::prelude::*;
    use tokio::sync::broadcast::error::TryRecvError;

    use super::*;

    fn progress(coalesce: bool, n: usize) -> RuntimeEventView {
        if coalesce {
            RuntimeEventView::ModelFileProgress {
                filename: "model.safetensors".into(),
                received: n as u64,
                total: Some(1_000),
            }
        } else {
            RuntimeEventView::BundleWarning {
                message: format!("event {n}"),
            }
        }
    }

    fn ok() -> JobResult {
        JobResult::ModelFetch(ModelFetchOutcome {
            model_id: "m".into(),
            dest: "/models/m".into(),
            source: "https://example.invalid".into(),
            outcome: ModelFetchStatus::CacheHit,
            files: Vec::new(),
        })
    }

    fn failed() -> ErrorEnvelope {
        ErrorEnvelope {
            code: ErrorCode::Internal,
            field: None,
            message: "boom".into(),
            details: None,
        }
    }

    #[derive(Clone, Debug)]
    enum Op {
        Create,
        CreateDuplicate(prop::sample::Index),
        Running(prop::sample::Index),
        Progress(prop::sample::Index, bool),
        FinishOk(prop::sample::Index),
        FinishErr(prop::sample::Index),
        Advance(i64),
        Drain,
        Subscribe(prop::sample::Index, Option<u64>),
        Cancel(prop::sample::Index),
        Sweep,
    }

    fn op() -> impl Strategy<Value = Op> {
        let i = any::<prop::sample::Index>();
        prop_oneof![
            4 => Just(Op::Create),
            1 => i.clone().prop_map(Op::CreateDuplicate),
            3 => i.clone().prop_map(Op::Running),
            5 => (i.clone(), any::<bool>()).prop_map(|(i, c)| Op::Progress(i, c)),
            2 => i.clone().prop_map(Op::FinishOk),
            2 => i.clone().prop_map(Op::FinishErr),
            2 => (0i64..90).prop_map(Op::Advance),
            1 => Just(Op::Drain),
            3 => (i.clone(), proptest::option::of(0u64..14)).prop_map(|(i, a)| Op::Subscribe(i, a)),
            2 => i.prop_map(Op::Cancel),
            1 => Just(Op::Sweep),
        ]
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Life {
        Queued,
        Running,
        Done {
            at: DateTime<Utc>,
            bytes: usize,
            status: JobStatus,
        },
    }

    /// One job as the model sees it.
    struct ModelJob {
        id: JobId,
        ordinal: u64,
        life: Life,
        last_seq: u64,
        buffer: VecDeque<u64>,
        latest_progress: Option<u64>,
        /// Every seq emitted, terminal included, for live subscribers.
        emitted: Vec<u64>,
    }

    impl ModelJob {
        fn emit(&mut self, terminal: bool) -> u64 {
            self.last_seq += 1;
            if !terminal {
                self.buffer.push_back(self.last_seq);
            }
            let cap = if terminal {
                BUFFER_CAPACITY - 1
            } else {
                BUFFER_CAPACITY
            };
            while self.buffer.len() > cap {
                if self.buffer.pop_front() == self.latest_progress {
                    self.latest_progress = None;
                }
            }
            self.emitted.push(self.last_seq);
            self.last_seq
        }
    }

    /// The model's eviction, as stated: finished jobs older than the retention go,
    /// then the oldest finished by `(finished_at, ordinal)` while over the count or
    /// byte bound.
    fn evict(jobs: &mut Vec<ModelJob>, now: DateTime<Utc>, max_bytes: usize) {
        expire(jobs, now);
        over_budget(jobs, max_bytes, None);
    }

    /// Drops finished jobs older than the retention.
    fn expire(jobs: &mut Vec<ModelJob>, now: DateTime<Utc>) {
        jobs.retain(|j| match j.life {
            Life::Done { at, .. } => now - at <= FINISHED_RETENTION,
            _ => true,
        });
    }

    /// Drops the oldest finished jobs while over the count or byte bound; `exempt`
    /// counts but is never dropped.
    fn over_budget(jobs: &mut Vec<ModelJob>, max_bytes: usize, exempt: Option<JobId>) {
        let mut done: Vec<(DateTime<Utc>, u64, JobId, usize)> = jobs
            .iter()
            .filter_map(|j| match j.life {
                Life::Done { at, bytes, .. } => Some((at, j.ordinal, j.id, bytes)),
                _ => None,
            })
            .collect();
        done.sort_by_key(|&(at, ord, _, _)| (at, ord));
        let mut count = done.len();
        let mut total: usize = done.iter().map(|d| d.3).sum();
        for (_, _, id, b) in done {
            if count <= MAX_FINISHED_JOBS && total <= max_bytes {
                break;
            }
            if Some(id) == exempt {
                continue;
            }
            jobs.retain(|j| j.id != id);
            count -= 1;
            total -= b;
        }
    }

    /// Ends the queued model job `id` as cancelled at `t`, as the store's queued
    /// endings do: terminal frame, then expiry and the budgets exempting it.
    fn cancel_queued(jobs: &mut Vec<ModelJob>, id: JobId, t: DateTime<Utc>, max_bytes: usize) {
        if let Some(m) = jobs.iter_mut().find(|j| j.id == id) {
            m.life = Life::Done {
                at: t,
                bytes: 0,
                status: JobStatus::Cancelled,
            };
            m.emit(true);
        }
        expire(jobs, t);
        over_budget(jobs, max_bytes, Some(id));
    }

    /// A live subscriber: the seqs it was promised from the backlog, and the
    /// receiver it reads the rest from.
    struct Watcher {
        /// The job instance: an id may be reused once its job is evicted.
        ordinal: u64,
        from: usize,
        received: Vec<u64>,
        rx: broadcast::Receiver<JobEvent>,
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(64))]

        #[test]
        fn store_matches_a_job_model(ops in proptest::collection::vec(op(), 0..=40)) {
            let ok_bytes = serde_json::to_vec(&ok()).unwrap().len();
            let err_bytes = serde_json::to_vec(&failed()).unwrap().len();
            // Any two finished jobs exceed it, so the byte bound binds often.
            let max_bytes = ok_bytes.max(err_bytes) + 1;
            let now = Arc::new(StdMutex::new(Utc.timestamp_opt(1_800_000_000, 0).unwrap()));
            let read = now.clone();
            let store = JobStore::with_clock(Arc::new(move || *read.lock().unwrap()))
                .with_finished_bytes(max_bytes);
            let mut handles: Vec<JobHandle> = Vec::new();
            let mut model: Vec<ModelJob> = Vec::new();
            let mut ordinal = 0u64;
            let mut draining = false;
            let mut watchers: Vec<Watcher> = Vec::new();
            for (n, op) in ops.into_iter().enumerate() {
                let t = *now.lock().unwrap();
                let pick = |i: &prop::sample::Index| (!handles.is_empty()).then(|| i.index(handles.len()));
                match op {
                    Op::Create | Op::CreateDuplicate(_) => {
                        let id = match &op {
                            Op::CreateDuplicate(i) => match pick(i) {
                                Some(k) => handles[k].id(),
                                None => continue,
                            },
                            _ => JobId::new(),
                        };
                        let got = store.create(id, JobKind::ModelFetch, None, Vec::new(), false);
                        if draining {
                            prop_assert!(matches!(
                                got.as_ref().map(|_| ()).map_err(|e| &e.code),
                                Err(ApiErrorCode::Server(ServerErrorCode::ShuttingDown))
                            ));
                            continue;
                        }
                        evict(&mut model, t, max_bytes);
                        let active = model.iter().filter(|j| !matches!(j.life, Life::Done { .. })).count();
                        let code = got.as_ref().err().map(|e| &e.code);
                        if active >= MAX_ACTIVE_JOBS {
                            prop_assert!(matches!(code, Some(ApiErrorCode::Server(ServerErrorCode::TooManyJobs))), "{:?}", code);
                        } else if model.iter().any(|j| j.id == id) {
                            prop_assert!(matches!(code, Some(ApiErrorCode::Runtime(ErrorCode::Internal))), "{:?}", code);
                        } else {
                            prop_assert!(got.is_ok(), "{:?}", code);
                            ordinal += 1;
                            handles.push(got.unwrap().0);
                            model.push(ModelJob {
                                id,
                                ordinal,
                                life: Life::Queued,
                                last_seq: 0,
                                buffer: VecDeque::new(),
                                latest_progress: None,
                                emitted: Vec::new(),
                            });
                        }
                    }
                    Op::Running(i) | Op::Progress(i, _) | Op::FinishOk(i) | Op::FinishErr(i) => {
                        let Some(k) = pick(&i) else { continue };
                        let h = &handles[k];
                        let m = model.iter_mut().find(|j| j.id == h.id());
                        match (op, m) {
                            (Op::Running(_), m) => {
                                h.try_start();
                                if let Some(m) = m && m.life == Life::Queued {
                                    m.life = Life::Running;
                                    m.emit(false);
                                }
                            }
                            (Op::Progress(_, coalesce), m) => {
                                h.progress(progress(coalesce, n));
                                if let Some(m) = m && !matches!(m.life, Life::Done { .. }) {
                                    if coalesce && let Some(old) = m.latest_progress.take() {
                                        m.buffer.retain(|&s| s != old);
                                    }
                                    let seq = m.emit(false);
                                    if coalesce {
                                        m.latest_progress = Some(seq);
                                    }
                                }
                            }
                            (Op::FinishOk(_), m) => {
                                // Success is legal only from running.
                                if m.as_ref().is_some_and(|m| m.life != Life::Running) {
                                    continue;
                                }
                                h.finish(Ok(ok()));
                                if let Some(m) = m {
                                    m.life = Life::Done { at: t, bytes: ok_bytes, status: JobStatus::Succeeded };
                                    m.emit(true);
                                    expire(&mut model, t);
                                    over_budget(&mut model, max_bytes, Some(h.id()));
                                }
                            }
                            (_, m) => {
                                h.finish(Err(failed()));
                                if let Some(m) = m && !matches!(m.life, Life::Done { .. }) {
                                    m.life = Life::Done { at: t, bytes: err_bytes, status: JobStatus::Failed };
                                    m.emit(true);
                                    expire(&mut model, t);
                                    over_budget(&mut model, max_bytes, Some(h.id()));
                                }
                            }
                        }
                    }
                    Op::Advance(mins) => *now.lock().unwrap() += TimeDelta::minutes(mins),
                    Op::Drain => {
                        store.begin_draining();
                        draining = true;
                        let queued: Vec<JobId> = model
                            .iter()
                            .filter(|j| j.life == Life::Queued)
                            .map(|j| j.id)
                            .collect();
                        for id in queued {
                            cancel_queued(&mut model, id, t, max_bytes);
                        }
                    }
                    Op::Cancel(i) => {
                        let Some(k) = pick(&i) else { continue };
                        let id = handles[k].id();
                        let got = store.cancel(&id);
                        expire(&mut model, t);
                        match model.iter().find(|j| j.id == id).map(|j| j.life) {
                            None => prop_assert!(matches!(got, CancelOutcome::NotFound), "{:?}", got),
                            Some(Life::Queued) => {
                                prop_assert!(matches!(&got, CancelOutcome::Ended(r) if r.status() == JobStatus::Cancelled), "{:?}", got);
                                cancel_queued(&mut model, id, t, max_bytes);
                            }
                            Some(Life::Running) => prop_assert!(matches!(got, CancelOutcome::NotCancellable(JobKind::ModelFetch)), "{:?}", got),
                            Some(Life::Done { status, .. }) => prop_assert!(matches!(&got, CancelOutcome::Ended(r) if r.status() == status), "{:?}", got),
                        }
                    }
                    Op::Sweep => {
                        store.sweep();
                        expire(&mut model, t);
                    }
                    Op::Subscribe(i, after) => {
                        let Some(k) = pick(&i) else { continue };
                        let id = handles[k].id();
                        let got = store.subscribe(&id, after);
                        expire(&mut model, *now.lock().unwrap());
                        let Some(m) = model.iter().find(|j| j.id == id) else {
                            prop_assert!(got.is_none());
                            continue;
                        };
                        let done = matches!(m.life, Life::Done { .. });
                        match got.expect("a held job") {
                            SubscribeOutcome::Finished => {
                                prop_assert!(done && after == Some(m.last_seq));
                            }
                            SubscribeOutcome::Stream(sub) => {
                                prop_assert!(!(done && after == Some(m.last_seq)));
                                let from = after.filter(|&a| a <= m.last_seq).unwrap_or(0);
                                prop_assert_eq!(sub.after, from);
                                let mut want: Vec<u64> = m.buffer.iter().copied().filter(|&s| s > from).collect();
                                if done {
                                    want.push(m.last_seq);
                                }
                                prop_assert_eq!(sub.backlog.iter().map(|e| e.seq).collect::<Vec<_>>(), want);
                                prop_assert_eq!(sub.backlog.last().is_some_and(JobEvent::is_terminal), done);
                                prop_assert_eq!(sub.live.is_some(), !done);
                                if let Some(rx) = sub.live {
                                    watchers.push(Watcher { ordinal: m.ordinal, from: m.emitted.len(), received: Vec::new(), rx });
                                }
                            }
                        }
                    }
                }
                // The reads below expire old finished jobs first.
                expire(&mut model, *now.lock().unwrap());
                // Every live subscriber has received exactly what was emitted since.
                for w in &mut watchers {
                    loop {
                        match w.rx.try_recv() {
                            Ok(e) => w.received.push(e.seq),
                            Err(TryRecvError::Empty | TryRecvError::Closed) => break,
                            Err(e) => prop_assert!(false, "{:?}", e),
                        }
                    }
                    if let Some(m) = model.iter().find(|j| j.ordinal == w.ordinal) {
                        prop_assert_eq!(&w.received, &m.emitted[w.from..].to_vec());
                    }
                }
                for m in &model {
                    let Some(record) = store.get(&m.id) else {
                        return Err(TestCaseError::fail(format!("job {} evicted early", m.ordinal)));
                    };
                    let want = match m.life {
                        Life::Queued => JobStatus::Queued,
                        Life::Running => JobStatus::Running,
                        Life::Done { status, .. } => status,
                    };
                    prop_assert_eq!(record.status(), want, "job {}", m.ordinal);
                }
                let active = model.iter().filter(|j| !matches!(j.life, Life::Done { .. })).count();
                prop_assert_eq!(store.active_count(), active);
                // Newest first.
                let listed: Vec<JobId> = store.list(None, None).into_iter().map(|j| j.id).collect();
                let want: Vec<JobId> = model.iter().rev().map(|j| j.id).collect();
                prop_assert_eq!(listed, want);
                for h in &handles {
                    if !model.iter().any(|m| m.id == h.id()) {
                        prop_assert!(store.get(&h.id()).is_none(), "job kept past eviction");
                    }
                }
            }
        }

        #[test]
        fn the_buffer_drops_its_oldest_frames(extra in 1usize..=50) {
            let store = JobStore::default();
            let (h, _) = store.create(JobId::new(), JobKind::ModelFetch, None, Vec::new(), false).unwrap();
            for n in 0..BUFFER_CAPACITY + extra {
                h.progress(progress(false, n));
            }
            let total = (BUFFER_CAPACITY + extra) as u64;
            let sub = store.subscribe(&h.id(), None).unwrap().into_stream().unwrap();
            let seqs: Vec<u64> = sub.backlog.iter().map(|e| e.seq).collect();
            let want: Vec<u64> = (total - BUFFER_CAPACITY as u64 + 1..=total).collect();
            prop_assert_eq!(seqs, want);
        }
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(4))]

        #[test]
        fn finished_jobs_are_capped(extra in 1usize..=10) {
            let store = JobStore::default();
            let mut ids = Vec::new();
            for _ in 0..MAX_FINISHED_JOBS + extra {
                let (h, _) = store.create(JobId::new(), JobKind::ModelFetch, None, Vec::new(), false).unwrap();
                h.finish(Err(failed()));
                ids.push(h.id());
            }
            store.create(JobId::new(), JobKind::ModelFetch, None, Vec::new(), false).unwrap();
            let kept: Vec<bool> = ids.iter().map(|id| store.get(id).is_some()).collect();
            prop_assert_eq!(kept.iter().filter(|&&k| k).count(), MAX_FINISHED_JOBS);
            // The oldest go first: every evicted job precedes every kept one.
            let first_kept = kept.iter().position(|&k| k).unwrap();
            prop_assert!(kept[first_kept..].iter().all(|&k| k));
        }
    }
}
