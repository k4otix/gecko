//! Long operations run as server-side jobs whose progress is replayable by sequence number.

pub mod cancel;
pub mod model;
pub mod observer;
pub mod runner;
pub mod store;

pub use cancel::JobCancel;
pub use model::{
    JobEvent, JobFrame, JobId, JobKind, JobOutcome, JobRecord, JobResult, JobState, JobStatus,
    JobSummary,
};
pub use observer::JobObserver;
pub use runner::{Accepted, JobContext, JobExit, JobPlan, start_cancellable_job, start_job};
pub use store::{
    BUFFER_CAPACITY, CancelOutcome, DEFAULT_BROADCAST_CAPACITY, FINISHED_RETENTION, JobHandle,
    JobStore, MAX_ACTIVE_JOBS, MAX_FINISHED_JOBS, SWEEP_INTERVAL, Started, SubscribeOutcome,
    Subscription,
};
