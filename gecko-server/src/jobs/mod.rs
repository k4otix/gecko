//! Long operations run as server-side jobs whose progress is replayable by sequence number.

pub mod model;
pub mod store;

pub use model::{JobEvent, JobFrame, JobId, JobKind, JobRecord, JobResult, JobState, JobStatus};
pub use store::{
    BUFFER_CAPACITY, DEFAULT_BROADCAST_CAPACITY, FINISHED_RETENTION, JobHandle, JobStore,
    MAX_ACTIVE_JOBS, MAX_FINISHED_JOBS, Subscription,
};
