//! The TypeDB lifecycle and model-fetch routes, each run as a job.

use std::future::Future;
use std::sync::Arc;

use axum::extract::State;
use gecko_runtime::{Observer, RuntimeError};

use crate::error::ApiError;
use crate::jobs::{Accepted, JobId, JobKind, JobPlan, JobRecord, JobResult, start_job};
use crate::locks::{Conflict, DbLocks, HoldGuard, Holder, LifecycleScope};
use crate::openapi::{ApiRouter, Op};
use crate::state::AppState;

const TAG: &str = "lifecycle";

/// Errors every lifecycle job route answers with before its job exists.
const JOB_ERRORS: [&str; 3] = ["CONFLICT", "TOO_MANY_JOBS", "SHUTTING_DOWN"];

/// Adds the lifecycle routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.post(
        "/api/v0/typedb/up",
        Op {
            id: "typedbUp",
            summary: "Bring TypeDB up for the configured run mode, as a job",
            tag: TAG,
            errors: &JOB_ERRORS,
        },
        up,
    )
    .post(
        "/api/v0/typedb/down",
        Op {
            id: "typedbDown",
            summary: "Tear TypeDB down for the configured run mode, as a job; refused while \
                      any database is held",
            tag: TAG,
            errors: &JOB_ERRORS,
        },
        down,
    )
    .post(
        "/api/v0/model/fetch",
        Op {
            id: "modelFetch",
            summary: "Stage the configured embedding model at the configured path, as a job; \
                      fetch it before a present-state recall",
            tag: TAG,
            errors: &JOB_ERRORS,
        },
        model_fetch,
    )
}

/// The lifecycle hold `up` takes.
#[doc(hidden)]
pub fn hold_up(locks: &DbLocks, holder: Holder) -> Result<HoldGuard, Conflict> {
    locks.try_lifecycle(LifecycleScope::Up, holder)
}

/// The lifecycle hold `down` takes.
#[doc(hidden)]
pub fn hold_down(locks: &DbLocks, holder: Holder) -> Result<HoldGuard, Conflict> {
    locks.try_lifecycle(LifecycleScope::Down, holder)
}

/// The named hold a model fetch takes.
#[doc(hidden)]
pub fn hold_model(locks: &DbLocks, holder: Holder) -> Result<HoldGuard, Conflict> {
    locks.try_named("model", holder)
}

/// Starts a database-less job of `kind`: mints its id, takes its hold in that id's
/// name with `take_hold` (a conflict is `409` and no job exists), then starts `work`.
#[doc(hidden)]
pub fn lifecycle_job<F, Fut>(
    state: &AppState,
    kind: JobKind,
    take_hold: impl FnOnce(&DbLocks, Holder) -> Result<HoldGuard, Conflict>,
    work: F,
) -> Result<JobRecord, ApiError>
where
    F: FnOnce(Arc<dyn Observer>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<JobResult, RuntimeError>> + Send + 'static,
{
    let id = JobId::new();
    let hold = take_hold(&state.locks, Holder::job(kind.into(), id.to_string()))?;
    let plan = JobPlan {
        id,
        kind,
        database: None,
        holds: vec![hold],
        permit: None,
    };
    start_job(state, plan, work)
}

async fn up(State(state): State<AppState>) -> Result<Accepted<JobRecord>, ApiError> {
    let rt = state.rt.clone();
    lifecycle_job(&state, JobKind::TypedbUp, hold_up, move |obs| async move {
        rt.with_observer(obs).up().await.map(JobResult::TypedbUp)
    })
    .map(Accepted)
}

async fn down(State(state): State<AppState>) -> Result<Accepted<JobRecord>, ApiError> {
    let rt = state.rt.clone();
    lifecycle_job(
        &state,
        JobKind::TypedbDown,
        hold_down,
        move |obs| async move {
            rt.with_observer(obs)
                .down()
                .await
                .map(JobResult::TypedbDown)
        },
    )
    .map(Accepted)
}

async fn model_fetch(State(state): State<AppState>) -> Result<Accepted<JobRecord>, ApiError> {
    let rt = state.rt.clone();
    lifecycle_job(
        &state,
        JobKind::ModelFetch,
        hold_model,
        move |obs| async move {
            rt.with_observer(obs)
                .model_fetch(None, None)
                .await
                .map(JobResult::ModelFetch)
        },
    )
    .map(Accepted)
}
