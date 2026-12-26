//! The check route: a command the owner configured, run as a job that records its
//! receipt while holding its database shared.

use axum::extract::State;
use gecko_runtime::{CheckExit, MemSession, ProvenanceSource, RuntimeError};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::db::WriteDb;
use crate::error::ApiError;
use crate::extract::ApiJson;
use crate::jobs::{
    Accepted, JobContext, JobExit, JobId, JobKind, JobPlan, JobRecord, JobResult,
    start_cancellable_job,
};
use crate::locks::Holder;
use crate::openapi::{ApiRouter, Op};
use crate::state::AppState;

const TAG: &str = "memory";

/// Errors a check answers with before its job exists.
const CHECK_ERRORS: [&str; 12] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "DATABASE_NOT_FOUND",
    "NOT_FOUND",
    "CONFLICT",
    "CONFIG_ERROR",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
    "TOO_MANY_JOBS",
    "SHUTTING_DOWN",
];

/// Which check to run. The command, its directory and its limits come from
/// `gecko.toml` alone.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckBody {
    /// The check's name in `gecko.toml`.
    pub name: String,
}

/// Adds the check route to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.post(
        "/api/v1/db/{db}/check",
        Op {
            id: "runCheck",
            summary: "Run a configured check, as a job, and record its receipt; a command \
                      that fails or runs out of time is a succeeded job whose outcome is \
                      `error`, and what it printed is read from the receipt",
            tag: TAG,
            errors: &CHECK_ERRORS,
        },
        check,
    )
}

/// A check's work: runs `name` until it ends or the job is cancelled. The job keeps the
/// receipt only; what the command printed may hold secrets, and is dropped here.
async fn check_work(
    session: MemSession,
    name: String,
    ctx: JobContext,
) -> Result<JobExit, RuntimeError> {
    let exit = session
        .check(&name, ProvenanceSource::Manual, ctx.cancel.requested())
        .await?;
    Ok(match exit {
        CheckExit::Completed(report) => JobExit::Done(Box::new(JobResult::Check(report.outcome))),
        CheckExit::Cancelled => JobExit::Cancelled,
    })
}

async fn check(
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<CheckBody>,
) -> Result<Accepted<JobRecord>, ApiError> {
    let session = db.session();
    session.check_ready(&body.name).await?;
    let id = JobId::new();
    let database = db.0.name().to_string();
    let hold = state.locks.try_shared(
        &database,
        Holder::job(JobKind::Check.into(), id.to_string()),
    )?;
    let plan = JobPlan {
        id,
        kind: JobKind::Check,
        database: Some(database),
        holds: vec![hold],
        permit: None,
    };
    start_cancellable_job(&state, plan, move |ctx| check_work(session, body.name, ctx))
        .map(Accepted)
}
