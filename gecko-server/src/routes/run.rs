//! The playbook run route, each run a job holding its database shared and one of
//! the server's run permits while it executes.

use axum::extract::State;
use gecko_runtime::{Database, PlaybookRunExit, RunOpts, RuntimeError, check_run_args};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::db::PlainDb;
use crate::error::ApiError;
use crate::extract::{ApiJson, ApiQuery};
use crate::jobs::{
    Accepted, JobContext, JobExit, JobId, JobKind, JobPlan, JobRecord, JobResult,
    start_cancellable_job,
};
use crate::locks::Holder;
use crate::openapi::{ApiRouter, Op};
use crate::routes::{IdQuery, required_id};
use crate::state::AppState;

const TAG: &str = "playbooks";

/// Errors a run answers with before its job exists.
const RUN_ERRORS: [&str; 9] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "DATABASE_NOT_FOUND",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
    "CONFLICT",
    "TOO_MANY_JOBS",
    "SHUTTING_DOWN",
];

/// A request to run a playbook.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunBody {
    /// The playbook's `gecko.args`; absent, an empty object.
    pub args: Option<Map<String, Value>>,
    /// Gives the playbook's memory writes the caller's authority as a person. False when
    /// absent: they are then an agent's, which cannot name a method, or end a belief
    /// above `tool-derived`. A run with that authority uses no connection, `http:<name>`,
    /// and no folder, `files:<name>`.
    #[serde(default)]
    pub as_human: bool,
}

/// Adds the run route to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.post(
        "/api/v1/db/{db}/playbooks/run",
        Op {
            id: "runPlaybook",
            summary: "Run a playbook in the sandbox, as a job; a program that fails is a \
                      succeeded job whose execution reports the failure, and an unknown \
                      playbook id is a failed job with `NOT_FOUND`, not a 404",
            tag: TAG,
            errors: &RUN_ERRORS,
        },
        run,
    )
}

/// A run's work: executes `concept_id` on `db` as `opts` says, reporting to the job's
/// observer and stopping when the job is cancelled.
async fn run_work(
    db: Database,
    concept_id: String,
    opts: RunOpts,
    ctx: JobContext,
) -> Result<JobExit, RuntimeError> {
    let exit = db
        .with_observer(ctx.observer)
        .run_playbook_cancellable(&concept_id, opts, ctx.cancel.flag())
        .await?;
    Ok(match exit {
        PlaybookRunExit::Completed(outcome) => {
            JobExit::Done(Box::new(JobResult::PlaybookRun(outcome)))
        }
        PlaybookRunExit::Cancelled => JobExit::Cancelled,
    })
}

async fn run(
    State(state): State<AppState>,
    PlainDb(db): PlainDb,
    ApiQuery(q): ApiQuery<IdQuery>,
    ApiJson(body): ApiJson<RunBody>,
) -> Result<Accepted<JobRecord>, ApiError> {
    let concept_id = required_id(&q.id)?.to_string();
    if let Some(args) = &body.args {
        check_run_args(args)?;
    }
    let opts = RunOpts::http(body.as_human).with_args(body.args);
    let id = JobId::new();
    let name = db.name().to_string();
    let hold = state.locks.try_shared(
        &name,
        Holder::job(JobKind::PlaybookRun.into(), id.to_string()),
    )?;
    let plan = JobPlan {
        id,
        kind: JobKind::PlaybookRun,
        database: Some(name),
        holds: vec![hold],
        permit: Some(state.runs.clone()),
    };
    start_cancellable_job(&state, plan, move |ctx| run_work(db, concept_id, opts, ctx))
        .map(Accepted)
}
