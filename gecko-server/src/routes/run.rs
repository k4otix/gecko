//! The playbook run route, each run a job holding its database shared and one of
//! the server's run permits while it executes.

use std::sync::Arc;

use axum::extract::State;
use gecko_runtime::{Database, Observer, RuntimeError, check_run_args};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::db::PlainDb;
use crate::error::ApiError;
use crate::extract::{ApiJson, ApiQuery};
use crate::jobs::{Accepted, JobId, JobKind, JobPlan, JobRecord, JobResult, start_job};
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
}

/// Adds the run route to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.post(
        "/api/v0/db/{db}/playbooks/run",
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

/// A run's work: executes `concept_id` on `db` with `args`, reporting to `obs`.
async fn run_work(
    db: Database,
    concept_id: String,
    args: Option<Map<String, Value>>,
    obs: Arc<dyn Observer>,
) -> Result<JobResult, RuntimeError> {
    db.with_observer(obs)
        .run_playbook(&concept_id, args.as_ref())
        .await
        .map(JobResult::PlaybookRun)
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
    start_job(&state, plan, move |obs| {
        run_work(db, concept_id, body.args, obs)
    })
    .map(Accepted)
}
