//! The run reads: the run list (the Activity Log) and one run's page, each read as
//! `view_as` when given.

use std::num::NonZeroUsize;

use axum::extract::{FromRequestParts, Path};
use axum::http::request::Parts;
use gecko_runtime::{ActorName, RunDetail, RunListOpts, RunListOutcome, valid_run_id};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::db::ReadDb;
use crate::error::ApiError;
use crate::extract::{ApiJson, ApiQuery, ApiResult};
use crate::openapi::{ApiRouter, DescribeInput, Op, Operation, ParamIn, Schemas};
use crate::routes::{GRAPH_READ_ERRORS, ID_READ_ERRORS};
use crate::state::AppState;

const TAG: &str = "runs";

/// What a run list page asks for. Each filter matches a run's recorded facts, so a
/// run with none recorded matches no filter; they combine with AND.
#[derive(Deserialize, JsonSchema)]
pub struct RunListQuery {
    /// Runs this actor ran.
    pub actor: Option<String>,
    /// Runs of this kind (`executable-doc`, `tool`, `manual`, `sync`, or another an
    /// adapter records); must not be blank.
    pub kind: Option<String>,
    /// Playbook runs of this concept; must not be blank.
    pub concept_id: Option<String>,
    /// The page size, at most 100; 25 when absent.
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page: opaque, and valid only until the server
    /// restarts, for the same database, `view_as` and filters.
    pub cursor: Option<String>,
}

/// The `{run_id}` path segment, decoded and checked before the database is looked up.
pub struct RunIdPath(pub String);

#[derive(Deserialize)]
struct RunIdSegment {
    run_id: String,
}

impl FromRequestParts<AppState> for RunIdPath {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Path(RunIdSegment { run_id }) = Path::<RunIdSegment>::from_request_parts(parts, state)
            .await
            .map_err(|e| ApiError::invalid_input("run_id", e.body_text()))?;
        valid_run_id(&run_id)?;
        Ok(RunIdPath(run_id))
    }
}

impl DescribeInput for RunIdPath {
    fn describe(op: &mut Operation, _schemas: &mut Schemas) {
        op.add_parameter(
            "run_id",
            ParamIn::Path,
            true,
            json!({"type": "string", "description": "The run's id, as a write reported it."}),
        );
    }
}

/// Adds the run read routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.get(
        "/api/v0/db/{db}/runs",
        Op {
            id: "listRuns",
            summary: "One page of the runs the actor can see, newest first, with what \
                      each wrote",
            tag: TAG,
            errors: &GRAPH_READ_ERRORS,
        },
        run_list,
    )
    .get(
        "/api/v0/db/{db}/runs/{run_id}",
        Op {
            id: "getRun",
            summary: "One run and everything it wrote to memory that the actor can see",
            tag: TAG,
            errors: &ID_READ_ERRORS,
        },
        run_detail,
    )
}

async fn run_list(
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<RunListQuery>,
) -> ApiResult<RunListOutcome> {
    let actor = q
        .actor
        .map(ActorName::try_from)
        .transpose()
        .map_err(|e| ApiError::invalid_input("actor", e.to_string()))?;
    let opts = RunListOpts {
        actor,
        kind: q.kind,
        concept_id: q.concept_id,
        limit: q.limit,
        cursor: q.cursor,
    };
    Ok(ApiJson(db.run_list(opts).await?))
}

/// `RunIdPath` comes first so a bad id is refused before `ReadDb` asks TypeDB whether
/// the database exists.
async fn run_detail(
    RunIdPath(run_id): RunIdPath,
    ReadDb { db, .. }: ReadDb,
) -> ApiResult<RunDetail> {
    Ok(ApiJson(db.run_detail(&run_id).await?))
}
