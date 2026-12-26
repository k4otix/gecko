//! The observation read routes: the receipts of the calls and checks the host executed.
//! Each reads as `view_as` when given.

use std::num::NonZeroUsize;

use gecko_runtime::{ObservationDetail, ObservationListOpts, ObservationListOutcome};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::db::ReadDb;
use crate::extract::{ApiJson, ApiQuery, ApiResult};
use crate::openapi::{ApiRouter, Op};
use crate::routes::{GRAPH_READ_ERRORS, ID_READ_ERRORS, IdQuery, required_id};

const TAG: &str = "memory";

/// What an observation list page asks for.
#[derive(Deserialize, JsonSchema)]
pub struct ObservationListQuery {
    /// Only the observations recorded in this run.
    pub run_id: Option<String>,
    /// The page size, at most 100; the runtime's default when absent.
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// Adds the observation read routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.get(
        "/api/v1/db/{db}/memory/observations",
        Op {
            id: "listObservations",
            summary: "One page of the actor's own observations, newest first",
            tag: TAG,
            errors: &GRAPH_READ_ERRORS,
        },
        list,
    )
    .get(
        "/api/v1/db/{db}/memory/observation",
        Op {
            id: "getObservation",
            summary: "One observation, for its owner or an actor who sees a belief that \
                      cites it; only the owner gets what a check printed",
            tag: TAG,
            errors: &ID_READ_ERRORS,
        },
        observation,
    )
}

async fn list(
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<ObservationListQuery>,
) -> ApiResult<ObservationListOutcome> {
    let opts = ObservationListOpts {
        run_id: q.run_id,
        limit: q.limit,
        cursor: q.cursor,
    };
    Ok(ApiJson(db.observation_list(opts).await?))
}

async fn observation(
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<IdQuery>,
) -> ApiResult<ObservationDetail> {
    Ok(ApiJson(db.observation(required_id(&q.id)?).await?))
}
