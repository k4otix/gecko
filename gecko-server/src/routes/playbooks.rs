//! Playbook discovery routes.

use std::num::NonZeroUsize;

use gecko_runtime::{PlaybookDetail, PlaybookListOpts, PlaybookListOutcome};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::db::PlainDb;
use crate::extract::{ApiJson, ApiQuery, ApiResult};
use crate::openapi::{ApiRouter, Op};
use crate::routes::{IdQuery, required_id};

const TAG: &str = "playbooks";

/// What a playbook list page asks for.
#[derive(Deserialize, JsonSchema)]
pub struct PlaybookListQuery {
    /// Only the playbooks this bundle contains.
    pub bundle: Option<String>,
    /// The page size; the runtime's default when absent.
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// Adds the playbook routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.get(
        "/api/v0/db/{db}/playbooks",
        Op {
            id: "listPlaybooks",
            summary: "One page of the playbooks `run` accepts, in concept id order",
            tag: TAG,
            errors: &[
                "INVALID_INPUT",
                "DATABASE_NOT_FOUND",
                "STORAGE_ERROR",
                "TYPEDB_AUTH_FAILED",
                "TYPEDB_CONNECTION_CONFIG",
            ],
        },
        list,
    )
    .get(
        "/api/v0/db/{db}/playbook",
        Op {
            id: "getPlaybook",
            summary: "One playbook with its markdown body",
            tag: TAG,
            errors: &[
                "INVALID_INPUT",
                "DATABASE_NOT_FOUND",
                "NOT_FOUND",
                "CONCEPT_RETIRED",
                "NOT_EXECUTABLE",
                "STORAGE_ERROR",
                "TYPEDB_AUTH_FAILED",
                "TYPEDB_CONNECTION_CONFIG",
            ],
        },
        get,
    )
}

async fn list(
    PlainDb(db): PlainDb,
    ApiQuery(q): ApiQuery<PlaybookListQuery>,
) -> ApiResult<PlaybookListOutcome> {
    let opts = PlaybookListOpts {
        bundle: q.bundle,
        limit: q.limit,
        cursor: q.cursor,
        ..PlaybookListOpts::default()
    };
    Ok(ApiJson(db.playbook_list(opts).await?))
}

async fn get(PlainDb(db): PlainDb, ApiQuery(q): ApiQuery<IdQuery>) -> ApiResult<PlaybookDetail> {
    Ok(ApiJson(db.playbook(required_id(&q.id)?).await?))
}
