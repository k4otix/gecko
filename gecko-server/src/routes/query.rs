//! The admin TypeQL query route.

use axum::extract::State;
use gecko_runtime::{DEFAULT_QUERY_LIMIT, QueryOpts, QueryOutcome};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::db::PlainDb;
use crate::error::{ApiError, ServerErrorCode};
use crate::extract::{ApiJson, ApiResult};
use crate::openapi::{ApiRouter, Op};
use crate::state::AppState;

/// A read-only TypeQL query.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryBody {
    /// The TypeQL to run in a read transaction.
    pub tql: String,
    /// The most rows or documents to return; at most 1,000, which is also the
    /// default.
    pub limit: Option<usize>,
}

/// Adds the query route to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.post(
        "/api/v0/db/{db}/query",
        Op {
            id: "query",
            summary: "Run a read-only TypeQL query; served only when `allow_query` is on",
            tag: "query",
            errors: &[
                "INVALID_INPUT",
                "INVALID_JSON",
                "FEATURE_DISABLED",
                "DATABASE_NOT_FOUND",
                "QUERY_ERROR",
                "STORAGE_ERROR",
                "TYPEDB_AUTH_FAILED",
                "TYPEDB_CONNECTION_CONFIG",
            ],
        },
        query,
    )
}

async fn query(
    State(state): State<AppState>,
    PlainDb(db): PlainDb,
    ApiJson(body): ApiJson<QueryBody>,
) -> ApiResult<QueryOutcome> {
    if !state.cfg.allow_query {
        return Err(ApiError::server(
            ServerErrorCode::FeatureDisabled,
            "the admin query route is disabled; set allow_query in the server config",
        ));
    }
    if body.limit.is_some_and(|n| n > DEFAULT_QUERY_LIMIT) {
        return Err(ApiError::invalid_input(
            "limit",
            format!("limit must be at most {DEFAULT_QUERY_LIMIT}"),
        ));
    }
    let opts = QueryOpts { limit: body.limit };
    Ok(ApiJson(db.query(&body.tql, opts).await?))
}
