//! The admin TypeQL query route.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use gecko_runtime::{DEFAULT_QUERY_LIMIT, QueryOpts, QueryOutcome};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::db::PlainDb;
use crate::error::{ApiError, ServerErrorCode};
use crate::extract::{ApiJson, ApiResult};
use crate::openapi::{ApiRouter, DescribeInput, Op, Operation, Schemas};
use crate::state::AppState;

/// A read-only TypeQL query.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryBody {
    /// The TypeQL to run in a read transaction.
    pub tql: String,
    /// The most rows or documents to return; at most 1,000, which is also the
    /// default. Zero returns none and reports `truncated` if any matched.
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

/// Admits a request only when `allow_query` is on, else `403 FEATURE_DISABLED`.
/// It reads the server config alone, so it runs before the database is checked.
pub struct QueryEnabled;

impl FromRequestParts<AppState> for QueryEnabled {
    type Rejection = ApiError;

    async fn from_request_parts(
        _parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        QueryEnabled::check(state).map(|()| QueryEnabled)
    }
}

impl QueryEnabled {
    /// `Ok` when the feature is enabled, else the `403 FEATURE_DISABLED` answer.
    pub fn check(state: &AppState) -> Result<(), ApiError> {
        if state.cfg.allow_query {
            return Ok(());
        }
        Err(ApiError::server(
            ServerErrorCode::FeatureDisabled,
            "the admin query route is disabled; set allow_query in the server config",
        ))
    }
}

impl DescribeInput for QueryEnabled {
    fn describe(op: &mut Operation, _schemas: &mut Schemas) {
        op.add_gate(QueryEnabled::check);
    }
}

async fn query(
    _: QueryEnabled,
    PlainDb(db): PlainDb,
    ApiJson(body): ApiJson<QueryBody>,
) -> ApiResult<QueryOutcome> {
    if body.limit.is_some_and(|n| n > DEFAULT_QUERY_LIMIT) {
        return Err(ApiError::invalid_input(
            "limit",
            format!("limit must be at most {DEFAULT_QUERY_LIMIT}"),
        ));
    }
    let opts = QueryOpts { limit: body.limit };
    Ok(ApiJson(db.query(&body.tql, opts).await?))
}
