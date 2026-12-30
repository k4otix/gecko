//! The route handlers and the query types they share.

use std::future::Future;

use gecko_runtime::RuntimeError;
use schemars::JsonSchema;
use serde::Deserialize;
use tracing::Instrument;
use tracing::instrument::WithSubscriber;

use crate::error::ApiError;
use crate::extract::{ApiJson, ApiResult};
use crate::locks::HoldGuard;
use crate::openapi::ApiRouter;

pub mod check;
#[cfg(feature = "cyber")]
pub mod cyber;
pub mod editor;
pub mod jobs;
pub mod knowledge;
pub mod lifecycle;
pub mod memory_audit;
pub mod memory_read;
pub mod memory_write;
pub mod observations;
pub mod playbooks;
pub mod query;
pub mod run;
pub mod runs;
pub mod sync;
pub mod system;

/// Errors every read of one database can answer with.
pub(crate) const READ_ERRORS: [&str; 5] = [
    "INVALID_INPUT",
    "DATABASE_NOT_FOUND",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Errors a read through the graph reader can answer with: a read's, plus
/// `SCHEMA_MISSING` when the database's schema lacks a type the read names.
pub(crate) const GRAPH_READ_ERRORS: [&str; 6] = [
    "INVALID_INPUT",
    "DATABASE_NOT_FOUND",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Errors a graph read addressing one id can answer with.
pub(crate) const ID_READ_ERRORS: [&str; 7] = [
    "INVALID_INPUT",
    "DATABASE_NOT_FOUND",
    "NOT_FOUND",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Every route the server serves.
pub fn api() -> ApiRouter {
    let r = system::routes(ApiRouter::new());
    let r = playbooks::routes(r);
    let r = knowledge::routes(r);
    let r = editor::routes(r);
    let r = query::routes(r);
    let r = memory_read::routes(r);
    let r = memory_audit::routes(r);
    let r = memory_write::routes(r);
    let r = observations::routes(r);
    let r = check::routes(r);
    let r = jobs::routes(r);
    let r = lifecycle::routes(r);
    let r = sync::routes(r);
    let r = run::routes(r);
    let r = runs::routes(r);
    #[cfg(feature = "cyber")]
    let r = cyber::routes(r);
    r
}

/// The `id` query parameter of a route addressing one record.
#[derive(Deserialize, JsonSchema)]
pub struct IdQuery {
    /// The record's identifier.
    pub id: String,
}

/// `id` exactly as given, since the runtime looks ids up verbatim; a blank one is
/// `400 INVALID_INPUT`.
pub fn required_id(id: &str) -> Result<&str, ApiError> {
    if id.trim().is_empty() {
        return Err(ApiError::invalid_input("id", "id must not be blank"));
    }
    Ok(id)
}

/// Runs `work` to completion on its own task with `guard` held, so a dropped
/// connection never cancels it half-way; the hold is released when `work` ends.
pub(crate) async fn run_held<T, F>(guard: HoldGuard, work: F) -> ApiResult<T>
where
    T: Send + 'static,
    F: Future<Output = Result<T, RuntimeError>> + Send + 'static,
{
    let task = tokio::spawn(
        async move {
            let outcome = work.await;
            drop(guard);
            outcome
        }
        .instrument(tracing::Span::current())
        .with_current_subscriber(),
    );
    match task.await {
        Ok(outcome) => Ok(ApiJson(outcome?)),
        Err(e) => Err(RuntimeError::internal("the request's task failed", e).into()),
    }
}
