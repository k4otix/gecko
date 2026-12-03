//! The route handlers and the query types they share.

use std::future::Future;

use gecko_runtime::RuntimeError;
use schemars::JsonSchema;
use serde::Deserialize;

use crate::error::ApiError;
use crate::extract::{ApiJson, ApiResult};
use crate::locks::HoldGuard;
use crate::openapi::ApiRouter;

#[cfg(feature = "cyber")]
pub mod cyber;
pub mod jobs;
pub mod lifecycle;
pub mod memory_read;
pub mod memory_write;
pub mod playbooks;
pub mod query;
pub mod run;
pub mod sync;
pub mod system;

/// Every route the server serves.
pub fn api() -> ApiRouter {
    let r = run::routes(sync::routes(lifecycle::routes(jobs::routes(
        memory_write::routes(memory_read::routes(query::routes(playbooks::routes(
            system::routes(ApiRouter::new()),
        )))),
    ))));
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
    let task = tokio::spawn(async move {
        let outcome = work.await;
        drop(guard);
        outcome
    });
    match task.await {
        Ok(outcome) => Ok(ApiJson(outcome?)),
        Err(e) => Err(RuntimeError::internal("the request's task failed", e).into()),
    }
}
