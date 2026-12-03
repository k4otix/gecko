//! The route handlers and the query types they share.

use schemars::JsonSchema;
use serde::Deserialize;

use crate::error::ApiError;
use crate::openapi::ApiRouter;

pub mod playbooks;
pub mod query;
pub mod system;

/// Every route the server serves.
pub fn api() -> ApiRouter {
    query::routes(playbooks::routes(system::routes(ApiRouter::new())))
}

/// The `id` query parameter of a route addressing one record.
#[derive(Deserialize, JsonSchema)]
pub struct IdQuery {
    /// The record's identifier.
    pub id: String,
}

/// The query's `id`, trimmed; a blank one is `400 INVALID_INPUT`.
pub fn required_id(q: &IdQuery) -> Result<&str, ApiError> {
    let id = q.id.trim();
    if id.is_empty() {
        return Err(ApiError::invalid_input("id", "id must not be blank"));
    }
    Ok(id)
}
