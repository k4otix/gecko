//! A localhost HTTP API over `gecko-runtime`.

#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod config;
pub mod db;
pub mod error;
pub mod extract;
pub mod jobs;
pub mod locks;
pub mod openapi;
#[cfg(test)]
pub(crate) mod prop;
pub mod routes;
pub mod security;
pub mod state;
pub mod token;

use axum::Router;
use axum::http::Method;

use crate::openapi::OpenApi;
use crate::state::AppState;

/// The whole server: every route with its fallbacks, behind the security layers.
pub fn app(state: AppState) -> Router {
    let router = routes::api()
        .finish()
        .router
        .fallback(extract::fallback)
        .method_not_allowed_fallback(extract::method_not_allowed)
        .with_state(state.clone());
    security::secure(router, &state)
}

/// The OpenAPI document of every route [`app`] serves.
pub fn openapi() -> OpenApi {
    routes::api().finish().doc
}

/// Every method and path [`app`] serves, in registration order.
pub fn registered_routes() -> Vec<(Method, &'static str)> {
    routes::api().finish().routes
}
