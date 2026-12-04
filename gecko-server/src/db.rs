//! Extractors for the `{db}` path parameter. Each validates the name, and all but
//! [`TargetDb`] check the database exists, before any handle is opened, so a bad
//! name never creates an index lock. Only [`ReadDb`] accepts `view_as`; [`NoViewAs`]
//! refuses it on a route without a `{db}` segment.

use axum::extract::{FromRequestParts, Path};
use axum::http::request::Parts;
use gecko_runtime::policy::validate_database_name;
use gecko_runtime::{ActorName, Database, RuntimeError, WritePolicy};
use serde::Deserialize;
use serde_json::json;

use crate::error::ApiError;
use crate::openapi::{DescribeInput, Operation, ParamIn, Schemas};
use crate::state::AppState;

const VIEW_AS: &str = "view_as";

/// The `{db}` path segment, matched by name so a route may carry other segments.
#[derive(Deserialize)]
struct DbPath {
    db: String,
}

/// The validated `{db}` path segment.
async fn database_name(parts: &mut Parts, state: &AppState) -> Result<String, ApiError> {
    let Path(DbPath { db }) = Path::<DbPath>::from_request_parts(parts, state)
        .await
        .map_err(|e| ApiError::invalid_input("database", e.body_text()))?;
    validate_database_name(&db).map_err(ApiError::from)
}

/// `name`'s existence on the server, or `404 DATABASE_NOT_FOUND`.
async fn existing(state: &AppState, name: &str) -> Result<(), ApiError> {
    let listed = state.rt.databases().await?;
    if listed.databases.iter().any(|d| d == name) {
        Ok(())
    } else {
        Err(
            RuntimeError::database_not_found(name, format!("database {name} does not exist"))
                .into(),
        )
    }
}

/// The `view_as` query value, if the query string has one.
fn view_as(parts: &Parts) -> Result<Option<ActorName>, ApiError> {
    let query = parts.uri.query().unwrap_or("");
    let mut values = form_urlencoded::parse(query.as_bytes())
        .filter(|(k, _)| k == VIEW_AS)
        .map(|(_, v)| v.into_owned());
    let Some(raw) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ApiError::invalid_input(
            VIEW_AS,
            "view_as must be given at most once",
        ));
    }
    ActorName::try_from(raw)
        .map(Some)
        .map_err(|e| ApiError::invalid_input(VIEW_AS, e.to_string()))
}

/// Refuses a `view_as` query parameter on a route that does not read as another actor.
fn refuse_view_as(parts: &Parts) -> Result<(), ApiError> {
    let query = parts.uri.query().unwrap_or("");
    if form_urlencoded::parse(query.as_bytes()).any(|(k, _)| k == VIEW_AS) {
        return Err(ApiError::invalid_input(
            VIEW_AS,
            "this route does not accept view_as",
        ));
    }
    Ok(())
}

fn describe_db_path(op: &mut Operation) {
    op.add_parameter("db", ParamIn::Path, true, json!({"type": "string"}));
}

/// An existing database for a read that may be scoped to another actor's view.
pub struct ReadDb {
    pub db: Database,
    pub view_as: Option<ActorName>,
}

impl FromRequestParts<AppState> for ReadDb {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let name = database_name(parts, state).await?;
        let view_as = view_as(parts)?;
        existing(state, &name).await?;
        let mut db = state.rt.database(name);
        if let Some(actor) = &view_as {
            db = db.with_actor(actor.clone());
        }
        Ok(ReadDb { db, view_as })
    }
}

impl DescribeInput for ReadDb {
    fn describe(op: &mut Operation, _schemas: &mut Schemas) {
        describe_db_path(op);
        op.add_parameter(
            VIEW_AS,
            ParamIn::Query,
            false,
            json!({"type": "string", "description": "Read as this actor instead of the configured one."}),
        );
    }
}

/// An existing database for a read that takes no `view_as`.
pub struct PlainDb(pub Database);

impl FromRequestParts<AppState> for PlainDb {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let name = database_name(parts, state).await?;
        refuse_view_as(parts)?;
        existing(state, &name).await?;
        Ok(PlainDb(state.rt.database(name)))
    }
}

impl DescribeInput for PlainDb {
    fn describe(op: &mut Operation, _schemas: &mut Schemas) {
        describe_db_path(op);
    }
}

/// An existing database for a write, as the configured actor with an unrestricted
/// write policy.
pub struct WriteDb(pub Database);

impl FromRequestParts<AppState> for WriteDb {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let name = database_name(parts, state).await?;
        refuse_view_as(parts)?;
        existing(state, &name).await?;
        Ok(WriteDb(
            state
                .rt
                .database(name)
                .with_write_policy(WritePolicy::Unrestricted),
        ))
    }
}

impl DescribeInput for WriteDb {
    fn describe(op: &mut Operation, _schemas: &mut Schemas) {
        describe_db_path(op);
    }
}

/// Admits a request whose query string has no `view_as`, for a route that names no
/// `{db}` path segment yet does not read as another actor.
pub struct NoViewAs;

impl FromRequestParts<AppState> for NoViewAs {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        refuse_view_as(parts)?;
        Ok(NoViewAs)
    }
}

impl DescribeInput for NoViewAs {
    fn describe(_op: &mut Operation, _schemas: &mut Schemas) {}
}

/// A validated database name that may not exist yet, for routes that create it.
pub struct TargetDb(pub String);

impl FromRequestParts<AppState> for TargetDb {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let name = database_name(parts, state).await?;
        refuse_view_as(parts)?;
        Ok(TargetDb(name))
    }
}

impl DescribeInput for TargetDb {
    fn describe(op: &mut Operation, _schemas: &mut Schemas) {
        describe_db_path(op);
    }
}
