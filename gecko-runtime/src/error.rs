//! The runtime's typed error and its wire form.
//!
//! [`RuntimeError`] classifies every failure by a typed match, never by message
//! text, and keeps the underlying error as its `source`. Its `Display` is the full
//! human message a caller prints, so a caller that prints `{err}` loses no cause and
//! repeats none. [`RuntimeError::to_envelope`] turns it into the [`ErrorEnvelope`] a
//! machine consumer reads.

use std::error::Error as StdError;

use gecko_engine::db::router::DbError;
use gecko_engine::db::surface::BeliefTierChange;
use gecko_extension_api::{BeliefState, EndedBelief, EndedState, MissingIds};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::TypedbMode;

/// A boxed underlying error kept as a [`RuntimeError`] source.
pub type BoxError = Box<dyn StdError + Send + Sync + 'static>;

/// Stable machine-readable error classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ErrorCode {
    InvalidInput,
    ConfigError,
    NotFound,
    DatabaseNotFound,
    ReservedDatabase,
    ConceptRetired,
    NotExecutable,
    ConceptIdCollision,
    BeliefTierWrite,
    EntrenchmentViolation,
    LedgerContended,
    PermissionStale,
    FileChanged,
    TypeChangeReferenced,
    TypeChangeShared,
    InvalidTimeout,
    SchemaError,
    SchemaMissing,
    TypedbUnreachable,
    TypedbAuthFailed,
    TypedbConnectionConfig,
    OrchestratorError,
    QueryError,
    StorageError,
    IoError,
    Internal,
}

impl std::fmt::Display for ErrorCode {
    /// The name the code has in JSON.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.serialize(f)
    }
}

impl ErrorCode {
    /// The SCREAMING_SNAKE_CASE wire name of this error class.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidInput => "INVALID_INPUT",
            ErrorCode::ConfigError => "CONFIG_ERROR",
            ErrorCode::NotFound => "NOT_FOUND",
            ErrorCode::DatabaseNotFound => "DATABASE_NOT_FOUND",
            ErrorCode::ReservedDatabase => "RESERVED_DATABASE",
            ErrorCode::ConceptRetired => "CONCEPT_RETIRED",
            ErrorCode::NotExecutable => "NOT_EXECUTABLE",
            ErrorCode::ConceptIdCollision => "CONCEPT_ID_COLLISION",
            ErrorCode::BeliefTierWrite => "BELIEF_TIER_WRITE",
            ErrorCode::EntrenchmentViolation => "ENTRENCHMENT_VIOLATION",
            ErrorCode::LedgerContended => "LEDGER_CONTENDED",
            ErrorCode::PermissionStale => "PERMISSION_STALE",
            ErrorCode::FileChanged => "FILE_CHANGED",
            ErrorCode::TypeChangeReferenced => "TYPE_CHANGE_REFERENCED",
            ErrorCode::TypeChangeShared => "TYPE_CHANGE_SHARED",
            ErrorCode::InvalidTimeout => "INVALID_TIMEOUT",
            ErrorCode::SchemaError => "SCHEMA_ERROR",
            ErrorCode::SchemaMissing => "SCHEMA_MISSING",
            ErrorCode::TypedbUnreachable => "TYPEDB_UNREACHABLE",
            ErrorCode::TypedbAuthFailed => "TYPEDB_AUTH_FAILED",
            ErrorCode::TypedbConnectionConfig => "TYPEDB_CONNECTION_CONFIG",
            ErrorCode::OrchestratorError => "ORCHESTRATOR_ERROR",
            ErrorCode::QueryError => "QUERY_ERROR",
            ErrorCode::StorageError => "STORAGE_ERROR",
            ErrorCode::IoError => "IO_ERROR",
            ErrorCode::Internal => "INTERNAL",
        }
    }

    /// The HTTP status a server answers with for this error class.
    pub fn http_status(self) -> u16 {
        match self {
            ErrorCode::InvalidInput | ErrorCode::InvalidTimeout | ErrorCode::QueryError => 400,
            ErrorCode::ReservedDatabase => 403,
            ErrorCode::NotFound | ErrorCode::DatabaseNotFound => 404,
            ErrorCode::ConceptRetired
            | ErrorCode::ConceptIdCollision
            | ErrorCode::BeliefTierWrite
            | ErrorCode::EntrenchmentViolation
            | ErrorCode::LedgerContended
            | ErrorCode::PermissionStale
            | ErrorCode::FileChanged
            | ErrorCode::TypeChangeReferenced
            | ErrorCode::TypeChangeShared
            | ErrorCode::SchemaMissing => 409,
            ErrorCode::NotExecutable => 422,
            ErrorCode::TypedbAuthFailed => 502,
            ErrorCode::TypedbUnreachable => 503,
            ErrorCode::ConfigError
            | ErrorCode::SchemaError
            | ErrorCode::TypedbConnectionConfig
            | ErrorCode::OrchestratorError
            | ErrorCode::StorageError
            | ErrorCode::IoError
            | ErrorCode::Internal => 500,
        }
    }
}

/// The wire form of a [`RuntimeError`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ErrorEnvelope {
    pub code: ErrorCode,
    /// The input or config field the error is about, when there is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub message: String,
    /// Structured data the message alone would lose.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

/// Why a runtime operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RuntimeError {
    /// A per-call input is unusable.
    #[error("{message}")]
    InvalidInput { field: String, message: String },

    /// The input `field` names ids that match no `resource` the caller can see.
    #[error("{message}")]
    InputNotFound {
        field: &'static str,
        resource: &'static str,
        ids: MissingIds,
        message: String,
    },

    /// The operation cannot act on what the input `field` names; `ended` is the belief
    /// that is no longer current, when that is why.
    #[error("{message}")]
    InputRefused {
        field: &'static str,
        message: String,
        ended: Option<Box<EndedBelief>>,
    },

    /// `gecko.toml` or another configuration source is unusable. `field` names the
    /// offending key when one is to blame.
    #[error("{message}")]
    Config {
        field: Option<String>,
        message: String,
        #[source]
        source: Option<BoxError>,
    },

    /// A named resource does not exist.
    #[error("{message}")]
    NotFound {
        resource: String,
        id: String,
        message: String,
    },

    /// The target database does not exist. `message` says what the operation
    /// needed it for.
    #[error("{message}")]
    DatabaseNotFound { database: String, message: String },

    /// The target database is the reserved `gecko` database. `context` is the
    /// operation that was refused.
    #[error("{}", prefixed(.context.as_deref(), &.source.to_string()))]
    ReservedDatabase {
        database: String,
        context: Option<String>,
        #[source]
        source: DbError,
    },

    /// The concept carries `retired-at` and cannot run.
    #[error("concept `{concept_id}` is retired (since {since})")]
    ConceptRetired { concept_id: String, since: String },

    /// The concept has no executable code block.
    #[error("{message}")]
    NotExecutable { concept_id: String, message: String },

    /// A sync shipped concept IDs another bundle of the database already holds.
    /// `ids` pairs each colliding ID with the bundle holding it.
    #[error("{message}")]
    ConceptIdCollision {
        bundle: String,
        ids: Vec<(String, Option<String>)>,
        message: String,
        #[source]
        source: DbError,
    },

    /// A sync changed the belief tier and was refused. `context` is the operation
    /// that was refused.
    #[error("{}", prefixed(.context.as_deref(), &.source.to_string()))]
    BeliefTierWrite {
        changes: Vec<BeliefTierChange>,
        context: Option<String>,
        #[source]
        source: DbError,
    },

    /// A sync changed the type of concepts a belief edge references. `ids` holds
    /// (concept id, stored type, new type).
    #[error("{}", prefixed(.context.as_deref(), &.source.to_string()))]
    TypeChangeReferenced {
        ids: Vec<(String, String, String)>,
        context: Option<String>,
        #[source]
        source: DbError,
    },

    /// A sync changed the type of concepts another bundle also contains. `ids` holds
    /// (concept id, stored type, new type).
    #[error("{}", prefixed(.context.as_deref(), &.source.to_string()))]
    TypeChangeShared {
        ids: Vec<(String, String, String)>,
        context: Option<String>,
        #[source]
        source: DbError,
    },

    /// A concept's `timeout-ms` is not one integer in `1..=max`. `value` is the
    /// offending value as given or stored.
    #[error("{message}")]
    InvalidTimeout {
        concept_id: String,
        value: Value,
        max: u64,
        message: String,
        #[source]
        source: Option<BoxError>,
    },

    /// A schema failed to check or apply.
    #[error("{message}")]
    Schema {
        message: String,
        #[source]
        source: Option<BoxError>,
    },

    /// The database's schema lacks a type the operation needs, or defines it other
    /// than declared. `label` names the type when known. `earlier_memory` is true when the
    /// database was found to hold the memory of an earlier version, and false when that is
    /// not known.
    #[error("{message}")]
    SchemaMissing {
        database: String,
        label: Option<String>,
        earlier_memory: bool,
        message: String,
    },

    /// The TypeDB server could not be reached. `orchestrated_hint` is set only in
    /// [`TypedbMode::Orchestrated`], where the server is one `gecko up` starts.
    /// `context` is the operation that was attempting to connect.
    #[error("{}", unreachable_message(.address, *.orchestrated_hint, .context.as_deref(), .source))]
    TypeDbUnreachable {
        address: String,
        orchestrated_hint: bool,
        context: Option<String>,
        #[source]
        source: DbError,
    },

    /// The server was reached and refused the credentials. `context` is the
    /// operation that was attempting to connect.
    #[error("{}", prefixed(.context.as_deref(), &.source.to_string()))]
    TypeDbAuthFailed {
        address: String,
        context: Option<String>,
        #[source]
        source: DbError,
    },

    /// The connection settings are unusable.
    #[error("{message}")]
    TypeDbConnectionConfig {
        message: String,
        #[source]
        source: DbError,
    },

    /// Managing the TypeDB server process failed.
    #[error("{message}")]
    Orchestrator {
        message: String,
        #[source]
        source: Option<BoxError>,
    },

    /// A query failed.
    #[error("{message}")]
    Query {
        message: String,
        #[source]
        source: Option<BoxError>,
    },

    /// A write would let a less entrenched belief replace or remove a more
    /// entrenched one (invariant 7).
    #[error("{message}")]
    EntrenchmentViolation { message: String },

    /// Another write reached the memory first on every attempt. Nothing was written, so
    /// the caller may send the same request again.
    #[error("{message}")]
    LedgerContended { message: String },

    /// What a person approved is no longer what would run: the playbook or the connection
    /// changed after they were shown it. Nothing was approved.
    #[error("{message}")]
    PermissionStale { message: String },

    /// A file is not the one its writer read, or one is there that they did not expect; nothing
    /// was written.
    #[error("{message}")]
    FileChanged { message: String },

    /// A read or write against the graph failed.
    #[error("{message}")]
    Storage {
        message: String,
        #[source]
        source: Option<BoxError>,
    },

    /// A filesystem or download operation failed.
    #[error("{message}")]
    Io {
        message: String,
        #[source]
        source: Option<BoxError>,
    },

    /// An invariant of the runtime itself failed.
    #[error("{message}")]
    Internal {
        message: String,
        #[source]
        source: Option<BoxError>,
    },
}

/// `context: text`, or just `text` when there is no context.
fn prefixed(context: Option<&str>, text: &str) -> String {
    match context {
        Some(c) => format!("{c}: {text}"),
        None => text.to_string(),
    }
}

/// The human message of an unreachable server: the `gecko up` hint when the server
/// is the orchestrated one, then the failing operation, then the driver's cause.
fn unreachable_message(
    address: &str,
    orchestrated_hint: bool,
    context: Option<&str>,
    source: &DbError,
) -> String {
    let cause = prefixed(context, &source.to_string());
    if orchestrated_hint {
        format!(
            "could not reach the orchestrated TypeDB at '{address}' — run `gecko up` first \
             to start it (or set `[typedb] mode` to external/compose): {cause}"
        )
    } else {
        cause
    }
}

/// Joins an operation `context` and the `cause` it failed on into one message.
fn with_context(context: &str, cause: &dyn StdError) -> String {
    format!("{context}: {cause}")
}

impl RuntimeError {
    /// A configuration error whose message is `context: cause`.
    pub fn config(
        field: Option<&str>,
        context: &str,
        cause: impl StdError + Send + Sync + 'static,
    ) -> Self {
        RuntimeError::Config {
            field: field.map(str::to_string),
            message: with_context(context, &cause),
            source: Some(Box::new(cause)),
        }
    }

    /// A configuration error with no underlying cause.
    pub fn config_message(field: Option<&str>, message: impl Into<String>) -> Self {
        RuntimeError::Config {
            field: field.map(str::to_string),
            message: message.into(),
            source: None,
        }
    }

    /// A schema error whose message is `context: cause`.
    pub fn schema(context: &str, cause: impl StdError + Send + Sync + 'static) -> Self {
        RuntimeError::Schema {
            message: with_context(context, &cause),
            source: Some(Box::new(cause)),
        }
    }

    /// A storage error whose message is `context: cause`.
    pub fn storage(context: &str, cause: impl StdError + Send + Sync + 'static) -> Self {
        RuntimeError::Storage {
            message: with_context(context, &cause),
            source: Some(Box::new(cause)),
        }
    }

    /// An I/O error whose message is `context: cause`.
    pub fn io(context: &str, cause: impl StdError + Send + Sync + 'static) -> Self {
        RuntimeError::Io {
            message: with_context(context, &cause),
            source: Some(Box::new(cause)),
        }
    }

    /// An I/O error with no underlying cause.
    pub fn io_message(message: impl Into<String>) -> Self {
        RuntimeError::Io {
            message: message.into(),
            source: None,
        }
    }

    /// An internal error whose message is `context: cause`.
    pub fn internal(context: &str, cause: impl StdError + Send + Sync + 'static) -> Self {
        RuntimeError::Internal {
            message: with_context(context, &cause),
            source: Some(Box::new(cause)),
        }
    }

    /// Classifies a database error by its variant. `context` names the failing
    /// operation and prefixes the message; `address` is the server the router was
    /// connecting to.
    pub(crate) fn from_db(err: DbError, address: &str, context: Option<&str>) -> Self {
        let message = |e: &DbError| prefixed(context, &e.to_string());
        match err {
            DbError::Unreachable(_) => RuntimeError::TypeDbUnreachable {
                address: address.to_string(),
                orchestrated_hint: false,
                context: context.map(str::to_string),
                source: err,
            },
            DbError::Auth(_) => RuntimeError::TypeDbAuthFailed {
                address: address.to_string(),
                context: context.map(str::to_string),
                source: err,
            },
            DbError::ConnectionConfig(_) => RuntimeError::TypeDbConnectionConfig {
                message: message(&err),
                source: err,
            },
            DbError::ReservedDatabase { ref name } => RuntimeError::ReservedDatabase {
                database: name.clone(),
                context: context.map(str::to_string),
                source: err,
            },
            DbError::Admin(_) | DbError::Transaction(_) => RuntimeError::Storage {
                message: message(&err),
                source: Some(Box::new(err)),
            },
            DbError::Schema(_) | DbError::SchemaRefused(_) => RuntimeError::Schema {
                message: message(&err),
                source: Some(Box::new(err)),
            },
            DbError::Query(_) => RuntimeError::Query {
                message: message(&err),
                source: Some(Box::new(err)),
            },
            DbError::ConceptIdCollision {
                ref bundle,
                ref ids,
            } => RuntimeError::ConceptIdCollision {
                bundle: bundle.clone(),
                ids: ids.clone(),
                message: message(&err),
                source: err,
            },
            DbError::BeliefTierWrite { ref changes } => RuntimeError::BeliefTierWrite {
                changes: changes.clone(),
                context: context.map(str::to_string),
                source: err,
            },
            DbError::TypeChangeReferenced { ref ids } => RuntimeError::TypeChangeReferenced {
                ids: ids.clone(),
                context: context.map(str::to_string),
                source: err,
            },
            DbError::TypeChangeShared { ref ids } => RuntimeError::TypeChangeShared {
                ids: ids.clone(),
                context: context.map(str::to_string),
                source: err,
            },
            DbError::InvalidTimeout {
                ref concept_id,
                value,
            } => RuntimeError::InvalidTimeout {
                concept_id: concept_id.clone(),
                value: Value::from(value),
                max: gecko_engine::sandbox::wasm_executor::MAX_TIMEOUT_MS,
                message: message(&err),
                source: Some(Box::new(err)),
            },
            DbError::DuplicateConceptId { .. } => RuntimeError::InvalidInput {
                field: "concept_id".to_string(),
                message: message(&err),
            },
        }
    }

    /// A missing-database error whose `message` says what the operation needed the
    /// database for.
    pub fn database_not_found(database: &str, message: impl Into<String>) -> Self {
        RuntimeError::DatabaseNotFound {
            database: database.to_string(),
            message: message.into(),
        }
    }

    /// Names the input `from` as `to`, for a surface that calls it something else.
    pub fn with_field_renamed(mut self, from: &str, to: &'static str) -> Self {
        match &mut self {
            RuntimeError::InvalidInput { field, .. } if field == from => *field = to.to_string(),
            RuntimeError::InputNotFound { field, .. }
            | RuntimeError::InputRefused { field, .. }
                if *field == from =>
            {
                *field = to;
            }
            _ => {}
        }
        self
    }

    /// Prefixes the message with the `outer` operation that failed, keeping the
    /// variant and its data. [`RuntimeError::ConceptRetired`] is returned unchanged:
    /// its message is complete on its own.
    pub fn context(self, outer: &str) -> Self {
        let wrap = |message: String| format!("{outer}: {message}");
        let nest = |context: Option<String>| {
            Some(match context {
                Some(inner) => format!("{outer}: {inner}"),
                None => outer.to_string(),
            })
        };
        use RuntimeError as E;
        match self {
            E::InvalidInput { field, message } => E::InvalidInput {
                field,
                message: wrap(message),
            },
            E::InputNotFound {
                field,
                resource,
                ids,
                message,
            } => E::InputNotFound {
                field,
                resource,
                ids,
                message: wrap(message),
            },
            E::InputRefused {
                field,
                message,
                ended,
            } => E::InputRefused {
                field,
                message: wrap(message),
                ended,
            },
            E::Config {
                field,
                message,
                source,
            } => E::Config {
                field,
                message: wrap(message),
                source,
            },
            E::NotFound {
                resource,
                id,
                message,
            } => E::NotFound {
                resource,
                id,
                message: wrap(message),
            },
            E::DatabaseNotFound { database, message } => E::DatabaseNotFound {
                database,
                message: wrap(message),
            },
            E::EntrenchmentViolation { message } => E::EntrenchmentViolation {
                message: wrap(message),
            },
            E::LedgerContended { message } => E::LedgerContended {
                message: wrap(message),
            },
            E::PermissionStale { message } => E::PermissionStale {
                message: wrap(message),
            },
            E::FileChanged { message } => E::FileChanged {
                message: wrap(message),
            },
            E::ReservedDatabase {
                database,
                context,
                source,
            } => E::ReservedDatabase {
                database,
                context: nest(context),
                source,
            },
            retired @ E::ConceptRetired { .. } => retired,
            E::NotExecutable {
                concept_id,
                message,
            } => E::NotExecutable {
                concept_id,
                message: wrap(message),
            },
            E::ConceptIdCollision {
                bundle,
                ids,
                message,
                source,
            } => E::ConceptIdCollision {
                bundle,
                ids,
                message: wrap(message),
                source,
            },
            E::BeliefTierWrite {
                changes,
                context,
                source,
            } => E::BeliefTierWrite {
                changes,
                context: nest(context),
                source,
            },
            E::TypeChangeReferenced {
                ids,
                context,
                source,
            } => E::TypeChangeReferenced {
                ids,
                context: nest(context),
                source,
            },
            E::TypeChangeShared {
                ids,
                context,
                source,
            } => E::TypeChangeShared {
                ids,
                context: nest(context),
                source,
            },
            E::InvalidTimeout {
                concept_id,
                value,
                max,
                message,
                source,
            } => E::InvalidTimeout {
                concept_id,
                value,
                max,
                message: wrap(message),
                source,
            },
            E::Schema { message, source } => E::Schema {
                message: wrap(message),
                source,
            },
            E::SchemaMissing {
                database,
                label,
                earlier_memory,
                message,
            } => E::SchemaMissing {
                database,
                label,
                earlier_memory,
                message: wrap(message),
            },
            E::TypeDbUnreachable {
                address,
                orchestrated_hint,
                context,
                source,
            } => E::TypeDbUnreachable {
                address,
                orchestrated_hint,
                context: nest(context),
                source,
            },
            E::TypeDbAuthFailed {
                address,
                context,
                source,
            } => E::TypeDbAuthFailed {
                address,
                context: nest(context),
                source,
            },
            E::TypeDbConnectionConfig { message, source } => E::TypeDbConnectionConfig {
                message: wrap(message),
                source,
            },
            E::Orchestrator { message, source } => E::Orchestrator {
                message: wrap(message),
                source,
            },
            E::Query { message, source } => E::Query {
                message: wrap(message),
                source,
            },
            E::Storage { message, source } => E::Storage {
                message: wrap(message),
                source,
            },
            E::Io { message, source } => E::Io {
                message: wrap(message),
                source,
            },
            E::Internal { message, source } => E::Internal {
                message: wrap(message),
                source,
            },
        }
    }

    /// Marks an unreachable-server error as one `gecko up` can fix when the TypeDB
    /// run mode is [`TypedbMode::Orchestrated`]; any other error is returned as is.
    pub fn with_typedb_mode(self, mode: TypedbMode) -> Self {
        match self {
            RuntimeError::TypeDbUnreachable {
                address,
                context,
                source,
                ..
            } => RuntimeError::TypeDbUnreachable {
                address,
                orchestrated_hint: mode == TypedbMode::Orchestrated,
                context,
                source,
            },
            other => other,
        }
    }

    /// The stable machine-readable code of this error, without allocating an envelope.
    pub fn code(&self) -> ErrorCode {
        match self {
            RuntimeError::InvalidInput { .. } | RuntimeError::InputRefused { .. } => {
                ErrorCode::InvalidInput
            }
            RuntimeError::Config { .. } => ErrorCode::ConfigError,
            RuntimeError::InputNotFound { .. } | RuntimeError::NotFound { .. } => {
                ErrorCode::NotFound
            }
            RuntimeError::DatabaseNotFound { .. } => ErrorCode::DatabaseNotFound,
            RuntimeError::ReservedDatabase { .. } => ErrorCode::ReservedDatabase,
            RuntimeError::ConceptRetired { .. } => ErrorCode::ConceptRetired,
            RuntimeError::NotExecutable { .. } => ErrorCode::NotExecutable,
            RuntimeError::ConceptIdCollision { .. } => ErrorCode::ConceptIdCollision,
            RuntimeError::BeliefTierWrite { .. } => ErrorCode::BeliefTierWrite,
            RuntimeError::TypeChangeReferenced { .. } => ErrorCode::TypeChangeReferenced,
            RuntimeError::TypeChangeShared { .. } => ErrorCode::TypeChangeShared,
            RuntimeError::InvalidTimeout { .. } => ErrorCode::InvalidTimeout,
            RuntimeError::Schema { .. } => ErrorCode::SchemaError,
            RuntimeError::SchemaMissing { .. } => ErrorCode::SchemaMissing,
            RuntimeError::TypeDbUnreachable { .. } => ErrorCode::TypedbUnreachable,
            RuntimeError::TypeDbAuthFailed { .. } => ErrorCode::TypedbAuthFailed,
            RuntimeError::TypeDbConnectionConfig { .. } => ErrorCode::TypedbConnectionConfig,
            RuntimeError::Orchestrator { .. } => ErrorCode::OrchestratorError,
            RuntimeError::Query { .. } => ErrorCode::QueryError,
            RuntimeError::EntrenchmentViolation { .. } => ErrorCode::EntrenchmentViolation,
            RuntimeError::LedgerContended { .. } => ErrorCode::LedgerContended,
            RuntimeError::PermissionStale { .. } => ErrorCode::PermissionStale,
            RuntimeError::FileChanged { .. } => ErrorCode::FileChanged,
            RuntimeError::Storage { .. } => ErrorCode::StorageError,
            RuntimeError::Io { .. } => ErrorCode::IoError,
            RuntimeError::Internal { .. } => ErrorCode::Internal,
        }
    }

    /// The wire form of this error.
    pub fn to_envelope(&self) -> ErrorEnvelope {
        let (code, field, details) = match self {
            RuntimeError::InvalidInput { field, .. } => {
                (ErrorCode::InvalidInput, Some(field.clone()), None)
            }
            RuntimeError::Config { field, .. } => (ErrorCode::ConfigError, field.clone(), None),
            RuntimeError::InputNotFound {
                field,
                resource,
                ids,
                ..
            } => (
                ErrorCode::NotFound,
                Some(field.to_string()),
                Some(json!({
                    "resource": resource,
                    "id": ids.first(),
                    "ids": ids.iter().collect::<Vec<_>>(),
                })),
            ),
            RuntimeError::InputRefused { field, ended, .. } => (
                ErrorCode::InvalidInput,
                Some(field.to_string()),
                ended.as_deref().map(ended_details),
            ),
            RuntimeError::NotFound { resource, id, .. } => (
                ErrorCode::NotFound,
                None,
                Some(json!({ "resource": resource, "id": id })),
            ),
            RuntimeError::DatabaseNotFound { database, .. } => (
                ErrorCode::DatabaseNotFound,
                Some("database".to_string()),
                Some(json!({ "database": database })),
            ),
            RuntimeError::ReservedDatabase { database, .. } => (
                ErrorCode::ReservedDatabase,
                Some("database".to_string()),
                Some(json!({ "database": database })),
            ),
            RuntimeError::ConceptRetired { concept_id, since } => (
                ErrorCode::ConceptRetired,
                Some("concept_id".to_string()),
                Some(json!({ "concept_id": concept_id, "since": since })),
            ),
            RuntimeError::NotExecutable { concept_id, .. } => (
                ErrorCode::NotExecutable,
                Some("concept_id".to_string()),
                Some(json!({ "concept_id": concept_id })),
            ),
            RuntimeError::ConceptIdCollision { bundle, ids, .. } => {
                let collisions: Vec<Value> = ids
                    .iter()
                    .map(|(id, holder)| json!({ "id": id, "bundle": holder }))
                    .collect();
                (
                    ErrorCode::ConceptIdCollision,
                    None,
                    Some(json!({ "bundle": bundle, "collisions": collisions })),
                )
            }
            RuntimeError::BeliefTierWrite { changes, .. } => (
                ErrorCode::BeliefTierWrite,
                None,
                Some(json!({ "changes": changes })),
            ),
            RuntimeError::TypeChangeReferenced { ids, .. } => (
                ErrorCode::TypeChangeReferenced,
                None,
                Some(json!({ "concepts": type_changes(ids) })),
            ),
            RuntimeError::TypeChangeShared { ids, .. } => (
                ErrorCode::TypeChangeShared,
                None,
                Some(json!({ "concepts": type_changes(ids) })),
            ),
            RuntimeError::InvalidTimeout {
                concept_id,
                value,
                max,
                ..
            } => (
                ErrorCode::InvalidTimeout,
                Some("timeout_ms".to_string()),
                Some(json!({ "concept_id": concept_id, "value": value, "max": max })),
            ),
            RuntimeError::Schema { .. } => (ErrorCode::SchemaError, None, None),
            RuntimeError::SchemaMissing {
                database,
                label,
                earlier_memory,
                ..
            } => {
                let mut details = json!({ "database": database });
                if let Some(label) = label {
                    details["label"] = json!(label);
                }
                if *earlier_memory {
                    details["earlier_memory"] = json!(true);
                }
                (ErrorCode::SchemaMissing, None, Some(details))
            }
            RuntimeError::TypeDbUnreachable {
                address,
                orchestrated_hint,
                ..
            } => (
                ErrorCode::TypedbUnreachable,
                None,
                Some(json!({ "address": address, "orchestrated_hint": orchestrated_hint })),
            ),
            RuntimeError::TypeDbAuthFailed { address, .. } => (
                ErrorCode::TypedbAuthFailed,
                None,
                Some(json!({ "address": address })),
            ),
            RuntimeError::TypeDbConnectionConfig { .. } => {
                (ErrorCode::TypedbConnectionConfig, None, None)
            }
            RuntimeError::Orchestrator { .. } => (ErrorCode::OrchestratorError, None, None),
            RuntimeError::Query { .. } => (ErrorCode::QueryError, None, None),
            RuntimeError::EntrenchmentViolation { .. } => {
                (ErrorCode::EntrenchmentViolation, None, None)
            }
            RuntimeError::LedgerContended { .. } => (ErrorCode::LedgerContended, None, None),
            RuntimeError::PermissionStale { .. } => (ErrorCode::PermissionStale, None, None),
            RuntimeError::FileChanged { .. } => (ErrorCode::FileChanged, None, None),
            RuntimeError::Storage { .. } => (ErrorCode::StorageError, None, None),
            RuntimeError::Io { .. } => (ErrorCode::IoError, None, None),
            RuntimeError::Internal { .. } => (ErrorCode::Internal, None, None),
        };
        ErrorEnvelope {
            code,
            field,
            message: self.to_string(),
            details,
        }
    }
}

impl From<gecko_engine::sandbox::mem_host::request::MemInputError> for RuntimeError {
    fn from(e: gecko_engine::sandbox::mem_host::request::MemInputError) -> Self {
        RuntimeError::InvalidInput {
            field: e.field,
            message: e.message,
        }
    }
}

/// Renders (concept id, stored type, new type) triples as JSON objects.
fn type_changes(ids: &[(String, String, String)]) -> Vec<Value> {
    ids.iter()
        .map(|(id, stored, new)| json!({ "id": id, "stored_type": stored, "new_type": new }))
        .collect()
}

/// The details of a refusal over a belief with an ending. `successor` is absent when there
/// is none to show, and `effective_at`, which may be still to come, when the belief never
/// held.
fn ended_details(ended: &EndedBelief) -> Value {
    let (state, successor) = match &ended.state {
        EndedState::Retracted => (BeliefState::Retracted, None),
        EndedState::Superseded { successor } => (BeliefState::Superseded, successor.as_ref()),
    };
    let mut details = json!({ "id": ended.id, "state": state.as_str() });
    if let Some(successor) = successor {
        details["successor"] = json!(successor);
    }
    if let Some(edge) = &ended.edge {
        details["edge_id"] = json!(edge);
    }
    if let Some(effective_at) = ended.effective_at {
        details["effective_at"] = json!(effective_at);
    }
    details
}

#[cfg(test)]
mod tests {
    use super::*;
    use gecko_engine::db::surface::{BeliefTierChange, BeliefTierMeasure};
    use gecko_extension_api::MemId;

    fn db_err_schema() -> DbError {
        DbError::Schema("bad define".into())
    }

    fn envelope_of(err: &RuntimeError) -> ErrorEnvelope {
        let env = err.to_envelope();
        let json = serde_json::to_string(&env).unwrap();
        let back: ErrorEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(back, env, "an envelope survives a JSON round trip");
        env
    }

    /// A refusal on `id` because belief `x` ended as `state`.
    fn ended(state: EndedState) -> RuntimeError {
        ended_at(state, None)
    }

    /// As [`ended`], by an ending that takes effect at `effective_at`.
    fn ended_at(state: EndedState, effective_at: Option<&str>) -> RuntimeError {
        RuntimeError::InputRefused {
            field: "id",
            message: "x ended".into(),
            ended: Some(Box::new(EndedBelief {
                id: MemId::new("x"),
                state,
                edge: None,
                effective_at: effective_at.map(|at| at.parse().unwrap()),
            })),
        }
    }

    /// catches: a rename that relabels every field, or skips a variant.
    #[test]
    fn renaming_a_field_leaves_other_fields_alone() {
        let on = |field: &'static str| {
            [
                RuntimeError::InvalidInput {
                    field: field.into(),
                    message: "bad".into(),
                },
                RuntimeError::InputNotFound {
                    field,
                    resource: "belief",
                    ids: MissingIds::one(MemId::new("x")),
                    message: "none".into(),
                },
                RuntimeError::InputRefused {
                    field,
                    message: "ended".into(),
                    ended: None,
                },
            ]
        };
        for (field, want) in [("old", "id"), ("evidence", "evidence")] {
            for err in on(field) {
                let env = err.with_field_renamed("old", "id").to_envelope();
                assert_eq!(env.field.as_deref(), Some(want), "{env:?}");
            }
        }
    }

    #[test]
    fn error_envelope_maps_every_runtime_error_variant() {
        let collision = DbError::ConceptIdCollision {
            bundle: "b".into(),
            ids: vec![("a/x".into(), Some("other".into())), ("a/y".into(), None)],
        };
        let belief = DbError::BeliefTierWrite {
            changes: vec![BeliefTierChange {
                label: "belief".into(),
                measure: BeliefTierMeasure::Instances,
                before: 1,
                after: 2,
            }],
        };
        let changed = vec![(
            "c/1".to_string(),
            "playbook".to_string(),
            "note".to_string(),
        )];

        let cases: Vec<(RuntimeError, ErrorCode, Option<&str>, Option<Value>)> = vec![
            (
                RuntimeError::InvalidInput {
                    field: "args".into(),
                    message: "bad args".into(),
                },
                ErrorCode::InvalidInput,
                Some("args"),
                None,
            ),
            (
                RuntimeError::InputNotFound {
                    field: "evidence",
                    resource: "memory-item",
                    ids: MissingIds::from_ids(vec![MemId::new("b"), MemId::new("a")]).unwrap(),
                    message: "no memory item".into(),
                },
                ErrorCode::NotFound,
                Some("evidence"),
                Some(json!({"resource": "memory-item", "id": "b", "ids": ["b", "a"]})),
            ),
            (
                ended(EndedState::Retracted),
                ErrorCode::InvalidInput,
                Some("id"),
                Some(json!({"id": "x", "state": "retracted"})),
            ),
            (
                ended(EndedState::Superseded {
                    successor: Some(MemId::new("y")),
                }),
                ErrorCode::InvalidInput,
                Some("id"),
                Some(json!({"id": "x", "state": "superseded", "successor": "y"})),
            ),
            (
                ended(EndedState::Superseded { successor: None }),
                ErrorCode::InvalidInput,
                Some("id"),
                Some(json!({"id": "x", "state": "superseded"})),
            ),
            (
                ended_at(EndedState::Retracted, Some("2099-01-01T00:00:00Z")),
                ErrorCode::InvalidInput,
                Some("id"),
                Some(json!({"id": "x", "state": "retracted",
                            "effective_at": "2099-01-01T00:00:00Z"})),
            ),
            (
                RuntimeError::InputRefused {
                    field: "mode",
                    message: "not held then".into(),
                    ended: None,
                },
                ErrorCode::InvalidInput,
                Some("mode"),
                None,
            ),
            (
                RuntimeError::config_message(Some("identity.actor"), "bad actor"),
                ErrorCode::ConfigError,
                Some("identity.actor"),
                None,
            ),
            (
                RuntimeError::config_message(None, "unparseable"),
                ErrorCode::ConfigError,
                None,
                None,
            ),
            (
                RuntimeError::NotFound {
                    resource: "concept".into(),
                    id: "p/x".into(),
                    message: "Playbook 'p/x' not found.".into(),
                },
                ErrorCode::NotFound,
                None,
                Some(json!({ "resource": "concept", "id": "p/x" })),
            ),
            (
                RuntimeError::database_not_found("d", "database d does not exist"),
                ErrorCode::DatabaseNotFound,
                Some("database"),
                Some(json!({ "database": "d" })),
            ),
            (
                RuntimeError::from_db(
                    DbError::ReservedDatabase {
                        name: "gecko".into(),
                    },
                    "localhost:1729",
                    None,
                ),
                ErrorCode::ReservedDatabase,
                Some("database"),
                Some(json!({ "database": "gecko" })),
            ),
            (
                RuntimeError::ConceptRetired {
                    concept_id: "p/x".into(),
                    since: "2026-01-01".into(),
                },
                ErrorCode::ConceptRetired,
                Some("concept_id"),
                Some(json!({ "concept_id": "p/x", "since": "2026-01-01" })),
            ),
            (
                RuntimeError::NotExecutable {
                    concept_id: "p/x".into(),
                    message: "no code".into(),
                },
                ErrorCode::NotExecutable,
                Some("concept_id"),
                Some(json!({ "concept_id": "p/x" })),
            ),
            (
                RuntimeError::from_db(collision, "localhost:1729", None),
                ErrorCode::ConceptIdCollision,
                None,
                Some(json!({
                    "bundle": "b",
                    "collisions": [
                        { "id": "a/x", "bundle": "other" },
                        { "id": "a/y", "bundle": null },
                    ],
                })),
            ),
            (
                RuntimeError::from_db(belief, "localhost:1729", None),
                ErrorCode::BeliefTierWrite,
                None,
                Some(json!({
                    "changes": [
                        { "label": "belief", "measure": "instances", "before": 1, "after": 2 },
                    ],
                })),
            ),
            (
                RuntimeError::from_db(
                    DbError::TypeChangeReferenced {
                        ids: changed.clone(),
                    },
                    "localhost:1729",
                    None,
                ),
                ErrorCode::TypeChangeReferenced,
                None,
                Some(json!({
                    "concepts": [{ "id": "c/1", "stored_type": "playbook", "new_type": "note" }],
                })),
            ),
            (
                RuntimeError::from_db(
                    DbError::TypeChangeShared { ids: changed },
                    "localhost:1729",
                    None,
                ),
                ErrorCode::TypeChangeShared,
                None,
                Some(json!({
                    "concepts": [{ "id": "c/1", "stored_type": "playbook", "new_type": "note" }],
                })),
            ),
            (
                RuntimeError::from_db(
                    DbError::InvalidTimeout {
                        concept_id: "p/x".into(),
                        value: 0,
                    },
                    "localhost:1729",
                    None,
                ),
                ErrorCode::InvalidTimeout,
                Some("timeout_ms"),
                Some(json!({
                    "concept_id": "p/x",
                    "value": 0,
                    "max": gecko_engine::sandbox::wasm_executor::MAX_TIMEOUT_MS,
                })),
            ),
            (
                RuntimeError::from_db(db_err_schema(), "localhost:1729", None),
                ErrorCode::SchemaError,
                None,
                None,
            ),
            (
                RuntimeError::from_db(
                    DbError::Unreachable("refused".into()),
                    "localhost:1729",
                    None,
                ),
                ErrorCode::TypedbUnreachable,
                None,
                Some(json!({ "address": "localhost:1729", "orchestrated_hint": false })),
            ),
            (
                RuntimeError::from_db(
                    DbError::Unreachable("refused".into()),
                    "localhost:1729",
                    None,
                )
                .with_typedb_mode(TypedbMode::Orchestrated),
                ErrorCode::TypedbUnreachable,
                None,
                Some(json!({ "address": "localhost:1729", "orchestrated_hint": true })),
            ),
            (
                RuntimeError::from_db(DbError::Auth("denied".into()), "localhost:1729", None),
                ErrorCode::TypedbAuthFailed,
                None,
                Some(json!({ "address": "localhost:1729" })),
            ),
            (
                RuntimeError::from_db(
                    DbError::ConnectionConfig("bad address".into()),
                    "localhost:1729",
                    None,
                ),
                ErrorCode::TypedbConnectionConfig,
                None,
                None,
            ),
            (
                RuntimeError::Orchestrator {
                    message: "spawn failed".into(),
                    source: None,
                },
                ErrorCode::OrchestratorError,
                None,
                None,
            ),
            (
                RuntimeError::from_db(DbError::Query("boom".into()), "localhost:1729", None),
                ErrorCode::QueryError,
                None,
                None,
            ),
            (
                RuntimeError::from_db(DbError::Admin("boom".into()), "localhost:1729", None),
                ErrorCode::StorageError,
                None,
                None,
            ),
            (
                RuntimeError::io_message("disk"),
                ErrorCode::IoError,
                None,
                None,
            ),
            (
                RuntimeError::Internal {
                    message: "join".into(),
                    source: None,
                },
                ErrorCode::Internal,
                None,
                None,
            ),
            (
                RuntimeError::EntrenchmentViolation {
                    message: "an 'llm' belief cannot supersede a 'user-stated' one".into(),
                },
                ErrorCode::EntrenchmentViolation,
                None,
                None,
            ),
        ];

        for (err, code, field, details) in cases {
            let env = envelope_of(&err);
            assert_eq!(env.code, code, "{err}");
            assert_eq!(env.field.as_deref(), field, "{err}");
            assert_eq!(env.details, details, "{err}");
            assert_eq!(env.message, err.to_string());
        }
    }

    #[test]
    fn entrenchment_violation_has_its_code() {
        let json = serde_json::to_string(&ErrorCode::EntrenchmentViolation).unwrap();
        assert_eq!(json, "\"ENTRENCHMENT_VIOLATION\"");
    }

    #[test]
    fn mem_input_error_keeps_its_field() {
        let e = gecko_engine::sandbox::mem_host::request::Contest::new(vec![]).unwrap_err();
        match RuntimeError::from(e) {
            RuntimeError::InvalidInput { field, message } => {
                assert_eq!(field, "claims");
                assert_eq!(message, "contest requires at least two claims");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn every_error_code_has_its_http_status() {
        use ErrorCode::*;
        let table = [
            (InvalidInput, 400),
            (InvalidTimeout, 400),
            (QueryError, 400),
            (ReservedDatabase, 403),
            (NotFound, 404),
            (DatabaseNotFound, 404),
            (ConceptRetired, 409),
            (ConceptIdCollision, 409),
            (BeliefTierWrite, 409),
            (EntrenchmentViolation, 409),
            (LedgerContended, 409),
            (PermissionStale, 409),
            (FileChanged, 409),
            (TypeChangeReferenced, 409),
            (TypeChangeShared, 409),
            (SchemaMissing, 409),
            (NotExecutable, 422),
            (TypedbAuthFailed, 502),
            (TypedbUnreachable, 503),
            (ConfigError, 500),
            (SchemaError, 500),
            (TypedbConnectionConfig, 500),
            (OrchestratorError, 500),
            (StorageError, 500),
            (IoError, 500),
            (Internal, 500),
        ];
        for (code, status) in table {
            assert_eq!(code.http_status(), status, "{code:?}");
        }
    }

    #[test]
    fn error_codes_serialize_as_screaming_snake_case() {
        let json = serde_json::to_string(&ErrorCode::TypedbConnectionConfig).unwrap();
        assert_eq!(json, "\"TYPEDB_CONNECTION_CONFIG\"");
        let env = RuntimeError::database_not_found("d", "database d does not exist").to_envelope();
        let value = serde_json::to_value(&env).unwrap();
        assert!(value.get("field").is_some());
        let bare = serde_json::to_value(RuntimeError::io_message("x").to_envelope()).unwrap();
        assert!(bare.get("field").is_none() && bare.get("details").is_none());
    }

    #[test]
    fn only_the_unreachable_server_carries_the_gecko_up_hint() {
        let hint = "run `gecko up` first";
        let unreachable = RuntimeError::from_db(
            DbError::Unreachable("refused".into()),
            "localhost:1729",
            None,
        );
        assert!(!unreachable.to_string().contains(hint));
        let orchestrated = unreachable.with_typedb_mode(TypedbMode::Orchestrated);
        assert!(orchestrated.to_string().contains(hint));
        assert!(orchestrated.to_string().contains("localhost:1729"));
        let external = RuntimeError::from_db(
            DbError::Unreachable("refused".into()),
            "localhost:1729",
            None,
        )
        .with_typedb_mode(TypedbMode::External);
        assert!(!external.to_string().contains(hint));

        for other in [
            DbError::ReservedDatabase {
                name: "gecko".into(),
            },
            DbError::Auth("denied".into()),
            DbError::ConnectionConfig("bad address".into()),
        ] {
            let err = RuntimeError::from_db(other, "localhost:1729", None)
                .with_typedb_mode(TypedbMode::Orchestrated);
            assert!(!err.to_string().contains(hint), "{err}");
            assert!(!matches!(err, RuntimeError::TypeDbUnreachable { .. }));
        }
    }

    /// Regression test: `Display` carries both the operation and its cause, so a
    /// caller that prints `{err}` loses nothing.
    #[test]
    fn runtime_error_display_is_the_full_human_message() {
        let cause = || std::io::Error::other("disk full");
        let storage = RuntimeError::storage("Failed to write", cause());
        let schema = RuntimeError::schema("Failed to apply core schema", db_err_schema());
        let io = RuntimeError::io("Failed to read gecko.toml", cause());
        assert_eq!(storage.to_string(), "Failed to write: disk full");
        assert_eq!(
            schema.to_string(),
            "Failed to apply core schema: TypeDB schema error: bad define"
        );
        assert_eq!(io.to_string(), "Failed to read gecko.toml: disk full");

        // The source stays reachable for programmatic classification.
        assert!(schema.source().unwrap().is::<DbError>());

        let guidance = "STIX bundle `b` ships 1 object(s) ...";
        let collision = RuntimeError::ConceptIdCollision {
            bundle: "b".into(),
            ids: vec![("a/x".into(), None)],
            message: guidance.into(),
            source: DbError::ConceptIdCollision {
                bundle: "b".into(),
                ids: vec![("a/x".into(), None)],
            },
        };
        assert_eq!(collision.to_string(), guidance);
    }

    /// An outer operation prefixes every kind of message, the refused-sync variants
    /// included, and keeps the variant and its structured data.
    #[test]
    fn context_prefixes_the_message_and_keeps_the_variant() {
        let outer = "Failed to sync bundle";
        let refused = [
            DbError::BeliefTierWrite { changes: vec![] },
            DbError::TypeChangeShared {
                ids: vec![("c/1".into(), "a".into(), "b".into())],
            },
            DbError::ReservedDatabase {
                name: "gecko".into(),
            },
            DbError::Unreachable("refused".into()),
            DbError::Query("boom".into()),
            DbError::SchemaRefused("[DEX16] changed annotation".into()),
            DbError::InvalidTimeout {
                concept_id: "p".into(),
                value: 0,
            },
        ];
        for db_err in refused {
            let plain = db_err.to_string();
            let err = RuntimeError::from_db(db_err, "localhost:1729", None).context(outer);
            assert_eq!(err.to_string(), format!("{outer}: {plain}"));
            let twice = err.context("outermost");
            assert_eq!(twice.to_string(), format!("outermost: {outer}: {plain}"));
        }

        let err = RuntimeError::from_db(
            DbError::BeliefTierWrite { changes: vec![] },
            "localhost:1729",
            Some("inner"),
        )
        .context(outer);
        assert!(matches!(err, RuntimeError::BeliefTierWrite { .. }));
        let refused = RuntimeError::from_db(
            DbError::SchemaRefused("[DEX16] changed annotation".into()),
            "localhost:1729",
            Some("Failed to apply core schema"),
        )
        .context(outer);
        assert!(matches!(refused, RuntimeError::Schema { .. }), "{refused}");
        assert_eq!(
            refused.to_string(),
            "Failed to sync bundle: Failed to apply core schema: \
             TypeDB refused the schema: [DEX16] changed annotation"
        );
        assert!(
            err.to_string()
                .starts_with("Failed to sync bundle: inner: ")
        );

        let hinted = RuntimeError::from_db(
            DbError::Unreachable("refused".into()),
            "localhost:1729",
            Some("Failed to apply core schema"),
        )
        .context("Failed to ensure database schema")
        .with_typedb_mode(TypedbMode::Orchestrated);
        assert!(
            hinted.to_string().ends_with(
                "(or set `[typedb] mode` to external/compose): Failed to ensure database \
                 schema: Failed to apply core schema: TypeDB connection error: refused"
            ),
            "{hinted}"
        );

        let missing = RuntimeError::database_not_found("d", "database d does not exist");
        assert_eq!(
            missing.context("ctx").to_string(),
            "ctx: database d does not exist"
        );
    }

    /// Regression test: a missing database reads as the message the caller gave.
    #[test]
    fn database_not_found_displays_its_message() {
        let err = RuntimeError::database_not_found(
            "attack",
            "database attack does not exist; sync the ATT&CK bundle into it first",
        );
        assert_eq!(
            err.to_string(),
            "database attack does not exist; sync the ATT&CK bundle into it first"
        );
        let env = err.to_envelope();
        assert_eq!(env.code, ErrorCode::DatabaseNotFound);
        assert_eq!(env.field.as_deref(), Some("database"));
        assert_eq!(env.details, Some(json!({ "database": "attack" })));
    }

    /// Regression test: a database error classified with an operation context
    /// carries that context as the prefix of its message.
    #[test]
    fn from_db_keeps_the_operation_context_in_the_message() {
        let err = RuntimeError::from_db(
            DbError::Unreachable("refused".into()),
            "localhost:1729",
            Some("Failed to apply core schema"),
        );
        assert_eq!(
            err.to_string(),
            "Failed to apply core schema: TypeDB connection error: refused"
        );
        let err = RuntimeError::from_db(
            DbError::Auth("denied".into()),
            "localhost:1729",
            Some("Failed to apply core schema"),
        );
        assert_eq!(
            err.to_string(),
            "Failed to apply core schema: TypeDB authentication error: denied"
        );
        let err = RuntimeError::from_db(DbError::Query("boom".into()), "x", Some("ctx"));
        assert_eq!(err.to_string(), "ctx: TypeDB query error: boom");
    }

    #[test]
    fn a_duplicate_concept_id_is_invalid_input() {
        let err = RuntimeError::from_db(
            DbError::DuplicateConceptId {
                ids: vec!["a".into()],
            },
            "x",
            Some("Failed to sync bundle"),
        );
        let RuntimeError::InvalidInput { field, message } = &err else {
            panic!("expected InvalidInput, got {err:?}");
        };
        assert_eq!(field, "concept_id");
        assert!(message.contains("ID(s) a"), "{message}");
    }
}
