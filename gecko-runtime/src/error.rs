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
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::TypedbMode;

/// A boxed underlying error kept as a [`RuntimeError`] source.
pub type BoxError = Box<dyn StdError + Send + Sync + 'static>;

/// Stable machine-readable error classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    TypeChangeReferenced,
    TypeChangeShared,
    InvalidTimeout,
    SchemaError,
    TypedbUnreachable,
    TypedbAuthFailed,
    TypedbConnectionConfig,
    OrchestratorError,
    QueryError,
    StorageError,
    IoError,
    Internal,
}

/// The wire form of a [`RuntimeError`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

    /// The target database does not exist.
    #[error("database '{database}' does not exist")]
    DatabaseNotFound { database: String },

    /// The target database is the reserved `gecko` database.
    #[error("{source}")]
    ReservedDatabase {
        database: String,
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

    /// A sync changed the belief tier and was refused.
    #[error("{source}")]
    BeliefTierWrite {
        changes: Vec<BeliefTierChange>,
        #[source]
        source: DbError,
    },

    /// A sync changed the type of concepts a belief edge references. `ids` holds
    /// (concept id, stored type, new type).
    #[error("{source}")]
    TypeChangeReferenced {
        ids: Vec<(String, String, String)>,
        #[source]
        source: DbError,
    },

    /// A sync changed the type of concepts another bundle also contains. `ids` holds
    /// (concept id, stored type, new type).
    #[error("{source}")]
    TypeChangeShared {
        ids: Vec<(String, String, String)>,
        #[source]
        source: DbError,
    },

    /// A concept's `timeout-ms` is outside `1..=max`.
    #[error("{source}")]
    InvalidTimeout {
        concept_id: String,
        value: u64,
        max: u64,
        #[source]
        source: DbError,
    },

    /// A schema failed to check, apply or migrate.
    #[error("{message}")]
    Schema {
        message: String,
        #[source]
        source: Option<BoxError>,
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
    /// connecting to. The refused-sync variants carry a complete message of their
    /// own and ignore `context`.
    pub fn from_db(err: DbError, address: &str, context: Option<&str>) -> Self {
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
                source: err,
            },
            DbError::Admin(_) | DbError::Transaction(_) => RuntimeError::Storage {
                message: message(&err),
                source: Some(Box::new(err)),
            },
            DbError::Schema(_) => RuntimeError::Schema {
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
                source: err,
            },
            DbError::TypeChangeReferenced { ref ids } => RuntimeError::TypeChangeReferenced {
                ids: ids.clone(),
                source: err,
            },
            DbError::TypeChangeShared { ref ids } => RuntimeError::TypeChangeShared {
                ids: ids.clone(),
                source: err,
            },
            DbError::InvalidTimeout {
                ref concept_id,
                value,
            } => RuntimeError::InvalidTimeout {
                concept_id: concept_id.clone(),
                value,
                max: gecko_engine::sandbox::wasm_executor::MAX_TIMEOUT_MS,
                source: err,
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

    /// The wire form of this error.
    pub fn to_envelope(&self) -> ErrorEnvelope {
        let (code, field, details) = match self {
            RuntimeError::InvalidInput { field, .. } => {
                (ErrorCode::InvalidInput, Some(field.clone()), None)
            }
            RuntimeError::Config { field, .. } => (ErrorCode::ConfigError, field.clone(), None),
            RuntimeError::NotFound { resource, id, .. } => (
                ErrorCode::NotFound,
                None,
                Some(json!({ "resource": resource, "id": id })),
            ),
            RuntimeError::DatabaseNotFound { database } => (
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

/// Renders (concept id, stored type, new type) triples as JSON objects.
fn type_changes(ids: &[(String, String, String)]) -> Vec<Value> {
    ids.iter()
        .map(|(id, stored, new)| json!({ "id": id, "stored_type": stored, "new_type": new }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use gecko_engine::db::surface::{BeliefTierChange, BeliefTierMeasure};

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
                RuntimeError::DatabaseNotFound {
                    database: "d".into(),
                },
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
    fn error_codes_serialize_as_screaming_snake_case() {
        let json = serde_json::to_string(&ErrorCode::TypedbConnectionConfig).unwrap();
        assert_eq!(json, "\"TYPEDB_CONNECTION_CONFIG\"");
        let env = RuntimeError::DatabaseNotFound {
            database: "d".into(),
        }
        .to_envelope();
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

    /// Regression test: a database error classified with an operation context keeps
    /// the text the CLI printed for the equivalent `anyhow` chain.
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
}
