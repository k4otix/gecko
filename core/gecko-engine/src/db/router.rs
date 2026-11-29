//! Async TypeDB connection and transaction management.
//!
//! Core TypeDB router and connection manager for dual Core/Cloud
//! targeting via `TlsMode`.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::info;

use gecko_extension_api::SchemaMigration;

use super::schema_apply;
use super::surface::BeliefTierChange;
use typedb_driver::{
    Addresses, Credentials, DriverOptions, DriverTlsConfig, Transaction, TransactionType,
    TypeDBDriver, error::ConnectionError,
};

#[derive(Debug, Error)]
pub enum DbError {
    /// The server could not be reached.
    #[error("TypeDB connection error: {0}")]
    Unreachable(String),

    /// The server refused the credentials.
    #[error("TypeDB authentication error: {0}")]
    Auth(String),

    /// The connection settings are unusable: a malformed address or a TLS
    /// configuration the driver or server rejects.
    #[error("TypeDB connection configuration error: {0}")]
    ConnectionConfig(String),

    /// A request to delete the reserved database `name`.
    #[error("refusing to delete the reserved '{name}' database")]
    ReservedDatabase { name: String },

    /// A server-level admin request failed after connecting, or connecting failed
    /// for a reason that is neither reachability, credentials nor configuration.
    #[error("TypeDB admin error: {0}")]
    Admin(String),

    #[error("TypeDB transaction error: {0}")]
    Transaction(String),

    #[error("TypeDB schema error: {0}")]
    Schema(String),

    #[error("TypeDB query error: {0}")]
    Query(String),

    /// A sync shipped concept IDs that the database already holds outside the
    /// syncing bundle. `bundle` is the incoming bundle's name; `ids` lists every
    /// colliding ID, sorted, with the bundle holding it (`None` when no bundle
    /// contains it).
    #[error("{}", collision_message(.bundle, .ids))]
    ConceptIdCollision {
        bundle: String,
        ids: Vec<(String, Option<String>)>,
    },

    /// A sync changed the belief tier: at least one belief-tier label's instance,
    /// attribute or role-player count differs between the start of the sync
    /// transaction and just before its commit. Nothing was committed.
    #[error("{}", belief_tier_write_message(.changes))]
    BeliefTierWrite { changes: Vec<BeliefTierChange> },

    /// A sync changed the `type_hint` of concepts a belief edge references, and a
    /// type change cannot carry the edge. `ids` lists every such concept, sorted, as
    /// (concept id, stored type, new type). Nothing was committed.
    #[error("{}", type_change_referenced_message(.ids))]
    TypeChangeReferenced { ids: Vec<(String, String, String)> },

    /// A sync shipped a concept whose `timeout-ms` is outside `1..=MAX_TIMEOUT_MS`.
    /// Nothing was written.
    #[error(
        "concept '{concept_id}' has timeout-ms {value}; it must be from 1 to {max}",
        max = crate::sandbox::wasm_executor::MAX_TIMEOUT_MS
    )]
    InvalidTimeout { concept_id: String, value: u64 },

    /// A sync changed the `type_hint` of concepts another bundle also contains, and
    /// replacing such a concept would drop that bundle's containment. `ids` lists
    /// every such concept, sorted, as (concept id, stored type, new type). Nothing
    /// was committed.
    #[error("{}", type_change_shared_message(.ids))]
    TypeChangeShared { ids: Vec<(String, String, String)> },
}

/// Renders a refused type change of concepts another bundle also contains.
fn type_change_shared_message(ids: &[(String, String, String)]) -> String {
    format!(
        "sync refused: another bundle also contains {}, whose type_hint changed, and \
         replacing it would drop that bundle's containment. Nothing was committed.",
        type_change_list(ids)
    )
}

/// Lists each `(id, stored type, new type)` of a refused type change.
fn type_change_list(ids: &[(String, String, String)]) -> String {
    let list: Vec<String> = ids
        .iter()
        .map(|(id, from, to)| format!("`{id}` (`{from}` to `{to}`)"))
        .collect();
    list.join(", ")
}

/// Renders a refused type change, naming every belief-referenced concept with its
/// stored and new type.
fn type_change_referenced_message(ids: &[(String, String, String)]) -> String {
    format!(
        "sync refused: a belief edge references {}, whose type_hint changed, and a type \
         change cannot carry the edge. Nothing was committed.",
        type_change_list(ids)
    )
}

/// Renders a refused belief-tier change, listing every differing count.
fn belief_tier_write_message(changes: &[BeliefTierChange]) -> String {
    let list: Vec<String> = changes.iter().map(ToString::to_string).collect();
    format!(
        "sync refused: it changed the belief tier ({}). Only the epistemic write path may \
         change the belief tier; nothing was committed.",
        list.join(", ")
    )
}

/// The most colliding IDs a [`DbError::ConceptIdCollision`] message lists.
const COLLISION_IDS_SHOWN: usize = 20;

/// Renders a concept-ID collision: the IDs with their holders
/// ([`collision_list`]) and how to resolve it.
fn collision_message(bundle: &str, ids: &[(String, Option<String>)]) -> String {
    format!(
        "bundle `{bundle}` ships {} concept ID(s) this database already holds outside it: {}. \
         Concept IDs must be unique per database: sync this bundle under the name that holds \
         them, or into a fresh database with `--database`.",
        ids.len(),
        collision_list(ids)
    )
}

/// Lists the first [`COLLISION_IDS_SHOWN`] colliding IDs of a
/// [`DbError::ConceptIdCollision`], each with the bundle holding it, then a count
/// of the rest.
pub fn collision_list(ids: &[(String, Option<String>)]) -> String {
    let shown: Vec<String> = ids
        .iter()
        .take(COLLISION_IDS_SHOWN)
        .map(|(id, holder)| match holder {
            Some(h) => format!("`{id}` (bundle `{h}`)"),
            None => format!("`{id}` (no bundle)"),
        })
        .collect();
    let mut list = shown.join(", ");
    if ids.len() > COLLISION_IDS_SHOWN {
        list.push_str(&format!(" and {} more", ids.len() - COLLISION_IDS_SHOWN));
    }
    list
}

/// TLS mode for TypeDB connections.
#[derive(Debug, Clone, Default)]
pub enum TlsMode {
    /// TypeDB Core (local dev/test) — no TLS.
    #[default]
    Disabled,
    /// TypeDB Cloud — requires TLS, optionally with a custom CA certificate.
    Enabled { ca_cert: Option<PathBuf> },
}

/// Configuration for TypeDB connections. Its `Debug` output redacts the password.
#[derive(Clone)]
pub struct DbConfig {
    /// Server address. Core default: "localhost:1729".
    pub address: String,
    /// Target database name. Default: "gecko".
    pub database: String,
    /// Authentication username.
    pub username: String,
    /// Authentication password.
    pub password: String,
    /// TLS mode: Disabled for Core, Enabled for Cloud.
    pub tls: TlsMode,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            address: "localhost:1729".to_string(),
            database: "gecko".to_string(),
            username: "admin".to_string(),
            password: "password".to_string(),
            tls: TlsMode::Disabled,
        }
    }
}

impl fmt::Debug for DbConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbConfig")
            .field("address", &self.address)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("tls", &self.tls)
            .finish()
    }
}

/// Builds a `map_err` closure that turns any displayable error into the given
/// [`DbError`] variant via `.to_string()`; `ctor` is one of `DbError`'s
/// tuple-variant constructors (e.g. `DbError::ConnectionConfig`). Driver errors go
/// through [`classified`] instead, so a lost connection keeps its class.
fn to_db_err<E: std::fmt::Display>(ctor: fn(String) -> DbError) -> impl Fn(E) -> DbError {
    move |e| ctor(e.to_string())
}

/// Builds a `map_err` closure that classifies a driver error with [`classify`],
/// falling back to `otherwise`.
fn classified(otherwise: fn(String) -> DbError) -> impl Fn(typedb_driver::Error) -> DbError {
    move |e| classify(e, otherwise)
}

/// Driver connection errors that mean the server could not be reached or did not
/// answer.
fn is_unreachable(e: &ConnectionError) -> bool {
    matches!(
        e,
        ConnectionError::ServerConnectionFailed { .. }
            | ConnectionError::ServerConnectionFailedWithError { .. }
            | ConnectionError::ServerConnectionFailedNetworking { .. }
            | ConnectionError::ConnectionRefusedNetworking
            | ConnectionError::BrokenPipe
            | ConnectionError::ServerConnectionIsClosed
            | ConnectionError::ServerConnectionIsClosedUnexpectedly
            | ConnectionError::UnexpectedConnectionClose
            | ConnectionError::NoPrimaryServer
            | ConnectionError::RequestTimeout { .. }
            | ConnectionError::ServerUnavailable { .. }
    )
}

/// Driver connection errors that mean the connection settings are unusable.
fn is_connection_config(e: &ConnectionError) -> bool {
    matches!(
        e,
        ConnectionError::MissingPort { .. }
            | ConnectionError::EncryptionSettingsMismatch
            | ConnectionError::SslCertificateNotValidated
            | ConnectionError::AbsentTlsConfigForTlsConnection
            | ConnectionError::SchemeTlsSettingsMismatch { .. }
    )
}

/// The rendered code of [`ConnectionError::SchemeTlsSettingsMismatch`], which
/// cannot be built here to render it: its `scheme` field is an `http` type this
/// crate does not depend on. `a_scheme_tls_mismatch_is_a_connection_config_error`
/// pins it against the driver.
const SCHEME_TLS_MISMATCH_CODE: &str = "[CXN38]";

/// The class of the credential or configuration cause a
/// [`ConnectionError::ServerConnectionFailed`] carries in its `details`, if any.
/// The driver collapses every per-address connection error of a connect into
/// that one variant, keeping only their rendered text, so a wrong password and a
/// refused port both arrive as `ServerConnectionFailed`; the stable error code
/// each cause renders (`[CXN16]`, …) is what tells them apart.
fn wrapped_cause(details: &str) -> Option<fn(String) -> DbError> {
    let carries = |cause: ConnectionError| details.contains(&cause.format_code());
    if carries(ConnectionError::TokenCredentialInvalid) {
        return Some(DbError::Auth);
    }
    let config = [
        ConnectionError::EncryptionSettingsMismatch,
        ConnectionError::SslCertificateNotValidated,
        ConnectionError::AbsentTlsConfigForTlsConnection,
        ConnectionError::MissingPort {
            address: String::new(),
        },
    ];
    if config.into_iter().any(carries) || details.contains(SCHEME_TLS_MISMATCH_CODE) {
        return Some(DbError::ConnectionConfig);
    }
    None
}

/// Classifies a driver error by its variant: a connection error that is a
/// credential, configuration or reachability failure takes that class (a
/// `ServerConnectionFailed` whose details carry the code of a credential or
/// configuration cause takes that cause's class), and anything else is
/// `otherwise`. Connecting and every later request classify alike, so a server
/// lost mid-session is [`DbError::Unreachable`] whatever the request was.
fn classify(e: typedb_driver::Error, otherwise: fn(String) -> DbError) -> DbError {
    let message = e.to_string();
    let typedb_driver::Error::Connection(conn) = &e else {
        return otherwise(message);
    };
    if let ConnectionError::ServerConnectionFailed { details, .. } = conn
        && let Some(ctor) = wrapped_cause(details)
    {
        return ctor(message);
    }
    if matches!(conn, ConnectionError::TokenCredentialInvalid) {
        DbError::Auth(message)
    } else if is_connection_config(conn) {
        DbError::ConnectionConfig(message)
    } else if is_unreachable(conn) {
        DbError::Unreachable(message)
    } else {
        otherwise(message)
    }
}

/// Classifies an error from `TypeDBDriver::new`; anything unrecognised is
/// [`DbError::Admin`].
fn classify_connect_error(e: typedb_driver::Error) -> DbError {
    classify(e, DbError::Admin)
}

/// TypeDB connection and transaction router.
///
/// Owns the driver lifecycle (connect, database creation, schema application) and
/// vends short-lived transactions to callers that hold it exclusively. For the
/// shared read/write hot path, [`Self::graph_handle`] hands out a cheap, cloneable
/// [`GraphHandle`] that opens transactions without going through this router again.
pub struct TypeDbRouter {
    config: DbConfig,
    driver: Option<Arc<TypeDBDriver>>,
    write_gate: Arc<Semaphore>,
}

impl TypeDbRouter {
    pub fn new(config: DbConfig) -> Self {
        Self {
            config,
            driver: None,
            write_gate: Arc::new(Semaphore::new(1)),
        }
    }

    /// Establish connection with the TypeDB server.
    pub async fn connect(&mut self) -> Result<(), DbError> {
        if self.driver.is_some() {
            return Ok(());
        }

        let addresses = Addresses::try_from_address_str(&self.config.address)
            .map_err(to_db_err(DbError::ConnectionConfig))?;

        let credentials = Credentials::new(&self.config.username, &self.config.password);

        let tls_config = match &self.config.tls {
            TlsMode::Disabled => DriverTlsConfig::disabled(),
            TlsMode::Enabled { ca_cert } => {
                if let Some(cert_path) = ca_cert {
                    DriverTlsConfig::enabled_with_root_ca(cert_path)
                        .map_err(to_db_err(DbError::ConnectionConfig))?
                } else {
                    DriverTlsConfig::enabled_with_native_root_ca()
                }
            }
        };

        let options = DriverOptions::new(tls_config);

        let driver = TypeDBDriver::new(addresses, credentials, options)
            .await
            .map_err(classify_connect_error)?;

        info!(address = %self.config.address, "Connected to TypeDB");
        self.driver = Some(Arc::new(driver));
        Ok(())
    }

    /// Close connection to TypeDB.
    pub fn close(&mut self) {
        if let Some(driver) = self.driver.take() {
            let _ = driver.force_close();
            info!("TypeDB connection closed");
        }
    }

    /// Returns a shared handle to the active driver, connecting if necessary. The
    /// clone is cheap — `TypeDBDriver` is an `Arc`-backed handle that multiplexes
    /// concurrent transactions.
    async fn driver(&mut self) -> Result<Arc<TypeDBDriver>, DbError> {
        self.connect().await?;
        self.driver
            .clone()
            .ok_or_else(|| DbError::Admin("Driver not available after connect".into()))
    }

    /// Connects if necessary and returns a cheap, cloneable [`GraphHandle`] for the
    /// shared read/write path. The handle opens read transactions concurrently
    /// (lock-free) and serializes writers through this router's single-permit gate,
    /// so belief-tier commits stay one-at-a-time and atomic.
    pub async fn graph_handle(&mut self) -> Result<GraphHandle, DbError> {
        let driver = self.driver().await?;
        Ok(GraphHandle {
            driver,
            database: self.config.database.clone(),
            write_gate: self.write_gate.clone(),
        })
    }

    /// Creates the target database if it does not already exist.
    pub async fn ensure_database(&mut self) -> Result<(), DbError> {
        let db_name = self.config.database.clone();
        let driver = self.driver().await?;

        let exists = driver
            .databases()
            .contains(&db_name)
            .await
            .map_err(classified(DbError::Admin))?;

        if !exists {
            driver
                .databases()
                .create(&db_name)
                .await
                .map_err(classified(DbError::Admin))?;
            info!(database = %db_name, "Created database");
        }

        Ok(())
    }

    /// Deletes a database by name if it exists (a no-op if it does not).
    ///
    /// Refuses to delete the sacrosanct `"gecko"` database — the one real,
    /// long-lived database this engine ships against. Integration tests target
    /// their own uniquely-named throwaway databases and must never reach this
    /// guard.
    pub async fn delete_database(&mut self, name: &str) -> Result<(), DbError> {
        if name == "gecko" {
            return Err(DbError::ReservedDatabase {
                name: name.to_string(),
            });
        }
        let driver = self.driver().await?;
        let exists = driver
            .databases()
            .contains(name)
            .await
            .map_err(classified(DbError::Admin))?;
        if exists {
            let database = driver
                .databases()
                .get(name)
                .await
                .map_err(classified(DbError::Admin))?;
            database
                .delete()
                .await
                .map_err(classified(DbError::Admin))?;
            info!(database = %name, "Deleted database");
        }
        Ok(())
    }

    /// Lists the names of all databases on the server.
    pub async fn list_databases(&mut self) -> Result<Vec<String>, DbError> {
        let driver = self.driver().await?;
        let all = driver
            .databases()
            .all()
            .await
            .map_err(classified(DbError::Admin))?;
        Ok(all.iter().map(|d| d.name().to_string()).collect())
    }

    /// The full schema (types and functions) of the existing target database as
    /// TypeQL `define` text; errors when the database does not exist.
    pub async fn database_schema(&mut self) -> Result<String, DbError> {
        let db_name = self.config.database.clone();
        let driver = self.driver().await?;
        driver
            .databases()
            .get(&db_name)
            .await
            .map_err(classified(DbError::Schema))?
            .schema()
            .await
            .map_err(classified(DbError::Schema))
    }

    /// Installs a TypeQL schema definition into the database, safely re-appliable.
    ///
    /// Types are `define`d (idempotent for unchanged definitions). A function the
    /// database holds with a different body is `redefine`d rather than re-`define`d,
    /// which TypeDB refuses (`[FUN5]`); new functions are `define`d; unchanged ones
    /// are skipped. Functions are written callee-first (see [`schema_apply`]).
    /// Everything runs in one schema transaction. Functions the database holds but
    /// the fragment omits are left in place. A changed type annotation needs a
    /// [`SchemaMigration`]; see [`apply_schema_with_migrations`](Self::apply_schema_with_migrations).
    pub async fn apply_schema(&mut self, schema_content: &str) -> Result<(), DbError> {
        self.apply_schema_with_migrations(schema_content, &[]).await
    }

    /// [`apply_schema`](Self::apply_schema), preceded in the same schema transaction
    /// by every migration whose `applies_when` text is still present in the
    /// database's schema, in order.
    pub async fn apply_schema_with_migrations(
        &mut self,
        schema_content: &str,
        migrations: &[SchemaMigration],
    ) -> Result<(), DbError> {
        self.ensure_database().await?;
        let db_name = self.config.database.clone();
        let driver = self.driver().await?;

        let current = self.database_schema().await?;
        let pending: Vec<&SchemaMigration> = migrations
            .iter()
            .filter(|m| current.contains(m.applies_when))
            .collect();
        let stored = schema_apply::stored_functions(&current).map_err(DbError::Schema)?;
        let queries =
            schema_apply::plan_queries(schema_content, &stored).map_err(DbError::Schema)?;

        let tx = driver
            .transaction(&db_name, TransactionType::Schema)
            .await
            .map_err(classified(DbError::Schema))?;

        for m in &pending {
            tx.query(m.tql)
                .await
                .map_err(|e| DbError::Schema(format!("schema migration '{}' failed: {e}", m.id)))?;
        }
        for query in &queries {
            tx.query(query.as_str())
                .await
                .map_err(classified(DbError::Schema))?;
        }

        tx.commit().await.map_err(classified(DbError::Schema))?;

        for m in &pending {
            info!(database = %db_name, migration = m.id, "Schema migration applied");
        }
        info!(database = %db_name, "Schema applied");
        Ok(())
    }

    /// Begins a write transaction. Caller must commit it.
    pub async fn begin_write(&mut self) -> Result<Transaction, DbError> {
        let db_name = self.config.database.clone();
        let driver = self.driver().await?;

        driver
            .transaction(&db_name, TransactionType::Write)
            .await
            .map_err(classified(DbError::Transaction))
    }

    /// Begins a schema transaction, bypassing [`apply_schema`](Self::apply_schema)'s
    /// function-aware planning. Caller must commit it.
    pub async fn begin_schema(&mut self) -> Result<Transaction, DbError> {
        self.ensure_database().await?;
        let db_name = self.config.database.clone();
        let driver = self.driver().await?;

        driver
            .transaction(&db_name, TransactionType::Schema)
            .await
            .map_err(classified(DbError::Schema))
    }

    /// Begins a read transaction.
    pub async fn begin_read(&mut self) -> Result<Transaction, DbError> {
        let db_name = self.config.database.clone();
        let driver = self.driver().await?;

        driver
            .transaction(&db_name, TransactionType::Read)
            .await
            .map_err(classified(DbError::Transaction))
    }

    /// Reads the connected server's version string (e.g. `"3.12.0"`), connecting
    /// if necessary. A server-level RPC — it does not create, open, or touch any
    /// database. Used by `gecko doctor`'s `typedb` precondition check to compare
    /// the live server against the pinned version.
    pub async fn server_version(&mut self) -> Result<String, DbError> {
        let driver = self.driver().await?;
        let version = driver
            .server_version()
            .await
            .map_err(classified(DbError::Admin))?;
        Ok(version.version().to_string())
    }

    /// Returns the database name.
    pub fn database(&self) -> &str {
        &self.config.database
    }

    /// Returns the server address.
    pub fn address(&self) -> &str {
        &self.config.address
    }
}

impl Drop for TypeDbRouter {
    fn drop(&mut self) {
        self.close();
    }
}

/// A cheap, cloneable handle to an established TypeDB connection.
///
/// Opens read transactions lock-free — the driver multiplexes concurrent
/// transactions and TypeDB gives each reader a consistent snapshot — while write
/// transactions pass through a shared single-permit gate so belief-tier commits
/// are serialized (one writer at a time, each batch atomic). Clones share the same
/// driver and gate; construct one via [`TypeDbRouter::graph_handle`].
#[derive(Clone)]
pub struct GraphHandle {
    driver: Arc<TypeDBDriver>,
    database: String,
    write_gate: Arc<Semaphore>,
}

impl GraphHandle {
    /// Opens a read transaction. Independent of any other reader or writer.
    pub async fn begin_read(&self) -> Result<Transaction, DbError> {
        self.driver
            .transaction(&self.database, TransactionType::Read)
            .await
            .map_err(classified(DbError::Transaction))
    }

    /// Acquires the single-writer gate, then opens a write transaction. Acquiring
    /// before opening keeps a queued writer from holding an idle server-side
    /// transaction. The returned [`WriteTransaction`] holds the permit until it is
    /// committed or dropped, so writers never overlap.
    pub async fn begin_write(&self) -> Result<WriteTransaction, DbError> {
        let permit = self
            .write_gate
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| DbError::Transaction("write gate closed".to_string()))?;
        let tx = self
            .driver
            .transaction(&self.database, TransactionType::Write)
            .await
            .map_err(classified(DbError::Transaction))?;
        Ok(WriteTransaction {
            tx,
            _permit: permit,
        })
    }
}

/// A write transaction bound to the single-writer gate.
///
/// Run statements against [`transaction`](Self::transaction), then
/// [`commit`](Self::commit). The gate permit is released only when this value is
/// dropped — after the commit completes — so no other writer can start mid-batch.
pub struct WriteTransaction {
    tx: Transaction,
    _permit: OwnedSemaphorePermit,
}

impl WriteTransaction {
    /// The underlying transaction, for issuing queries.
    pub fn transaction(&self) -> &Transaction {
        &self.tx
    }

    /// Commits the batch, holding the writer gate until the commit resolves.
    pub async fn commit(self) -> Result<(), DbError> {
        let WriteTransaction { tx, _permit } = self;
        tx.commit().await.map_err(classified(DbError::Transaction))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collision_message_lists_at_most_twenty_ids() {
        let ids: Vec<(String, Option<String>)> = (0..25)
            .map(|i| (format!("id{i:02}"), Some("alpha".to_string())))
            .collect();
        let msg = collision_message("beta", &ids);
        assert!(msg.contains("`beta`"), "{msg}");
        assert!(msg.contains("id00"), "{msg}");
        assert!(msg.contains("id19"), "{msg}");
        assert!(!msg.contains("id20"), "{msg}");
        assert!(msg.contains("and 5 more"), "{msg}");
        assert!(msg.contains("fresh database"), "{msg}");
    }

    /// A config pointing at a port nothing listens on, so no test here can reach
    /// a live server.
    fn unreachable_config() -> DbConfig {
        DbConfig {
            address: "127.0.0.1:1".to_string(),
            ..DbConfig::default()
        }
    }

    #[test]
    fn db_config_debug_redacts_password() {
        let config = DbConfig {
            password: "super-secret-pw".to_string(),
            ..unreachable_config()
        };
        let debug = format!("{config:?}");
        assert!(debug.contains("[REDACTED]"), "{debug}");
        assert!(!debug.contains("super-secret-pw"), "{debug}");
        assert!(debug.contains("127.0.0.1:1"), "{debug}");
    }

    #[tokio::test]
    async fn delete_reserved_database_returns_reserved_database_variant() {
        let mut router = TypeDbRouter::new(unreachable_config());
        let err = router.delete_database("gecko").await.unwrap_err();
        let message = err.to_string();
        match err {
            DbError::ReservedDatabase { name } => assert_eq!(name, "gecko"),
            other => panic!("expected ReservedDatabase, got {other:?}"),
        }
        assert!(
            message.contains("refusing to delete the reserved 'gecko' database"),
            "{message}"
        );
    }

    /// The `ServerConnectionFailed` the driver's connect returns, wrapping the
    /// per-address error `inner`.
    fn connect_failed(inner: ConnectionError) -> typedb_driver::Error {
        let addresses = Addresses::try_from_address_str("127.0.0.1:1").unwrap();
        typedb_driver::Error::Connection(ConnectionError::ServerConnectionFailed {
            configured_addresses: addresses.clone(),
            accessed_addresses: addresses,
            details: inner.to_string(),
        })
    }

    #[test]
    fn connect_errors_are_classified_by_driver_variant() {
        let refused = connect_failed(ConnectionError::ServerConnectionFailedNetworking {
            error: "tcp connect error: Connection refused (os error 61)".to_string(),
        });
        assert!(
            matches!(classify_connect_error(refused), DbError::Unreachable(_)),
            "a refused port"
        );
        assert!(matches!(
            classify_connect_error(ConnectionError::ConnectionRefusedNetworking.into()),
            DbError::Unreachable(_)
        ));

        let bad_password = connect_failed(ConnectionError::TokenCredentialInvalid);
        assert!(
            matches!(classify_connect_error(bad_password), DbError::Auth(_)),
            "a wrong password"
        );
        assert!(matches!(
            classify_connect_error(ConnectionError::TokenCredentialInvalid.into()),
            DbError::Auth(_)
        ));

        let tls = connect_failed(ConnectionError::EncryptionSettingsMismatch);
        assert!(
            matches!(classify_connect_error(tls), DbError::ConnectionConfig(_)),
            "an encryption mismatch"
        );
        assert!(matches!(
            classify_connect_error(ConnectionError::EncryptionSettingsMismatch.into()),
            DbError::ConnectionConfig(_)
        ));

        let timeout = ConnectionError::request_timeout(std::time::Duration::from_secs(2));
        assert!(
            matches!(
                classify_connect_error(timeout.into()),
                DbError::Unreachable(_)
            ),
            "an unresponsive server"
        );

        assert!(matches!(
            classify_connect_error(typedb_driver::Error::Other("boom".to_string())),
            DbError::Admin(_)
        ));
        assert!(matches!(
            classify_connect_error(ConnectionError::QueryStreamNoResponse.into()),
            DbError::Admin(_)
        ));
    }

    /// A request after connecting keeps a lost connection's class instead of the
    /// request's own; any other failure is the request's.
    #[test]
    fn post_connect_errors_keep_their_connection_class() {
        for otherwise in [DbError::Admin, DbError::Transaction, DbError::Schema] {
            let lost = classify(ConnectionError::ServerConnectionIsClosed.into(), otherwise);
            assert!(matches!(lost, DbError::Unreachable(_)), "{lost:?}");
            let expired = classify(
                connect_failed(ConnectionError::TokenCredentialInvalid),
                otherwise,
            );
            assert!(matches!(expired, DbError::Auth(_)), "{expired:?}");
        }
        let other = || typedb_driver::Error::Other("no such database".to_string());
        assert!(matches!(
            classify(other(), DbError::Admin),
            DbError::Admin(_)
        ));
        assert!(matches!(
            classify(other(), DbError::Transaction),
            DbError::Transaction(_)
        ));
        assert!(matches!(
            classify(other(), DbError::Schema),
            DbError::Schema(_)
        ));
        assert!(matches!(
            classify(
                ConnectionError::TransactionIsClosed.into(),
                DbError::Transaction
            ),
            DbError::Transaction(_)
        ));
    }

    #[tokio::test]
    async fn a_malformed_address_is_a_connection_config_error() {
        let mut router = TypeDbRouter::new(DbConfig {
            address: "not a host".to_string(),
            ..unreachable_config()
        });
        let err = router.connect().await.unwrap_err();
        assert!(matches!(err, DbError::ConnectionConfig(_)), "{err:?}");
    }

    /// The driver refuses an `https://` address with TLS disabled before any network
    /// I/O, wrapping `[CXN38]` in the `ServerConnectionFailed` of the connect.
    #[tokio::test]
    async fn a_scheme_tls_mismatch_is_a_connection_config_error() {
        let mut router = TypeDbRouter::new(DbConfig {
            address: "https://127.0.0.1:1".to_string(),
            ..unreachable_config()
        });
        let err = router.connect().await.unwrap_err();
        assert!(err.to_string().contains("[CXN38]"), "{err}");
        assert!(matches!(err, DbError::ConnectionConfig(_)), "{err:?}");
    }

    #[tokio::test]
    async fn connect_to_a_closed_port_is_unreachable() {
        let mut router = TypeDbRouter::new(unreachable_config());
        let err = router.connect().await.unwrap_err();
        assert!(matches!(err, DbError::Unreachable(_)), "{err:?}");
    }

    #[test]
    fn collision_message_names_an_uncontained_holder() {
        let msg = collision_message("beta", &[("x".to_string(), None)]);
        assert!(msg.contains("no bundle"), "{msg}");
    }
}
