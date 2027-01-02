//! Async TypeDB connection and transaction management.
//!
//! Core TypeDB router and connection manager for dual Core/Cloud
//! targeting via `TlsMode`.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info};

use super::required;
use super::schema_apply;
use super::surface::{self, BeliefTierChange, BeliefTierSurface};
use super::write_stamp::{SystemClock, WriteClock, WriteStamper};
use typedb_driver::{
    Addresses, Credentials, DriverOptions, DriverTlsConfig, Transaction, TransactionType,
    TypeDBDriver, error::ConnectionError,
};

/// The database `gecko drop` and [`TypeDbRouter::delete_database`] refuse to delete.
pub const RESERVED_DATABASE: &str = "gecko";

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

    /// TypeDB refused a schema statement, or the commit of the schema transaction
    /// that held it; see [`TypeDbRouter::apply_schema`].
    #[error("TypeDB refused the schema: {0}")]
    SchemaRefused(String),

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

    /// A sync shipped more than one concept with the same ID; `ids` lists each,
    /// sorted. Nothing was written.
    #[error("the bundle carries more than one concept with ID(s) {}", ids.join(", "))]
    DuplicateConceptId { ids: Vec<String> },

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
/// tuple-variant constructors (e.g. `DbError::ConnectionConfig`). A request's
/// driver errors go through [`Lease::failed`] instead, so a lost connection keeps
/// its class.
fn to_db_err<E: std::fmt::Display>(ctor: fn(String) -> DbError) -> impl Fn(E) -> DbError {
    move |e| ctor(e.to_string())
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

/// The connection failure a driver error reports.
#[derive(Clone, Copy)]
enum ConnectionFailure {
    Unreachable,
    Auth,
    Config,
}

impl ConnectionFailure {
    fn into_error(self, message: String) -> DbError {
        match self {
            Self::Unreachable => DbError::Unreachable(message),
            Self::Auth => DbError::Auth(message),
            Self::Config => DbError::ConnectionConfig(message),
        }
    }
}

/// What the `details` of a [`ConnectionError::ServerConnectionFailed`] say caused
/// it. The driver collapses every per-address connection error of a connect into
/// that one variant, keeping only their rendered text, so a wrong password and a
/// refused port both arrive as `ServerConnectionFailed`; the stable error code
/// each cause renders (`[CXN16]`, …) is what tells them apart.
enum WrappedCause {
    /// A credential or configuration cause.
    Failure(ConnectionFailure),
    /// The endpoint answered, but not as a TypeDB server this driver can talk to.
    Incompatible,
    /// No recognised cause: the server could not be reached.
    Unrecognised,
}

fn wrapped_cause(details: &str) -> WrappedCause {
    let carries = |cause: ConnectionError| details.contains(&cause.format_code());
    if carries(ConnectionError::TokenCredentialInvalid) {
        return WrappedCause::Failure(ConnectionFailure::Auth);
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
        return WrappedCause::Failure(ConnectionFailure::Config);
    }
    if carries(ConnectionError::RPCMethodUnavailable {
        message: String::new(),
    }) {
        return WrappedCause::Incompatible;
    }
    WrappedCause::Unrecognised
}

/// The connection failure `e` reports, if it is one: a credential, configuration
/// or reachability failure. A `ServerConnectionFailed` takes the class of the
/// cause its details carry, and is no connection failure when that cause is an
/// endpoint that is not a compatible TypeDB server.
fn connection_failure(e: &typedb_driver::Error) -> Option<ConnectionFailure> {
    let typedb_driver::Error::Connection(conn) = e else {
        return None;
    };
    if let ConnectionError::ServerConnectionFailed { details, .. } = conn {
        match wrapped_cause(details) {
            WrappedCause::Failure(failure) => return Some(failure),
            WrappedCause::Incompatible => return None,
            WrappedCause::Unrecognised => {}
        }
    }
    if matches!(conn, ConnectionError::TokenCredentialInvalid) {
        Some(ConnectionFailure::Auth)
    } else if is_connection_config(conn) {
        Some(ConnectionFailure::Config)
    } else if is_unreachable(conn) {
        Some(ConnectionFailure::Unreachable)
    } else {
        None
    }
}

/// Classifies a driver error: a [`connection_failure`] takes that class and
/// anything else is `otherwise`. Connecting and every later request classify
/// alike, so a server lost mid-session is [`DbError::Unreachable`] whatever the
/// request was.
pub(crate) fn classify(e: typedb_driver::Error, otherwise: fn(String) -> DbError) -> DbError {
    let message = e.to_string();
    match connection_failure(&e) {
        Some(failure) => failure.into_error(message),
        None => otherwise(message),
    }
}

/// Builds a `map_err` closure that [`classify`]s the driver error of a query,
/// falling back to [`DbError::Query`], with `what` leading the message.
pub(crate) fn query_failed<W: fmt::Display>(what: W) -> impl Fn(typedb_driver::Error) -> DbError {
    move |e| {
        let message = format!("{what}: {e}");
        match connection_failure(&e) {
            Some(failure) => failure.into_error(message),
            None => DbError::Query(message),
        }
    }
}

/// TypeDB's code for a transaction refused because a concurrent one committed a write
/// that conflicts with its own.
const ISOLATION_CONFLICT: &str = "STC2";

/// Whether `e` is a conflict with a concurrent transaction, by the driver's error code.
pub(crate) fn is_isolation_conflict(e: &typedb_driver::Error) -> bool {
    e.code() == ISOLATION_CONFLICT
}

/// Classifies an error from `TypeDBDriver::new`; anything unrecognised is
/// [`DbError::Admin`].
fn classify_connect_error(e: typedb_driver::Error) -> DbError {
    classify(e, DbError::Admin)
}

/// Opens a driver onto the server `config` names; its `database` is unused.
async fn open_driver(config: &DbConfig) -> Result<TypeDBDriver, DbError> {
    let addresses = Addresses::try_from_address_str(&config.address)
        .map_err(to_db_err(DbError::ConnectionConfig))?;
    let credentials = Credentials::new(&config.username, &config.password);
    let tls_config = match &config.tls {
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
    let driver = TypeDBDriver::new(addresses, credentials, DriverOptions::new(tls_config))
        .await
        .map_err(classify_connect_error)?;
    info!(address = %config.address, "Connected to TypeDB");
    Ok(driver)
}

/// A driver closed when its last holder releases it.
struct OwnedDriver(TypeDBDriver);

impl Drop for OwnedDriver {
    fn drop(&mut self) {
        let _ = self.0.force_close();
    }
}

/// A driver checked out for requests, with the [`SharedConnection`] it came from
/// (none for a router's own driver). A request through it that loses the server
/// discards the connection's cached driver, so the next checkout reconnects.
#[derive(Clone)]
struct Lease {
    driver: Arc<OwnedDriver>,
    source: Option<Arc<SharedConnection>>,
}

impl Lease {
    /// Builds a `map_err` closure that classifies a driver error with [`classify`],
    /// falling back to `otherwise`, and discards the source's cached driver when
    /// the error is [`DbError::Unreachable`].
    fn failed(
        &self,
        otherwise: fn(String) -> DbError,
    ) -> impl Fn(typedb_driver::Error) -> DbError + use<> {
        let lease = self.clone();
        move |e| lease.observe(classify(e, otherwise))
    }

    /// Passes `err` through, discarding the source's cached driver when it is
    /// [`DbError::Unreachable`].
    fn observe(&self, err: DbError) -> DbError {
        if let (DbError::Unreachable(_), Some(source)) = (&err, &self.source) {
            source.invalidate(&self.driver);
        }
        err
    }

    /// The connection failure `e` reports, classified and
    /// [`observe`](Self::observe)d; `None` when `e` is any other error.
    fn connection_failure(&self, e: &typedb_driver::Error) -> Option<DbError> {
        let failure = connection_failure(e)?;
        Some(self.observe(failure.into_error(e.to_string())))
    }
}

impl Deref for Lease {
    type Target = TypeDBDriver;

    fn deref(&self) -> &TypeDBDriver {
        &self.driver.0
    }
}

/// The cached driver of a [`SharedConnection`].
#[derive(Default)]
struct DriverSlot {
    driver: Option<Arc<OwnedDriver>>,
    /// Counts [`SharedConnection::disconnect`] calls, so a connect that began
    /// before one does not cache its driver after it.
    epoch: u64,
}

/// The write gate and stamper of one database. The gate is held weakly and
/// replaced once no router or handle holds it; the stamper is held for the
/// connection's life, until the database is deleted, so a later router's writes
/// continue from the last stamp.
struct WriteLane {
    gate: Weak<Semaphore>,
    stamper: Arc<WriteStamper>,
}

/// Maximum number of `(database, schema_sha256)` entries cached per table on a
/// [`SharedConnection`].
const SCHEMA_CACHE_CAPACITY: usize = 16;

type SchemaHash = [u8; 32];
pub(crate) type RequiredAttrs = HashMap<String, BTreeSet<String>>;
type RequiredCacheKey = (String, SchemaHash);
type SurfaceCacheKey = (String, SchemaHash, Vec<String>);

fn schema_sha256(schema: &str) -> SchemaHash {
    Sha256::digest(schema.as_bytes()).into()
}

/// Bounded LRU cache of pure schema-derived metadata on a [`SharedConnection`],
/// keyed by `(database, schema_sha256)` (and roots for belief-tier surfaces).
#[derive(Default)]
struct SchemaCache {
    tick: u64,
    required: HashMap<RequiredCacheKey, (u64, Arc<RequiredAttrs>)>,
    surfaces: HashMap<SurfaceCacheKey, (u64, Arc<BeliefTierSurface>)>,
}

impl SchemaCache {
    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn get_required(&mut self, database: &str, hash: SchemaHash) -> Option<Arc<RequiredAttrs>> {
        let tick = self.next_tick();
        let entry = self.required.get_mut(&(database.to_string(), hash))?;
        entry.0 = tick;
        Some(Arc::clone(&entry.1))
    }

    fn insert_required(&mut self, database: String, hash: SchemaHash, attrs: Arc<RequiredAttrs>) {
        let key = (database, hash);
        if !self.required.contains_key(&key)
            && self.required.len() >= SCHEMA_CACHE_CAPACITY
            && let Some(oldest) = self
                .required
                .iter()
                .min_by_key(|(_, (t, _))| *t)
                .map(|(k, _)| k.clone())
        {
            self.required.remove(&oldest);
        }
        let tick = self.next_tick();
        self.required.insert(key, (tick, attrs));
    }

    fn get_surface(
        &mut self,
        database: &str,
        hash: SchemaHash,
        roots: &[&str],
    ) -> Option<Arc<BeliefTierSurface>> {
        let tick = self.next_tick();
        let key = (
            database.to_string(),
            hash,
            roots.iter().map(|r| (*r).to_string()).collect(),
        );
        let entry = self.surfaces.get_mut(&key)?;
        entry.0 = tick;
        Some(Arc::clone(&entry.1))
    }

    fn insert_surface(
        &mut self,
        database: String,
        hash: SchemaHash,
        roots: Vec<String>,
        surface: Arc<BeliefTierSurface>,
    ) {
        let key = (database, hash, roots);
        if !self.surfaces.contains_key(&key)
            && self.surfaces.len() >= SCHEMA_CACHE_CAPACITY
            && let Some(oldest) = self
                .surfaces
                .iter()
                .min_by_key(|(_, (t, _))| *t)
                .map(|(k, _)| k.clone())
        {
            self.surfaces.remove(&oldest);
        }
        let tick = self.next_tick();
        self.surfaces.insert(key, (tick, surface));
    }

    fn invalidate_database(&mut self, database: &str) {
        self.required.retain(|(db, _), _| db != database);
        self.surfaces.retain(|(db, _, _), _| db != database);
    }

    fn clear(&mut self) {
        self.required.clear();
        self.surfaces.clear();
    }
}

/// One TypeDB server connection that many [`TypeDbRouter`]s share, with one
/// write gate and stamper per database.
///
/// The driver is opened on the first request any of its routers makes and reused
/// by every later one; concurrent first requests open it once. A failed connect is
/// not cached, so the next request tries again and classifies its own failure.
/// Dropping a router leaves the driver open. A request that finds the server
/// unreachable discards the cached driver, as does [`disconnect`](Self::disconnect),
/// so the request after either reconnects; a discarded driver closes once the last
/// request still holding it ends.
///
/// Routers onto one database share one single-permit write gate, so
/// [`GraphHandle::begin_write`] serializes that database's writers across every
/// operation on the connection, and one write stamper that outlives them, so the
/// database's stamps strictly increase for the connection's life, until the
/// database is deleted through one of its routers; a database recreated under that
/// name starts a fresh gate and stamper.
pub struct SharedConnection {
    /// The server to reach; each router names its own database.
    config: DbConfig,
    slot: Mutex<DriverSlot>,
    /// Held while a driver is opened, so concurrent first requests open one.
    connecting: tokio::sync::Mutex<()>,
    /// The write gate and stamper of each database a router was taken onto and no
    /// router has deleted since.
    lanes: Mutex<HashMap<String, WriteLane>>,
    /// Pure schema-derived metadata keyed by `(database, schema_sha256)`.
    schema_cache: Mutex<SchemaCache>,
    /// The clock each database's stamper reads.
    clock: Arc<dyn WriteClock>,
}

impl SharedConnection {
    /// A connection onto the server `config` names. Its `database` is unused: each
    /// [`router`](Self::router) names its own. Nothing connects until a request.
    pub fn new(config: DbConfig) -> Self {
        Self {
            config,
            slot: Mutex::new(DriverSlot::default()),
            connecting: tokio::sync::Mutex::new(()),
            lanes: Mutex::new(HashMap::new()),
            schema_cache: Mutex::new(SchemaCache::default()),
            clock: Arc::new(SystemClock),
        }
    }

    /// This connection with every database's stamper reading `clock`, for tests.
    /// Call it before taking any router.
    pub fn with_clock(self, clock: Arc<dyn WriteClock>) -> Self {
        Self { clock, ..self }
    }

    /// A router onto `database` over this connection.
    pub fn router(self: &Arc<Self>, database: &str) -> TypeDbRouter {
        let (write_gate, stamper) = self.write_lane(database);
        TypeDbRouter {
            config: DbConfig {
                database: database.to_string(),
                ..self.config.clone()
            },
            shared: Some(Arc::clone(self)),
            driver: None,
            write_gate,
            stamper,
            connected: false,
        }
    }

    /// The server this connection reaches; its `database` is unused.
    pub fn server(&self) -> &DbConfig {
        &self.config
    }

    /// Whether an open driver is cached.
    pub fn is_connected(&self) -> bool {
        self.lock_slot()
            .driver
            .as_ref()
            .is_some_and(|d| d.0.is_open())
    }

    /// Discards the cached driver, so the next router's first request reconnects.
    /// A router, handle or transaction already holding the driver keeps it until
    /// dropped.
    pub fn disconnect(&self) {
        let discarded = {
            let mut slot = self.lock_slot();
            slot.epoch += 1;
            slot.driver.take()
        };
        self.clear_schema_cache();
        // Releasing the last hold on a driver closes it and joins its background
        // thread, so that happens with the slot unlocked.
        drop(discarded);
    }

    /// The cached open driver, else a newly opened one, cached unless a
    /// [`disconnect`](Self::disconnect) came while it opened.
    async fn driver(&self) -> Result<Arc<OwnedDriver>, DbError> {
        if let Some(driver) = self.cached() {
            return Ok(driver);
        }
        let _connecting = self.connecting.lock().await;
        if let Some(driver) = self.cached() {
            return Ok(driver);
        }
        let epoch = self.lock_slot().epoch;
        let driver = Arc::new(OwnedDriver(open_driver(&self.config).await?));
        let mut slot = self.lock_slot();
        if slot.epoch == epoch {
            slot.driver = Some(Arc::clone(&driver));
        }
        Ok(driver)
    }

    /// The cached driver if it is still open; a closed one is discarded.
    fn cached(&self) -> Option<Arc<OwnedDriver>> {
        let closed = {
            let mut slot = self.lock_slot();
            match &slot.driver {
                Some(driver) if driver.0.is_open() => return Some(Arc::clone(driver)),
                _ => slot.driver.take(),
            }
        };
        drop(closed);
        None
    }

    /// Discards the cached driver if it is `stale`; a driver cached since is kept.
    fn invalidate(&self, stale: &Arc<OwnedDriver>) {
        let discarded = {
            let mut slot = self.lock_slot();
            if slot.driver.as_ref().is_some_and(|d| Arc::ptr_eq(d, stale)) {
                slot.driver.take()
            } else {
                None
            }
        };
        if discarded.is_some() {
            info!(address = %self.config.address, "Discarded the TypeDB connection: the server was lost");
        }
    }

    /// `database`'s write gate and write stamper. The gate is the one a live router
    /// or handle holds, else a new one; the stamper is the database's one for the
    /// connection's life, until the database is deleted, created on first use.
    fn write_lane(&self, database: &str) -> (Arc<Semaphore>, Arc<WriteStamper>) {
        let mut lanes = self.lanes.lock().unwrap_or_else(|e| e.into_inner());
        let lane = lanes
            .entry(database.to_string())
            .or_insert_with(|| WriteLane {
                gate: Weak::new(),
                stamper: Arc::new(WriteStamper::new(Arc::clone(&self.clock))),
            });
        let gate = lane.gate.upgrade().unwrap_or_else(|| {
            let gate = Arc::new(Semaphore::new(1));
            lane.gate = Arc::downgrade(&gate);
            gate
        });
        (gate, Arc::clone(&lane.stamper))
    }

    /// Drops `database`'s write gate and stamper, so a router taken onto the name
    /// afterwards starts a fresh lane. A router or handle taken before keeps the
    /// ones it holds.
    fn forget_lane(&self, database: &str) {
        self.lanes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(database);
        self.invalidate_schema_cache(database);
    }

    pub(crate) fn cached_required_attributes(
        &self,
        database: &str,
        schema: &str,
    ) -> Result<Arc<RequiredAttrs>, DbError> {
        let hash = schema_sha256(schema);
        if let Some(hit) = self.lock_schema_cache().get_required(database, hash) {
            return Ok(hit);
        }
        let parsed = Arc::new(required::required_attributes(schema)?);
        self.lock_schema_cache()
            .insert_required(database.to_string(), hash, Arc::clone(&parsed));
        Ok(parsed)
    }

    fn cached_surface(
        &self,
        database: &str,
        hash: SchemaHash,
        roots: &[&str],
    ) -> Option<Arc<BeliefTierSurface>> {
        self.lock_schema_cache().get_surface(database, hash, roots)
    }

    fn cache_surface(
        &self,
        database: &str,
        hash: SchemaHash,
        roots: &[&str],
        surface: Arc<BeliefTierSurface>,
    ) {
        self.lock_schema_cache().insert_surface(
            database.to_string(),
            hash,
            roots.iter().map(|r| (*r).to_string()).collect(),
            surface,
        );
    }

    fn invalidate_schema_cache(&self, database: &str) {
        self.lock_schema_cache().invalidate_database(database);
    }

    fn clear_schema_cache(&self) {
        self.lock_schema_cache().clear();
    }

    fn lock_schema_cache(&self) -> std::sync::MutexGuard<'_, SchemaCache> {
        self.schema_cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_slot(&self) -> std::sync::MutexGuard<'_, DriverSlot> {
        self.slot.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// TypeDB connection and transaction router.
///
/// Owns the driver lifecycle (connect, database creation, schema application) and
/// vends short-lived transactions to callers that hold it exclusively. For the
/// shared read/write hot path, [`Self::graph_handle`] hands out a cheap, cloneable
/// [`GraphHandle`] that opens transactions without going through this router again.
///
/// A router from [`TypeDbRouter::new`] opens its own driver and write gate; the
/// driver closes once the router and every [`GraphHandle`] taken from it are
/// dropped. One from [`SharedConnection::router`] takes the
/// connection's driver on its first request and holds it until dropped, so a
/// transaction it returned outlives a [`SharedConnection::disconnect`]; it shares
/// its database's write gate and leaves the driver open for the connection's other
/// routers.
pub struct TypeDbRouter {
    config: DbConfig,
    /// The connection the driver comes from; none for a router's own driver.
    shared: Option<Arc<SharedConnection>>,
    /// The driver this router's requests use, taken on the first one.
    driver: Option<Arc<OwnedDriver>>,
    write_gate: Arc<Semaphore>,
    /// Stamps the writes made under `write_gate`.
    stamper: Arc<WriteStamper>,
    /// Whether a request of this router has obtained a driver.
    connected: bool,
}

impl TypeDbRouter {
    pub fn new(config: DbConfig) -> Self {
        Self {
            config,
            shared: None,
            driver: None,
            write_gate: Arc::new(Semaphore::new(1)),
            stamper: Arc::new(WriteStamper::default()),
            connected: false,
        }
    }

    /// Establish connection with the TypeDB server.
    pub async fn connect(&mut self) -> Result<(), DbError> {
        self.driver().await.map(|_| ())
    }

    /// Closes this router's own driver at once, whoever else still holds it. A
    /// router over a [`SharedConnection`] releases its hold on the shared driver
    /// instead, leaving it open.
    pub fn close(&mut self) {
        if let Some(driver) = self.driver.take()
            && self.shared.is_none()
        {
            let _ = driver.0.force_close();
            info!("TypeDB connection closed");
        }
    }

    /// Whether a request of this router has obtained a connected driver, so a
    /// failure after it may have reached the server.
    pub fn has_connected(&self) -> bool {
        self.connected
    }

    /// The connection failure `e` reports, classified, or `None` when `e` is any
    /// other error. It is for the driver errors of requests on a [`Transaction`]
    /// this router began (a query, an answer stream, a commit), which do not pass
    /// through the router: a server lost there discards the
    /// [`SharedConnection`]'s cached driver, so the next request reconnects.
    pub fn connection_failure(&self, e: &typedb_driver::Error) -> Option<DbError> {
        let failure = connection_failure(e)?;
        Some(self.observe(failure.into_error(e.to_string())))
    }

    /// Passes `err` through, discarding the [`SharedConnection`]'s cached driver
    /// when `err` is [`DbError::Unreachable`] and that driver is this router's.
    pub(crate) fn observe(&self, err: DbError) -> DbError {
        if let (DbError::Unreachable(_), Some(shared), Some(driver)) =
            (&err, &self.shared, &self.driver)
        {
            shared.invalidate(driver);
        }
        err
    }

    /// Returns a lease on the active driver, connecting if necessary. The clone is
    /// cheap: one driver multiplexes concurrent transactions.
    async fn driver(&mut self) -> Result<Lease, DbError> {
        let driver = match &self.driver {
            Some(driver) => Arc::clone(driver),
            None => {
                let driver = match &self.shared {
                    Some(shared) => shared.driver().await?,
                    None => Arc::new(OwnedDriver(open_driver(&self.config).await?)),
                };
                self.driver = Some(Arc::clone(&driver));
                driver
            }
        };
        self.connected = true;
        Ok(Lease {
            driver,
            source: self.shared.clone(),
        })
    }

    /// Connects if necessary and returns a cheap, cloneable [`GraphHandle`] for the
    /// shared read/write path. The handle opens read transactions concurrently
    /// (lock-free) and serializes writers through this router's single-permit gate,
    /// so belief-tier commits stay one-at-a-time and atomic.
    pub async fn graph_handle(&mut self) -> Result<GraphHandle, DbError> {
        let lease = self.driver().await?;
        Ok(GraphHandle {
            lease,
            database: self.config.database.clone(),
            write_gate: self.write_gate.clone(),
            stamper: self.stamper.clone(),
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
            .map_err(driver.failed(DbError::Admin))?;

        if !exists {
            driver
                .databases()
                .create(&db_name)
                .await
                .map_err(driver.failed(DbError::Admin))?;
            info!(database = %db_name, "Created database");
        }

        Ok(())
    }

    /// Deletes a database by name if it exists (a no-op if it does not). On a
    /// shared connection it then drops the name's write gate and stamper, so a
    /// database recreated under the name starts fresh ones.
    ///
    /// Refuses to delete the sacrosanct `"gecko"` database — the one real,
    /// long-lived database this engine ships against. Integration tests target
    /// their own uniquely-named throwaway databases and must never reach this
    /// guard.
    pub async fn delete_database(&mut self, name: &str) -> Result<(), DbError> {
        if name == RESERVED_DATABASE {
            return Err(DbError::ReservedDatabase {
                name: name.to_string(),
            });
        }
        let driver = self.driver().await?;
        let exists = driver
            .databases()
            .contains(name)
            .await
            .map_err(driver.failed(DbError::Admin))?;
        if exists {
            let database = driver
                .databases()
                .get(name)
                .await
                .map_err(driver.failed(DbError::Admin))?;
            database
                .delete()
                .await
                .map_err(driver.failed(DbError::Admin))?;
            info!(database = %name, "Deleted database");
        }
        if let Some(shared) = &self.shared {
            shared.forget_lane(name);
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
            .map_err(driver.failed(DbError::Admin))?;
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
            .map_err(driver.failed(DbError::Schema))?
            .schema()
            .await
            .map_err(driver.failed(DbError::Schema))
    }

    /// Installs a TypeQL schema definition into the database, safely re-appliable.
    ///
    /// Types are `define`d (idempotent for unchanged definitions). A function the
    /// database holds with a different body is `redefine`d rather than re-`define`d,
    /// which TypeDB refuses (`[FUN5]`); new functions are `define`d; unchanged ones
    /// are skipped. Functions are written callee-first (see [`schema_apply`]).
    /// Everything runs in one schema transaction. Functions the database holds but
    /// the fragment omits are left in place. A statement or commit TypeDB refuses, such
    /// as a changed type annotation, is [`DbError::SchemaRefused`]: during alpha a
    /// schema change is met by dropping and re-initializing the database, never by
    /// migrating it in place. A refused commit names the stored functions that call a
    /// function whose signature the schema changes, since TypeDB's message names only
    /// the changed function.
    pub async fn apply_schema(&mut self, schema_content: &str) -> Result<(), DbError> {
        self.ensure_database().await?;
        let current = self.database_schema().await?;
        self.apply_schema_over(schema_content, &current).await
    }

    /// [`apply_schema`](Self::apply_schema) over a database the caller has ensured
    /// exists, given its schema text `current` as [`database_schema`](Self::database_schema)
    /// read it. Only the functions `current` stores are read from it, so one read serves
    /// several fragments applied in turn, as long as no two define the same function.
    /// The stored callers a refused commit names are read from `current` too, so they
    /// describe the database as it was before the run's first fragment.
    pub async fn apply_schema_over(
        &mut self,
        schema_content: &str,
        current: &str,
    ) -> Result<(), DbError> {
        let stored = schema_apply::stored_functions(current).map_err(DbError::Schema)?;
        let plan = schema_apply::plan_queries(schema_content, &stored).map_err(DbError::Schema)?;
        if plan.queries.is_empty() {
            debug!(
                database = %self.config.database,
                "Schema fragment already matches stored database; skipping schema transaction"
            );
            return Ok(());
        }

        let db_name = self.config.database.clone();
        let driver = self.driver().await?;

        let tx = driver
            .transaction(&db_name, TransactionType::Schema)
            .await
            .map_err(driver.failed(DbError::Schema))?;
        for query in &plan.queries {
            tx.query(query.as_str())
                .await
                .map_err(driver.failed(DbError::SchemaRefused))?;
        }
        tx.commit()
            .await
            .map_err(driver.failed(DbError::SchemaRefused))
            .map_err(|e| with_caller_note(e, &plan.unrewritten_callers))?;

        if let Some(shared) = &self.shared {
            shared.invalidate_schema_cache(&db_name);
        }
        info!(database = %db_name, "Schema applied");
        Ok(())
    }

    /// Reads the belief-tier surface for `roots`, reusing the [`SharedConnection`]
    /// cache keyed by `(database, schema_sha256)` when this router is shared. Also
    /// returns the schema text fetched to key the cache, if any, so callers that
    /// also need [`required_attributes`](Self::required_attributes) avoid a second
    /// schema RPC.
    pub(crate) async fn belief_tier_surface(
        &mut self,
        tx: &Transaction,
        roots: &[&str],
    ) -> Result<(Arc<BeliefTierSurface>, Option<String>), DbError> {
        let Some(shared) = self.shared.clone() else {
            let surface = Arc::new(surface::belief_tier_surface(tx, roots).await?);
            return Ok((surface, None));
        };
        let schema = self.database_schema().await?;
        let hash = schema_sha256(&schema);
        if let Some(hit) = shared.cached_surface(&self.config.database, hash, roots) {
            return Ok((hit, Some(schema)));
        }
        let computed = Arc::new(surface::belief_tier_surface(tx, roots).await?);
        shared.cache_surface(&self.config.database, hash, roots, Arc::clone(&computed));
        Ok((computed, Some(schema)))
    }

    /// Parses each entity type's required attributes from `prefetched_schema` (or
    /// the database's live schema when `None`), reusing the [`SharedConnection`]
    /// cache keyed by `(database, schema_sha256)` when this router is shared.
    pub(crate) async fn required_attributes(
        &mut self,
        prefetched_schema: Option<&str>,
    ) -> Result<Arc<RequiredAttrs>, DbError> {
        let owned;
        let schema = match prefetched_schema {
            Some(s) => s,
            None => {
                owned = self.database_schema().await?;
                &owned
            }
        };
        match &self.shared {
            Some(shared) => shared.cached_required_attributes(&self.config.database, schema),
            None => Ok(Arc::new(required::required_attributes(schema)?)),
        }
    }

    /// Begins a write transaction through this database's single-writer gate (see
    /// [`GraphHandle::begin_write`]), so it never overlaps a belief write. Caller must
    /// commit it.
    pub async fn begin_write(&mut self) -> Result<WriteTransaction, DbError> {
        self.graph_handle().await?.begin_write().await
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
            .map_err(driver.failed(DbError::Schema))
    }

    /// Begins a read transaction.
    pub async fn begin_read(&mut self) -> Result<Transaction, DbError> {
        let db_name = self.config.database.clone();
        let driver = self.driver().await?;

        driver
            .transaction(&db_name, TransactionType::Read)
            .await
            .map_err(driver.failed(DbError::Transaction))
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
            .map_err(driver.failed(DbError::Admin))?;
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

/// A cheap, cloneable handle to an established TypeDB connection.
///
/// Opens read transactions lock-free — the driver multiplexes concurrent
/// transactions and TypeDB gives each reader a consistent snapshot — while write
/// transactions pass through a shared single-permit gate so belief-tier commits
/// are serialized (one writer at a time, each batch atomic). Clones share the same
/// driver and gate; construct one via [`TypeDbRouter::graph_handle`].
#[derive(Clone)]
pub struct GraphHandle {
    lease: Lease,
    database: String,
    write_gate: Arc<Semaphore>,
    stamper: Arc<WriteStamper>,
}

impl GraphHandle {
    /// This handle over a stamper of its own reading `clock`, for tests. That
    /// stamper starts with no previous stamp, so its first write is stamped exactly
    /// the clock's reading, and it does not continue or advance the database's
    /// stamper. The write gate stays shared; clones of the original handle keep the
    /// original stamper.
    pub fn with_clock(self, clock: Arc<dyn WriteClock>) -> Self {
        Self {
            stamper: Arc::new(WriteStamper::new(clock)),
            ..self
        }
    }

    /// The stamper of this database's writes. Read it only while holding a
    /// [`WriteTransaction`], so stamps follow commit order.
    pub fn stamper(&self) -> &WriteStamper {
        &self.stamper
    }

    /// [`TypeDbRouter::connection_failure`], for the driver errors of requests on
    /// a transaction this handle began.
    pub fn connection_failure(&self, e: &typedb_driver::Error) -> Option<DbError> {
        self.lease.connection_failure(e)
    }

    /// Opens a read transaction. Independent of any other reader or writer.
    pub async fn begin_read(&self) -> Result<Transaction, DbError> {
        self.lease
            .transaction(&self.database, TransactionType::Read)
            .await
            .map_err(self.lease.failed(DbError::Transaction))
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
            .lease
            .transaction(&self.database, TransactionType::Write)
            .await
            .map_err(self.lease.failed(DbError::Transaction))?;
        Ok(WriteTransaction {
            tx,
            lease: self.lease.clone(),
            _permit: permit,
        })
    }
}

/// A write transaction bound to the single-writer gate.
///
/// Run statements against [`transaction`](Self::transaction) (or through `Deref`, as
/// on a [`Transaction`]), then [`commit`](Self::commit). The gate permit is released only when this value is
/// dropped — after the commit completes — so no other writer can start mid-batch.
pub struct WriteTransaction {
    tx: Transaction,
    lease: Lease,
    _permit: OwnedSemaphorePermit,
}

impl std::ops::Deref for WriteTransaction {
    type Target = Transaction;

    fn deref(&self) -> &Transaction {
        &self.tx
    }
}

impl WriteTransaction {
    /// The underlying transaction, for issuing queries.
    pub fn transaction(&self) -> &Transaction {
        &self.tx
    }

    /// Commits the batch, holding the writer gate until the commit resolves.
    pub async fn commit(self) -> Result<(), DbError> {
        self.commit_or_conflict().await.map_err(|e| e.error)
    }

    /// [`commit`](Self::commit), telling a conflict with a concurrent transaction apart
    /// from any other failure.
    pub(crate) async fn commit_or_conflict(self) -> Result<(), CommitError> {
        let WriteTransaction { tx, lease, _permit } = self;
        tx.commit().await.map_err(|e| CommitError {
            conflict: is_isolation_conflict(&e),
            error: lease.failed(DbError::Transaction)(e),
        })
    }
}

/// Why a commit failed.
pub(crate) struct CommitError {
    /// A concurrent transaction committed a conflicting write first.
    pub(crate) conflict: bool,
    pub(crate) error: DbError,
}

/// `err` with the stored callers of each changed signature appended, when `err` is a
/// [`DbError::SchemaRefused`] and `callers` is not empty; any other error is returned
/// as it is.
fn with_caller_note(err: DbError, callers: &[schema_apply::SignatureCallers]) -> DbError {
    match err {
        DbError::SchemaRefused(message) if !callers.is_empty() => {
            let entries: Vec<String> = callers
                .iter()
                .map(|c| format!("{} (called by {})", c.function, c.callers.join(", ")))
                .collect();
            DbError::SchemaRefused(format!(
                "{message}; stored functions not rewritten by this schema call functions \
                 whose signature it changes: {}",
                entries.join("; ")
            ))
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signature_callers(function: &str, callers: &[&str]) -> schema_apply::SignatureCallers {
        schema_apply::SignatureCallers {
            function: function.to_string(),
            callers: callers.iter().map(|c| c.to_string()).collect(),
        }
    }

    #[test]
    fn caller_note_is_added_to_a_refused_commit() {
        let callers = [
            signature_callers("f", &["g", "h"]),
            signature_callers("k", &["m"]),
        ];
        let err = with_caller_note(DbError::SchemaRefused("boom".into()), &callers);
        assert!(
            matches!(&err, DbError::SchemaRefused(m) if m == "boom; stored functions not rewritten by this schema call functions whose signature it changes: f (called by g, h); k (called by m)"),
            "{err:?}"
        );
    }

    #[test]
    fn caller_note_skips_an_empty_list() {
        let err = with_caller_note(DbError::SchemaRefused("boom".into()), &[]);
        assert!(
            matches!(&err, DbError::SchemaRefused(m) if m == "boom"),
            "{err:?}"
        );
    }

    #[test]
    fn caller_note_leaves_other_errors_alone() {
        let callers = [signature_callers("f", &["g"])];
        let err = with_caller_note(DbError::Unreachable("down".into()), &callers);
        assert!(
            matches!(&err, DbError::Unreachable(m) if m == "down"),
            "{err:?}"
        );
    }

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

    /// An endpoint that answers gRPC but is not a compatible TypeDB server was
    /// reached, so it is not `Unreachable`.
    #[test]
    fn an_incompatible_endpoint_is_not_unreachable() {
        let incompatible = || {
            connect_failed(ConnectionError::RPCMethodUnavailable {
                message: "unknown service typedb.protocol.TypeDB".to_string(),
            })
        };
        assert!(matches!(
            classify_connect_error(incompatible()),
            DbError::Admin(_)
        ));
        assert!(
            TypeDbRouter::new(unreachable_config())
                .connection_failure(&incompatible())
                .is_none()
        );
    }

    /// A driver error from a transaction's own request is a connection failure
    /// only when the driver says the connection failed; a query failure keeps its
    /// context either way.
    #[test]
    fn transaction_request_errors_are_classified_by_connection_failure() {
        let router = TypeDbRouter::new(unreachable_config());
        let lost: typedb_driver::Error = ConnectionError::ServerConnectionIsClosed.into();
        assert!(matches!(
            router.connection_failure(&lost),
            Some(DbError::Unreachable(_))
        ));
        let refused = typedb_driver::Error::Other("no such type".to_string());
        assert!(router.connection_failure(&refused).is_none());

        match query_failed("stored-concept read")(lost) {
            DbError::Unreachable(message) => {
                assert!(message.starts_with("stored-concept read: "), "{message}")
            }
            other => panic!("{other:?}"),
        }
        match query_failed("stored-concept read")(refused) {
            DbError::Query(message) => {
                assert_eq!(message, "stored-concept read: no such type")
            }
            other => panic!("{other:?}"),
        }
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

    /// A failed connect caches nothing: each request tries again and classifies
    /// its own failure.
    #[tokio::test]
    async fn a_failed_shared_connect_is_not_cached() {
        let conn = Arc::new(SharedConnection::new(unreachable_config()));
        for _ in 0..2 {
            let mut router = conn.router("d");
            let err = router.list_databases().await.unwrap_err();
            assert!(matches!(err, DbError::Unreachable(_)), "{err:?}");
            assert!(!router.has_connected());
            assert!(!conn.is_connected());
        }
        let mut bad = Arc::new(SharedConnection::new(DbConfig {
            address: "not a host".to_string(),
            ..unreachable_config()
        }))
        .router("d");
        let err = bad.connect().await.unwrap_err();
        assert!(matches!(err, DbError::ConnectionConfig(_)), "{err:?}");
    }

    /// Routers onto one database share its write gate; another database has its
    /// own, and a gate no router holds is replaced.
    #[test]
    fn shared_routers_share_one_write_gate_per_database() {
        let conn = Arc::new(SharedConnection::new(unreachable_config()));
        let (a1, a2, b) = (conn.router("a"), conn.router("a"), conn.router("b"));
        assert!(Arc::ptr_eq(&a1.write_gate, &a2.write_gate));
        assert!(!Arc::ptr_eq(&a1.write_gate, &b.write_gate));
        assert_eq!(a1.database(), "a");
        assert_eq!(b.database(), "b");

        let dropped = Arc::downgrade(&a1.write_gate);
        drop((a1, a2));
        assert!(dropped.upgrade().is_none(), "an unheld gate is released");
        let a3 = conn.router("a");
        assert_eq!(a3.write_gate.available_permits(), 1);
    }

    /// Routers onto one database share its stamper, which outlives every router
    /// onto it; another database has its own.
    #[test]
    fn shared_routers_share_one_stamper_per_database_that_outlives_them() {
        let conn = Arc::new(SharedConnection::new(unreachable_config()));
        let (a1, a2, b) = (conn.router("a"), conn.router("a"), conn.router("b"));
        assert!(Arc::ptr_eq(&a1.stamper, &a2.stamper));
        assert!(!Arc::ptr_eq(&a1.stamper, &b.stamper));

        let held = Arc::clone(&a1.stamper);
        drop((a1, a2));
        assert!(Arc::ptr_eq(&conn.router("a").stamper, &held));
    }

    /// A forgotten database's lane is gone: a router taken onto the name afterwards
    /// gets a new stamper, and other databases keep theirs.
    #[test]
    fn a_forgotten_databases_lane_is_gone() {
        let conn = Arc::new(SharedConnection::new(unreachable_config()));
        let (a, b) = (conn.router("a"), conn.router("b"));
        conn.forget_lane("a");
        assert!(
            !conn
                .lanes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key("a")
        );
        assert!(!Arc::ptr_eq(&conn.router("a").stamper, &a.stamper));
        assert!(Arc::ptr_eq(&conn.router("b").stamper, &b.stamper));
    }

    /// A stamp taken through a later router continues from the last stamp of an
    /// earlier, dropped one, even when the clock went backwards.
    #[test]
    fn a_later_routers_stamp_continues_after_a_dropped_routers() {
        let t = chrono::Utc::now();
        let clock = Arc::new(super::super::write_stamp::StepClock::new(vec![
            t + chrono::Duration::seconds(10),
            t,
        ]));
        let conn = Arc::new(SharedConnection::new(unreachable_config()).with_clock(clock));
        let first = conn.router("a").stamper.stamp();
        let second = conn.router("a").stamper.stamp();
        assert!(second > first, "{first} then {second}");
    }

    /// Two routers from `new` each own their gate.
    #[test]
    fn owned_routers_do_not_share_a_write_gate() {
        let (a, b) = (
            TypeDbRouter::new(unreachable_config()),
            TypeDbRouter::new(unreachable_config()),
        );
        assert!(!Arc::ptr_eq(&a.write_gate, &b.write_gate));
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

    #[tokio::test]
    async fn apply_schema_over_skips_transaction_when_plan_is_empty() {
        let mut router = TypeDbRouter::new(unreachable_config());
        let fun = "define\nfun one() -> { thing }:\n  match $t isa thing;\n  return { $t };\n";
        let current = "define\nentity thing;\nfun one() -> { thing }:\n  match $t isa thing;\n  return { $t };\n";
        router.apply_schema_over(fun, current).await.unwrap();
        assert!(!router.has_connected());
    }

    #[test]
    fn shared_schema_cache_is_bounded_and_invalidated() {
        let conn = Arc::new(SharedConnection::new(unreachable_config()));
        let schema_a = "define\nentity a, owns k @key;\n";
        let first = conn.cached_required_attributes("db1", schema_a).unwrap();
        let second = conn.cached_required_attributes("db1", schema_a).unwrap();
        assert!(Arc::ptr_eq(&first, &second));

        // Different schema text hashes differently and does not return stale data.
        let schema_b = "define\nentity a, owns k @key, owns x @card(1..1);\n";
        let third = conn.cached_required_attributes("db1", schema_b).unwrap();
        assert!(!Arc::ptr_eq(&first, &third));
        assert!(third["a"].contains("x"));

        // Surface cache hits on matching (db, hash, roots) and invalidates on forget_lane.
        let hash = schema_sha256(schema_a);
        let surface = Arc::new(BeliefTierSurface {
            entities: BTreeSet::from(["memory-item".to_string()]),
            relations: BTreeSet::new(),
            attribute_owners: BTreeSet::new(),
        });
        conn.cache_surface("db1", hash, &["memory-item"], Arc::clone(&surface));
        assert!(Arc::ptr_eq(
            &conn
                .cached_surface("db1", hash, &["memory-item"])
                .expect("cached surface"),
            &surface
        ));
        conn.forget_lane("db1");
        assert!(conn.cached_surface("db1", hash, &["memory-item"]).is_none());

        // Bounded at SCHEMA_CACHE_CAPACITY entries.
        for i in 0..(SCHEMA_CACHE_CAPACITY + 5) {
            let s = format!("define\nentity e{i}, owns k @key;\n");
            conn.cached_required_attributes("db2", &s).unwrap();
        }
        assert_eq!(
            conn.lock_schema_cache().required.len(),
            SCHEMA_CACHE_CAPACITY
        );

        // disconnect clears all cached schema entries.
        conn.disconnect();
        assert!(conn.lock_schema_cache().required.is_empty());
        assert!(conn.lock_schema_cache().surfaces.is_empty());
    }
}
