//! `gecko doctor` — the tested precondition checker.
//!
//! "Is everything configured correctly?" is knowledge that must be *versioned
//! with the code* (the pinned TypeDB version, whether the model revision matches,
//! whether the endpoint answers), so it lives here as a subcommand — not as a
//! bash script that would hardcode drifting expectations.
//!
//! Each precondition is a [`CheckResult`] (`Ok | Warn | Fail` + detail + optional
//! remediation). [`run`] runs them (or a single [`DoctorCheck`]) and returns a
//! [`DoctorReport`] whose `ok` is **false iff any check is `Fail`** — warnings do
//! not fail it. The caller renders the report and derives its exit code from `ok`;
//! `scripts/setup.sh`'s idempotency is built on that exit code.
//!
//! Config is loaded **leniently**: doctor must run and report even when
//! `gecko.toml` is absent or unparseable (that *is* what `check_config` reports),
//! so a broken config never panics the checker.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use gecko_engine::db::router::{DbConfig, DbError, TlsMode, TypeDbRouter};
// `fetch::is_cached` is only reachable in the model-present probe, which is
// compiled only when the real embedder is (stub builds need no model file).
#[cfg(feature = "real-embedder")]
use gecko_semantic_index::fetch;

use crate::config::{self, GeckoConfig, PathEnv, TypedbMode};
use crate::ops::blocking;
use crate::orchestrator::PINNED_TYPEDB;
use crate::owner::decision::HostScope;
use crate::{ConnectionOpts, OwnerFiles};

/// The precondition checks `gecko doctor` can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorCheck {
    Config,
    CacheDir,
    Typedb,
    Model,
    Index,
    Embedder,
    Connections,
    Folders,
}

impl DoctorCheck {
    /// The stable string name, matching [`CheckResult::name`].
    pub fn as_str(self) -> &'static str {
        match self {
            DoctorCheck::Config => "config",
            DoctorCheck::CacheDir => "cache-dir",
            DoctorCheck::Typedb => "typedb",
            DoctorCheck::Model => "model",
            DoctorCheck::Index => "index",
            DoctorCheck::Embedder => "embedder",
            DoctorCheck::Connections => "connections",
            DoctorCheck::Folders => "folders",
        }
    }
}

/// Outcome of a single precondition check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Precondition satisfied.
    Ok,
    /// Not satisfied, but non-fatal (dev-fine / rebuildable / self-healing).
    Warn,
    /// A hard precondition failure — makes the exit code non-zero.
    Fail,
}

/// The result of one precondition check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CheckResult {
    /// Stable check identifier (matches [`DoctorCheck::as_str`]).
    pub name: String,
    /// Ok / Warn / Fail.
    pub status: Status,
    /// Human-readable detail of what was found.
    pub detail: String,
    /// Optional one-line remediation, printed for non-Ok results.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

impl CheckResult {
    fn ok(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            status: Status::Ok,
            detail: detail.into(),
            fix: None,
        }
    }
    fn warn(name: &'static str, detail: impl Into<String>, fix: Option<&str>) -> Self {
        Self {
            name: name.to_string(),
            status: Status::Warn,
            detail: detail.into(),
            fix: fix.map(str::to_string),
        }
    }
    fn fail(name: &'static str, detail: impl Into<String>, fix: Option<&str>) -> Self {
        Self {
            name: name.to_string(),
            status: Status::Fail,
            detail: detail.into(),
            fix: fix.map(str::to_string),
        }
    }
}

/// What `doctor` runs against.
#[derive(Debug, Clone)]
pub struct DoctorOpts {
    /// The `gecko.toml` to read leniently.
    pub config_path: PathBuf,
    /// How to reach the server; an unset address defers to the `[typedb] endpoint`
    /// in the config.
    pub conn: ConnectionOpts,
    /// Run only this check; `None` runs all of them.
    pub only: Option<DoctorCheck>,
}

/// The outcome of a doctor run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DoctorReport {
    /// False iff any check is [`Status::Fail`].
    pub ok: bool,
    pub checks: Vec<CheckResult>,
}

impl DoctorReport {
    /// Wraps `checks`, deriving `ok` from them.
    pub fn from_checks(checks: Vec<CheckResult>) -> Self {
        let ok = checks.iter().all(|c| c.status != Status::Fail);
        Self { ok, checks }
    }
}

/// Config as doctor sees it: a best-effort [`GeckoConfig`] (the parsed file, or
/// the default when the file is absent or unparseable) plus the *reason* the file
/// could not be used — which is exactly what `check_config` reports.
struct LoadedConfig {
    path: PathBuf,
    cfg: GeckoConfig,
    status: ConfigState,
}

enum ConfigState {
    /// Parsed cleanly.
    Present,
    /// File absent.
    Missing,
    /// File present but not valid TOML for [`GeckoConfig`] (carries the reason).
    Unparseable(String),
    /// File present but could not be read as text (carries the reason).
    Unreadable(String),
    /// File parsed but sets a key the config refuses (carries the reason). The
    /// parsed config still drives the other checks.
    Refused(String),
}

/// Loads `gecko.toml` leniently — never errors. A missing, unreadable or
/// unparseable file yields the default config so the *other* checks can still
/// run; the reason is carried in [`ConfigState`] for `check_config` to surface. A
/// file that parses but sets a key [`GeckoConfig::parse`] refuses keeps its parsed
/// config and is [`ConfigState::Refused`].
fn load_config_lenient(path: &Path) -> LoadedConfig {
    let loaded = |cfg, status| LoadedConfig {
        path: path.to_path_buf(),
        cfg,
        status,
    };
    match std::fs::read_to_string(path) {
        Ok(text) => match toml::from_str::<GeckoConfig>(&text) {
            Ok(cfg) => {
                let refused = toml::from_str::<toml::Table>(&text)
                    .ok()
                    .and_then(|raw| config::refuse_removed_index_keys(&raw).err());
                let recall = cfg
                    .semantic_index
                    .enabled
                    .then(|| cfg.semantic_index.thresholds().err())
                    .flatten();
                match (refused, recall) {
                    (Some(e), _) => loaded(cfg, ConfigState::Refused(e.to_string())),
                    (None, Some(e)) => loaded(cfg, ConfigState::Refused(e.to_string())),
                    (None, None) => loaded(cfg, ConfigState::Present),
                }
            }
            Err(e) => loaded(
                GeckoConfig::default(),
                ConfigState::Unparseable(e.to_string()),
            ),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            loaded(GeckoConfig::default(), ConfigState::Missing)
        }
        Err(e) => loaded(
            GeckoConfig::default(),
            ConfigState::Unreadable(e.to_string()),
        ),
    }
}

// ── individual checks ───────────────────────────────────────────────────────

/// `config`: FAIL if `gecko.toml` is missing, unreadable or won't parse. Only a
/// missing file is fixed by `gecko init`, which never overwrites one.
fn check_config(loaded: &LoadedConfig) -> CheckResult {
    let p = loaded.path.display();
    match &loaded.status {
        ConfigState::Present => CheckResult::ok("config", format!("{p} present and valid")),
        ConfigState::Missing => {
            CheckResult::fail("config", format!("{p} not found"), Some("gecko init"))
        }
        ConfigState::Unparseable(why) => CheckResult::fail(
            "config",
            format!("{p} could not be parsed: {why}"),
            Some(
                "correct the reported error, or move the file aside and run gecko init \
                 for a fresh one",
            ),
        ),
        ConfigState::Unreadable(why) => CheckResult::fail(
            "config",
            format!("{p} could not be read: {why}"),
            Some("make the config path a readable UTF-8 file (check its type and permissions)"),
        ),
        ConfigState::Refused(why) => CheckResult::fail(
            "config",
            format!("{p} is refused: {why}"),
            Some("correct or remove the reported key in gecko.toml"),
        ),
    }
}

/// Where to point the user when the cache root is unusable.
const CACHE_DIR_FIX: &str = "check GECKO_CACHE_DIR (or `cache_dir` in gecko.toml)";

/// Proves `dir` writable by creating a file in it. The name is unique per call
/// and the file is created with `create_new` (`O_CREAT | O_EXCL`), which fails
/// rather than follow a symlink or reuse an existing file, so concurrent runs
/// never share a probe and nothing outside `dir` is written.
fn probe_writable(dir: &Path) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let probe = dir.join(format!(
        ".gecko-doctor-write-probe.{}.{nanos}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    // A failed open created nothing, so there is nothing of this call's to remove.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)?;
    let written = file.write_all(b"ok");
    drop(file);
    let _ = std::fs::remove_file(&probe);
    written
}

/// `cache-dir`: FAIL if the cache root is unresolvable or not writable.
fn check_cache_dir(cfg: &GeckoConfig) -> CheckResult {
    match config::cache_dir(cfg) {
        Ok(dir) => {
            // Prove writability rather than assume it: the resolver created the
            // directory, but the mount could still be read-only.
            match probe_writable(&dir) {
                Ok(()) => CheckResult::ok("cache-dir", format!("{} (writable)", dir.display())),
                Err(e) => CheckResult::fail(
                    "cache-dir",
                    format!("{} is not writable: {e}", dir.display()),
                    Some(CACHE_DIR_FIX),
                ),
            }
        }
        Err(e) => CheckResult::fail(
            "cache-dir",
            format!("cache root unresolvable: {e:#}"),
            Some(CACHE_DIR_FIX),
        ),
    }
}

/// Compares a live server version against the pinned one.
/// Equal ⇒ Ok; same major but strictly newer ⇒ Warn (compatible); else ⇒ Fail. A
/// version that does not parse is Fail unless it equals the pin exactly.
fn version_status(server: &str, pinned: &str) -> Status {
    if server == pinned {
        return Status::Ok;
    }
    match (parse_semver(server), parse_semver(pinned)) {
        (Some(s), Some(p)) if s.0 == p.0 && s > p => Status::Warn,
        _ => Status::Fail,
    }
}

/// A version's pre-release stage. Every release candidate orders before its release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Pre {
    Rc(u32),
    Release,
}

/// Parses `major[.minor[.patch]][-rc<N>]`, a missing minor or patch as `0`. `None`
/// for any other shape: a non-numeric component or a suffix other than `-rc<N>`.
fn parse_semver(v: &str) -> Option<(u32, u32, u32, Pre)> {
    let (numbers, suffix) = match v.trim().split_once('-') {
        Some((numbers, suffix)) => (numbers, Some(suffix)),
        None => (v.trim(), None),
    };
    let pre = match suffix {
        None => Pre::Release,
        Some(s) => {
            let n = s.strip_prefix("rc")?;
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Pre::Rc(n.parse().ok()?)
        }
    };
    let component = |part: &str| -> Option<u32> {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let mut it = numbers.split('.');
    let major = component(it.next()?)?;
    let minor = it.next().map_or(Some(0), component)?;
    let patch = it.next().map_or(Some(0), component)?;
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch, pre))
}

/// `typedb`: FAIL if the endpoint is unreachable (orchestrated/compose mode), the
/// server rejects the credentials or connection settings, or the version differs
/// from pinned; WARN if newer-but-compatible, or if external mode is simply not up
/// yet (gecko manages nothing there).
async fn check_typedb(
    address: &str,
    username: &str,
    password: &str,
    tls: TlsMode,
    mode: TypedbMode,
) -> CheckResult {
    let dbcfg = DbConfig {
        address: address.to_string(),
        database: "gecko".to_string(),
        username: username.to_string(),
        password: password.to_string(),
        tls,
    };
    let mut router = TypeDbRouter::new(dbcfg);
    match router.server_version().await {
        Ok(version) => match version_status(&version, PINNED_TYPEDB) {
            Status::Ok => CheckResult::ok(
                "typedb",
                format!("reachable at {address}, version {version} (pinned)"),
            ),
            Status::Warn => CheckResult::warn(
                "typedb",
                format!(
                    "reachable at {address}, version {version} is newer than pinned {PINNED_TYPEDB} (compatible)"
                ),
                None,
            ),
            Status::Fail => CheckResult::fail(
                "typedb",
                format!("reachable at {address}, but version {version} ≠ pinned {PINNED_TYPEDB}"),
                Some(
                    "install/run the pinned TypeDB (gecko up), or align [typedb] with your server",
                ),
            ),
        },
        Err(e) => typedb_unavailable(address, mode, &e),
    }
}

/// The `typedb` result for a server version request that failed with `e`. Only an
/// unreachable server depends on the run mode; a server that rejected the
/// credentials, unusable connection settings, or any other failure is a Fail
/// whatever the mode, since starting a server cannot fix it.
fn typedb_unavailable(address: &str, mode: TypedbMode, e: &DbError) -> CheckResult {
    match e {
        DbError::Unreachable(_) => match mode {
            // External mode: gecko manages nothing, so an unreachable endpoint is
            // "your server isn't up yet", not a gecko misconfiguration — a warning.
            TypedbMode::External => CheckResult::warn(
                "typedb",
                format!("external mode: no TypeDB reachable at {address} ({e})"),
                Some("start your TypeDB and point [typedb] endpoint at it"),
            ),
            TypedbMode::Orchestrated => CheckResult::fail(
                "typedb",
                format!("orchestrated mode: no TypeDB reachable at {address} ({e})"),
                Some("gecko up"),
            ),
            TypedbMode::Compose => CheckResult::fail(
                "typedb",
                format!("compose mode: no TypeDB reachable at {address} ({e})"),
                Some("docker compose up -d"),
            ),
        },
        DbError::Auth(_) => CheckResult::fail(
            "typedb",
            format!("TypeDB at {address} rejected the credentials ({e})"),
            Some("pass the server's account with --username/--password"),
        ),
        DbError::ConnectionConfig(_) => CheckResult::fail(
            "typedb",
            format!("the connection settings for {address} are unusable ({e})"),
            Some(
                "check the [typedb] endpoint (or --address) and the TLS settings: \
                 --tls and --ca-cert must match the server",
            ),
        ),
        _ => CheckResult::fail(
            "typedb",
            format!("TypeDB at {address} did not report its version ({e})"),
            None,
        ),
    }
}

/// `model`: FAIL only when the model is genuinely required and missing — semantic
/// index enabled, a real embedder compiled and selected, the model absent, and
/// `auto_fetch=false`. WARN when the index is disabled, this is a stub build, the
/// stub embedder is selected, or `auto_fetch` will pull it on first use.
fn check_model(cfg: &GeckoConfig) -> CheckResult {
    let sic = &cfg.semantic_index;
    if !sic.enabled {
        return CheckResult::warn(
            "model",
            "semantic_index disabled — no embedding model required",
            None,
        );
    }

    #[cfg(not(feature = "real-embedder"))]
    {
        let _ = sic;
        CheckResult::warn(
            "model",
            "stub build (real-embedder not compiled) — recall uses the deterministic stub; no model file needed",
            Some("build --features real-embedder for real embedding"),
        )
    }

    #[cfg(feature = "real-embedder")]
    {
        if sic.embedder == "stub" {
            return CheckResult::warn(
                "model",
                "embedder = \"stub\" — deterministic hash embedder; no model file needed",
                None,
            );
        }
        if sic.model_id.contains("<revision>") {
            return CheckResult::fail(
                "model",
                format!(
                    "model_id '{}' has an unresolved '<revision>' placeholder",
                    sic.model_id
                ),
                Some("pin a real revision in gecko.toml, then run gecko model fetch"),
            );
        }
        let dir = match config::model_path(cfg) {
            Ok(d) => d,
            Err(e) => {
                return CheckResult::fail(
                    "model",
                    format!("cannot resolve the model directory: {e:#}"),
                    Some("check GECKO_CACHE_DIR / [semantic_index] model_path"),
                );
            }
        };
        if fetch::is_cached(&dir) {
            CheckResult::ok("model", format!("staged at {}", dir.display()))
        } else if sic.auto_fetch {
            CheckResult::warn(
                "model",
                format!(
                    "not staged at {} — auto_fetch=true will pull it on first use",
                    dir.display()
                ),
                Some("gecko model fetch (to pre-stage now)"),
            )
        } else {
            CheckResult::fail(
                "model",
                format!(
                    "embedding model not staged at {} (auto_fetch=false)",
                    dir.display()
                ),
                Some("gecko model fetch"),
            )
        }
    }
}

/// The model id the configured embedder stamps on a belief, read without loading
/// the embedder. `None` for an embedder name this build does not know.
fn configured_model_id(cfg: &GeckoConfig) -> Option<String> {
    use gecko_extension_api::Embedder;
    let sic = &cfg.semantic_index;
    match sic.embedder.as_str() {
        "stub" => Some(
            gecko_semantic_index::StubEmbedder::new(1024)
                .model_id()
                .to_string(),
        ),
        "candle" => Some(sic.model_id.clone()),
        _ => None,
    }
}

/// What one database's embeddings need.
enum IndexNeed {
    /// Nothing, or the database carries no belief schema.
    Nothing,
    /// A rebuild of the counted beliefs.
    Rebuild(gecko_ledger::EmbeddingStatus),
    /// Only embeddings of beliefs that should have none: ordinary use leaves them, and a
    /// rebuild prunes them.
    Prunable(u64),
    /// The database holds the memory of an earlier version, which must be imported into
    /// a new one.
    Import,
}

/// What `database` needs, read-only. `Err` is a read that failed for another reason.
async fn index_need(
    conn: &Arc<gecko_engine::db::router::SharedConnection>,
    database: &str,
    model: &str,
) -> Result<IndexNeed, String> {
    use gecko_extension_api::EpistemicError;
    let handle = conn
        .router(database)
        .graph_handle()
        .await
        .map_err(|e| e.to_string())?;
    let store = gecko_engine::db::RouterGraphStore::from_handle(handle);
    let ledger = gecko_ledger::Ledger::new(Arc::new(store), None);
    match ledger.embedding_status(model, chrono::Utc::now()).await {
        Ok(status) if status.missing + status.mismatched > 0 => Ok(IndexNeed::Rebuild(status)),
        Ok(status) if status.stale > 0 => Ok(IndexNeed::Prunable(status.stale)),
        Ok(_) => Ok(IndexNeed::Nothing),
        // The earlier memory shares some type names with the ledger, so what the server says
        // of the query on it is not always that a type is missing.
        Err(e) => {
            let schema = conn.router(database).database_schema().await;
            if crate::ops::holds_earlier_memory(&schema.map_err(|e| e.to_string())?) {
                return Ok(IndexNeed::Import);
            }
            match e {
                EpistemicError::SchemaMismatch { .. } => Ok(IndexNeed::Nothing),
                e => Err(e.to_string()),
            }
        }
    }
}

/// `index`: whether semantic recall is enabled, and which databases hold beliefs
/// that need `gecko index rebuild`, or to be imported first. Reads every
/// database, `gecko` included, and writes nothing. Never FAILs: an unreachable
/// server is skipped, since the `typedb` check already reports it.
async fn check_index(cfg: &GeckoConfig, conn: &ConnectionOpts) -> CheckResult {
    let sic = &cfg.semantic_index;
    if !sic.enabled {
        return CheckResult::ok("index", "semantic_index disabled — nothing is embedded");
    }
    let enabled = format!(
        "semantic_index enabled with embedder \"{}\" — embeddings live in TypeDB",
        sic.embedder
    );
    let Some(model) = configured_model_id(cfg) else {
        return CheckResult::warn(
            "index",
            format!("{enabled}; unknown embedder — embedding counts skipped"),
            Some("set [semantic_index] embedder to \"stub\" or \"candle\""),
        );
    };
    let address = conn
        .address
        .clone()
        .unwrap_or_else(|| cfg.typedb.endpoint.clone());
    let shared = Arc::new(gecko_engine::db::router::SharedConnection::new(DbConfig {
        address,
        database: String::new(),
        username: conn.username.clone(),
        password: conn.password.clone(),
        tls: conn.tls.clone(),
    }));
    let databases = match shared.router("").list_databases().await {
        Ok(databases) => databases,
        Err(e) => {
            return CheckResult::ok(
                "index",
                format!("{enabled}; embedding counts skipped (TypeDB not readable: {e})"),
            );
        }
    };
    let mut outcomes = Vec::with_capacity(databases.len());
    for database in databases {
        let need = index_need(&shared, &database, &model).await;
        outcomes.push((database, need));
    }
    index_result(&enabled, outcomes)
}

/// The `index` result for each database's outcome: Warn when any needs a rebuild or
/// an import, or could not be read; Ok otherwise, noting any embeddings a
/// rebuild would prune.
fn index_result(enabled: &str, outcomes: Vec<(String, Result<IndexNeed, String>)>) -> CheckResult {
    let mut lines = Vec::new();
    let mut unread = Vec::new();
    let mut prunable = Vec::new();
    for (database, need) in outcomes {
        match need {
            Ok(IndexNeed::Nothing) => {}
            Ok(IndexNeed::Prunable(n)) => prunable.push(format!(
                "{database}: {n} prunable embeddings — gecko index rebuild --database {database} prunes them"
            )),
            Ok(IndexNeed::Rebuild(s)) => lines.push(format!(
                "{database}: missing {}, other model {}, stale {} — run gecko index rebuild --database {database}",
                s.missing, s.mismatched, s.stale
            )),
            Ok(IndexNeed::Import) => lines.push(format!(
                "{database}: holds the memory of an earlier version — move it into a new database with gecko-ledger-import"
            )),
            Err(e) => unread.push(format!("{database} ({e})")),
        }
    }
    if !unread.is_empty() {
        lines.push(format!("could not read: {}", unread.join(", ")));
    }
    if lines.is_empty() {
        if prunable.is_empty() {
            return CheckResult::ok("index", enabled.to_string());
        }
        return CheckResult::ok("index", format!("{enabled}; {}", prunable.join("; ")));
    }
    lines.extend(prunable);
    let fix = lines
        .iter()
        .any(|l| l.contains("gecko index rebuild"))
        .then_some("gecko index rebuild --database <database>");
    CheckResult::warn("index", format!("{enabled}; {}", lines.join("; ")), fix)
}

/// `embedder`: WARN on a stub build (fine for dev), Ok when the real embedder is
/// compiled in. Never FAILs.
fn check_embedder() -> CheckResult {
    #[cfg(feature = "real-embedder")]
    {
        CheckResult::ok(
            "embedder",
            "real-embedder compiled (candle-backed CandleEmbedder available)",
        )
    }
    #[cfg(not(feature = "real-embedder"))]
    {
        CheckResult::warn(
            "embedder",
            "stub build — the candle embedder is not compiled (fine for dev)",
            Some("build --features real-embedder for real embedding"),
        )
    }
}

/// `connections`: WARN when a connection that `gecko.toml` names, the credentials or the
/// approvals cannot be used. Names each connection, its address and whether a key is set,
/// and never a key. Never FAILs: nothing but a playbook that uses one stops.
fn check_connections(config: &Path, env: &PathEnv) -> CheckResult {
    const NAME: &str = "connections";
    let source = match OwnerFiles::files(config, env) {
        Ok(source) => source,
        Err(e) => return CheckResult::warn(NAME, format!("no path to gecko.toml: {e}"), None),
    };
    let network = source.load(None, |named| matches!(named, HostScope::Connection(_)));
    let ready: Vec<String> = network
        .connections
        .ready()
        .map(|c| {
            let key = if c.has_key { "a key is set" } else { "no key" };
            format!("{} ({}, {key})", c.name, c.url)
        })
        .collect();
    let mut detail = match env.config_dir() {
        Ok(dir) => format!("config directory {}", dir.display()),
        Err(why) => why,
    };
    let ready = match ready.as_slice() {
        [] => "no connection is ready".to_string(),
        ready => format!("ready: {}", ready.join(", ")),
    };
    detail = format!("{detail}; {ready}");
    match network.problems().as_slice() {
        [] => CheckResult::ok(NAME, detail),
        problems => CheckResult::warn(
            NAME,
            format!("{detail}; {}", problems.join("; ")),
            Some(
                "correct [connection.<name>] in gecko.toml, or the file named, which only you may read",
            ),
        ),
    }
}

/// `folders`: WARN when a folder that `gecko.toml` names cannot be read by a playbook, or when a
/// directory that no folder may reach is not known. Never FAILs: nothing but a playbook that
/// uses one stops.
fn check_folders(config: &Path, env: &PathEnv, cache_root: Result<PathBuf, String>) -> CheckResult {
    const NAME: &str = "folders";
    let source = match OwnerFiles::files(config, env) {
        Ok(source) => source,
        Err(e) => return CheckResult::warn(NAME, format!("no path to gecko.toml: {e}"), None),
    };
    let unknown = [
        ("config directory", env.config_dir().err()),
        ("cache", cache_root.as_ref().err().cloned()),
    ];
    let owned = source.load(cache_root.ok(), |named| {
        matches!(named, HostScope::Folder(_))
    });
    let ready: Vec<String> = owned
        .folders
        .ready()
        .map(|folder| format!("{} ({})", folder.name, folder.path))
        .collect();
    let mut problems = owned.folders.problems();
    if ready.is_empty() && problems.is_empty() {
        return CheckResult::ok(NAME, "gecko.toml names no folder");
    }
    for (what, why) in unknown {
        if let Some(why) = why {
            problems.push(format!(
                "GECKO's {what} is not known, and no folder is kept from it: {why}"
            ));
        }
    }
    let detail = match ready.as_slice() {
        [] => "no folder is ready".to_string(),
        ready => format!("ready: {}", ready.join(", ")),
    };
    match problems.as_slice() {
        [] => CheckResult::ok(NAME, detail),
        problems => CheckResult::warn(
            NAME,
            format!("{detail}; {}", problems.join("; ")),
            Some("correct [folder.<name>] in gecko.toml, or what is named"),
        ),
    }
}

// ── driver ──────────────────────────────────────────────────────────────────

/// Runs the filesystem-touching check `name` off the async runtime; a panic in it
/// is a failed check.
async fn off_thread(
    name: &'static str,
    check: impl FnOnce() -> CheckResult + Send + 'static,
) -> CheckResult {
    blocking(name, check)
        .await
        .unwrap_or_else(|e| CheckResult::fail(name, e.to_string(), None))
}

/// Runs the requested checks. Only the checks asked for run: `--check model` (used
/// by setup.sh) must not connect to TypeDB, and `--check config` does no network
/// I/O.
pub async fn run(opts: &DoctorOpts) -> DoctorReport {
    let path = opts.config_path.clone();
    let loaded = Arc::new(
        match blocking("config load", {
            let path = path.clone();
            move || load_config_lenient(&path)
        })
        .await
        {
            Ok(loaded) => loaded,
            Err(e) => LoadedConfig {
                path,
                cfg: GeckoConfig::default(),
                status: ConfigState::Unreadable(e.to_string()),
            },
        },
    );
    let cfg = &loaded.cfg;
    let only_name = opts.only.map(DoctorCheck::as_str);
    let want = |name: &str| only_name.is_none_or(|o| o == name);

    let mut checks: Vec<CheckResult> = Vec::new();
    if want("config") {
        checks.push(check_config(&loaded));
    }
    if want("cache-dir") {
        let loaded = Arc::clone(&loaded);
        checks.push(off_thread("cache-dir", move || check_cache_dir(&loaded.cfg)).await);
    }
    if want("typedb") {
        let address = opts
            .conn
            .address
            .clone()
            .unwrap_or_else(|| cfg.typedb.endpoint.clone());
        checks.push(
            check_typedb(
                &address,
                &opts.conn.username,
                &opts.conn.password,
                opts.conn.tls.clone(),
                cfg.typedb.mode,
            )
            .await,
        );
    }
    if want("model") {
        let loaded = Arc::clone(&loaded);
        checks.push(off_thread("model", move || check_model(&loaded.cfg)).await);
    }
    if want("index") {
        checks.push(check_index(cfg, &opts.conn).await);
    }
    if want("embedder") {
        checks.push(check_embedder());
    }
    if want("connections") {
        let path = opts.config_path.clone();
        let check = move || check_connections(&path, &PathEnv::from_process());
        checks.push(off_thread("connections", check).await);
    }
    if want("folders") {
        let path = opts.config_path.clone();
        let cache_root = config::cache_root(cfg).map_err(|e| e.to_string());
        let check = move || check_folders(&path, &PathEnv::from_process(), cache_root);
        checks.push(off_thread("folders", check).await);
    }

    DoctorReport::from_checks(checks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SemanticIndexConfig;

    /// A per-run password for tests that never authenticate (a dead endpoint, or
    /// only the filesystem checks): no credential is hard-coded, and none could
    /// authenticate anywhere.
    fn throwaway_secret() -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        (nanos ^ u128::from(std::process::id())).to_string()
    }

    /// catches: a key in the report; a mistake that is not reported, or that fails the setup.
    #[test]
    fn connections_are_reported_without_their_keys() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("gecko.toml");
        let env = PathEnv {
            gecko_config_dir: Some(dir.path().join("own").display().to_string()),
            ..PathEnv::default()
        };
        let good = "[connection.a]\nurl = \"https://a.com/v1\"\n";
        std::fs::write(&config, good).unwrap();
        let report = check_connections(&config, &env);
        assert_eq!(report.status, Status::Ok, "{report:?}");
        assert!(
            report.detail.contains("a (https://a.com/v1/, no key)"),
            "{report:?}"
        );
        assert!(!dir.path().join("own").exists(), "doctor creates nothing");

        crate::private_file::check_private_dir(&dir.path().join("own")).unwrap();
        crate::private_file::create_private_file(
            &dir.path().join("own/credentials.toml"),
            b"[\"a.com\"]\nx-key = \"SECRET\"\n",
        )
        .unwrap();
        std::fs::write(
            &config,
            format!("{good}[connection.b]\nurl = \"nowhere\"\n"),
        )
        .unwrap();
        let report = check_connections(&config, &env);
        assert_eq!(report.status, Status::Warn, "{report:?}");
        assert!(report.detail.contains("a key is set"), "{report:?}");
        assert!(report.detail.contains("connection `b`"), "{report:?}");
        assert!(!format!("{report:?}").contains("SECRET"), "{report:?}");
    }

    /// catches: a folder that is off with no way to learn why; one said to be ready that a run
    /// refuses; a directory of secrets that nothing keeps folders from, unsaid.
    #[cfg(unix)]
    #[test]
    fn folders_are_reported_with_what_keeps_them_off() {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().canonicalize().unwrap();
        let config = at.join("gecko.toml");
        let env = PathEnv {
            gecko_config_dir: Some(at.join("own").display().to_string()),
            ..PathEnv::default()
        };
        let cache = || Ok(at.join("cache"));
        std::fs::create_dir(at.join("notes")).unwrap();
        std::fs::create_dir(at.join("cache")).unwrap();
        let folder = |name: &str| format!("[folder.{name}]\npath = {:?}\n", at.join(name));

        std::fs::write(&config, folder("notes")).unwrap();
        let report = check_folders(&config, &env, cache());
        let ready = format!("ready: notes ({})", at.join("notes").display());
        assert_eq!(report.status, Status::Ok, "{report:?}");
        assert!(report.detail.contains(&ready), "{report:?}");

        std::fs::write(&config, folder("notes") + &folder("cache")).unwrap();
        let report = check_folders(&config, &env, cache());
        assert_eq!(report.status, Status::Warn, "{report:?}");
        assert!(report.detail.contains(&ready), "{report:?}");
        assert!(report.detail.contains("folder `cache`"), "{report:?}");

        std::fs::write(&config, folder("notes")).unwrap();
        let nowhere = PathEnv {
            gecko_config_dir: Some("relative".to_string()),
            ..PathEnv::default()
        };
        for (env, cache) in [(&nowhere, cache()), (&env, Err("no cache".to_string()))] {
            let report = check_folders(&config, env, cache);
            assert_eq!(report.status, Status::Warn, "{report:?}");
            assert!(
                report.detail.contains("no folder is kept from it"),
                "{report:?}"
            );
        }

        std::fs::write(&config, "").unwrap();
        let report = check_folders(&config, &nowhere, cache());
        assert_eq!(report.status, Status::Ok, "no folder, no worry: {report:?}");
    }

    #[test]
    fn version_status_equal_is_ok() {
        assert_eq!(version_status("3.12.0", "3.12.0"), Status::Ok);
    }

    #[test]
    fn version_status_newer_same_major_is_warn() {
        assert_eq!(version_status("3.13.0", "3.12.0"), Status::Warn);
        assert_eq!(version_status("3.12.1", "3.12.0"), Status::Warn);
    }

    #[test]
    fn version_status_older_or_different_major_is_fail() {
        assert_eq!(version_status("3.11.5", "3.12.0"), Status::Fail);
        assert_eq!(version_status("4.0.0", "3.12.0"), Status::Fail);
        assert_eq!(version_status("2.99.99", "3.12.0"), Status::Fail);
        assert_eq!(version_status("garbage", "3.12.0"), Status::Fail);
    }

    #[test]
    fn parse_semver_reads_rc_suffixes_and_refuses_others() {
        assert_eq!(parse_semver("3.12.0"), Some((3, 12, 0, Pre::Release)));
        assert_eq!(parse_semver("3.12"), Some((3, 12, 0, Pre::Release)));
        assert_eq!(parse_semver("3"), Some((3, 0, 0, Pre::Release)));
        assert_eq!(parse_semver("3.16.0-rc1"), Some((3, 16, 0, Pre::Rc(1))));
        assert_eq!(parse_semver("3.16.0-rc10"), Some((3, 16, 0, Pre::Rc(10))));
        for v in [
            "3.16.0-alpha1",
            "3.16.0-rc",
            "3.16.0-rcX",
            "3.16.0-dev",
            "3.16.0rc1",
            "nope",
        ] {
            assert_eq!(parse_semver(v), None, "{v}");
        }
    }

    #[test]
    fn version_status_orders_release_candidates() {
        assert_eq!(version_status("3.16.0-rc1", "3.16.0-rc1"), Status::Ok);
        assert_eq!(version_status("3.16.0", "3.16.0-rc1"), Status::Warn);
        assert_eq!(version_status("3.16.0-rc2", "3.16.0-rc1"), Status::Warn);
        assert_eq!(version_status("3.16.0-rc10", "3.16.0-rc2"), Status::Warn);
        assert_eq!(version_status("3.16.0-rc1", "3.16.0"), Status::Fail);
        assert_eq!(version_status("3.15.0", "3.16.0-rc1"), Status::Fail);
        assert_eq!(version_status("3.16.0-alpha1", "3.16.0-rc1"), Status::Fail);
    }

    #[test]
    fn check_config_present_missing_broken() {
        let tmp = tempfile::tempdir().unwrap();

        // Missing file → Fail with the `gecko init` remedy.
        let missing = tmp.path().join("absent.toml");
        let r = check_config(&load_config_lenient(&missing));
        assert_eq!(r.status, Status::Fail);
        assert_eq!(r.fix.as_deref(), Some("gecko init"));

        // Present + valid → Ok.
        let good = tmp.path().join("good.toml");
        std::fs::write(&good, "[extensions]\nenabled = []\n").unwrap();
        assert_eq!(check_config(&load_config_lenient(&good)).status, Status::Ok);

        // Present + unparseable → Fail (lenient load must NOT panic).
        let bad = tmp.path().join("bad.toml");
        std::fs::write(&bad, "this is = = not toml [[[").unwrap();
        let r = check_config(&load_config_lenient(&bad));
        assert_eq!(r.status, Status::Fail);
        assert!(r.detail.contains("could not be parsed"));
    }

    #[test]
    fn check_cache_dir_ok_for_writable_root() {
        // Point the cache root (via config) at a fresh temp dir — resolvable and
        // writable → Ok. (Uses the config `cache_dir` key, no env mutation.)
        let tmp = tempfile::tempdir().unwrap();
        let cfg = GeckoConfig {
            cache_dir: Some(tmp.path().join("cache").to_string_lossy().into_owned()),
            ..Default::default()
        };
        assert_eq!(check_cache_dir(&cfg).status, Status::Ok);
    }

    #[test]
    fn check_config_tells_unparseable_from_unreadable_and_never_offers_init_over_a_file() {
        let tmp = tempfile::tempdir().unwrap();
        let bad = tmp.path().join("bad.toml");
        std::fs::write(&bad, "this is = = not toml [[[").unwrap();
        let r = check_config(&load_config_lenient(&bad));
        assert_eq!(r.status, Status::Fail);
        let fix = r.fix.as_deref().unwrap_or_default();
        assert_ne!(fix, "gecko init", "init never overwrites an existing file");
        assert!(fix.contains("move the file aside"), "{r:?}");

        // A directory where the file should be: present, but unreadable as text.
        let dir = tmp.path().join("dir.toml");
        std::fs::create_dir(&dir).unwrap();
        let r = check_config(&load_config_lenient(&dir));
        assert_eq!(r.status, Status::Fail);
        assert!(r.detail.contains("could not be read"), "{r:?}");
        assert!(!r.detail.contains("parsed"), "{r:?}");
        assert_ne!(r.fix.as_deref(), Some("gecko init"), "{r:?}");
    }

    #[cfg(unix)]
    #[test]
    fn check_cache_dir_probe_never_writes_through_a_planted_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("cache");
        std::fs::create_dir(&cache).unwrap();
        let outside = tmp.path().join("outside");
        std::os::unix::fs::symlink(&outside, cache.join(".gecko-doctor-write-probe")).unwrap();
        let cfg = GeckoConfig {
            cache_dir: Some(cache.to_string_lossy().into_owned()),
            ..Default::default()
        };
        assert_eq!(check_cache_dir(&cfg).status, Status::Ok);
        assert!(!outside.exists(), "the probe followed a symlink");
        let left: Vec<_> = std::fs::read_dir(&cache)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left.len(), 1, "only the planted link remains: {left:?}");
    }

    #[cfg(unix)]
    #[test]
    fn check_cache_dir_fix_names_the_top_level_key() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("cache");
        std::fs::create_dir(&cache).unwrap();
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o555)).unwrap();
        let cfg = GeckoConfig {
            cache_dir: Some(cache.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let r = check_cache_dir(&cfg);
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(r.status, Status::Fail, "{r:?}");
        let fix = r.fix.as_deref().unwrap_or_default();
        assert!(fix.contains("`cache_dir`"), "{fix}");
        assert!(!fix.contains("[cache_dir]"), "{fix}");
    }

    #[test]
    fn check_model_warns_when_index_disabled() {
        let cfg = GeckoConfig::default(); // semantic_index disabled
        let r = check_model(&cfg);
        assert_eq!(r.status, Status::Warn);
    }

    fn dead_conn() -> ConnectionOpts {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        ConnectionOpts {
            address: Some(format!("127.0.0.1:{port}")),
            username: "admin".into(),
            password: throwaway_secret(),
            tls: TlsMode::Disabled,
        }
    }

    #[test]
    fn index_result_warns_on_a_database_it_could_not_read() {
        let enabled = "semantic_index enabled";
        let clean = |n: &str| (n.to_string(), Ok(IndexNeed::Nothing));
        let r = index_result(enabled, vec![clean("a"), clean("b")]);
        assert_eq!(r.status, Status::Ok);
        let r = index_result(
            enabled,
            vec![
                clean("a"),
                ("broken".into(), Err("denied".into())),
                clean("b"),
            ],
        );
        assert_eq!(r.status, Status::Warn, "{}", r.detail);
        assert!(
            r.detail.contains("could not read: broken (denied)"),
            "{}",
            r.detail
        );
        assert_eq!(r.fix, None);
    }

    #[test]
    fn index_result_stale_only_is_ok_and_names_the_prunable_count() {
        let r = index_result(
            "semantic_index enabled",
            vec![("a".into(), Ok(IndexNeed::Prunable(3)))],
        );
        assert_eq!(r.status, Status::Ok, "{}", r.detail);
        assert!(
            r.detail.contains("a: 3 prunable embeddings"),
            "{}",
            r.detail
        );
        assert!(
            r.detail.contains("gecko index rebuild --database a"),
            "{}",
            r.detail
        );
    }

    #[test]
    fn index_result_names_both_a_rebuild_and_an_unreadable_database() {
        let status = gecko_ledger::EmbeddingStatus {
            missing: 2,
            mismatched: 0,
            stale: 0,
        };
        let r = index_result(
            "semantic_index enabled",
            vec![
                ("a".into(), Ok(IndexNeed::Rebuild(status))),
                ("broken".into(), Err("denied".into())),
            ],
        );
        assert_eq!(r.status, Status::Warn, "{}", r.detail);
        assert!(r.detail.contains("a: missing 2"), "{}", r.detail);
        assert!(
            r.detail.contains("could not read: broken (denied)"),
            "{}",
            r.detail
        );
        assert_eq!(
            r.fix.as_deref(),
            Some("gecko index rebuild --database <database>")
        );
    }

    #[test]
    fn a_bad_recall_setting_fails_the_config_check() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gecko.toml");
        std::fs::write(
            &path,
            "[semantic_index]\nenabled = true\nrecall_floor = 2.0\n",
        )
        .unwrap();
        let r = check_config(&load_config_lenient(&path));
        assert_eq!(r.status, Status::Fail, "{}", r.detail);
        assert!(r.detail.contains("recall_floor"), "{}", r.detail);
        std::fs::write(
            &path,
            "[semantic_index]\nenabled = false\nrecall_floor = 2.0\n",
        )
        .unwrap();
        let r = check_config(&load_config_lenient(&path));
        assert_eq!(r.status, Status::Ok, "{}", r.detail);
    }

    #[tokio::test]
    async fn check_index_reports_whether_recall_is_enabled_and_its_embedder() {
        let r = check_index(&GeckoConfig::default(), &dead_conn()).await;
        assert_eq!(r.status, Status::Ok);
        assert!(r.detail.contains("disabled"), "{}", r.detail);

        let cfg = GeckoConfig {
            semantic_index: SemanticIndexConfig {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let r = check_index(&cfg, &dead_conn()).await;
        assert_eq!(r.status, Status::Ok);
        assert!(r.detail.contains("enabled"), "{}", r.detail);
        assert!(r.detail.contains("\"stub\""), "{}", r.detail);
        assert!(r.detail.contains("skipped"), "{}", r.detail);
    }

    /// An embedder name this build does not know warns with the fix, since recall,
    /// runs and rebuilds all refuse that config.
    #[tokio::test]
    async fn check_index_warns_on_an_unknown_embedder() {
        let cfg = GeckoConfig {
            semantic_index: SemanticIndexConfig {
                enabled: true,
                embedder: "bge".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let r = check_index(&cfg, &dead_conn()).await;
        assert_eq!(r.status, Status::Warn, "{}", r.detail);
        assert!(r.detail.contains("unknown embedder"), "{}", r.detail);
        assert_eq!(
            r.fix.as_deref(),
            Some("set [semantic_index] embedder to \"stub\" or \"candle\"")
        );
    }

    /// A `gecko.toml` setting a removed `[semantic_index]` key is refused with
    /// guidance by [`GeckoConfig::parse`], and fails doctor's `check_config` with
    /// the same guidance while its parsed config still drives the other checks.
    #[test]
    fn removed_index_keys_are_refused_with_guidance() {
        let tmp = tempfile::tempdir().unwrap();
        for (key, value, guidance) in [
            ("dir", "\"idx\"", "cache_dir/index/"),
            ("path", "\"gecko.idx\"", "cache_dir/index/"),
            ("backend", "\"typedb-native\"", "native vector search"),
        ] {
            let file = tmp.path().join(format!("{key}.toml"));
            std::fs::write(
                &file,
                format!("[semantic_index]\nenabled = true\nembedder = \"stub\"\n{key} = {value}\n"),
            )
            .unwrap();
            let text = std::fs::read_to_string(&file).unwrap();
            let err = GeckoConfig::parse(&text, &file).expect_err(key);
            assert!(
                matches!(&err, crate::RuntimeError::Config { field: Some(f), .. }
                    if *f == format!("semantic_index.{key}")),
                "{key}: {err:?}"
            );
            assert!(err.to_string().contains(guidance), "{key}: {err}");

            let loaded = load_config_lenient(&file);
            let r = check_config(&loaded);
            assert_eq!(r.status, Status::Fail, "{key}: {r:?}");
            assert!(
                r.detail.contains(&format!("[semantic_index] {key}")),
                "{r:?}"
            );
            assert!(r.detail.contains(guidance), "{key}: {r:?}");
            assert!(
                loaded.cfg.semantic_index.enabled,
                "{key}: the parsed config is kept"
            );
        }
    }

    #[test]
    fn check_embedder_matches_build_flavor() {
        let r = check_embedder();
        assert_ne!(r.status, Status::Fail); // never fails
        #[cfg(feature = "real-embedder")]
        assert_eq!(r.status, Status::Ok);
        #[cfg(not(feature = "real-embedder"))]
        assert_eq!(r.status, Status::Warn);
    }

    #[cfg(feature = "real-embedder")]
    #[test]
    fn check_model_fails_when_required_and_absent() {
        // Enabled + real embedder selected + real revision pinned + not staged +
        // auto_fetch=false ⇒ the one hard Fail case.
        let tmp = tempfile::tempdir().unwrap();
        let cfg = GeckoConfig {
            cache_dir: Some(tmp.path().to_string_lossy().into_owned()),
            semantic_index: SemanticIndexConfig {
                enabled: true,
                embedder: "bge-large-en-v1.5".to_string(),
                model_id: "bge-large-en-v1.5@deadbeef".to_string(),
                auto_fetch: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let r = check_model(&cfg);
        assert_eq!(r.status, Status::Fail);
        assert_eq!(r.fix.as_deref(), Some("gecko model fetch"));
    }

    /// The wrapped report shape `{ "ok", "checks" }` round-trips, and `ok`
    /// tracks whether any check failed (a warning alone keeps it true).
    #[test]
    fn doctor_report_serde_roundtrip_and_ok_flag() {
        let ok = DoctorReport::from_checks(vec![
            CheckResult::ok("config", "fine"),
            CheckResult::warn("model", "absent", Some("gecko model fetch")),
        ]);
        assert!(ok.ok);
        let failed =
            DoctorReport::from_checks(vec![CheckResult::fail("typedb", "down", Some("gecko up"))]);
        assert!(!failed.ok);

        for report in [ok, failed] {
            let value = serde_json::to_value(&report).unwrap();
            assert_eq!(value["ok"], serde_json::json!(report.ok));
            assert_eq!(
                value["checks"].as_array().unwrap().len(),
                report.checks.len()
            );
            let back: DoctorReport = serde_json::from_value(value).unwrap();
            assert_eq!(back, report);
        }

        let value = serde_json::to_value(DoctorReport::from_checks(vec![CheckResult::warn(
            "model", "absent", None,
        )]))
        .unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "ok": true,
                "checks": [{ "name": "model", "status": "warn", "detail": "absent" }]
            })
        );
    }

    /// The `typedb` Fail path against a dead endpoint — hermetic (binds then
    /// drops an ephemeral port, never touching 1729). Orchestrated mode ⇒ Fail
    /// with the `gecko up` remedy; external mode ⇒ Warn (server is the user's).
    #[tokio::test]
    async fn check_typedb_dead_endpoint_fail_orchestrated_warn_external() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let addr = format!("127.0.0.1:{port}");

        let orch = check_typedb(
            &addr,
            "admin",
            &throwaway_secret(),
            TlsMode::Disabled,
            TypedbMode::Orchestrated,
        )
        .await;
        assert_eq!(orch.status, Status::Fail);
        assert_eq!(orch.fix.as_deref(), Some("gecko up"));

        let ext = check_typedb(
            &addr,
            "admin",
            &throwaway_secret(),
            TlsMode::Disabled,
            TypedbMode::External,
        )
        .await;
        assert_eq!(ext.status, Status::Warn);
    }

    #[test]
    fn typedb_failures_other_than_unreachable_fail_in_every_mode() {
        let addr = "localhost:1729";
        for mode in [
            TypedbMode::External,
            TypedbMode::Orchestrated,
            TypedbMode::Compose,
        ] {
            let auth = typedb_unavailable(addr, mode, &DbError::Auth("denied".into()));
            assert_eq!(auth.status, Status::Fail, "{mode:?}");
            assert!(auth.detail.contains("rejected the credentials"), "{auth:?}");
            assert!(
                auth.fix
                    .as_deref()
                    .is_some_and(|f| f.contains("--password")),
                "{auth:?}"
            );

            let config = typedb_unavailable(addr, mode, &DbError::ConnectionConfig("tls".into()));
            assert_eq!(config.status, Status::Fail, "{mode:?}");
            assert!(
                config.fix.as_deref().is_some_and(|f| f.contains("--tls")),
                "{config:?}"
            );

            let other = typedb_unavailable(addr, mode, &DbError::Admin("boom".into()));
            assert_eq!(other.status, Status::Fail, "{mode:?}");

            for r in [&auth, &config, &other] {
                assert!(!r.detail.contains("no TypeDB reachable"), "{r:?}");
                assert_ne!(r.fix.as_deref(), Some("gecko up"), "{r:?}");
            }
        }
    }

    #[test]
    fn doctor_opts_debug_redacts_password() {
        let secret = throwaway_secret();
        let opts = DoctorOpts {
            config_path: PathBuf::from("gecko.toml"),
            conn: ConnectionOpts {
                address: Some("localhost:1729".into()),
                username: "admin".into(),
                password: secret.clone(),
                tls: TlsMode::Disabled,
            },
            only: None,
        };
        let shown = format!("{opts:?}");
        assert!(!shown.contains(&secret), "{shown}");
        assert!(shown.contains("[REDACTED]"), "{shown}");
    }

    #[tokio::test]
    async fn run_reports_the_filesystem_checks_and_creates_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("cache");
        let config = tmp.path().join("gecko.toml");
        std::fs::write(
            &config,
            format!("cache_dir = {:?}\n", cache.to_string_lossy()),
        )
        .unwrap();
        let conn = || ConnectionOpts {
            address: Some("localhost:1729".into()),
            username: "admin".into(),
            password: throwaway_secret(),
            tls: TlsMode::Disabled,
        };
        let run_only = |only| DoctorOpts {
            config_path: config.clone(),
            conn: conn(),
            only: Some(only),
        };

        let report = run(&run_only(DoctorCheck::Config)).await;
        assert_eq!(report.checks[0].status, Status::Ok);
        let report = run(&run_only(DoctorCheck::Index)).await;
        assert_eq!(report.checks[0].name, "index");
        let report = run(&run_only(DoctorCheck::Model)).await;
        assert_eq!(report.checks[0].name, "model");

        let missing = DoctorOpts {
            config_path: tmp.path().join("absent.toml"),
            conn: conn(),
            only: Some(DoctorCheck::Config),
        };
        assert_eq!(run(&missing).await.checks[0].status, Status::Fail);
        assert!(!cache.exists(), "doctor creates nothing");
    }
}
