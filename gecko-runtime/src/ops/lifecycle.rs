//! Server lifecycle and database administration: writing a default config,
//! bringing TypeDB up and down, listing and dropping databases, applying the
//! schema, and staging the embedding model.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gecko_engine::db::router::DbError;
use gecko_engine::okf::parser::ParseError;
use gecko_semantic_index::fetch;
use serde::{Deserialize, Serialize};

use crate::config::{self, TypedbMode};
use crate::error::RuntimeError;
use crate::observer::RuntimeEvent;
use crate::ops::{apply_all_schemas, blocking, read_failure};
use crate::orchestrator::PINNED_TYPEDB;
use crate::{Database, GeckoRuntime, RuntimeInner};
use gecko_semantic_index::{ExistingLockAttempt, IndexLock, index_lock_path};

/// What `init` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitOutcome {
    /// The config file.
    pub path: PathBuf,
    /// `false` when a file was already there; it is left untouched.
    pub created: bool,
}

/// What `up` found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum UpStatus {
    /// A server already answered at the address.
    AlreadyRunning,
    /// A managed server was started and is ready.
    Started,
    /// The run mode leaves the server to the operator.
    ExternalManaged,
}

/// The result of `up`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UpReport {
    pub mode: TypedbMode,
    pub address: String,
    /// The TypeDB version GECKO orchestrates.
    pub pinned_version: String,
    pub outcome: UpStatus,
    /// The started server's process id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// What the operator does instead, when the run mode is not orchestrated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
}

/// What `down` found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DownStatus {
    /// No managed server was running.
    NotRunning,
    /// The managed server was stopped.
    Stopped,
    /// The run mode leaves the server to the operator.
    ExternalManaged,
}

/// The result of `down`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DownReport {
    pub mode: TypedbMode,
    pub address: String,
    pub outcome: DownStatus,
    /// The stopped server's process id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Whether the server stopped on SIGTERM, without SIGKILL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graceful: Option<bool>,
    /// What the operator does instead, when the run mode is not orchestrated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
}

/// The databases on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DatabasesOutcome {
    pub databases: Vec<String>,
}

/// The result of dropping a database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DropOutcome {
    pub database: String,
    /// Whether the database's index file was found and removed.
    pub index_removed: bool,
    /// Index cleanup that failed. The index is rebuildable, so the drop stands.
    pub warnings: Vec<String>,
}

/// Whether `model fetch` downloaded anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ModelFetchStatus {
    /// Every required file was already staged.
    CacheHit,
    /// The files in `files` were downloaded.
    Downloaded,
}

/// The result of `model fetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ModelFetchOutcome {
    pub model_id: String,
    /// The directory the model is staged in.
    pub dest: PathBuf,
    /// The mirror or HuggingFace base URL the files come from.
    pub source: String,
    pub outcome: ModelFetchStatus,
    /// The files downloaded; empty on a cache hit.
    pub files: Vec<String>,
}

/// The result of `schema-init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SchemaInitOutcome {
    pub database: String,
    /// The extensions whose schemas were applied, in application order.
    pub extensions: Vec<String>,
}

/// Writes the default `gecko.toml` at `path` unless a file is already there; an
/// existing file is never touched.
pub async fn init_config(path: &Path) -> Result<InitOutcome, RuntimeError> {
    let target = path.to_path_buf();
    let created = blocking("config write", move || {
        create_new_with(&target, |file| {
            file.write_all(config::default_gecko_toml().as_bytes())
        })
    })
    .await?
    .map_err(|e| RuntimeError::io(&format!("Failed to write {}", path.display()), e))?;
    Ok(InitOutcome {
        path: path.to_path_buf(),
        created,
    })
}

/// Creates `path` and fills it with `write`, returning `false` without touching it
/// when a file is already there. A failed `write` removes the file it created, so
/// no partial file is left to pass for an existing one.
fn create_new_with(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> std::io::Result<bool> {
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(e),
    };
    if let Err(e) = write(&mut file) {
        drop(file);
        // Best effort: the write error is the one worth reporting.
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(true)
}

/// Reads the name an OKF bundle declares (its `bundle.json` name, else its
/// directory name).
pub async fn bundle_name(path: &Path) -> Result<String, RuntimeError> {
    let root = path.to_path_buf();
    blocking("bundle read", move || {
        gecko_engine::okf::parser::bundle_name(&root)
    })
    .await?
    .map_err(|e| {
        parse_error(
            &format!("Failed to read bundle at {}", path.display()),
            path,
            e,
        )
    })
}

/// Classifies a bundle parse failure: a bundle path that does not exist is
/// [`RuntimeError::NotFound`], another read failure is [`RuntimeError::Io`], and
/// content the parser refuses is [`RuntimeError::InvalidInput`].
pub(crate) fn parse_error(context: &str, path: &Path, err: ParseError) -> RuntimeError {
    match err {
        ParseError::Io { ref source, .. } => {
            let kind = source.kind();
            read_failure("bundle", context, path, kind, err)
        }
        other => RuntimeError::InvalidInput {
            field: "bundle_path".to_string(),
            message: format!("{context}: {other}"),
        },
    }
}

/// Resolves and creates the runtime cache root off the async runtime.
#[cfg(feature = "orchestrate")]
async fn cache_dir(inner: &Arc<RuntimeInner>) -> Result<PathBuf, RuntimeError> {
    let inner = Arc::clone(inner);
    blocking("cache dir", move || config::cache_dir(&inner.cfg)).await?
}

/// The runtime event for one step of a model fetch.
fn model_fetch_event(event: fetch::FetchEvent<'_>) -> RuntimeEvent {
    match event {
        fetch::FetchEvent::FileStarted { filename, url } => RuntimeEvent::FetchingModelFile {
            filename: filename.to_string(),
            url: url.to_string(),
        },
        fetch::FetchEvent::FileProgress {
            filename,
            received,
            total,
        } => RuntimeEvent::ModelFileProgress {
            filename: filename.to_string(),
            received,
            total,
        },
        fetch::FetchEvent::FileVerified { filename } => RuntimeEvent::ModelFileVerified {
            filename: filename.to_string(),
        },
        fetch::FetchEvent::FileHashed { filename, sha256 } => RuntimeEvent::ModelFileHashed {
            filename: filename.to_string(),
            sha256: sha256.to_string(),
        },
    }
}

/// The error for an orchestrated run mode in a build without orchestration.
#[cfg(not(feature = "orchestrate"))]
fn orchestration_not_compiled() -> RuntimeError {
    RuntimeError::config_message(
        Some("typedb.mode"),
        "`[typedb] mode = orchestrated` needs TypeDB orchestration, which this build was \
         compiled without (the `orchestrate` feature); set `[typedb] mode` to external or \
         compose",
    )
}

impl GeckoRuntime {
    /// Brings TypeDB up for the configured run mode. In orchestrated mode it
    /// starts the pinned server as a managed child unless one already answers; the
    /// other modes return the guidance to follow instead.
    pub async fn up(&self) -> Result<UpReport, RuntimeError> {
        let mode = self.inner.cfg.typedb.mode;
        let address = &self.inner.address;
        let guided = |guidance: String| UpReport {
            mode,
            address: address.clone(),
            pinned_version: PINNED_TYPEDB.to_string(),
            outcome: UpStatus::ExternalManaged,
            pid: None,
            guidance: Some(guidance),
        };
        match mode {
            TypedbMode::Orchestrated => self.up_orchestrated().await,
            TypedbMode::Compose => Ok(guided(format!(
                "[typedb] mode = compose: gecko does not manage the Docker stack.\n\
                 Run:  docker compose up -d\n\
                 (TypeDB will be available at {address}.)"
            ))),
            TypedbMode::External => Ok(guided(format!(
                "[typedb] mode = external: gecko connects to a TypeDB you run yourself.\n\
                 Start your server and point `[typedb] endpoint` (currently {address}) at it;\n\
                 gecko will not spawn or manage a process."
            ))),
        }
    }

    #[cfg(feature = "orchestrate")]
    async fn up_orchestrated(&self) -> Result<UpReport, RuntimeError> {
        use crate::orchestrator::{self, UpOutcome};
        let inner = &self.inner;
        let cache_root = cache_dir(inner).await?;
        self.observer.event(RuntimeEvent::BringingUpTypeDb {
            version: PINNED_TYPEDB.to_string(),
            address: inner.address.clone(),
        });
        let server = inner.connection.server();
        let outcome = orchestrator::up(
            &cache_root,
            &inner.address,
            &server.username,
            &server.password,
            server.tls.clone(),
            Arc::clone(&self.observer),
        )
        .await?;
        let (outcome, pid) = match outcome {
            UpOutcome::AlreadyRunning => (UpStatus::AlreadyRunning, None),
            UpOutcome::Started { pid } => {
                // A connection cached before is to a server that was not answering.
                inner.connection.disconnect();
                (UpStatus::Started, Some(pid))
            }
        };
        Ok(UpReport {
            mode: TypedbMode::Orchestrated,
            address: inner.address.clone(),
            pinned_version: PINNED_TYPEDB.to_string(),
            outcome,
            pid,
            guidance: None,
        })
    }

    #[cfg(not(feature = "orchestrate"))]
    async fn up_orchestrated(&self) -> Result<UpReport, RuntimeError> {
        Err(orchestration_not_compiled())
    }

    /// Tears TypeDB down for the configured run mode. In orchestrated mode it stops
    /// the managed child `up` started, if any; the other modes return the guidance
    /// to follow instead.
    pub async fn down(&self) -> Result<DownReport, RuntimeError> {
        let mode = self.inner.cfg.typedb.mode;
        let address = &self.inner.address;
        let guided = |guidance: String| DownReport {
            mode,
            address: address.clone(),
            outcome: DownStatus::ExternalManaged,
            pid: None,
            graceful: None,
            guidance: Some(guidance),
        };
        match mode {
            TypedbMode::Orchestrated => self.down_orchestrated().await,
            TypedbMode::Compose => Ok(guided(
                "[typedb] mode = compose: gecko does not manage the Docker stack.\n\
                 Run:  docker compose down"
                    .to_string(),
            )),
            TypedbMode::External => Ok(guided(format!(
                "[typedb] mode = external: gecko never started a server, so there is nothing \
                 to stop (the server at {address} is yours to manage)."
            ))),
        }
    }

    #[cfg(feature = "orchestrate")]
    async fn down_orchestrated(&self) -> Result<DownReport, RuntimeError> {
        use crate::orchestrator::{self, DownOutcome};
        let cache_root = cache_dir(&self.inner).await?;
        // Stopping waits on SIGTERM, then SIGKILL, in a sleeping poll loop.
        let stopped = blocking("TypeDB shutdown", move || orchestrator::down(&cache_root)).await;
        // Whatever `down` stopped, a connection cached before it is not to be
        // trusted after it.
        self.inner.connection.disconnect();
        let outcome = stopped??;
        let (outcome, pid, graceful) = match outcome {
            DownOutcome::NotRunning => (DownStatus::NotRunning, None, None),
            DownOutcome::Stopped { pid, graceful } => {
                (DownStatus::Stopped, Some(pid), Some(graceful))
            }
        };
        Ok(DownReport {
            mode: TypedbMode::Orchestrated,
            address: self.inner.address.clone(),
            outcome,
            pid,
            graceful,
            guidance: None,
        })
    }

    #[cfg(not(feature = "orchestrate"))]
    async fn down_orchestrated(&self) -> Result<DownReport, RuntimeError> {
        Err(orchestration_not_compiled())
    }

    /// Lists the databases on the server.
    pub async fn databases(&self) -> Result<DatabasesOutcome, RuntimeError> {
        let inner = &self.inner;
        let databases = inner
            .router("")
            .list_databases()
            .await
            .map_err(|e| inner.db_error(e, Some("Failed to list databases")))?;
        Ok(DatabasesOutcome { databases })
    }

    /// Deletes `database` (a no-op when it does not exist; the reserved `gecko`
    /// database is refused) and forgets this runtime's handle onto its index, then
    /// removes its index file when the semantic index is enabled. Index cleanup is
    /// best-effort: a failure is a warning, not an error.
    ///
    /// A delete the server may have seen evicts the index handle even when it
    /// failed, since the database may be gone; one refused before any request (the
    /// reserved name, a failed connect, rejected credentials or settings) keeps it,
    /// so runs still serving the database go on sharing their one handle.
    pub async fn drop_database(&self, database: &str) -> Result<DropOutcome, RuntimeError> {
        let inner = &self.inner;
        let mut router = inner.router(database);
        let deleted = router.delete_database(database).await;
        let may_have_reached = match &deleted {
            Ok(()) => true,
            Err(DbError::Auth(_) | DbError::ConnectionConfig(_)) => false,
            Err(_) => router.has_connected(),
        };
        drop(router);
        // A database recreated under this name must not see the old index handle;
        // evicting detaches it, so a run still holding it cannot rewrite the file
        // removed below. The detach waits out a persist under way, on the blocking
        // pool; if it fails, the file is left in place.
        let mut detach_failed = None;
        if inner.cfg.semantic_index.enabled
            && may_have_reached
            && let Err(e) = inner.resources.evict_index_off_thread(database).await
        {
            let message = format!(
                "the index file of '{database}' was kept: its open handle could not be \
                 detached ({e})"
            );
            self.observer.event(RuntimeEvent::IndexWarning {
                message: message.clone(),
            });
            detach_failed = Some(message);
        }
        deleted.map_err(|e| {
            inner.db_error(e, Some(&format!("Failed to delete database '{database}'")))
        })?;
        self.observer.event(RuntimeEvent::DatabaseDropped {
            database: database.to_string(),
        });

        let mut outcome = DropOutcome {
            database: database.to_string(),
            index_removed: false,
            warnings: Vec::new(),
        };
        if !inner.cfg.semantic_index.enabled {
            return Ok(outcome);
        }
        if let Some(message) = detach_failed {
            outcome.warnings.push(message);
            return Ok(outcome);
        }
        let cleanup = {
            let (inner, database) = (Arc::clone(inner), database.to_string());
            blocking("index cleanup", move || {
                remove_index_file(&inner, &database)
            })
            .await?
        };
        for step in cleanup {
            match step {
                IndexCleanup::Removed(path) => {
                    outcome.index_removed = true;
                    self.observer.event(RuntimeEvent::IndexRemoved { path });
                }
                IndexCleanup::Warning(message) => {
                    outcome.warnings.push(message.clone());
                    self.observer.event(RuntimeEvent::IndexWarning { message });
                }
            }
        }
        Ok(outcome)
    }

    /// Stages the embedding model into the runtime cache. `model` overrides
    /// `[semantic_index] model_id`; `path` overrides the destination, which is
    /// otherwise `[semantic_index] model_path` or the directory derived under the
    /// cache root. A model already staged is a cache hit and downloads nothing.
    pub async fn model_fetch(
        &self,
        model: Option<&str>,
        path: Option<&Path>,
    ) -> Result<ModelFetchOutcome, RuntimeError> {
        let sic = &self.inner.cfg.semantic_index;
        let model_id = model.map_or_else(|| sic.model_id.clone(), str::to_string);
        // The error for a bad id: a `--model` value is input, a configured one is config.
        let refuse = |message: String| match model {
            Some(_) => RuntimeError::InvalidInput {
                field: "model".to_string(),
                message,
            },
            None => RuntimeError::config_message(Some("semantic_index.model_id"), message),
        };
        // Refused before any disk access or event: the id is both the URL path and
        // the cache directory name.
        config::validate_model_id(&model_id).map_err(&refuse)?;
        // The placeholder names no upstream revision to fetch.
        if model_id.contains("<revision>") {
            return Err(refuse(format!(
                "model_id '{model_id}' has an unresolved '<revision>' placeholder; pin a real \
                 revision in gecko.toml ([semantic_index] model_id) or pass --model \
                 '<model>@<revision-hash>'"
            )));
        }

        // A destination under the cache root may be the first thing created there, so the
        // root is created first, without group write (`ensure_cache_root`).
        let (dest, root) = match path {
            Some(explicit) => (explicit.to_path_buf(), None),
            None => (
                config::model_dir_for(&self.inner.cfg, &model_id)?,
                Some(config::cache_root(&self.inner.cfg)?),
            ),
        };
        let mirror = sic.model_source.clone();
        let source = mirror
            .clone()
            .unwrap_or_else(|| fetch::DEFAULT_HF_BASE.to_string());
        if let Some(root) = root {
            blocking("cache root", move || {
                config::ensure_cache_root(&root).map_err(|e| {
                    RuntimeError::io(&format!("cache dir not creatable: {}", root.display()), e)
                })
            })
            .await??;
        }
        self.observer.event(RuntimeEvent::FetchingModel {
            model_id: model_id.clone(),
            dest: dest.clone(),
            mirror: mirror.clone(),
            source: source.clone(),
        });

        let fetched = {
            let (model_id, dest) = (model_id.clone(), dest.clone());
            let observer = Arc::clone(&self.observer);
            blocking("model fetch", move || {
                fetch::fetch_model(
                    &model_id,
                    &dest,
                    mirror.as_deref(),
                    false,
                    fetch::known_checksums(&model_id),
                    &mut |event| observer.event(model_fetch_event(event)),
                )
            })
            .await
        };
        self.observer.event(RuntimeEvent::ModelFetchEnded);
        let fetched = fetched?.map_err(|e| RuntimeError::Io {
            message: format!("model fetch failed: {e:#}"),
            source: Some(e.into()),
        })?;
        let (outcome, files) = match fetched {
            fetch::FetchOutcome::CacheHit => (ModelFetchStatus::CacheHit, Vec::new()),
            fetch::FetchOutcome::Downloaded { files } => (ModelFetchStatus::Downloaded, files),
        };
        Ok(ModelFetchOutcome {
            model_id,
            dest,
            source,
            outcome,
            files,
        })
    }
}

impl Database {
    /// Applies the core schema (embedded, or `custom_schema`) and every activated
    /// extension's schema, running each extension's init hook.
    pub async fn schema_init(
        &self,
        custom_schema: Option<&Path>,
    ) -> Result<SchemaInitOutcome, RuntimeError> {
        let extensions = self.inner.extensions()?;
        let mut db = self.inner.router(&self.name);
        apply_all_schemas(&mut db, &extensions, custom_schema)
            .await
            .map_err(|e| self.inner.with_mode(e))?;
        Ok(SchemaInitOutcome {
            database: self.name.clone(),
            extensions: extensions.iter().map(|e| e.name().to_string()).collect(),
        })
    }
}

/// One step of a dropped database's index cleanup.
enum IndexCleanup {
    Removed(PathBuf),
    Warning(String),
}

/// Deletes `database`'s index file and any temp files a crash left beside it,
/// reporting each removal and failure in order.
/// Skipped, with a warning, when another process holds the index's lock or the
/// lock file cannot be opened.
fn remove_index_file(inner: &RuntimeInner, database: &str) -> Vec<IndexCleanup> {
    let mut steps = Vec::new();
    let path = match config::index_file(&inner.cfg, database) {
        Ok(path) => path,
        Err(e) => {
            steps.push(IndexCleanup::Warning(format!(
                "could not resolve the index file of '{database}': {e}"
            )));
            return steps;
        }
    };
    // Another process may hold the index; removing its files would undo its next
    // save or delete a temp file it is writing. The lock file itself is never
    // removed, and none is created here.
    let _lock = match IndexLock::try_acquire_existing(&index_lock_path(&path)) {
        Ok(ExistingLockAttempt::Acquired(lock)) => Some(lock),
        Ok(ExistingLockAttempt::NotFound) => None,
        Ok(ExistingLockAttempt::Contended) => {
            steps.push(IndexCleanup::Warning(format!(
                "index cleanup for '{database}' was skipped: another runtime holds its lock"
            )));
            return steps;
        }
        Err(e) => {
            steps.push(IndexCleanup::Warning(format!(
                "index cleanup for '{database}' was skipped: its lock file failed: {e}"
            )));
            return steps;
        }
    };
    match std::fs::remove_file(&path) {
        Ok(()) => steps.push(IndexCleanup::Removed(path.clone())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => steps.push(IndexCleanup::Warning(format!(
            "could not remove {}: {e}",
            path.display()
        ))),
    }
    // Temp files are named `<file>.<pid>.<n>.tmp` beside the index file.
    let (Some(dir), Some(file)) = (path.parent(), path.file_name()) else {
        return steps;
    };
    let prefix = format!("{}.", file.to_string_lossy());
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return steps,
        Err(e) => {
            steps.push(IndexCleanup::Warning(format!(
                "could not list {} for leftover temp files: {e}",
                dir.display()
            )));
            return steps;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(&prefix)
            && name.ends_with(".tmp")
            && let Err(e) = std::fs::remove_file(entry.path())
            && e.kind() != std::io::ErrorKind::NotFound
        {
            steps.push(IndexCleanup::Warning(format!(
                "could not remove {}: {e}",
                entry.path().display()
            )));
        }
    }
    steps
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::GeckoConfig;
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    /// Serializes `dto`, checks it against `shape`, and checks it deserializes back.
    pub(crate) fn assert_shape<T>(dto: &T, shape: Value)
    where
        T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let value = serde_json::to_value(dto).unwrap();
        assert_eq!(value, shape);
        let back: T = serde_json::from_value(value).unwrap();
        assert_eq!(&back, dto);
    }

    #[tokio::test]
    async fn init_config_is_atomic_and_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gecko.toml");

        let first = init_config(&path).await.unwrap();
        assert_eq!(
            first,
            InitOutcome {
                path: path.clone(),
                created: true
            }
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            crate::config::default_gecko_toml()
        );

        std::fs::write(&path, "# edited by hand\n").unwrap();
        let second = init_config(&path).await.unwrap();
        assert!(!second.created);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "# edited by hand\n"
        );
    }

    /// A write that fails after the file was created leaves no partial file behind,
    /// so a later `init` writes the full default instead of reporting it present.
    #[tokio::test]
    async fn a_failed_config_write_removes_the_partial_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gecko.toml");
        let err = create_new_with(&path, |file| {
            file.write_all(b"[typedb]\n")?;
            Err(std::io::Error::other("disk full"))
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "disk full");
        assert!(!path.exists(), "the partial file was left behind");

        let outcome = init_config(&path).await.unwrap();
        assert!(outcome.created);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            crate::config::default_gecko_toml()
        );
    }

    #[tokio::test]
    async fn init_config_reports_an_unwritable_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent-dir").join("gecko.toml");
        let err = init_config(&path).await.unwrap_err();
        assert!(matches!(err, RuntimeError::Io { .. }), "{err}");
        assert!(
            err.to_string()
                .starts_with(&format!("Failed to write {}", path.display())),
            "{err}"
        );
    }

    #[tokio::test]
    async fn bundle_name_reads_the_manifest_and_reports_a_missing_bundle() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("bundle.json"), r#"{"name":"named"}"#).unwrap();
        assert_eq!(bundle_name(dir.path()).await.unwrap(), "named");

        let missing = dir.path().join("absent");
        let err = bundle_name(&missing).await.unwrap_err();
        assert!(matches!(err, RuntimeError::NotFound { .. }), "{err}");
        assert!(
            err.to_string()
                .starts_with(&format!("Failed to read bundle at {}: ", missing.display())),
            "{err}"
        );
    }

    #[tokio::test]
    async fn the_reserved_database_is_refused_without_the_gecko_up_hint() {
        // Port 1 is unreachable, so a regressed guard fails on connect.
        let rt = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default());
        let err = rt.drop_database("gecko").await.unwrap_err();
        assert!(
            matches!(err, RuntimeError::ReservedDatabase { .. }),
            "{err}"
        );
        assert_eq!(
            err.to_string(),
            "Failed to delete database 'gecko': refusing to delete the reserved 'gecko' database"
        );
        assert!(!err.to_string().contains("gecko up"), "{err}");
    }

    #[tokio::test]
    async fn an_unreachable_orchestrated_server_carries_the_gecko_up_hint() {
        let rt = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default());
        let err = rt.databases().await.unwrap_err();
        match &err {
            RuntimeError::TypeDbUnreachable {
                orchestrated_hint: true,
                ..
            } => {}
            other => panic!("expected an orchestrated TypeDbUnreachable, got {other}"),
        }
        assert!(
            err.to_string().starts_with(
                "could not reach the orchestrated TypeDB at '127.0.0.1:1' — run `gecko up` \
                 first to start it (or set `[typedb] mode` to external/compose): Failed to \
                 list databases: TypeDB connection error"
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn up_and_down_return_guidance_outside_orchestrated_mode() {
        let mut cfg = GeckoConfig::default();
        cfg.typedb.mode = TypedbMode::Compose;
        let rt = crate::tests::runtime_at("127.0.0.1:1", cfg);
        let up = rt.up().await.unwrap();
        assert_eq!(up.outcome, UpStatus::ExternalManaged);
        assert!(up.guidance.unwrap().contains("docker compose up -d"));
        let down = rt.down().await.unwrap();
        assert_eq!(down.outcome, DownStatus::ExternalManaged);
        assert!(down.guidance.unwrap().contains("docker compose down"));
    }

    #[cfg(not(feature = "orchestrate"))]
    #[tokio::test]
    async fn orchestrated_mode_without_the_orchestrate_feature_is_a_config_error() {
        let rt = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default());
        for err in [rt.up().await.unwrap_err(), rt.down().await.unwrap_err()] {
            match &err {
                RuntimeError::Config {
                    field: Some(field), ..
                } => assert_eq!(field, "typedb.mode"),
                other => panic!("expected a typedb.mode config error, got {other}"),
            }
        }
    }

    #[tokio::test]
    async fn model_fetch_refuses_an_unresolved_revision() {
        let rt = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default());
        let err = rt
            .model_fetch(Some("BAAI/bge@<revision>"), None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::InvalidInput { ref field, .. } if field == "model"),
            "{err}"
        );
        assert!(err.to_string().contains("unresolved '<revision>'"), "{err}");
    }

    /// A runtime whose index files live in `idx`, which this does not create.
    fn indexed_at(idx: &std::path::Path) -> crate::GeckoRuntime {
        let mut cfg = GeckoConfig::default();
        cfg.semantic_index.enabled = true;
        cfg.semantic_index.dir = Some(idx.display().to_string());
        crate::tests::runtime_at("127.0.0.1:1", cfg)
    }

    fn warnings(steps: &[IndexCleanup]) -> Vec<String> {
        steps
            .iter()
            .filter_map(|s| match s {
                IndexCleanup::Warning(m) => Some(m.clone()),
                IndexCleanup::Removed(_) => None,
            })
            .collect()
    }

    #[test]
    fn a_drop_while_another_process_holds_the_lock_keeps_the_files() {
        let dir = tempfile::tempdir().unwrap();
        let rt = indexed_at(dir.path());
        let file = config::index_file(&rt.inner.cfg, "d").unwrap();
        let tmp = dir.path().join("d.hnsw.1.0.tmp");
        std::fs::write(&file, b"{}").unwrap();
        std::fs::write(&tmp, b"{}").unwrap();
        let _held = match gecko_semantic_index::IndexLock::try_acquire(
            &config::index_lock_file(&rt.inner.cfg, "d").unwrap(),
        )
        .unwrap()
        {
            gecko_semantic_index::LockAttempt::Acquired(l) => l,
            gecko_semantic_index::LockAttempt::Contended => panic!("contended"),
        };
        let steps = remove_index_file(&rt.inner, "d");
        assert_eq!(
            warnings(&steps),
            vec!["index cleanup for 'd' was skipped: another runtime holds its lock".to_string()]
        );
        assert_eq!(steps.len(), 1);
        assert!(file.exists() && tmp.exists());
    }

    #[test]
    fn a_drop_without_an_index_creates_no_lock_file() {
        let dir = tempfile::tempdir().unwrap();
        let idx = dir.path().join("idx");
        let rt = indexed_at(&idx);
        assert!(remove_index_file(&rt.inner, "d").is_empty());
        assert!(!idx.exists());
    }

    #[test]
    fn a_drop_under_a_free_lock_removes_the_index_and_keeps_the_lock_file() {
        let dir = tempfile::tempdir().unwrap();
        let rt = indexed_at(dir.path());
        let file = config::index_file(&rt.inner.cfg, "d").unwrap();
        let lock = config::index_lock_file(&rt.inner.cfg, "d").unwrap();
        std::fs::write(&file, b"{}").unwrap();
        std::fs::write(&lock, b"").unwrap();
        let steps = remove_index_file(&rt.inner, "d");
        assert!(matches!(&steps[..], [IndexCleanup::Removed(p)] if *p == file));
        assert!(!file.exists());
        assert!(lock.exists(), "the lock file is never removed");
    }

    #[test]
    fn a_drop_whose_lock_cannot_be_opened_is_skipped_with_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let rt = indexed_at(dir.path());
        let file = config::index_file(&rt.inner.cfg, "d").unwrap();
        std::fs::write(&file, b"{}").unwrap();
        std::fs::create_dir(config::index_lock_file(&rt.inner.cfg, "d").unwrap()).unwrap();
        let steps = remove_index_file(&rt.inner, "d");
        let warned = warnings(&steps);
        assert_eq!(steps.len(), 1);
        assert!(
            warned[0].starts_with("index cleanup for 'd' was skipped: its lock file failed: "),
            "{}",
            warned[0]
        );
        assert!(file.exists());
    }

    /// An index directory that cannot be listed is a cleanup warning, not a
    /// silent skip of the temp-file sweep.
    #[cfg(unix)]
    #[test]
    fn an_unlistable_index_dir_is_a_cleanup_warning() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let idx = dir.path().join("idx");
        std::fs::create_dir(&idx).unwrap();
        let mut cfg = GeckoConfig::default();
        cfg.semantic_index.enabled = true;
        cfg.semantic_index.dir = Some(idx.display().to_string());
        let rt = crate::tests::runtime_at("127.0.0.1:1", cfg);
        let file = config::index_file(&rt.inner.cfg, "d").unwrap();
        std::fs::write(&file, b"{}").unwrap();

        // Write and search but no read: the file can be removed, the dir not listed.
        std::fs::set_permissions(&idx, std::fs::Permissions::from_mode(0o300)).unwrap();
        let steps = remove_index_file(&rt.inner, "d");
        std::fs::set_permissions(&idx, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(matches!(&steps[0], IndexCleanup::Removed(p) if *p == file));
        let warnings: Vec<&String> = steps
            .iter()
            .filter_map(|s| match s {
                IndexCleanup::Warning(m) => Some(m),
                IndexCleanup::Removed(_) => None,
            })
            .collect();
        assert_eq!(warnings.len(), 1, "one warning for the unlistable dir");
        assert!(
            warnings[0].contains(&idx.display().to_string()),
            "{}",
            warnings[0]
        );
    }

    #[test]
    fn lifecycle_dtos_serde_roundtrip_and_shape_snapshots() {
        assert_shape(
            &InitOutcome {
                path: "gecko.toml".into(),
                created: true,
            },
            json!({ "path": "gecko.toml", "created": true }),
        );
        assert_shape(
            &UpReport {
                mode: TypedbMode::Orchestrated,
                address: "localhost:1729".into(),
                pinned_version: "3.15.0".into(),
                outcome: UpStatus::Started,
                pid: Some(12345),
                guidance: None,
            },
            json!({
                "mode": "orchestrated",
                "address": "localhost:1729",
                "pinned_version": "3.15.0",
                "outcome": "started",
                "pid": 12345,
            }),
        );
        assert_shape(
            &UpReport {
                mode: TypedbMode::External,
                address: "db:1729".into(),
                pinned_version: "3.15.0".into(),
                outcome: UpStatus::ExternalManaged,
                pid: None,
                guidance: Some("start it".into()),
            },
            json!({
                "mode": "external",
                "address": "db:1729",
                "pinned_version": "3.15.0",
                "outcome": "external_managed",
                "guidance": "start it",
            }),
        );
        assert_eq!(
            serde_json::to_value(UpStatus::AlreadyRunning).unwrap(),
            json!("already_running")
        );
        assert_shape(
            &DownReport {
                mode: TypedbMode::Orchestrated,
                address: "localhost:1729".into(),
                outcome: DownStatus::Stopped,
                pid: Some(7),
                graceful: Some(false),
                guidance: None,
            },
            json!({
                "mode": "orchestrated",
                "address": "localhost:1729",
                "outcome": "stopped",
                "pid": 7,
                "graceful": false,
            }),
        );
        assert_shape(
            &DownReport {
                mode: TypedbMode::Compose,
                address: "localhost:1729".into(),
                outcome: DownStatus::ExternalManaged,
                pid: None,
                graceful: None,
                guidance: Some("docker compose down".into()),
            },
            json!({
                "mode": "compose",
                "address": "localhost:1729",
                "outcome": "external_managed",
                "guidance": "docker compose down",
            }),
        );
        assert_eq!(
            serde_json::to_value(DownStatus::NotRunning).unwrap(),
            json!("not_running")
        );
        assert_shape(
            &DatabasesOutcome {
                databases: vec!["a".into(), "b".into()],
            },
            json!({ "databases": ["a", "b"] }),
        );
        assert_shape(
            &DropOutcome {
                database: "a".into(),
                index_removed: false,
                warnings: vec!["could not remove x".into()],
            },
            json!({ "database": "a", "index_removed": false, "warnings": ["could not remove x"] }),
        );
        assert_shape(
            &ModelFetchOutcome {
                model_id: "BAAI/bge@abc".into(),
                dest: "/cache/models/m".into(),
                source: "https://huggingface.co".into(),
                outcome: ModelFetchStatus::Downloaded,
                files: vec!["config.json".into()],
            },
            json!({
                "model_id": "BAAI/bge@abc",
                "dest": "/cache/models/m",
                "source": "https://huggingface.co",
                "outcome": "downloaded",
                "files": ["config.json"],
            }),
        );
        assert_eq!(
            serde_json::to_value(ModelFetchStatus::CacheHit).unwrap(),
            json!("cache_hit")
        );
        assert_shape(
            &SchemaInitOutcome {
                database: "d".into(),
                extensions: vec!["mem-gecko".into(), "cyber-gecko".into()],
            },
            json!({ "database": "d", "extensions": ["mem-gecko", "cyber-gecko"] }),
        );
    }
}
