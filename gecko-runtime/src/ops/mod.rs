//! The operations behind the `gecko` commands.

use std::path::Path;
use std::sync::Arc;

use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::TypeDbRouter;
use gecko_engine::okf::types::OkfBundle;
use gecko_engine::sandbox::engine::ExtensionCallback;
use gecko_engine::sandbox::mem_host::epistemic_extension_callback;
use gecko_engine::syncer::bundle::{SyncResult, sync_bundle};
use gecko_extension_api::{
    Embedder, EpistemicWriter, GeckoExtension, GraphStore, GraphWrite, RunContext, SemanticIndex,
};
use gecko_semantic_index::{HnswIndex, StubEmbedder};
use tracing::info;

use crate::config::{self, GeckoConfig, check_extension_schemas};
use crate::error::RuntimeError;

pub mod lifecycle;
pub mod query;
pub mod run;
pub mod status;
pub mod sync;

/// Runs blocking work off the async runtime. `what` names the work in the error a
/// panic in it becomes.
pub(crate) async fn blocking<T, F>(what: &str, work: F) -> Result<T, RuntimeError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| RuntimeError::internal(&format!("the {what} task failed"), e))
}

/// Classifies a failure to read `path`: an I/O failure of `kind` `NotFound` is
/// [`RuntimeError::NotFound`] for `resource`, any other [`RuntimeError::Io`]. Both
/// messages are `context: err`.
pub(crate) fn read_failure<E>(
    resource: &str,
    context: &str,
    path: &Path,
    kind: std::io::ErrorKind,
    err: E,
) -> RuntimeError
where
    E: std::error::Error + Send + Sync + 'static,
{
    if kind == std::io::ErrorKind::NotFound {
        RuntimeError::NotFound {
            resource: resource.to_string(),
            id: path.display().to_string(),
            message: format!("{context}: {err}"),
        }
    } else {
        RuntimeError::io(context, err)
    }
}

/// Ensures the database schema (applied idempotently, so one call serves a fresh
/// database or a shared one) and syncs a parsed bundle, running `extension_writes`
/// in the same transaction.
pub(crate) async fn sync_manifest(
    db: &mut TypeDbRouter,
    extensions: &[Box<dyn GeckoExtension>],
    manifest: &OkfBundle,
    extension_writes: &[GraphWrite],
) -> Result<SyncResult, RuntimeError> {
    apply_all_schemas(db, extensions, None)
        .await
        .map_err(|e| e.context("Failed to ensure database schema"))?;
    let address = db.address().to_string();
    sync_bundle(db, manifest, extension_writes, mem_gecko::BELIEF_TIER_ROOT)
        .await
        .map_err(|e| RuntimeError::from_db(e, &address, Some("Failed to sync bundle")))
}

/// Applies the core schema (embedded or a custom file) plus every extension
/// schema, and runs each extension's init hook. Safe to re-run on every sync:
/// unchanged types re-`define` idempotently, functions the database already holds
/// are `redefine`d, and each extension's pending schema migrations bring changed
/// type annotations forward first.
pub(crate) async fn apply_all_schemas(
    db: &mut TypeDbRouter,
    extensions: &[Box<dyn GeckoExtension>],
    custom_schema: Option<&Path>,
) -> Result<(), RuntimeError> {
    // A custom core schema may still carry text a migration replaces, which the
    // migration would then make `define` refuse, so only the embedded one migrates.
    let (core_schema, core_migrations) = if let Some(path) = custom_schema {
        let text = tokio::fs::read_to_string(path).await.map_err(|e| {
            RuntimeError::io(
                &format!("Failed to read schema file: {}", path.display()),
                e,
            )
        })?;
        (text, &[][..])
    } else {
        (
            gecko_engine::db::CORE_SCHEMA.to_string(),
            gecko_engine::db::CORE_MIGRATIONS,
        )
    };

    check_extension_schemas(&core_schema, extensions)?;

    let address = db.address().to_string();
    db.apply_schema_with_migrations(&core_schema, core_migrations)
        .await
        .map_err(|e| RuntimeError::from_db(e, &address, Some("Failed to apply core schema")))?;
    info!("Core schema applied");

    for ext in extensions {
        let schema = ext.schema();
        if !schema.trim().is_empty() {
            db.apply_schema_with_migrations(schema, ext.schema_migrations())
                .await
                .map_err(|e| {
                    RuntimeError::from_db(
                        e,
                        &address,
                        Some(&format!("Failed to apply {} schema", ext.name())),
                    )
                })?;
            info!(extension = ext.name(), "Extension schema applied");
        }

        ext.on_init().map_err(|e| RuntimeError::Internal {
            message: format!("Extension {} init failed: {}", ext.name(), e),
            source: None,
        })?;
    }
    Ok(())
}

/// Builds mem's epistemic writer over the belief-edge registry `edges`, wiring the
/// semantic-index accelerator when `[semantic_index]` enables it.
///
/// - **Disabled** ⇒ `MemWriter::without_index` (recall falls back to the non-vector
///   path; no drag).
/// - **Enabled** ⇒ `database`'s own `HnswIndex` file and the configured `Embedder`,
///   reconciled with the graph before serving recalls, recording retrieval
///   provenance per config. The `SemanticIndex` trait is the swap seam: a future
///   `typedb-native` backend drops in here.
pub(crate) async fn build_epistemic_writer(
    store: Arc<dyn GraphStore>,
    cfg: &GeckoConfig,
    edges: mem_gecko::BeliefEdgeRegistry,
    database: &str,
) -> Result<Arc<mem_gecko::MemWriter>, RuntimeError> {
    let sic = &cfg.semantic_index;
    if !sic.enabled {
        return Ok(Arc::new(
            mem_gecko::MemWriter::without_index(store).with_belief_edges(edges),
        ));
    }
    if sic.backend != "hnsw" {
        return Err(RuntimeError::config_message(
            Some("semantic_index.backend"),
            format!(
                "unsupported semantic_index.backend '{}': only 'hnsw' is compiled \
                 (future drop-in: 'typedb-native')",
                sic.backend
            ),
        ));
    }

    // `"stub"` is the deterministic hash embedder (always compiled); `"candle"` is
    // the real `CandleEmbedder`, which exists only in a `real-embedder` build. Any
    // other value is an error rather than a silent fallback.
    let (embedder, embedder_kind): (Arc<dyn Embedder>, &str) = if sic.embedder == "stub" {
        (Arc::new(StubEmbedder::new(384)), "stub")
    } else if sic.embedder == "candle" {
        #[cfg(feature = "real-embedder")]
        {
            // The model is a runtime asset resolved to a path; it loads lazily on
            // the first embed, never here.
            let model_dir = {
                let cfg = cfg.clone();
                blocking("model path", move || config::model_path(&cfg)).await??
            };
            let candle = gecko_semantic_index::CandleEmbedder::new(
                sic.model_id.clone(),
                model_dir,
                sic.auto_fetch,
                sic.model_source.clone(),
            );
            (Arc::new(candle), "candle")
        }
        #[cfg(not(feature = "real-embedder"))]
        {
            return Err(RuntimeError::config_message(
                Some("semantic_index.embedder"),
                "semantic_index.embedder 'candle' selects the real embedder, which is not \
                 compiled into this binary (build with `--features real-embedder`); only \
                 'stub' is available in this build",
            ));
        }
    } else {
        return Err(RuntimeError::config_message(
            Some("semantic_index.embedder"),
            format!(
                "unknown semantic_index.embedder '{}': expected 'stub' or 'candle'",
                sic.embedder
            ),
        ));
    };
    let dim = embedder.dim();

    // Resolving this database's index file and replaying its snapshot are file I/O
    // plus an ANN build: off the async thread.
    let (index_path, index) = {
        let (cfg, database) = (cfg.clone(), database.to_string());
        let model_id = embedder.model_id().to_string();
        blocking("index-open", move || {
            let path = config::index_file(&cfg, &database)?;
            let index = HnswIndex::open(&path, &model_id, dim).map_err(storage_error)?;
            Ok::<_, RuntimeError>((path, index))
        })
        .await??
    };
    let index: Arc<dyn SemanticIndex> = Arc::new(index);

    let writer = mem_gecko::MemWriter::new(store, Some(embedder), Some(index))
        .with_retrieval_provenance(sic.record_provenance())
        .with_belief_edges(edges);
    // Bring the accelerator in step with the graph (the source of truth) before
    // serving recalls. For the real embedder this stays lazy: when the id sets
    // match, nothing is embedded, so the model is never loaded here.
    let reconciled = writer.reconcile_index().await.map_err(storage_error)?;
    info!(
        path = %index_path.display(),
        embedder = embedder_kind,
        dim,
        record_provenance = sic.record_provenance(),
        added = reconciled.added,
        removed = reconciled.removed,
        "Semantic index enabled (hnsw); reconciled with the graph"
    );
    Ok(Arc::new(writer))
}

/// A storage error whose message is the epistemic error's own.
fn storage_error(err: gecko_extension_api::EpistemicError) -> RuntimeError {
    RuntimeError::Storage {
        message: err.to_string(),
        source: Some(Box::new(err)),
    }
}

/// Builds the sandbox host-call bridge for one run over `store`. mem's epistemic
/// writer goes only to mem's bridge, which stamps every `mem.*` host fn with
/// `run_ctx` (invariant 2: the sandbox cannot forge or omit `run_id`/`actor`/
/// `source`). When cyber is activated, its bridge folds on top. No extension
/// receives the writer. Registration is the gate: only the activated extensions'
/// imports are reachable from the sandbox.
pub(crate) async fn build_host_bridge(
    run_ctx: &RunContext,
    cfg: &GeckoConfig,
    store: Arc<RouterGraphStore>,
    database: &str,
    extensions: Arc<[Box<dyn GeckoExtension>]>,
) -> Result<ExtensionCallback, RuntimeError> {
    // A bad extension declaration fails the run before anything executes.
    let edges = check_extension_schemas(gecko_engine::db::CORE_SCHEMA, &extensions)?;
    let mem_writer = build_epistemic_writer(store.clone(), cfg, edges, database).await?;
    let writer: Arc<dyn EpistemicWriter> = mem_writer.clone();
    // mem's writer is also a reader, so the `mem.recall` reader bridge is wired from
    // the same object (shared per-run scratch). See docs/refactor/KNOWN-LIMITATIONS.md.
    let reader = writer.clone().as_epistemic_reader();

    #[cfg(feature = "cyber")]
    let cyber_active = extensions.iter().any(|e| e.name() == "cyber-gecko");

    // The base bridge dispatches plain host imports over the activated extensions.
    let base_cb: ExtensionCallback = Arc::new(move |ext_name, func_name, args| {
        for ext in extensions.iter() {
            if ext.name() == ext_name {
                return ext.call_import(func_name, &args);
            }
        }
        Err(format!("Extension '{ext_name}' not found"))
    });

    // Wraps the base bridge so mem host fns
    // (`remember`/`derive`/`supersede`/`contest`/`retract`/`rests_on`/`recall`) reach
    // mem's writer.
    let mem_cb = epistemic_extension_callback(run_ctx.clone(), writer, reader, base_cb);

    // cyber's detect host imports read the graph and write beliefs with cyber's
    // declared edges through their own bridge, wrapping mem's so a non-detect call
    // falls through to it (and then to the base dispatcher).
    #[cfg(feature = "cyber")]
    let mem_cb = if cyber_active {
        let cyber_edges = cyber_bridge_handles(&mem_writer)?;
        cyber_gecko::detect::cyber_extension_callback(
            store as Arc<dyn gecko_extension_api::GraphReader>,
            cyber_edges,
            run_ctx.clone(),
            mem_cb,
        )
    } else {
        mem_cb
    };

    Ok(mem_cb)
}

/// The belief-edge writer bound to cyber-gecko's declared edges, for the detect
/// bridge. Fails when the writer's registry records no cyber-gecko edges.
#[cfg(feature = "cyber")]
pub(crate) fn cyber_bridge_handles(
    mem: &Arc<mem_gecko::MemWriter>,
) -> Result<Arc<dyn gecko_extension_api::BeliefEdgeWriter>, RuntimeError> {
    mem.edge_writer_for("cyber-gecko")
        .map_err(|e| RuntimeError::internal("wiring the cyber-gecko detect bridge", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BadExt;
    use gecko_engine::db::router::DbConfig;

    /// Regression test: a refused extension schema never reaches the database.
    #[tokio::test]
    async fn apply_all_schemas_refuses_before_touching_the_database() {
        // Port 1 is unreachable: any database contact would surface a connection error.
        let mut db = TypeDbRouter::new(DbConfig {
            address: "127.0.0.1:1".to_string(),
            ..DbConfig::default()
        });
        let exts: Vec<Box<dyn GeckoExtension>> = vec![mem_gecko::extension(), Box::new(BadExt)];
        let err = apply_all_schemas(&mut db, &exts, None).await.unwrap_err();
        assert!(matches!(err, RuntimeError::Schema { .. }), "{err}");
        let source = std::error::Error::source(&err).expect("the registry error is the source");
        assert!(
            matches!(
                source.downcast_ref::<mem_gecko::RegistryError>(),
                Some(mem_gecko::RegistryError::ModifiesBase { .. })
            ),
            "expected a registry refusal, got {err}"
        );
    }

    #[tokio::test]
    async fn apply_all_schemas_reports_an_unreadable_schema_file() {
        let mut db = TypeDbRouter::new(DbConfig {
            address: "127.0.0.1:1".to_string(),
            ..DbConfig::default()
        });
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.tql");
        let err = apply_all_schemas(&mut db, &[], Some(&missing))
            .await
            .unwrap_err();
        assert!(matches!(err, RuntimeError::Io { .. }), "{err}");
        assert!(
            err.to_string().starts_with(&format!(
                "Failed to read schema file: {}",
                missing.display()
            )),
            "{err}"
        );
    }

    /// A sync that cannot ensure the schema names both operations, outermost first.
    #[tokio::test]
    async fn sync_manifest_names_the_schema_step_that_failed() {
        let mut db = TypeDbRouter::new(DbConfig {
            address: "127.0.0.1:1".to_string(),
            ..DbConfig::default()
        });
        let dir = tempfile::tempdir().unwrap();
        let manifest = gecko_engine::okf::parser::parse_bundle(dir.path()).unwrap();
        let err = sync_manifest(&mut db, &[mem_gecko::extension()], &manifest, &[])
            .await
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::TypeDbUnreachable { .. }),
            "{err}"
        );
        assert!(
            err.to_string().starts_with(
                "Failed to ensure database schema: Failed to apply core schema: \
                 TypeDB connection error"
            ),
            "{err}"
        );
    }

    /// With the server unreachable, the connection failure is classified as such and
    /// keeps the operation that was attempted.
    #[tokio::test]
    async fn apply_all_schemas_classifies_an_unreachable_server() {
        let mut db = TypeDbRouter::new(DbConfig {
            address: "127.0.0.1:1".to_string(),
            ..DbConfig::default()
        });
        let err = apply_all_schemas(&mut db, &[mem_gecko::extension()], None)
            .await
            .unwrap_err();
        match &err {
            RuntimeError::TypeDbUnreachable {
                address,
                orchestrated_hint: false,
                ..
            } => assert_eq!(address, "127.0.0.1:1"),
            other => panic!("expected TypeDbUnreachable, got {other}"),
        }
        assert!(
            err.to_string()
                .starts_with("Failed to apply core schema: TypeDB connection error"),
            "{err}"
        );
    }

    /// Regression test: the detect bridge needs cyber-gecko's declared belief edges.
    #[cfg(feature = "cyber")]
    #[test]
    fn cyber_bridge_requires_cyber_belief_edges() {
        // A store that is never used: building the writer does not connect.
        let store = Arc::new(RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(
            TypeDbRouter::new(DbConfig {
                address: "127.0.0.1:1".to_string(),
                ..DbConfig::default()
            }),
        ))));
        let mem = Arc::new(
            mem_gecko::MemWriter::without_index(store)
                .with_belief_edges(mem_gecko::BeliefEdgeRegistry::default()),
        );
        let err = cyber_bridge_handles(&mem)
            .err()
            .expect("a writer with no cyber belief edges must refuse the cyber bridge");
        assert!(
            err.to_string().contains("declares no belief edges"),
            "unexpected error: {err}"
        );
    }
}
