//! The operations behind the `gecko` commands.

use std::path::Path;
use std::sync::Arc;

use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbError, RESERVED_DATABASE, TypeDbRouter};
use gecko_engine::okf::types::OkfBundle;
use gecko_engine::sandbox::engine::ExtensionCallback;
use gecko_engine::sandbox::mem_host::{MEM, ledger_extension_callback};
use gecko_engine::sandbox::observe::observing_callback;
use gecko_engine::syncer::bundle::{SyncResult, sync_bundle_with};
use gecko_extension_api::{EpistemicError, GeckoExtension, GraphWrite, RunContext, SyncHook};
use gecko_ledger::{BeliefEdgeRegistry, Ledger};
use tracing::info;

use crate::RuntimeInner;
use crate::config::check_extension_schemas;
use crate::error::RuntimeError;

pub mod audit;
pub mod beliefs;
pub mod check;
pub(crate) mod cursor;
#[cfg(feature = "cyber")]
pub mod cyber;
pub(crate) mod documents;
pub mod embeddings;
#[cfg(feature = "cyber")]
pub mod intel;
pub(crate) mod knowledge;
pub mod lifecycle;
pub(crate) mod list_guards;
pub mod memory;
pub mod observations;
pub mod permissions;
pub mod playbooks;
pub mod query;
pub mod recall;
pub(crate) mod resources;
pub mod run;
pub mod runs;
pub mod session;
pub mod status;
pub mod sync;
pub(crate) mod sync_check;
pub mod watermark;

/// Refuses a blank `value` in `field`.
pub(crate) fn non_blank(field: &str, value: &str) -> Result<(), RuntimeError> {
    if value.trim().is_empty() {
        return Err(RuntimeError::InvalidInput {
            field: field.to_string(),
            message: format!("{field} must not be blank"),
        });
    }
    Ok(())
}

/// Refuses `value` in `field` above `max`.
pub(crate) fn at_most(field: &str, value: usize, max: usize) -> Result<(), RuntimeError> {
    if value > max {
        return Err(RuntimeError::InvalidInput {
            field: field.to_string(),
            message: format!("{field} is {value}, over the limit of {max}"),
        });
    }
    Ok(())
}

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
/// and then `hook` in the same transaction.
#[cfg(any(test, feature = "cyber"))]
pub(crate) async fn sync_manifest(
    db: &mut TypeDbRouter,
    extensions: &[Box<dyn GeckoExtension>],
    manifest: &OkfBundle,
    extension_writes: &[GraphWrite],
    hook: Option<&dyn SyncHook>,
) -> Result<SyncResult, RuntimeError> {
    apply_all_schemas(db, extensions, None)
        .await
        .map_err(|e| e.context("Failed to ensure database schema"))?;
    sync_bundle_applied(db, manifest, extension_writes, hook).await
}

/// Syncs a parsed bundle into a database whose schema the caller has already
/// applied, running `extension_writes` and then `hook` in the same transaction.
pub(crate) async fn sync_bundle_applied(
    db: &mut TypeDbRouter,
    manifest: &OkfBundle,
    extension_writes: &[GraphWrite],
    hook: Option<&dyn SyncHook>,
) -> Result<SyncResult, RuntimeError> {
    let address = db.address().to_string();
    sync_bundle_with(
        db,
        manifest,
        extension_writes,
        hook,
        gecko_ledger::TIER_ROOTS,
    )
    .await
    .map_err(|e| RuntimeError::from_db(e, &address, Some(SYNCING)))
}

/// The sentence a refused schema apply on database `db` gains when the database
/// already held a schema: how to drop it and initialize it again. `gecko drop` refuses
/// the reserved database, so for that one it names a TypeDB client instead.
pub(crate) fn stale_schema_hint(db: &str) -> String {
    let drop = if db == RESERVED_DATABASE {
        format!(
            "delete it with a TypeDB client such as TypeDB Console (`gecko drop` refuses the \
             reserved `{db}` database)"
        )
    } else {
        format!("drop it (`gecko drop {db}`)")
    };
    format!(
        "database `{db}` may hold an earlier alpha schema, which GECKO does not migrate: \
         {drop}, which takes its memory and its playbook permissions with it, and run \
         `gecko schema-init --database {db}`"
    )
}

/// A failed schema apply on the server at `address` while doing `context`; `hint`, when
/// given, is appended to a refusal ([`DbError::SchemaRefused`]) and to nothing else.
fn schema_failure(e: DbError, address: &str, context: &str, hint: Option<&str>) -> RuntimeError {
    let refused = matches!(e, DbError::SchemaRefused(_));
    match (RuntimeError::from_db(e, address, Some(context)), hint) {
        (RuntimeError::Schema { message, source }, Some(hint)) if refused => RuntimeError::Schema {
            message: format!("{message}; {hint}"),
            source,
        },
        (other, _) => other,
    }
}

/// What a failed sync was doing, as its error says.
pub(crate) const SYNCING: &str = "Failed to sync bundle";

/// Whether `schema` holds the types of the earlier memory, which the ledger's cannot be
/// applied over: beliefs and no ledger head, or the one entity type only it had.
pub(crate) fn holds_earlier_memory(schema: &str) -> bool {
    use gecko_engine::db::required::defines_entity;
    (defines_entity(schema, "belief") && !defines_entity(schema, "ledger-head"))
        || defines_entity(schema, "execution-episode")
}

/// Applies the core schema (embedded or a custom file) plus every extension
/// schema, runs each extension's init hook, and then makes the ledger ready to write to
/// with the extensions' belief edges. A database that holds the earlier memory is refused as
/// [`RuntimeError::SchemaMissing`], and nothing is applied to it. Safe to re-run on every sync:
/// unchanged types re-`define` idempotently and functions the database already holds
/// are `redefine`d. A custom core schema must be a superset of the embedded one, which
/// every read assumes. The database's schema is read once, before the core applies,
/// and serves every fragment.
///
/// When the database held GECKO's core types before the call and TypeDB refuses a
/// statement or the commit of an embedded schema ([`DbError::SchemaRefused`]), the
/// error gains [`stale_schema_hint`]; a refused custom core schema does not. The hint
/// is best-effort: `define` is additive, so a database from an earlier alpha often
/// applies cleanly.
pub(crate) async fn apply_all_schemas(
    db: &mut TypeDbRouter,
    extensions: &[Box<dyn GeckoExtension>],
    custom_schema: Option<&Path>,
) -> Result<(), RuntimeError> {
    let core_schema = if let Some(path) = custom_schema {
        let path = path.to_path_buf();
        blocking("schema file read", move || {
            let context = format!("Failed to read schema file: {}", path.display());
            let file = std::fs::File::open(&path).map_err(|e| RuntimeError::io(&context, e))?;
            crate::bounded::read_bounded_sync(
                file,
                crate::bounded::MAX_SCHEMA_BYTES,
                "schema",
                &context,
            )
        })
        .await??
    } else {
        gecko_engine::db::CORE_SCHEMA.to_string()
    };

    let edges = check_extension_schemas(&core_schema, extensions)?;

    let address = db.address().to_string();
    let read = async {
        db.ensure_database().await?;
        db.database_schema().await
    };
    let current = read
        .await
        .map_err(|e| RuntimeError::from_db(e, &address, Some("Failed to apply core schema")))?;
    if holds_earlier_memory(&current) {
        return Err(crate::earlier_memory_kept(db.database()));
    }
    let ext_hint = gecko_engine::db::required::defines_entity(&current, "concept")
        .then(|| stale_schema_hint(db.database()));
    let core_hint = ext_hint.as_deref().filter(|_| custom_schema.is_none());

    db.apply_schema_over(&core_schema, &current)
        .await
        .map_err(|e| schema_failure(e, &address, "Failed to apply core schema", core_hint))?;
    info!("Core schema applied");

    for ext in extensions {
        let schema = ext.schema();
        if !schema.trim().is_empty() {
            db.apply_schema_over(schema, &current).await.map_err(|e| {
                let context = format!("Failed to apply {} schema", ext.name());
                schema_failure(e, &address, &context, ext_hint.as_deref())
            })?;
            info!(extension = ext.name(), "Extension schema applied");
        }

        ext.on_init().map_err(|e| RuntimeError::Internal {
            message: format!("Extension {} init failed: {}", ext.name(), e),
            source: None,
        })?;
    }

    // Without a ledger the schema is only part of GECKO's, and there is nothing to make ready.
    if extensions.iter().any(|ext| ext.name() == MEM) {
        let doing = "Failed to initialize the memory ledger";
        let handle = db
            .graph_handle()
            .await
            .map_err(|e| RuntimeError::from_db(e, &address, Some(doing)))?;
        Ledger::new(Arc::new(RouterGraphStore::from_handle(handle)), None)
            .with_belief_edges(edges)
            .init()
            .await
            .map_err(|e| match e {
                EpistemicError::Unreachable(message) => {
                    RuntimeError::from_db(DbError::Unreachable(message), &address, Some(doing))
                }
                other => RuntimeError::storage(doing, other),
            })?;
        info!("Memory ledger ready");
    }
    Ok(())
}

/// The ledger in `store`, writing the belief edges of `edges`. With `[semantic_index]`
/// enabled it embeds what it writes with the embedder every run on `inner` shares, and
/// compares by `recall_floor`; disabled, nothing is embedded or compared.
pub(crate) async fn build_ledger(
    store: Arc<RouterGraphStore>,
    inner: &RuntimeInner,
    edges: BeliefEdgeRegistry,
) -> Result<Arc<Ledger>, RuntimeError> {
    let sic = &inner.cfg.semantic_index;
    if !sic.enabled {
        return Ok(Arc::new(Ledger::new(store, None).with_belief_edges(edges)));
    }
    let thresholds = sic.thresholds()?;
    let (embedder, _) = inner.resources.embedder(&inner.cfg).await?;
    Ok(Arc::new(
        Ledger::new(store, Some(embedder))
            .with_thresholds(thresholds)
            .with_belief_edges(edges),
    ))
}

/// A storage error whose message is the epistemic error's own.
pub(crate) fn storage_error(err: gecko_extension_api::EpistemicError) -> RuntimeError {
    RuntimeError::Storage {
        message: err.to_string(),
        source: Some(Box::new(err)),
    }
}

/// Builds the sandbox host-call bridge for one run over `store`. The ledger goes only to
/// mem's bridge, which makes every `mem.*` call with `run_ctx` (invariant 2: the sandbox
/// cannot forge or omit the run's id, actor, class or source). When cyber is activated, its
/// bridge folds on top, and then the builder's layers. The observer wraps them all, so that
/// a call is recorded whichever of them answers it; every one shares `run_ctx`'s scratch, so
/// a belief can cite it. No extension receives the ledger. Registration is the gate: only
/// the activated extensions' imports are reachable from the sandbox.
pub(crate) async fn build_host_bridge(
    run_ctx: &RunContext,
    inner: &RuntimeInner,
    store: Arc<RouterGraphStore>,
    database: &str,
    extensions: Arc<[Box<dyn GeckoExtension>]>,
) -> Result<ExtensionCallback, RuntimeError> {
    // A bad extension declaration fails the run before anything executes.
    let edges = inner.belief_edges()?;
    let ledger = build_ledger(store.clone(), inner, edges).await?;

    #[cfg(feature = "cyber")]
    let cyber_active = extensions.iter().any(|e| e.name() == "cyber-gecko");

    // The builder's layers see the run's own store and the activated extensions.
    let graph: Arc<dyn gecko_extension_api::GraphReader> = store.clone();
    let activated = Arc::clone(&extensions);

    // The base bridge dispatches plain host imports over the activated extensions.
    let base_cb: ExtensionCallback = Arc::new(move |ext_name, func_name, args| {
        for ext in extensions.iter() {
            if ext.name() == ext_name {
                return ext.call_import(func_name, &args);
            }
        }
        Err(format!("Extension '{ext_name}' not found"))
    });

    // Wraps the base bridge so the `mem.*` functions reach the ledger.
    let mem_cb = ledger_extension_callback(
        run_ctx.clone(),
        database.to_string(),
        ledger.clone(),
        ledger.clone(),
        base_cb,
    );

    // cyber's detect host imports read the graph and write beliefs with cyber's
    // declared edges through their own bridge, wrapping mem's so a non-detect call
    // falls through to it (and then to the base dispatcher).
    #[cfg(feature = "cyber")]
    let mem_cb = if cyber_active {
        let cyber_edges = cyber_edge_writer(&ledger)?;
        cyber_gecko::detect::cyber_extension_callback(
            store as Arc<dyn gecko_extension_api::GraphSnapshots>,
            cyber_edges,
            run_ctx.clone(),
            inner.cfg.intel.agents_read_restricted,
            mem_cb,
        )
    } else {
        mem_cb
    };

    // The builder's layers wrap last, in registration order, so the last registered
    // sees a call first.
    let edge_writer_for = |extension: &str| {
        ledger.edge_writer_for(extension).map_err(|e| {
            RuntimeError::config(
                None,
                &format!("no belief-edge writer for extension '{extension}'"),
                e,
            )
        })
    };
    let ctx = crate::BridgeContext {
        database,
        run_ctx,
        graph,
        extensions: &activated,
        edge_writer_for: &edge_writer_for,
    };
    let callback = inner
        .bridge_layers
        .iter()
        .try_fold(mem_cb, |next, layer| layer(&ctx, next))?;
    Ok(observing_callback(run_ctx.clone(), activated, callback))
}

/// The belief-edge writer bound to cyber-gecko's declared edges. Fails when the ledger's
/// registry records no cyber-gecko edges.
#[cfg(feature = "cyber")]
pub(crate) fn cyber_edge_writer(
    ledger: &Arc<Ledger>,
) -> Result<Arc<dyn gecko_extension_api::ledger::LedgerEdgeWriter>, RuntimeError> {
    ledger
        .edge_writer_for("cyber-gecko")
        .map_err(|e| RuntimeError::internal("wiring the cyber-gecko detect bridge", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BadExt;
    use gecko_engine::db::router::DbConfig;

    /// catches: a database of the earlier memory that this one is then applied over, and a
    /// database without memory, or with this one, that is refused as if it had it.
    #[test]
    fn only_a_schema_of_the_earlier_memory_is_recognised_as_one() {
        let earlier =
            include_str!("../../../core/gecko-ledger-import/tests/fixtures/earlier_memory.tql");
        let core = gecko_engine::db::CORE_SCHEMA;
        assert!(holds_earlier_memory(earlier));
        assert!(holds_earlier_memory(&format!("{core}\n{earlier}")));
        // Whatever got into it since.
        let both = format!("{earlier}\n{}", gecko_ledger::SCHEMA);
        assert!(holds_earlier_memory(&both));

        assert!(!holds_earlier_memory(""));
        assert!(!holds_earlier_memory(core));
        assert!(!holds_earlier_memory(gecko_ledger::SCHEMA));
    }

    #[test]
    fn only_a_refused_schema_gets_the_rebuild_hint() {
        let hint = stale_schema_hint("kb");
        assert!(hint.contains("`gecko drop kb`"), "{hint}");
        // catches: a person who follows the hint and does not know what it takes away.
        assert!(hint.contains("playbook permissions"), "{hint}");
        assert!(
            hint.ends_with("`gecko schema-init --database kb`"),
            "{hint}"
        );
        let reserved = stale_schema_hint("gecko");
        assert!(!reserved.contains("`gecko drop gecko`"), "{reserved}");
        assert!(reserved.contains("TypeDB client"), "{reserved}");
        assert!(
            reserved.ends_with("`gecko schema-init --database gecko`"),
            "{reserved}"
        );
        let refused = schema_failure(
            DbError::SchemaRefused("[DEX15] changed annotation".into()),
            "x",
            "Failed to apply core schema",
            Some(&hint),
        );
        assert!(matches!(refused, RuntimeError::Schema { .. }), "{refused}");
        assert!(refused.to_string().ends_with(&hint), "{refused}");
        for other in [
            DbError::Schema("cannot open a schema transaction".into()),
            DbError::Unreachable("gone".into()),
        ] {
            let err = schema_failure(other, "x", "Failed to apply core schema", Some(&hint));
            assert!(!err.to_string().contains("gecko drop"), "{err}");
        }
        let unhinted = schema_failure(
            DbError::SchemaRefused("refused".into()),
            "x",
            "Failed to apply core schema",
            None,
        );
        assert!(!unhinted.to_string().contains("gecko drop"), "{unhinted}");
    }

    /// Regression test: a refused extension schema never reaches the database.
    #[tokio::test]
    async fn apply_all_schemas_refuses_before_touching_the_database() {
        // Port 1 is unreachable: any database contact would surface a connection error.
        let mut db = TypeDbRouter::new(DbConfig {
            address: "127.0.0.1:1".to_string(),
            ..DbConfig::default()
        });
        let exts: Vec<Box<dyn GeckoExtension>> = vec![crate::config::substrate(), Box::new(BadExt)];
        let err = apply_all_schemas(&mut db, &exts, None).await.unwrap_err();
        assert!(matches!(err, RuntimeError::Schema { .. }), "{err}");
        let source = std::error::Error::source(&err).expect("the registry error is the source");
        assert!(
            matches!(
                source.downcast_ref::<gecko_ledger::RegistryError>(),
                Some(gecko_ledger::RegistryError::ModifiesBase { .. })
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

    // A regression guard: the cap landed with the read it bounds.
    #[tokio::test]
    async fn apply_all_schemas_refuses_an_oversized_schema_file() {
        let mut db = TypeDbRouter::new(DbConfig {
            address: "127.0.0.1:1".to_string(),
            ..DbConfig::default()
        });
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big.tql");
        std::fs::write(
            &big,
            "#".repeat(crate::bounded::MAX_SCHEMA_BYTES as usize + 1),
        )
        .unwrap();
        let err = apply_all_schemas(&mut db, &[], Some(&big))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, RuntimeError::InvalidInput { field, .. } if field == "schema"),
            "{err}"
        );
        assert!(err.to_string().contains("4 MiB"), "{err}");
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
        let err = sync_manifest(&mut db, &[crate::config::substrate()], &manifest, &[], None)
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
        let err = apply_all_schemas(&mut db, &[crate::config::substrate()], None)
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

    /// The belief-edge registry is validated once per runtime; a refused one is
    /// not kept, so each run reports it.
    #[test]
    fn the_belief_edge_registry_is_validated_once_per_runtime() {
        use std::sync::atomic::Ordering;
        let rt = crate::tests::runtime_at("127.0.0.1:1", crate::GeckoConfig::default());
        rt.inner.belief_edges().unwrap();
        rt.inner.belief_edges().unwrap();
        assert_eq!(rt.inner.edge_checks.load(Ordering::SeqCst), 1);

        let bad = crate::tests::runtime_at("127.0.0.1:1", crate::GeckoConfig::default());
        let exts: crate::Extensions =
            vec![crate::config::substrate(), Box::new(BadExt) as Box<_>].into();
        assert!(bad.inner.extensions.set(exts).is_ok());
        for _ in 0..2 {
            let err = bad.inner.belief_edges().unwrap_err();
            assert!(matches!(err, RuntimeError::Schema { .. }), "{err}");
        }
        assert_eq!(bad.inner.edge_checks.load(Ordering::SeqCst), 2);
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
        let ledger = Arc::new(Ledger::new(store, None));
        let err = cyber_edge_writer(&ledger)
            .err()
            .expect("a ledger with no cyber belief edges must refuse the cyber bridge");
        assert!(
            err.to_string().contains("declares no belief edges"),
            "unexpected error: {err}"
        );
    }

    /// A builder over an unreachable server with `NamedExt("x-ext")` registered as
    /// `x`, and `enabled` activated.
    fn layered(enabled: &[&str]) -> crate::GeckoRuntimeBuilder {
        let cfg = crate::GeckoConfig {
            extensions: crate::config::ExtSel {
                enabled: enabled.iter().map(|s| s.to_string()).collect(),
            },
            ..crate::GeckoConfig::default()
        };
        crate::GeckoRuntime::builder(cfg, crate::tests::conn_at("127.0.0.1:1"))
            .with_extension("x", || Box::new(crate::config::NamedExt("x-ext")))
    }

    /// A store over an unreachable server that connects on first use.
    fn lazy_store(rt: &crate::GeckoRuntime) -> Arc<RouterGraphStore> {
        Arc::new(RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(
            rt.inner.router("bridge-rig"),
        ))))
    }

    /// The host bridge `rt` builds for a run on `store`.
    async fn bridge_of(
        rt: &crate::GeckoRuntime,
        store: Arc<RouterGraphStore>,
    ) -> Result<ExtensionCallback, RuntimeError> {
        let run_ctx = RunContext::new(
            gecko_extension_api::ActorId::new("system"),
            gecko_extension_api::ProvenanceSource::Manual,
            chrono::Utc::now(),
        );
        let extensions = rt.inner.extensions()?;
        build_host_bridge(&run_ctx, &rt.inner, store, "bridge-rig", extensions).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bridge_layers_wrap_in_registration_order() {
        let seen: Arc<std::sync::Mutex<Vec<&'static str>>> = Arc::default();
        let layer = |letter: &'static str| {
            let seen = Arc::clone(&seen);
            move |_ctx: &crate::BridgeContext<'_>, next: ExtensionCallback| {
                let seen = Arc::clone(&seen);
                let wrapped: ExtensionCallback = Arc::new(move |ext, func, args| {
                    seen.lock().unwrap().push(letter);
                    next(ext, func, args)
                });
                Ok(wrapped)
            }
        };
        let rt = layered(&[])
            .with_bridge_layer(layer("A"))
            .with_bridge_layer(layer("B"))
            .build();
        let cb = bridge_of(&rt, lazy_store(&rt)).await.unwrap();
        let err = cb("nobody", "f", serde_json::json!({})).unwrap_err();
        assert!(err.contains("Extension 'nobody' not found"), "{err}");
        assert_eq!(*seen.lock().unwrap(), vec!["B", "A"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failing_layer_fails_the_bridge() {
        let rt = layered(&[])
            .with_bridge_layer(|_ctx, _next| {
                Err(RuntimeError::config_message(None, "layer refused"))
            })
            .build();
        let err = bridge_of(&rt, lazy_store(&rt))
            .await
            .err()
            .expect("the layer's error fails the bridge");
        match err {
            RuntimeError::Config { message, .. } => assert_eq!(message, "layer refused"),
            other => panic!("expected the layer's Config error, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_layer_sees_only_the_activated_extensions() {
        for (enabled, expected) in [(&[][..], vec!["mem"]), (&["x"][..], vec!["mem", "x-ext"])] {
            let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
            let record = Arc::clone(&seen);
            let rt = layered(enabled)
                .with_bridge_layer(move |ctx, next| {
                    let mut seen = record.lock().unwrap();
                    seen.push(ctx.database.to_string());
                    seen.extend(ctx.extensions.iter().map(|e| e.name().to_string()));
                    Ok(next)
                })
                .build();
            bridge_of(&rt, lazy_store(&rt)).await.unwrap();
            let seen = seen.lock().unwrap();
            assert_eq!(seen[0], "bridge-rig");
            assert_eq!(seen[1..], expected[..], "enabled {enabled:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_layer_gets_edge_writers_not_the_writer() {
        #[cfg(feature = "cyber")]
        let enabled: &[&str] = &["cyber"];
        #[cfg(not(feature = "cyber"))]
        let enabled: &[&str] = &[];
        let outcomes: Arc<std::sync::Mutex<Vec<(&'static str, bool)>>> = Arc::default();
        let refusal: Arc<std::sync::Mutex<Option<RuntimeError>>> = Arc::default();
        let record = Arc::clone(&outcomes);
        let refused = Arc::clone(&refusal);
        let rt = layered(enabled)
            .with_bridge_layer(move |ctx, next| {
                let mut outcomes = record.lock().unwrap();
                for name in ["mem", "cyber-gecko"] {
                    outcomes.push((name, (ctx.edge_writer_for)(name).is_ok()));
                }
                *refused.lock().unwrap() = (ctx.edge_writer_for)("mem").err();
                Ok(next)
            })
            .build();
        bridge_of(&rt, lazy_store(&rt)).await.unwrap();
        let outcomes = outcomes.lock().unwrap();
        assert_eq!(outcomes[0], ("mem", false), "mem declares no edges");
        match refusal.lock().unwrap().take() {
            Some(RuntimeError::Config { message, .. }) => {
                assert!(message.contains("mem"), "{message}");
            }
            other => panic!("expected a Config error naming the extension, got {other:?}"),
        }
        assert_eq!(
            outcomes[1],
            ("cyber-gecko", cfg!(feature = "cyber")),
            "cyber's edges are served only when cyber is activated"
        );
    }

    /// Regression test: a registered extension whose schema declares a belief edge
    /// gets its edge writer from the context.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_custom_extension_with_a_belief_edge_gets_its_edge_writer() {
        let served: Arc<std::sync::Mutex<Option<bool>>> = Arc::default();
        let record = Arc::clone(&served);
        let rt = layered(&["edge"])
            .with_extension("edge", || Box::new(crate::config::EdgeExt))
            .with_bridge_layer(move |ctx, next| {
                *record.lock().unwrap() = Some((ctx.edge_writer_for)("edge-ext").is_ok());
                Ok(next)
            })
            .build();
        bridge_of(&rt, lazy_store(&rt)).await.unwrap();
        assert_eq!(*served.lock().unwrap(), Some(true));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_server_inside_a_layer_is_typedb_unreachable() {
        let rt = layered(&[])
            .with_bridge_layer(|ctx, _next| {
                let graph = Arc::clone(&ctx.graph);
                let cb: ExtensionCallback = Arc::new(move |_ext, _func, _args| {
                    let read = tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current().block_on(graph.read(
                            "match entity $t; fetch { \"t\": $t };",
                            &[],
                            &[],
                        ))
                    });
                    read.map(|_| serde_json::json!({}))
                        .map_err(|e| e.to_string())
                });
                Ok(cb)
            })
            .build();
        let store = lazy_store(&rt);
        let cb = bridge_of(&rt, Arc::clone(&store)).await.unwrap();
        cb("probe", "f", serde_json::json!({})).expect_err("nothing listens");
        assert!(store.stop_flag().load(std::sync::atomic::Ordering::SeqCst));
        let lost = rt.inner.lost_server(&store, "c", "r");
        assert!(
            matches!(lost, Some(RuntimeError::TypeDbUnreachable { .. })),
            "{lost:?}"
        );
    }

    /// Regression test: a run's future is `Send`, so a long-lived host can spawn
    /// it. The bridge context borrows a non-`Sync` lookup and must not be held
    /// across an await.
    #[test]
    fn a_run_future_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        let rt = layered(&[])
            .with_bridge_layer(|_ctx, next| Ok(next))
            .build();
        let db = rt.database("bridge-rig");
        let run = db.run_playbook("playbooks/x", crate::RunOpts::mcp());
        assert_send(&run);
    }
}
