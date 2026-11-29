//! What playbook runs on one runtime share: the sandbox pool, the state registry,
//! the embedder, and one semantic-index handle per database. Each is built on
//! first use, so an operation that runs no playbook builds none of them.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use gecko_engine::sandbox::wasm_pool::SandboxPool;
use gecko_engine::state::registry::StateRegistry;
use gecko_extension_api::Embedder;
use gecko_semantic_index::{HnswIndex, StubEmbedder};
use tokio::sync::OnceCell;

use crate::config::{self, GeckoConfig};
use crate::error::RuntimeError;
use crate::ops::{blocking, storage_error};

/// The embedder and the name of its kind (`"stub"` or `"candle"`).
pub(crate) type BuiltEmbedder = (Arc<dyn Embedder>, &'static str);

/// A database's open index and the file it persists to.
pub(crate) type OpenIndex = (PathBuf, Arc<HnswIndex>);

/// The run resources of one runtime.
///
/// One handle per database serves every concurrent run on it: the index guards
/// its state and its snapshot writes with one lock, so sharing a handle keeps
/// every write in the one snapshot it persists. The index stays a rebuildable
/// accelerator (invariant 8): each run still reconciles it with the graph.
#[derive(Default)]
pub(crate) struct RunResources {
    /// The sandbox, whose executor compiles the guest once on the first run.
    pub(crate) sandbox: SandboxPool,
    /// Host-side state; each run allocates its own handle, released when it ends.
    pub(crate) state: StateRegistry,
    embedder: OnceCell<BuiltEmbedder>,
    indexes: Mutex<HashMap<String, OpenIndex>>,
    #[cfg(test)]
    pub(crate) index_opens: std::sync::atomic::AtomicUsize,
}

impl RunResources {
    /// The embedder `[semantic_index] embedder` selects, built on the first call. A
    /// failed build is not kept, so the next call tries again.
    pub(crate) async fn embedder(&self, cfg: &GeckoConfig) -> Result<BuiltEmbedder, RuntimeError> {
        self.embedder
            .get_or_try_init(|| build_embedder(cfg))
            .await
            .map(|(embedder, kind)| (Arc::clone(embedder), *kind))
    }

    /// `database`'s index for `embedder`, opened from its file on the first call
    /// for that database.
    pub(crate) async fn index(
        &self,
        cfg: &GeckoConfig,
        database: &str,
        embedder: &Arc<dyn Embedder>,
    ) -> Result<OpenIndex, RuntimeError> {
        if let Some(open) = self.cached_index(database) {
            return Ok(open);
        }
        // Resolving the index file and replaying its snapshot are file I/O plus an
        // ANN build: off the async thread.
        let opened = {
            let (cfg, name) = (cfg.clone(), database.to_string());
            let (model_id, dim) = (embedder.model_id().to_string(), embedder.dim());
            blocking("index-open", move || {
                let path = config::index_file(&cfg, &name)?;
                let index = HnswIndex::open(&path, &model_id, dim).map_err(storage_error)?;
                Ok::<_, RuntimeError>((path, Arc::new(index)))
            })
            .await??
        };
        #[cfg(test)]
        self.index_opens
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // A concurrent first run may have opened it too; the first one cached wins,
        // so every run shares one handle.
        let mut indexes = self.indexes.lock().unwrap_or_else(|e| e.into_inner());
        let (path, index) = indexes.entry(database.to_string()).or_insert(opened);
        Ok((path.clone(), Arc::clone(index)))
    }

    /// The cached handle onto `database`'s index, if one is open.
    pub(crate) fn cached_index(&self, database: &str) -> Option<OpenIndex> {
        self.indexes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(database)
            .map(|(path, index)| (path.clone(), Arc::clone(index)))
    }

    /// Forgets `database`'s index handle, so the next run opens its file afresh.
    pub(crate) fn evict_index(&self, database: &str) {
        self.indexes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(database);
    }

    /// Whether anything a run needs has been built.
    #[cfg(test)]
    pub(crate) fn is_untouched(&self) -> bool {
        self.embedder.get().is_none()
            && self
                .indexes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
    }
}

/// Builds the embedder `[semantic_index] embedder` selects: `"stub"` is the
/// deterministic hash embedder (always compiled) and `"candle"` the real
/// `CandleEmbedder`, which exists only in a `real-embedder` build. Any other value
/// is an error rather than a silent fallback.
async fn build_embedder(cfg: &GeckoConfig) -> Result<BuiltEmbedder, RuntimeError> {
    let sic = &cfg.semantic_index;
    if sic.embedder == "stub" {
        Ok((Arc::new(StubEmbedder::new(384)), "stub"))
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
            Ok((Arc::new(candle), "candle"))
        }
        #[cfg(not(feature = "real-embedder"))]
        {
            Err(RuntimeError::config_message(
                Some("semantic_index.embedder"),
                "semantic_index.embedder 'candle' selects the real embedder, which is not \
                 compiled into this binary (build with `--features real-embedder`); only \
                 'stub' is available in this build",
            ))
        }
    } else {
        Err(RuntimeError::config_message(
            Some("semantic_index.embedder"),
            format!(
                "unknown semantic_index.embedder '{}': expected 'stub' or 'candle'",
                sic.embedder
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::config::SemanticIndexConfig;
    use crate::tests::runtime_at;
    use gecko_engine::db::RouterGraphStore;
    use gecko_engine::db::router::{DbConfig, TypeDbRouter};

    /// A config with the semantic index on, its files under `dir`.
    fn indexed(dir: &std::path::Path) -> GeckoConfig {
        GeckoConfig {
            semantic_index: SemanticIndexConfig {
                enabled: true,
                dir: Some(dir.display().to_string()),
                ..SemanticIndexConfig::default()
            },
            ..GeckoConfig::default()
        }
    }

    /// A graph store on an unreachable server.
    fn unreachable_store() -> Arc<RouterGraphStore> {
        Arc::new(RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(
            TypeDbRouter::new(DbConfig {
                address: "127.0.0.1:1".to_string(),
                ..DbConfig::default()
            }),
        ))))
    }

    #[test]
    fn run_resources_are_shareable_across_tasks() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RunResources>();
        assert_send_sync::<SandboxPool>();
    }

    #[tokio::test]
    async fn the_embedder_is_built_once_per_runtime() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let res = &rt.inner.resources;
        assert!(res.is_untouched());
        let (first, kind) = res.embedder(&rt.inner.cfg).await.unwrap();
        let (again, _) = res.embedder(&rt.inner.cfg).await.unwrap();
        assert_eq!(kind, "stub");
        assert!(Arc::ptr_eq(&first, &again));
    }

    #[tokio::test]
    async fn a_failed_embedder_build_is_not_kept() {
        let mut cfg = GeckoConfig::default();
        cfg.semantic_index.embedder = "no-such".into();
        let rt = runtime_at("127.0.0.1:1", cfg);
        for _ in 0..2 {
            let err = rt
                .inner
                .resources
                .embedder(&rt.inner.cfg)
                .await
                .err()
                .expect("an unknown embedder is refused");
            assert!(err.to_string().contains("unknown semantic_index.embedder"));
        }
        assert!(rt.inner.resources.is_untouched());
    }

    #[tokio::test]
    async fn each_database_index_is_opened_once_until_evicted() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let (inner, res) = (&rt.inner, &rt.inner.resources);
        let (embedder, _) = res.embedder(&inner.cfg).await.unwrap();

        let (path, a1) = res.index(&inner.cfg, "a", &embedder).await.unwrap();
        let (_, a2) = res.index(&inner.cfg, "a", &embedder).await.unwrap();
        assert!(Arc::ptr_eq(&a1, &a2));
        assert_eq!(path, config::index_file(&inner.cfg, "a").unwrap());
        assert_eq!(res.index_opens.load(Ordering::SeqCst), 1);

        let (_, b) = res.index(&inner.cfg, "b", &embedder).await.unwrap();
        assert!(!Arc::ptr_eq(&a1, &b));
        assert_eq!(res.index_opens.load(Ordering::SeqCst), 2);

        res.evict_index("a");
        assert!(res.cached_index("a").is_none());
        assert!(res.cached_index("b").is_some(), "only `a` is evicted");
        let (_, a3) = res.index(&inner.cfg, "a", &embedder).await.unwrap();
        assert!(
            !Arc::ptr_eq(&a1, &a3),
            "an evicted database reopens its file"
        );
        assert_eq!(res.index_opens.load(Ordering::SeqCst), 3);
    }

    /// Two runs' writers on one runtime share its embedder and the database's index.
    /// The unreachable store fails each one at the graph reconciliation, after both
    /// are in hand.
    #[tokio::test]
    async fn two_runs_on_one_runtime_share_the_embedder_and_index() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let inner = &rt.inner;
        for _ in 0..2 {
            let err = crate::ops::build_epistemic_writer(
                unreachable_store(),
                inner,
                mem_gecko::BeliefEdgeRegistry::default(),
                "d",
            )
            .await
            .err()
            .expect("the reconciliation reads the unreachable graph");
            assert!(matches!(err, RuntimeError::Storage { .. }), "{err}");
        }
        assert_eq!(inner.resources.index_opens.load(Ordering::SeqCst), 1);
        let (_, first) = inner.resources.cached_index("d").expect("cached");
        let (embedder, _) = inner.resources.embedder(&inner.cfg).await.unwrap();
        let (_, again) = inner
            .resources
            .index(&inner.cfg, "d", &embedder)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        assert_eq!(inner.resources.index_opens.load(Ordering::SeqCst), 1);

        let (a, b) = (rt.database("d"), rt.database("e"));
        assert!(std::ptr::eq(
            &a.inner.resources.sandbox,
            &b.inner.resources.sandbox
        ));
        assert!(std::ptr::eq(
            &a.inner.resources.state,
            &b.inner.resources.state
        ));
    }

    #[tokio::test]
    async fn drop_database_evicts_only_that_database_index() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let (inner, res) = (&rt.inner, &rt.inner.resources);
        let (embedder, _) = res.embedder(&inner.cfg).await.unwrap();
        res.index(&inner.cfg, "gone", &embedder).await.unwrap();
        res.index(&inner.cfg, "kept", &embedder).await.unwrap();

        // Port 1 is unreachable, so the delete fails; the handle is evicted anyway.
        assert!(rt.drop_database("gone").await.is_err());
        assert!(res.cached_index("gone").is_none());
        assert!(res.cached_index("kept").is_some());
    }
}
