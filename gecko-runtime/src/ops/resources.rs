//! What playbook runs on one runtime share: the sandbox pool, the state registry and
//! the embedder. Each is built on first use, so an operation that runs no playbook
//! builds none of them.

use std::sync::Arc;

use gecko_engine::sandbox::wasm_pool::SandboxPool;
use gecko_engine::state::registry::StateRegistry;
use gecko_extension_api::Embedder;
use gecko_semantic_index::StubEmbedder;
use tokio::sync::OnceCell;

use crate::config::GeckoConfig;
use crate::error::RuntimeError;

/// The embedder and the name of its kind (`"stub"` or `"candle"`).
pub(crate) type BuiltEmbedder = (Arc<dyn Embedder>, &'static str);

/// The run resources of one runtime.
#[derive(Default)]
pub(crate) struct RunResources {
    /// The sandbox, whose executor compiles the guest once on the first run.
    pub(crate) sandbox: SandboxPool,
    /// Host-side state; each run allocates its own handle, released when it ends.
    pub(crate) state: StateRegistry,
    embedder: OnceCell<BuiltEmbedder>,
}

impl RunResources {
    /// The run resources of a runtime configured by `cfg`: its sandbox compiles the
    /// guest through the compile cache under the cache root.
    pub(crate) fn new(cfg: &GeckoConfig) -> Self {
        let sandbox = match crate::config::guest_cache_dir(cfg) {
            Some(dir) => SandboxPool::with_compile_cache(dir),
            None => SandboxPool::new(),
        };
        RunResources {
            sandbox,
            ..Default::default()
        }
    }

    /// The embedder `[semantic_index] embedder` selects, built on the first call. A
    /// failed build is not kept, so the next call tries again.
    pub(crate) async fn embedder(&self, cfg: &GeckoConfig) -> Result<BuiltEmbedder, RuntimeError> {
        self.embedder
            .get_or_try_init(|| build_embedder(cfg))
            .await
            .map(|(embedder, kind)| (Arc::clone(embedder), *kind))
    }

    /// Keeps `embedder` as the one built. False when there is one already.
    pub(crate) fn set_embedder(&self, embedder: Arc<dyn Embedder>) -> bool {
        self.embedder.set((embedder, "given")).is_ok()
    }

    /// Whether anything a run needs has been built.
    #[cfg(test)]
    pub(crate) fn is_untouched(&self) -> bool {
        self.embedder.get().is_none()
    }
}

/// Builds the embedder `[semantic_index] embedder` selects: `"stub"` is the
/// deterministic hash embedder (always compiled) and `"candle"` the real
/// `CandleEmbedder`, which exists only in a `real-embedder` build. Any other value
/// is an error rather than a silent fallback.
async fn build_embedder(cfg: &GeckoConfig) -> Result<BuiltEmbedder, RuntimeError> {
    let sic = &cfg.semantic_index;
    if sic.embedder == "stub" {
        Ok((Arc::new(StubEmbedder::new(1024)), "stub"))
    } else if sic.embedder == "candle" {
        #[cfg(feature = "real-embedder")]
        {
            // The model is a runtime asset resolved to a path; it loads lazily on
            // the first embed, never here.
            let model_dir = {
                let cfg = cfg.clone();
                crate::ops::blocking("model path", move || crate::config::model_path(&cfg))
                    .await??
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
    use super::*;
    use crate::tests::runtime_at;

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
    async fn runs_on_every_database_share_the_sandbox_state_and_embedder() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let (a, b) = (rt.database("d"), rt.database("e"));
        assert!(std::ptr::eq(
            &a.inner.resources.sandbox,
            &b.inner.resources.sandbox
        ));
        assert!(std::ptr::eq(
            &a.inner.resources.state,
            &b.inner.resources.state
        ));
        let (ea, _) = a.inner.resources.embedder(&a.inner.cfg).await.unwrap();
        let (eb, _) = b.inner.resources.embedder(&b.inner.cfg).await.unwrap();
        assert!(Arc::ptr_eq(&ea, &eb));
    }
}
