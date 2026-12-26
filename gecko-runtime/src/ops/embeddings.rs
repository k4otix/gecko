//! `Database::rebuild_embeddings`: the needs-rebuild count of a database's belief
//! embeddings and the rebuild that settles it, both delegated to the ledger
//! (invariant 2: only the ledger writes the belief tier).

use std::sync::Arc;

use chrono::Utc;
use gecko_engine::db::RouterGraphStore;
use gecko_ledger::{BeliefEdgeRegistry, EmbeddingRebuild, EmbeddingStatus};
use serde::{Deserialize, Serialize};

use crate::Database;
use crate::error::RuntimeError;
use crate::ops::build_ledger;

/// How to rebuild.
#[derive(Debug, Clone, Copy, Default)]
pub struct RebuildOpts {
    /// Re-embed every belief that holds, may hold later or was retracted by a person, not only
    /// those missing an embedding or holding another model's.
    pub force: bool,
    /// Count what a rebuild would change and write nothing.
    pub dry_run: bool,
}

/// What a rebuild found and did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RebuildOutcome {
    /// The database rebuilt.
    pub database: String,
    /// The needs-rebuild counts before the rebuild.
    pub status: EmbeddingStatus,
    /// What the rebuild attempted; absent for a dry run.
    pub rebuilt: Option<EmbeddingRebuild>,
}

impl Database {
    /// Counts this database's beliefs whose embedding a rebuild would change and,
    /// unless `opts.dry_run`, rebuilds them with the configured embedder. Refused
    /// when semantic recall is disabled.
    pub async fn rebuild_embeddings(
        &self,
        opts: RebuildOpts,
    ) -> Result<RebuildOutcome, RuntimeError> {
        if !self.inner.cfg.semantic_index.enabled {
            return Err(RuntimeError::config_message(
                Some("semantic_index.enabled"),
                "rebuilding embeddings needs semantic recall: set `[semantic_index] enabled = \
                 true` in gecko.toml",
            ));
        }
        let doing = "rebuilding embeddings";
        let handle = self
            .inner
            .router(&self.name)
            .graph_handle()
            .await
            .map_err(|e| self.inner.db_error(e, Some(doing)))?;
        let store = Arc::new(RouterGraphStore::from_handle(handle));
        gecko_ledger::require_head(&*store)
            .await
            .map_err(|e| self.read_error(e, doing))?;
        let ledger = build_ledger(store, &self.inner, BeliefEdgeRegistry::default()).await?;
        let (embedder, _) = self.inner.resources.embedder(&self.inner.cfg).await?;
        let now = Utc::now();
        let status = ledger
            .embedding_status(embedder.model_id(), now)
            .await
            .map_err(|e| self.read_error(e, doing))?;
        let rebuilt = if opts.dry_run {
            None
        } else {
            Some(
                ledger
                    .rebuild_embeddings(opts.force, now)
                    .await
                    .map_err(|e| self.inner.epistemic_error(e, &self.name, Some(doing)))?,
            )
        };
        Ok(RebuildOutcome {
            database: self.name.clone(),
            status,
            rebuilt,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GeckoConfig;
    use crate::tests::runtime_at;

    #[test]
    fn the_rebuild_outcome_has_a_stable_shape() {
        crate::ops::lifecycle::tests::assert_shape(
            &RebuildOutcome {
                database: "d".into(),
                status: EmbeddingStatus {
                    missing: 1,
                    mismatched: 2,
                    stale: 3,
                },
                rebuilt: Some(EmbeddingRebuild {
                    reembedded: 3,
                    pruned: 3,
                    failures: 0,
                }),
            },
            serde_json::json!({
                "database": "d",
                "status": { "missing": 1, "mismatched": 2, "stale": 3 },
                "rebuilt": { "reembedded": 3, "pruned": 3, "failures": 0 },
            }),
        );
    }

    /// The refusal comes before any I/O: port 1 would fail every connect.
    #[tokio::test]
    async fn a_rebuild_with_semantic_recall_disabled_is_refused() {
        let mut cfg = GeckoConfig::default();
        cfg.semantic_index.enabled = false;
        let db = runtime_at("127.0.0.1:1", cfg).database("d");
        for dry_run in [false, true] {
            let err = db
                .rebuild_embeddings(RebuildOpts {
                    force: false,
                    dry_run,
                })
                .await
                .unwrap_err();
            match err {
                RuntimeError::Config { field, .. } => {
                    assert_eq!(field.as_deref(), Some("semantic_index.enabled"))
                }
                other => panic!("expected a config error, got {other:?}"),
            }
        }
    }
}
