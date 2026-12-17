//! `Database::recall`: a direct, host-stamped recall over the database's memory,
//! by text against the semantic index or as of a past time against the graph.

use std::num::NonZeroUsize;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use gecko_engine::db::RouterGraphStore;
use gecko_engine::sandbox::mem_host::DEFAULT_RECALL_MAX_CHUNKS;
use gecko_extension_api::{
    ContextBudget, EpistemicReader, GraphStore, ProvenanceSource, RecallQuery,
};
use serde::{Deserialize, Serialize};

use crate::Database;
use crate::error::RuntimeError;
use crate::ops::build_epistemic_writer;
use crate::ops::session::MemSession;

/// The most chunks one recall may ask for. Recall over-fetches four times this
/// from the index and gates each candidate with its own graph read, so the bound
/// caps that work.
pub const MAX_RECALL_CHUNKS: usize = 100;

/// What to recall, and who is asking.
#[derive(Debug, Clone)]
pub struct RecallOpts {
    /// What to recall. Required for a present-state recall; a temporal recall
    /// ignores it.
    pub text: Option<String>,
    /// World time: recall what held then.
    pub as_of: Option<DateTime<Utc>>,
    /// Recorded time: recall what the system believed then.
    pub known_at: Option<DateTime<Utc>>,
    /// The most chunks to return; 8 when absent, at most [`MAX_RECALL_CHUNKS`].
    pub max_chunks: Option<NonZeroUsize>,
    /// Where the recall comes from, stamped on its run.
    pub source: ProvenanceSource,
}

/// One recalled memory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RecallChunk {
    /// The memory item's id.
    pub id: String,
    /// Its text.
    pub text: String,
    /// The index similarity of a present-state recall; 0 otherwise.
    pub score: f32,
}

/// How a recall's chunks were chosen and ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RecallRanking {
    /// By similarity to the recall's text, through the semantic index.
    Similarity,
    /// By recency and salience, without reading the text: the semantic index is
    /// disabled.
    Salience,
    /// The beliefs held at the recall's time, newest interval first; the text is
    /// not read.
    Time,
}

/// What a recall returned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RecallOutcome {
    /// The database recalled from.
    pub database: String,
    /// The actor the recall ran as.
    pub actor: String,
    /// The run id the recall was stamped with. A `doc-run` with this id exists only
    /// when the recall recorded its retrieval: an index-seeded recall with
    /// recording on and at least one hit.
    pub run_id: String,
    /// How the chunks were chosen: [`RecallRanking::Time`] for a temporal recall,
    /// and only [`RecallRanking::Similarity`] reads the text.
    pub ranking: RecallRanking,
    /// The recalled memories, best first.
    pub chunks: Vec<RecallChunk>,
}

impl Database {
    /// Recalls memories visible to this handle's actor. A present-state recall
    /// ranks by `text` through the semantic index when it is enabled (reconciling
    /// it first when the database has changed), or returns recent, salient beliefs
    /// whatever the text when it is not. A temporal recall reads the believed set
    /// at `as_of`/`known_at` from the graph and never opens the index. The
    /// outcome's `ranking` says which.
    ///
    /// With the index enabled, a present-state recall on a database that does not
    /// exist opens and locks `<db>.hnsw`, and keeps the handle, before its first
    /// graph read fails; a run fails earlier, at its playbook fetch. A host serving
    /// many databases releases such a handle with
    /// [`GeckoRuntime::evict_index`](crate::GeckoRuntime::evict_index); the lock
    /// file stays on disk, as every lock file does.
    pub async fn recall(&self, opts: RecallOpts) -> Result<RecallOutcome, RuntimeError> {
        self.mem_session().recall(opts).await
    }
}

impl MemSession {
    /// Recalls as [`Database::recall`] does, in this session's run: an index-seeded
    /// recall records its retrieval in the session's scratch, so a later derive in
    /// the session citing a recalled belief links to it.
    pub async fn recall(&self, opts: RecallOpts) -> Result<RecallOutcome, RuntimeError> {
        let db = self.database();
        let max_chunks = opts
            .max_chunks
            .map_or(DEFAULT_RECALL_MAX_CHUNKS, NonZeroUsize::get);
        if max_chunks > MAX_RECALL_CHUNKS {
            return Err(RuntimeError::InvalidInput {
                field: "max_chunks".to_string(),
                message: format!(
                    "max_chunks must be at most {MAX_RECALL_CHUNKS}, got {max_chunks}"
                ),
            });
        }
        let temporal = opts.as_of.is_some() || opts.known_at.is_some();
        let text = match opts.text {
            // A temporal recall reads the believed set at a time; text ranks nothing.
            text if temporal => text.unwrap_or_default(),
            Some(text) if !text.trim().is_empty() => text,
            _ => {
                return Err(RuntimeError::InvalidInput {
                    field: "text".to_string(),
                    message: "text is required for a present-state recall and must not be blank"
                        .to_string(),
                });
            }
        };

        let mut router = db.inner.router(&db.name);
        let handle = router
            .graph_handle()
            .await
            .map_err(|e| db.inner.db_error(e, Some("recalling")))?;
        let store: Arc<dyn GraphStore> = Arc::new(RouterGraphStore::from_handle(handle));
        // A temporal recall never consults the index (invariant 8), so it never
        // builds the embedder or opens the index file.
        let (reader, _run_index, ranking) = if temporal {
            let reader: Arc<dyn EpistemicReader> =
                Arc::new(mem_gecko::MemWriter::without_index(store));
            (reader, None, RecallRanking::Time)
        } else {
            let (writer, run_index) = build_epistemic_writer(
                store,
                &db.inner,
                mem_gecko::BeliefEdgeRegistry::default(),
                &db.name,
                crate::ops::Reconcile::Before,
                db.write_policy,
            )
            .await?;
            // A writer with an index handle ranks by similarity; without one, recall
            // falls back to salience.
            let ranking = if run_index.is_some() {
                RecallRanking::Similarity
            } else {
                RecallRanking::Salience
            };
            let reader: Arc<dyn EpistemicReader> = writer;
            (reader, run_index, ranking)
        };

        let ctx = self.context(opts.source);
        let query = RecallQuery {
            text,
            as_of: opts.as_of,
            known_at: opts.known_at,
        };
        let chunks = reader
            .recall(&ctx, query, ContextBudget { max_chunks })
            .await
            .map_err(|e| db.inner.epistemic_error(e, &db.name, Some("recalling")))?;
        Ok(RecallOutcome {
            database: db.name.clone(),
            actor: db.actor.as_str().to_string(),
            run_id: ctx.run_id.to_string(),
            ranking,
            chunks: chunks
                .into_iter()
                .map(|c| RecallChunk {
                    id: c.id.0,
                    text: c.text,
                    score: c.score,
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GeckoConfig;
    use crate::tests::runtime_at;

    fn present(text: Option<&str>) -> RecallOpts {
        RecallOpts {
            text: text.map(str::to_string),
            as_of: None,
            known_at: None,
            max_chunks: None,
            source: ProvenanceSource::Manual,
        }
    }

    fn refused_field(err: RuntimeError) -> String {
        match err {
            RuntimeError::InvalidInput { field, .. } => field,
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[test]
    fn the_recall_outcome_has_a_stable_shape() {
        crate::ops::lifecycle::tests::assert_shape(
            &RecallOutcome {
                database: "d".into(),
                actor: "a".into(),
                run_id: "r1".into(),
                ranking: RecallRanking::Salience,
                chunks: vec![RecallChunk {
                    id: "mem/bel/1".into(),
                    text: "the sky is blue".into(),
                    score: 0.0,
                }],
            },
            serde_json::json!({
                "database": "d",
                "actor": "a",
                "run_id": "r1",
                "ranking": "salience",
                "chunks": [{ "id": "mem/bel/1", "text": "the sky is blue", "score": 0.0 }],
            }),
        );
        for (ranking, wire) in [
            (RecallRanking::Similarity, "similarity"),
            (RecallRanking::Salience, "salience"),
            (RecallRanking::Time, "time"),
        ] {
            assert_eq!(
                serde_json::to_value(ranking).unwrap(),
                serde_json::json!(wire)
            );
        }
    }

    /// Validation runs before any I/O: port 1 would fail every connect.
    #[tokio::test]
    async fn blank_text_is_refused_by_name() {
        let db = runtime_at("127.0.0.1:1", GeckoConfig::default()).database("d");
        for text in [None, Some(""), Some("  \t")] {
            let err = db.recall(present(text)).await.unwrap_err();
            assert_eq!(refused_field(err), "text", "{text:?}");
        }
    }

    #[tokio::test]
    async fn max_chunks_over_the_ceiling_is_refused() {
        let db = runtime_at("127.0.0.1:1", GeckoConfig::default()).database("d");
        let opts = RecallOpts {
            max_chunks: NonZeroUsize::new(MAX_RECALL_CHUNKS + 1),
            ..present(Some("x"))
        };
        assert_eq!(
            refused_field(db.recall(opts).await.unwrap_err()),
            "max_chunks"
        );
        let at_ceiling = RecallOpts {
            max_chunks: NonZeroUsize::new(MAX_RECALL_CHUNKS),
            ..present(Some("x"))
        };
        assert!(
            matches!(
                db.recall(at_ceiling).await.unwrap_err(),
                RuntimeError::TypeDbUnreachable { .. }
            ),
            "the ceiling itself is accepted and reaches the server"
        );
    }
}
