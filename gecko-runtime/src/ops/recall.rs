//! `Database::recall`: a direct, host-stamped recall over the database's memory,
//! by text (similarity, words and identifiers) or as of a past time against the graph.

use std::num::NonZeroUsize;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use gecko_engine::sandbox::mem_host::request::{DEFAULT_RECALL_MAX_CHUNKS, Recall};
use gecko_extension_api::ProvenanceSource;
use gecko_extension_api::ledger::{RecallRequest, Tier};
use gecko_ledger::{BeliefEdgeRegistry, Ledger};
use serde::{Deserialize, Serialize};

use crate::Database;
use crate::error::RuntimeError;
use crate::ops::session::{MemSession, Surface};
use crate::ops::{at_most, build_ledger};

/// The most chunks one recall may ask for.
pub const MAX_RECALL_CHUNKS: usize = gecko_ledger::MAX_CHUNKS;

/// What to recall, and who is asking. The filters combine with AND.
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
    /// Beliefs of this tier or a higher one.
    pub min_tier: Option<Tier>,
    /// Beliefs with an edge of this relation, which an extension defines.
    pub edge_kind: Option<String>,
    /// Leaves out a belief that is contested as the actor sees it.
    pub exclude_contested: bool,
    /// Where the recall comes from, stamped on its run.
    pub source: ProvenanceSource,
}

impl RecallOpts {
    /// Whether this asks for a past time. Such a recall ranks by time and reads no text,
    /// and [`Database::recall`] answers it without writing.
    pub fn is_temporal(&self) -> bool {
        self.as_of.is_some() || self.known_at.is_some()
    }
}

/// One recalled memory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RecallChunk {
    /// The memory item's id.
    pub id: String,
    /// Its text.
    pub text: String,
    /// The cosine similarity to the text of a present-state recall when semantic recall is
    /// enabled. 0 otherwise, and for a memory with no embedding by the configured model.
    pub score: f32,
    /// The [`RecallOutcome::identifiers`] that the text contains, in their order.
    pub matched_identifiers: Vec<String>,
}

/// How a recall's chunks were chosen and ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RecallRanking {
    /// By similarity to the recall's text, and by how many of its words and identifiers each
    /// contains; confidence and recency decide only between close matches. A chunk's `score`
    /// can be up to 0.25 above that of one listed before it, and further above one of 0.
    Similarity,
    /// By how many of the text's words and identifiers each contains, and by confidence and
    /// recency: semantic recall is disabled.
    Salience,
    /// The beliefs held at the recall's time, the latest start first; the text is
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
    /// The run that recorded the recall. `None` when nothing was recorded: for a temporal
    /// recall over HTTP, and for any recall that returns nothing.
    pub run_id: Option<String>,
    /// How the chunks were chosen: [`RecallRanking::Time`] for a temporal recall, which
    /// alone does not read the text.
    pub ranking: RecallRanking,
    /// The identifiers a present-state recall looked for: the names in its text that have a
    /// digit, inner punctuation or an inner capital, such as `CVE-2031-1234`, `10.0.0.1`,
    /// `src/main.rs` or `adoptNext`. At most 64, as the text writes them; empty for a temporal
    /// recall. One that no chunk matched is contained in none of the beliefs returned.
    pub identifiers: Vec<String>,
    /// The recalled memories, best first.
    pub chunks: Vec<RecallChunk>,
}

impl Database {
    /// Recalls beliefs visible to this handle's actor, for `surface`. A present-state recall
    /// ranks them by the words and identifiers of `text` they contain, by confidence and
    /// recency, and, when semantic recall is enabled, first of all by similarity to `text`:
    /// then it returns those similar enough and those that contain an identifier. A temporal
    /// recall reads the believed set at `as_of`/`known_at` from the graph and does not look at
    /// `text`. The outcome's `ranking` says which.
    ///
    /// A present-state recall is recorded in a run of its own. A temporal recall is a read:
    /// it writes nothing, so it needs no hold on the database and may act as any actor.
    pub async fn recall(
        &self,
        surface: Surface,
        opts: RecallOpts,
    ) -> Result<RecallOutcome, RuntimeError> {
        let record = !opts.is_temporal();
        self.mem_session(surface).logged_recall(opts, record).await
    }
}

impl MemSession {
    /// Recalls as [`Database::recall`] does, in this session's run. The recall, a temporal
    /// one too, is recorded in the graph and in the session's scratch, so a later belief of
    /// the session that cites a recalled one links to it.
    pub async fn recall(&self, opts: RecallOpts) -> Result<RecallOutcome, RuntimeError> {
        self.logged_recall(opts, true).await
    }

    async fn logged_recall(
        &self,
        opts: RecallOpts,
        record: bool,
    ) -> Result<RecallOutcome, RuntimeError> {
        self.logged("recall", self.run_id(), self.recalled(opts, record))
            .await
    }

    async fn recalled(
        &self,
        opts: RecallOpts,
        record: bool,
    ) -> Result<RecallOutcome, RuntimeError> {
        let doing = "recalling";
        let max_chunks = opts
            .max_chunks
            .map_or(DEFAULT_RECALL_MAX_CHUNKS, NonZeroUsize::get);
        at_most("max_chunks", max_chunks, MAX_RECALL_CHUNKS)?;
        let temporal = opts.is_temporal();
        let text = opts.text.unwrap_or_default();
        let identifiers = if temporal {
            Vec::new()
        } else {
            gecko_ledger::identifiers(&text)
        };
        let req = Recall::new(RecallRequest {
            text,
            as_of: opts.as_of,
            known_at: opts.known_at,
            max_chunks,
            min_tier: opts.min_tier,
            edge_kind: opts.edge_kind,
            exclude_contested: opts.exclude_contested,
        })?;

        let db = self.database();
        let store = self.store(doing).await?;
        // A temporal recall never runs a vector search (invariant 8), so it never
        // builds the embedder.
        let (ledger, ranking) = if temporal {
            (Arc::new(Ledger::new(store, None)), RecallRanking::Time)
        } else {
            let ledger = build_ledger(store, &db.inner, BeliefEdgeRegistry::default()).await?;
            let ranking = if db.inner.cfg.semantic_index.enabled {
                RecallRanking::Similarity
            } else {
                RecallRanking::Salience
            };
            (ledger, ranking)
        };

        let ctx = self.context(opts.source);
        let chunks = if record {
            req.run(&*ledger, &ctx).await
        } else {
            req.run_unrecorded(&*ledger, &ctx).await
        }
        .map_err(|e| self.epistemic(e, doing))?;
        let (database, actor, run_id) = self.stamp();
        Ok(RecallOutcome {
            database,
            actor,
            run_id: (record && !chunks.is_empty()).then_some(run_id),
            ranking,
            identifiers,
            chunks: chunks
                .into_iter()
                .map(|c| RecallChunk {
                    id: c.id.0,
                    text: c.text,
                    score: c.score,
                    matched_identifiers: c.matched_identifiers,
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
            min_tier: None,
            edge_kind: None,
            exclude_contested: false,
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
                run_id: Some("r1".into()),
                ranking: RecallRanking::Salience,
                identifiers: vec!["REP44".into(), "STC2".into()],
                chunks: vec![RecallChunk {
                    id: "mem/bel/1".into(),
                    text: "REP44 is blue".into(),
                    score: 0.0,
                    matched_identifiers: vec!["REP44".into()],
                }],
            },
            serde_json::json!({
                "database": "d",
                "actor": "a",
                "run_id": "r1",
                "ranking": "salience",
                "identifiers": ["REP44", "STC2"],
                "chunks": [{
                    "id": "mem/bel/1", "text": "REP44 is blue", "score": 0.0,
                    "matched_identifiers": ["REP44"],
                }],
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
            let err = db.recall(Surface::Http, present(text)).await.unwrap_err();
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
            refused_field(db.recall(Surface::Http, opts).await.unwrap_err()),
            "max_chunks"
        );
        let at_ceiling = RecallOpts {
            max_chunks: NonZeroUsize::new(MAX_RECALL_CHUNKS),
            ..present(Some("x"))
        };
        assert!(
            matches!(
                db.recall(Surface::Http, at_ceiling).await.unwrap_err(),
                RuntimeError::TypeDbUnreachable { .. }
            ),
            "the ceiling itself is accepted and reaches the server"
        );
    }
}
