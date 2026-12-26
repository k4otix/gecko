//! The embedding status and the rebuild.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_extension_api::ledger::{ActorClass, Audience, EndRequest, Method};
use gecko_extension_api::{
    DateTime, Embedder, EpistemicError, GraphReader, GraphSnapshots, GraphStore, GraphValue,
    GraphWrite,
};
use gecko_ledger::{EmbeddingRebuild, EmbeddingStatus, Ledger};
use serde_json::Value;

use crate::common::angle::{AngleEmbedder, MODEL};
use crate::common::rival::{Moment, RivalStore, rival};
use crate::common::seed::{Belief, Row, by, mem};
use crate::common::{Db, RUN_TIME, agent, at, human, with_ledger};

const FUTURE: &str = "2099-01-01T00:00:00Z";

fn status(missing: u64, mismatched: u64, stale: u64) -> EmbeddingStatus {
    EmbeddingStatus {
        missing,
        mismatched,
        stale,
    }
}

fn rebuilt(reembedded: u64, pruned: u64, failures: u64) -> EmbeddingRebuild {
    EmbeddingRebuild {
        reembedded,
        pruned,
        failures,
    }
}

fn ending<'a>(edge: &'a str, ended: &'a str, effective_at: Option<&str>) -> Row<'a> {
    Row::Ending {
        edge,
        by: by("seeder"),
        ended,
        successor: None,
        effective_at: effective_at.map(at),
        same_claim: false,
    }
}

/// An ending by an agent of a belief that then never held.
fn dropped<'a>(edge: &'a str, ended: &'a str) -> Row<'a> {
    Row::Ending {
        edge,
        by: by("seeder").class(ActorClass::Agent),
        ended,
        successor: None,
        effective_at: None,
        same_claim: false,
    }
}

/// The beliefs with an embedding, each with its model.
async fn embedded(db: &Db) -> BTreeSet<(String, String)> {
    db.read(
        "match $b isa belief, has concept-id $id, has belief-embedding $v, has embedding-model $m;
         fetch { \"id\": $id, \"m\": $m };",
    )
    .await
    .iter()
    .map(|doc| {
        let text = |key: &str| doc[key].as_str().unwrap().to_string();
        (text("id"), text("m"))
    })
    .collect()
}

/// catches: a belief that holds or will hold, or that a person retracted, left without an
/// embedding or with another model's, any other that is over keeping its own, a count that differs from what a rebuild does, a second
/// rebuild with anything left to do, and a rebuild that moves the head.
#[tokio::test]
async fn a_rebuild_leaves_an_embedding_exactly_where_one_belongs() {
    with_ledger(async |db| {
        let plain = |id| Belief {
            id,
            ..Belief::default()
        };
        let current = [
            "bare",
            "current",
            "ends-later",
            "foreign",
            "rejected",
            "rejected-bare",
            "restored",
            "scheduled",
            "to-come",
            "unseen",
        ];
        let mut rows: Vec<Row<'_>> = current
            .iter()
            .map(|id| {
                Row::Belief(match *id {
                    "ends-later" => Belief {
                        to: Some(at(FUTURE)),
                        ..plain(id)
                    },
                    "to-come" => Belief {
                        from: at(FUTURE),
                        ..plain(id)
                    },
                    "unseen" => Belief {
                        visibility: Audience::Private,
                        ..plain(id)
                    },
                    _ => plain(id),
                })
            })
            .collect();
        for id in ["over", "over-bare"] {
            rows.push(Row::Belief(Belief {
                to: Some(at(RUN_TIME)),
                ..plain(id)
            }));
        }
        rows.extend([
            Row::Belief(plain("ended")),
            dropped("e1", "ended"),
            ending("e4", "rejected", None),
            ending("e5", "rejected-bare", None),
            ending("e2", "scheduled", Some(FUTURE)),
            ending("e3", "restored", None),
            Row::Withdrawal {
                edge: "e3",
                by: by("seeder"),
            },
        ]);
        db.seed(&rows).await;
        let own = ["current", "over", "ended", "rejected"].map(|id| (id, 0.5));
        db.embed(MODEL, &own).await;
        db.embed("another", &[("foreign", 0.5)]).await;
        let head = db.head().await;

        let ledger = db.ledger_with(&current.map(|id| (id, 0.5)));
        let now = at(RUN_TIME);
        let counted = async || ledger.embedding_status(MODEL, now).await.unwrap();
        let rebuild = async |force| ledger.rebuild_embeddings(force, now).await.unwrap();
        assert_eq!(counted().await, status(7, 1, 2));
        assert!(counted().await.needs_rebuild());
        assert_eq!(rebuild(false).await, rebuilt(8, 2, 0));
        let expected: BTreeSet<_> = current.map(|id| (id.into(), MODEL.into())).into();
        assert_eq!(embedded(db).await, expected);
        assert_eq!(counted().await, status(0, 0, 0));
        assert!(!counted().await.needs_rebuild());
        assert_eq!(rebuild(false).await, rebuilt(0, 0, 0));
        assert_eq!(rebuild(true).await, rebuilt(10, 0, 0));
        assert_eq!(embedded(db).await, expected);
        assert_eq!(db.head().await, head);
    })
    .await;
}

/// catches: a rebuild that writes by the store's clock and not by the time it was asked about,
/// so that a belief over by one and not the other is counted and then left as it was.
#[tokio::test]
async fn a_rebuild_writes_by_the_time_it_was_asked_about() {
    with_ledger(async |db| {
        // The store's clock is past the first end and short of the second.
        let ending_at = |id, to| {
            Row::Belief(Belief {
                id,
                to: Some(at(to)),
                ..Belief::default()
            })
        };
        db.seed(&[
            ending_at("lapsed", "2026-03-20T00:00:00Z"),
            ending_at("lapsing", FUTURE),
        ])
        .await;
        db.embed(MODEL, &[("lapsing", 0.5)]).await;
        let ledger = db.ledger_with(&[("lapsed", 0.5)]);

        for (now, before, done, kept) in [
            (
                RUN_TIME,
                status(1, 0, 0),
                rebuilt(1, 0, 0),
                &["lapsed", "lapsing"][..],
            ),
            (
                "2099-06-01T00:00:00Z",
                status(0, 0, 2),
                rebuilt(0, 2, 0),
                &[],
            ),
        ] {
            let now = at(now);
            let counted = async || ledger.embedding_status(MODEL, now).await.unwrap();
            assert_eq!(counted().await, before, "{now}");
            let rebuild = ledger.rebuild_embeddings(false, now).await.unwrap();
            assert_eq!(rebuild, done, "{now}");
            assert_eq!(counted().await, status(0, 0, 0), "{now}");
            let kept = kept.iter().map(|id| (id.to_string(), MODEL.to_string()));
            assert_eq!(embedded(db).await, kept.collect(), "{now}");
        }
    })
    .await;
}

/// The engine's store, refusing one batch.
struct FailingBatch {
    inner: Arc<RouterGraphStore>,
    /// How many batches commit before it.
    after: usize,
    batches: AtomicUsize,
}

#[async_trait]
impl GraphReader for FailingBatch {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<Value>, EpistemicError> {
        self.inner.read(query, vars, row).await
    }
}

#[async_trait]
impl GraphSnapshots for FailingBatch {
    async fn snapshot(&self) -> Result<Box<dyn GraphReader + '_>, EpistemicError> {
        self.inner.snapshot().await
    }
}

#[async_trait]
impl GraphStore for FailingBatch {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<DateTime>, EpistemicError> {
        self.inner.write(ops).await
    }

    async fn write_above(
        &self,
        ops: &[GraphWrite],
        floor: DateTime,
    ) -> Result<DateTime, EpistemicError> {
        if self.batches.fetch_add(1, Ordering::SeqCst) == self.after {
            return Err(EpistemicError::Storage("the write failed".into()));
        }
        self.inner.write_above(ops, floor).await
    }
}

/// catches: a rebuild that stops after its first batch, one that fails halfway without saying
/// what it had done, and a first failure said to follow others.
#[tokio::test]
async fn a_rebuild_goes_through_every_batch() {
    with_ledger(async |db| {
        let named =
            |kind: &str| -> Vec<String> { (0..70).map(|i| format!("{kind}-{i:02}")).collect() };
        let (bare, over) = (named("bare"), named("over"));
        let mut rows = Vec::new();
        for id in bare.iter().chain(&over) {
            rows.push(Row::Belief(Belief {
                id,
                to: id.starts_with("over").then(|| at(RUN_TIME)),
                ..Belief::default()
            }));
        }
        db.seed(&rows).await;
        let alike = |ids: &'_ [String]| -> Vec<(String, f64)> {
            ids.iter().map(|id| (id.clone(), 0.5)).collect()
        };
        let (bare, over) = (alike(&bare), alike(&over));
        fn borrowed(pairs: &[(String, f64)]) -> Vec<(&str, f64)> {
            pairs.iter().map(|(id, s)| (id.as_str(), *s)).collect()
        }
        db.embed(MODEL, &borrowed(&over)).await;

        let embedder = AngleEmbedder::new(borrowed(&bare));
        for (after, expected) in [
            (0, "the write failed"),
            (1, "64 re-embedded and 0 pruned; running it again is safe"),
        ] {
            let store = FailingBatch {
                inner: db.store.clone(),
                after,
                batches: AtomicUsize::new(0),
            };
            let failing = Ledger::new(Arc::new(store), Some(embedder.clone()));
            let err = failing.rebuild_embeddings(false, at(RUN_TIME)).await;
            let Err(EpistemicError::Storage(message)) = err else {
                panic!("expected a storage error, got {err:?}");
            };
            assert!(message.contains(expected), "{message}");
            assert_eq!(message.contains("committed"), after > 0, "{message}");
        }
        let ledger = Ledger::new(db.store.clone(), Some(embedder));
        assert_eq!(
            ledger
                .rebuild_embeddings(false, at(RUN_TIME))
                .await
                .unwrap(),
            rebuilt(6, 70, 0)
        );
        let expected: BTreeSet<_> = bare
            .iter()
            .map(|(id, _)| (id.clone(), MODEL.to_string()))
            .collect();
        assert_eq!(embedded(db).await, expected);

        // The first of the second batch cannot be embedded.
        let mut known = borrowed(&bare);
        known.remove(64);
        let ledger = db.ledger_with(&known);
        let forced = ledger.rebuild_embeddings(true, at(RUN_TIME)).await;
        assert_eq!(forced.unwrap(), rebuilt(69, 0, 1));
    })
    .await;
}

/// An embedder that panics on every text.
struct Panicking;

impl Embedder for Panicking {
    fn model_id(&self) -> &str {
        MODEL
    }

    fn dim(&self) -> usize {
        1024
    }

    fn embed_query(&self, _: &str) -> Result<Vec<f32>, EpistemicError> {
        panic!("the model crashed")
    }

    fn embed_document(&self, _: &str) -> Result<Vec<f32>, EpistemicError> {
        panic!("the model crashed")
    }
}

/// catches: an unusable model reported as a failure per belief, and one belief that cannot be
/// embedded ending the rebuild or left uncounted.
#[tokio::test]
async fn a_text_that_cannot_be_embedded_is_counted_unless_it_is_the_first() {
    with_ledger(async |db| {
        db.seed_beliefs(&["a", "b", "c"]).await;
        let ledger = |embedder: Arc<dyn Embedder>| Ledger::new(db.store.clone(), Some(embedder));
        let now = at(RUN_TIME);

        let err = db.ledger().rebuild_embeddings(false, now).await;
        assert!(
            matches!(&err, Err(EpistemicError::InvalidInput(m)) if m.contains("embedder")),
            "{err:?}"
        );
        for (embedder, word) in [
            (
                AngleEmbedder::new([("b", 0.5), ("c", 0.5)]) as Arc<dyn Embedder>,
                "chosen for `a`",
            ),
            (Arc::new(Panicking), "first batch"),
        ] {
            let err = ledger(embedder).rebuild_embeddings(false, now).await;
            assert!(
                matches!(&err, Err(EpistemicError::Embedding(m)) if m.contains(word)),
                "{err:?}"
            );
        }
        assert_eq!(embedded(db).await, BTreeSet::new());

        let partial = ledger(AngleEmbedder::new([("a", 0.5), ("c", 0.5)]));
        assert_eq!(
            partial.rebuild_embeddings(false, now).await.unwrap(),
            rebuilt(2, 0, 1)
        );
        let expected = ["a", "c"].map(|id| (id.to_string(), MODEL.to_string()));
        assert_eq!(embedded(db).await, expected.into());
    })
    .await;
}

/// catches: a rebuild that gives a belief its embedding back after it ended, or takes that of
/// one brought back, because it goes by what it read before.
#[tokio::test]
async fn a_rebuild_overtaken_by_a_write_changes_nothing_of_that_belief() {
    with_ledger(async |db| {
        let concluded = |id| {
            Row::Belief(Belief {
                id,
                method: Method::LlmSynthesis,
                ..Belief::default()
            })
        };
        db.seed(&[
            concluded("ending"),
            concluded("returning"),
            dropped("e1", "returning"),
        ])
        .await;
        db.embed("another", &[("returning", 0.5)]).await;
        let embedder = AngleEmbedder::new([("ending", 0.5), ("returning", 0.5)]);
        let other = Arc::new(Ledger::new(db.other_store(), Some(embedder.clone())));
        let ledger = |act| {
            let store = RivalStore::new(db.store.clone(), Moment::BeforeBatch, 1, act);
            Ledger::new(store, Some(embedder.clone()))
        };

        let rival_ledger = Arc::clone(&other);
        let ends = rival(move || {
            let other = Arc::clone(&rival_ledger);
            async move {
                let retraction = EndRequest {
                    id: mem("ending"),
                    successor: None,
                    effective_at: None,
                    same_claim: false,
                    reason: None,
                    max_tier: None,
                };
                other.end(&agent("rival"), retraction).await.unwrap();
            }
        });
        let done = ledger(ends).rebuild_embeddings(false, at(RUN_TIME)).await;
        assert_eq!(done.unwrap(), rebuilt(1, 1, 0), "both were attempted");
        assert_eq!(embedded(db).await, BTreeSet::new());

        db.embed("another", &[("returning", 0.5)]).await;
        let returns = rival(move || {
            let other = Arc::clone(&other);
            async move {
                other.withdraw(&human("rival"), "e1", None).await.unwrap();
            }
        });
        let done = ledger(returns)
            .rebuild_embeddings(false, at(RUN_TIME))
            .await;
        assert_eq!(done.unwrap(), rebuilt(0, 1, 0), "it was attempted");
        let expected = [("returning".to_string(), MODEL.to_string())];
        assert_eq!(embedded(db).await, expected.into());
    })
    .await;
}
