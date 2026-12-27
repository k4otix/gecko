//! `recall` (SPEC 4.10 and 5.10).

use std::sync::Arc;

use gecko_extension_api::ledger::{
    ActorClass, Audience, Draft, EndRequest, Method, RecallRequest, Tier,
};
use gecko_extension_api::{Chunk, Embedder, EpistemicError, MemId, RunContext};
use gecko_ledger::{Ledger, MAX_CHUNKS, Thresholds};

use crate::common::angle::{AngleEmbedder, MODEL, QUERY};
use crate::common::extension::{PROBE, registry};
use crate::common::rival::{Moment, RivalStore, rival};
use crate::common::seed::{Belief, CREATED, Row, by, mem};
use crate::common::{Db, RUN_TIME, agent, at, draft, fresh, host, human, with_ledger};

/// Long before [`RUN_TIME`], so that recency adds nothing worth naming.
const LONG_AGO: &str = "2020-01-01T00:00:00Z";
const AFTER_THE_RUN: &str = "2026-04-01T00:00:00Z";
const FUTURE: &str = "2099-01-01T00:00:00Z";

fn request(max_chunks: usize) -> RecallRequest {
    RecallRequest {
        text: QUERY.into(),
        max_chunks,
        ..RecallRequest::default()
    }
}

async fn recall(ledger: &Ledger, req: RecallRequest) -> Vec<Chunk> {
    ledger.recall(&agent("reader"), req).await.expect("recall")
}

fn ids(chunks: &[Chunk]) -> Vec<&str> {
    chunks.iter().map(|chunk| chunk.id.as_str()).collect()
}

/// A belief written at `created`, holding since [`LONG_AGO`].
fn written<'a>(id: &'a str, created: &str, confidence: Option<f64>) -> Belief<'a> {
    Belief {
        id,
        by: by("seeder").created(at(created)),
        from: at(LONG_AGO),
        confidence,
        ..Belief::default()
    }
}

/// Seeds `answers`, and beside them one belief for each reason not to answer now.
async fn seed_among_others(db: &Db, answers: &[Belief<'_>]) {
    let plain = |id| written(id, LONG_AGO, None);
    let mut rows: Vec<Row<'_>> = answers.iter().copied().map(Row::Belief).collect();
    rows.extend(
        [
            Belief {
                visibility: Audience::Private,
                ..plain("hidden")
            },
            plain("ended"),
            plain("ended-before"),
            Belief {
                to: Some(at(RUN_TIME)),
                ..plain("over")
            },
            Belief {
                from: at(FUTURE),
                ..plain("to-come")
            },
        ]
        .map(Row::Belief),
    );
    for (edge, ended, effective_at) in [
        ("e1", "ended", None),
        ("e2", "ended-before", Some(RUN_TIME)),
    ] {
        rows.push(Row::Ending {
            edge,
            by: by("seeder"),
            ended,
            successor: None,
            effective_at: effective_at.map(at),
            same_claim: false,
        });
    }
    db.seed(&rows).await;
}

/// catches: a rank without its boost or with an age below zero counting for more, a tie broken
/// otherwise than by id, a belief of another model compared, a belief that does not hold or is
/// hidden returned or taking a place in the cut, and a score that is not the similarity.
#[tokio::test]
async fn a_recall_ranks_by_similarity_with_a_small_boost() {
    with_ledger(async |db| {
        seed_among_others(
            db,
            &[
                written("tied-b", LONG_AGO, None),
                written("tied-a", LONG_AGO, None),
                written("opposed", LONG_AGO, None),
                written("closest", LONG_AGO, Some(1.0)),
                written("boosted", RUN_TIME, Some(1.0)),
                written("after", AFTER_THE_RUN, None),
                written("foreign", RUN_TIME, Some(1.0)),
                written("unembedded", RUN_TIME, Some(1.0)),
            ],
        )
        .await;
        db.embed(
            MODEL,
            &[
                ("tied-b", 0.6),
                ("tied-a", 0.6),
                ("opposed", -0.5),
                ("closest", 0.9),
                ("boosted", 0.87),
                ("after", 0.88),
                ("hidden", 1.0),
                ("ended", 1.0),
                ("ended-before", 1.0),
                ("over", 1.0),
                ("to-come", 1.0),
            ],
        )
        .await;
        db.embed("another", &[("foreign", 1.0)]).await;
        let ledger = db.ledger_with(&[]);

        // By hand: 0.87 + 0.05, 0.88 + 0.0375, 0.9, 0.6 twice, -0.5.
        let expected = [
            ("boosted", 0.87),
            ("after", 0.88),
            ("closest", 0.9),
            ("tied-a", 0.6),
            ("tied-b", 0.6),
            ("opposed", -0.5),
        ];
        for k in [1, 2, 4, MAX_CHUNKS] {
            let chunks = recall(&ledger, request(k)).await;
            let first = &expected[..k.min(expected.len())];
            assert_eq!(
                ids(&chunks),
                first.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
                "{k}"
            );
            for (chunk, (id, similarity)) in chunks.iter().zip(first) {
                assert_eq!(chunk.text, *id);
                assert!((chunk.score - similarity).abs() < 1e-5, "{chunk:?}");
            }
        }

        let close = db
            .ledger_with(&[])
            .with_thresholds(Thresholds::new(0.875, 1.0).unwrap());
        let chunks = recall(&close, request(MAX_CHUNKS)).await;
        assert_eq!(ids(&chunks), ["after", "closest"], "at least 0.875");
    })
    .await;
}

/// Embeds every text as the one vector it holds.
struct Constant(Vec<f32>);

impl Embedder for Constant {
    fn model_id(&self) -> &str {
        MODEL
    }

    fn dim(&self) -> usize {
        self.0.len()
    }

    fn embed_query(&self, _: &str) -> Result<Vec<f32>, EpistemicError> {
        Ok(self.0.clone())
    }

    fn embed_document(&self, _: &str) -> Result<Vec<f32>, EpistemicError> {
        Ok(self.0.clone())
    }
}

/// A vector whose cosine with its opposite rounds to just under -1.
fn rounds_past_its_opposite() -> Vec<f32> {
    let mut vector = vec![0.0; 1024];
    vector[..6].copy_from_slice(&[
        0.605_384_65,
        0.589_200_9,
        0.572_583_26,
        -0.061_768_107,
        0.443_555_33,
        -0.275_404_07,
    ]);
    vector
}

/// catches: the belief least like the text left out at the lowest threshold, because the
/// database's cosine of two opposite vectors can round to just under -1.
#[tokio::test]
async fn the_lowest_threshold_admits_an_opposite_vector() {
    with_ledger(async |db| {
        let query = rounds_past_its_opposite();
        db.seed(&[Row::Belief(written("opposite", LONG_AGO, None))])
            .await;
        db.embed_vectors(MODEL, [("opposite", query.iter().map(|x| -x).collect())])
            .await;

        let ledger = Ledger::new(db.store.clone(), Some(Arc::new(Constant(query))));
        let chunks = recall(&ledger, request(1)).await;
        assert_eq!(ids(&chunks), ["opposite"]);
        let score = chunks[0].score;
        assert!((-1.0..-1.0 + 1e-5).contains(&score), "{score}");
    })
    .await;
}

/// catches: a threshold rounded to the decimals of a query's text, up past a belief that it
/// admits or down to one that it does not.
#[tokio::test]
async fn a_threshold_is_held_to_every_decimal() {
    with_ledger(async |db| {
        let similarities = [("under", 0.95002), ("between", 0.95005), ("over", 0.95008)];
        let rows: Vec<Row<'_>> = similarities
            .iter()
            .map(|(id, _)| Row::Belief(written(id, LONG_AGO, None)))
            .collect();
        db.seed(&rows).await;
        db.embed(MODEL, &similarities).await;

        for (threshold, expected) in [(0.95006, &["over"][..]), (0.95004, &["over", "between"])] {
            let ledger = db
                .ledger_with(&[])
                .with_thresholds(Thresholds::new(threshold, 1.0).unwrap());
            let chunks = recall(&ledger, request(MAX_CHUNKS)).await;
            assert_eq!(ids(&chunks), expected, "at least {threshold}");
        }
    })
    .await;
}

/// catches: a cut made before the filters, by the search or by the walk down its order, which
/// returns nothing when enough beliefs that do not answer rank first.
#[tokio::test]
async fn a_match_behind_many_that_do_not_answer_is_found() {
    with_ledger(async |db| {
        // More than the first two steps down the order look at.
        let ahead: Vec<String> = (0..700).map(|i| format!("ahead-{i:03}")).collect();
        let mut rows = Vec::new();
        for (i, id) in ahead.iter().enumerate() {
            let plain = written(id, LONG_AGO, None);
            rows.push(Row::Belief(if i % 2 == 0 {
                Belief {
                    visibility: Audience::Private,
                    ..plain
                }
            } else {
                Belief {
                    method: Method::LlmSynthesis,
                    ..plain
                }
            }));
        }
        for id in ["far", "farther", "farthest"] {
            rows.push(Row::Belief(written(id, LONG_AGO, None)));
        }
        db.seed(&rows).await;
        let mut similarities: Vec<(&str, f64)> =
            ahead.iter().map(|id| (id.as_str(), 0.9)).collect();
        similarities.extend([("farthest", 0.1), ("far", 0.3), ("farther", 0.2)]);
        db.embed(MODEL, &similarities).await;

        let chunks = recall(
            &db.ledger_with(&[]),
            RecallRequest {
                min_tier: Some(Tier::ToolDerived),
                ..request(2)
            },
        )
        .await;
        assert_eq!(ids(&chunks), ["far", "farther"]);
    })
    .await;
}

/// catches: an answer the most similar matches settle that comes back empty or out of order,
/// or that is taken from the least similar matches.
#[tokio::test]
async fn the_most_similar_of_many_settle_a_recall() {
    with_ledger(async |db| {
        // With the four below them, more than the 512 a recall reads first.
        let others: Vec<String> = (0..600).map(|i| format!("other-{i:03}")).collect();
        let mut rows: Vec<Row<'_>> = others
            .iter()
            .map(|id| Row::Belief(written(id, LONG_AGO, None)))
            .collect();
        for id in ["first", "second", "third", "least"] {
            rows.push(Row::Belief(written(id, LONG_AGO, None)));
        }
        // New and certain: 0.87 + 0.05 is past "second" and short of "first".
        rows.push(Row::Belief(written("boosted", RUN_TIME, Some(1.0))));
        db.seed(&rows).await;
        let mut similarities: Vec<(&str, f64)> =
            others.iter().map(|id| (id.as_str(), 0.5)).collect();
        similarities.extend([
            ("first", 0.95),
            ("second", 0.9),
            ("third", 0.8),
            ("boosted", 0.87),
            ("least", 0.1),
        ]);
        db.embed(MODEL, &similarities).await;

        let chunks = recall(&db.ledger_with(&[]), request(4)).await;
        assert_eq!(ids(&chunks), ["first", "boosted", "second", "third"]);
    })
    .await;
}

/// catches: a filter that lets the wrong side through or is missing from one form of recall, a
/// scope read from the loaded extension instead of the graph, a named edge still left out by
/// its scope, and a contradiction with a hidden claim told by what is left out.
#[tokio::test]
async fn filters_and_the_default_scope_apply_to_every_recall() {
    with_ledger(async |db| {
        db.define(PROBE.schema).await;
        let scoped = db.ledger().with_belief_edges(registry(&[&PROBE]));
        scoped.init().await.unwrap();
        let method = |id, method| {
            Row::Belief(Belief {
                method,
                ..written(id, LONG_AGO, None)
            })
        };
        db.seed(&[
            method("a-human", Method::HumanAssertion),
            method("b-tool", Method::ExternalTool),
            method("c-llm", Method::LlmSynthesis),
            method("d-gauge", Method::HumanAssertion),
            method("e-mark", Method::HumanAssertion),
            method("f-both", Method::HumanAssertion),
            Row::Belief(Belief {
                visibility: Audience::Private,
                ..written("hidden", LONG_AGO, None)
            }),
            Row::Contradiction {
                edge: "k1",
                by: by("seeder"),
                anomaly: "an1",
                claims: &["a-human", "b-tool"],
            },
            Row::Contradiction {
                edge: "k2",
                by: by("seeder"),
                anomaly: "an2",
                claims: &["c-llm", "hidden"],
            },
        ])
        .await;
        for (relation, id) in [
            ("gauge", "d-gauge"),
            ("gauge", "f-both"),
            ("mark", "e-mark"),
            ("mark", "f-both"),
        ] {
            let op = gecko_extension_api::GraphWrite::plain(format!(
                "match $b isa belief, has concept-id \"{id}\"; insert {relation} (claim: $b);"
            ));
            gecko_extension_api::GraphStore::write(&*db.store, &[op.expecting(1)])
                .await
                .expect("write an edge");
        }
        let all = ["a-human", "b-tool", "c-llm", "d-gauge", "e-mark", "f-both"];
        let similarities: Vec<(&str, f64)> = all.iter().map(|id| (*id, 0.5)).collect();
        db.embed(MODEL, &similarities).await;

        let ask = |change: fn(&mut RecallRequest)| {
            let mut req = request(MAX_CHUNKS);
            change(&mut req);
            req
        };
        let cases: [(&str, RecallRequest, &[&str]); 6] = [
            (
                "nothing",
                ask(|_| {}),
                &["a-human", "b-tool", "c-llm", "e-mark"],
            ),
            (
                "the lowest tier",
                ask(|r| r.min_tier = Some(Tier::Llm)),
                &["a-human", "b-tool", "c-llm", "e-mark"],
            ),
            (
                "a middle tier",
                ask(|r| r.min_tier = Some(Tier::ToolDerived)),
                &["a-human", "b-tool", "e-mark"],
            ),
            (
                "an edge outside the default scope",
                ask(|r| r.edge_kind = Some("gauge".into())),
                &["d-gauge", "f-both"],
            ),
            (
                "an edge within it",
                ask(|r| r.edge_kind = Some("mark".into())),
                &["e-mark"],
            ),
            (
                "no contested ones",
                ask(|r| r.exclude_contested = true),
                &["c-llm", "e-mark"],
            ),
        ];
        // Neither ledger has the extension loaded.
        let (by_similarity, without) = (db.ledger_with(&[]), db.ledger());
        for (case, req, expected) in cases {
            for (form, ledger, as_of) in [
                ("similarity", &by_similarity, None),
                ("salience", &without, None),
                ("past", &by_similarity, Some(at(RUN_TIME))),
            ] {
                let req = RecallRequest {
                    as_of,
                    ..req.clone()
                };
                let chunks = recall(ledger, req).await;
                assert_eq!(ids(&chunks), expected, "{case}, by {form}");
            }
        }

        // One of the ledger's own, one that no belief can have, and one the schema lacks. The
        // embedder fails on the text, so an attempt to embed it would show.
        for kind in ["contradiction", "citation", "nothing"] {
            for max_chunks in [0, MAX_CHUNKS] {
                let req = RecallRequest {
                    text: "not embeddable".into(),
                    edge_kind: Some(kind.into()),
                    ..request(max_chunks)
                };
                let refused = by_similarity.recall(&agent("reader"), req).await;
                assert!(
                    matches!(&refused, Err(EpistemicError::InvalidInput(m)) if m.starts_with("edge_kind")),
                    "{kind}, {max_chunks}: {refused:?}"
                );
            }
        }
    })
    .await;
}

/// catches: a recall that fails or answers in no order without an embedder.
#[tokio::test]
async fn without_an_embedder_the_boost_alone_ranks() {
    with_ledger(async |db| {
        seed_among_others(
            db,
            &[
                written("old", LONG_AGO, Some(1.0)),
                written("sure", RUN_TIME, Some(0.9)),
                written("unsure", RUN_TIME, Some(0.1)),
                written("unsaid-b", RUN_TIME, None),
                written("unsaid-a", RUN_TIME, None),
            ],
        )
        .await;
        let chunks = recall(&db.ledger(), request(MAX_CHUNKS)).await;
        assert_eq!(
            ids(&chunks),
            ["sure", "unsaid-a", "unsaid-b", "unsure", "old"]
        );
        assert!(chunks.iter().all(|chunk| chunk.score == 0.0), "{chunks:?}");
        assert_eq!(
            ids(&recall(&db.ledger(), request(2)).await),
            ["sure", "unsaid-a"]
        );
    })
    .await;
}

/// A request for the most beliefs whose text is `text`.
fn asking(text: &str) -> RecallRequest {
    RecallRequest {
        text: text.into(),
        ..request(MAX_CHUNKS)
    }
}

/// catches: the floor applied to a belief that contains an identifier, one of them without an
/// embedding or of another model lost, a word alone admitting a belief, a stand-in reported as
/// a score, and a rank without the share of the words or of the identifiers.
#[tokio::test]
async fn an_identifier_is_recalled_whatever_its_similarity() {
    with_ledger(async |db| {
        let ids_seeded = [
            "closer",
            "REP44 foreign",
            "REP44 none",
            "close",
            "loader near",
            "REP44 low",
            "loader far",
        ];
        let rows = ids_seeded.map(|id| Row::Belief(written(id, LONG_AGO, None)));
        db.seed(&rows).await;
        db.embed(
            MODEL,
            &[
                ("closer", 0.71),
                ("close", 0.69),
                ("loader near", 0.6),
                ("REP44 low", 0.2),
                ("loader far", 0.5),
            ],
        )
        .await;
        db.embed("another", &[("REP44 foreign", 1.0)]).await;
        // Its words are rep44 and loader.
        let text = "what is the REP44 loader";
        let ledger = db
            .ledger_with(&[(text, 1.0)])
            .with_thresholds(Thresholds::new(0.55, 1.0).unwrap());

        let chunks = recall(&ledger, asking(text)).await;
        let named: &[&str] = &["REP44"];
        // By hand: 0.71, 0.55 + 0.05 + 0.1 twice, 0.69, 0.6 + 0.05, 0.2 + 0.05 + 0.1.
        let expected = [
            ("closer", 0.71, &[][..]),
            ("REP44 foreign", 0.0, named),
            ("REP44 none", 0.0, named),
            ("close", 0.69, &[]),
            ("loader near", 0.6, &[]),
            ("REP44 low", 0.2, named),
        ];
        assert_eq!(ids(&chunks), expected.map(|(id, _, _)| id));
        for (chunk, (_, score, matched)) in chunks.iter().zip(expected) {
            assert!((chunk.score - score).abs() < 1e-5, "{chunk:?}");
            assert_eq!(chunk.matched_identifiers, matched, "{chunk:?}");
        }

        let past = RecallRequest {
            as_of: Some(at(RUN_TIME)),
            ..asking(text)
        };
        let chunks = recall(&ledger, past).await;
        assert_eq!(chunks.len(), ids_seeded.len());
        assert!(
            chunks.iter().all(|c| c.matched_identifiers.is_empty()),
            "{chunks:?}"
        );
    })
    .await;
}

/// catches: a belief that contains an identifier returned although it is hidden, does not hold,
/// or is left out by a filter or by the default scope, or recorded although it was not returned.
#[tokio::test]
async fn a_match_by_identifier_passes_every_filter() {
    with_ledger(async |db| {
        db.define(PROBE.schema).await;
        let scoped = db.ledger().with_belief_edges(registry(&[&PROBE]));
        scoped.init().await.unwrap();
        let plain = |id| written(id, LONG_AGO, None);
        db.seed(&[
            Row::Belief(plain("REP44 seen")),
            Row::Belief(Belief {
                visibility: Audience::Private,
                ..plain("REP44 hidden")
            }),
            Row::Belief(plain("REP44 ended")),
            Row::Ending {
                edge: "e1",
                by: by("seeder"),
                ended: "REP44 ended",
                successor: None,
                effective_at: None,
                same_claim: false,
            },
            Row::Belief(Belief {
                to: Some(at(RUN_TIME)),
                ..plain("REP44 over")
            }),
            Row::Belief(Belief {
                from: at(FUTURE),
                ..plain("REP44 to-come")
            }),
            Row::Belief(Belief {
                method: Method::LlmSynthesis,
                ..plain("REP44 llm")
            }),
            Row::Belief(plain("REP44 contested")),
            Row::Belief(plain("REP44 contesting")),
            Row::Contradiction {
                edge: "k1",
                by: by("seeder"),
                anomaly: "an1",
                claims: &["REP44 contested", "REP44 contesting"],
            },
            Row::Belief(plain("REP44 gauged")),
        ])
        .await;
        let op = gecko_extension_api::GraphWrite::plain(
            "match $b isa belief, has concept-id \"REP44 gauged\"; insert gauge (claim: $b);"
                .to_string(),
        );
        gecko_extension_api::GraphStore::write(&*db.store, &[op.expecting(1)])
            .await
            .expect("write an edge");

        let req = RecallRequest {
            min_tier: Some(Tier::UserStated),
            exclude_contested: true,
            ..asking("REP44")
        };
        for (actor, ledger, method) in [
            ("one", db.ledger_with(&[("REP44", 1.0)]), "hybrid"),
            ("two", db.ledger(), "typed"),
        ] {
            let chunks = ledger.recall(&agent(actor), req.clone()).await.unwrap();
            assert_eq!(ids(&chunks), ["REP44 seen"], "{method}");
            let surfaced = vec![("REP44 seen".into(), None)];
            assert_eq!(
                retrievals(db, actor).await,
                [(method.into(), 1, "private".into(), surfaced)]
            );
        }
    })
    .await;
}

/// catches: a text that counts for nothing without an embedder, and a boost lost beside the
/// shares.
#[tokio::test]
async fn without_an_embedder_words_and_identifiers_rank() {
    with_ledger(async |db| {
        db.seed(&[
            Row::Belief(written("loader old", LONG_AGO, None)),
            Row::Belief(written("loader recent", RUN_TIME, Some(1.0))),
            Row::Belief(written("REP44 alone", LONG_AGO, None)),
            Row::Belief(written("REP44 loader", LONG_AGO, None)),
        ])
        .await;
        let chunks = recall(&db.ledger(), asking("REP44 loader")).await;
        // By hand: 0.1 + 0.1, 0.05 + 0.1, 0.05 + a boost of 0.05, 0.05.
        assert_eq!(
            ids(&chunks),
            ["REP44 loader", "REP44 alone", "loader recent", "loader old"]
        );
        assert!(chunks.iter().all(|chunk| chunk.score == 0.0), "{chunks:?}");
    })
    .await;
}

/// catches: a similarity of 0 recorded for a belief without an embedding, none for one whose
/// cosine is 0, and a floor below 0 standing in for a similarity as it is.
#[tokio::test]
async fn a_record_tells_no_similarity_from_a_similarity_of_zero() {
    with_ledger(async |db| {
        db.seed(&[
            Row::Belief(written("REP44 zero", LONG_AGO, None)),
            Row::Belief(written("REP44 none", LONG_AGO, None)),
        ])
        .await;
        db.embed(MODEL, &[("REP44 zero", 0.0)]).await;
        let ledger = db.ledger_with(&[("REP44", 1.0)]);
        let chunks = recall(&ledger, asking("REP44")).await;
        assert_eq!(ids(&chunks), ["REP44 none", "REP44 zero"], "a tie, by id");
        assert_eq!(
            retrievals(db, "reader").await,
            [(
                "hybrid".into(),
                2,
                "private".into(),
                vec![
                    ("REP44 none".into(), None),
                    ("REP44 zero".into(), Some(0.0))
                ]
            )]
        );
    })
    .await;
}

/// catches: a similarity below the floor taken for none, because the database's cosine of two
/// opposite vectors can round to just under -1.
#[tokio::test]
async fn an_opposite_vector_below_the_floor_keeps_its_similarity() {
    with_ledger(async |db| {
        let query = rounds_past_its_opposite();
        db.seed(&[Row::Belief(written("REP44 opposite", LONG_AGO, None))])
            .await;
        let opposite = query.iter().map(|x| -x).collect();
        db.embed_vectors(MODEL, [("REP44 opposite", opposite)])
            .await;
        let ledger = Ledger::new(db.store.clone(), Some(Arc::new(Constant(query))))
            .with_thresholds(Thresholds::new(0.0, 1.0).unwrap());
        let chunks = recall(&ledger, asking("REP44")).await;
        assert_eq!(ids(&chunks), ["REP44 opposite"]);
        let score = chunks[0].score;
        assert!((-1.0..-1.0 + 1e-5).contains(&score), "{score}");
    })
    .await;
}

/// catches: a past recall ranked by similarity, answered by what holds now, or that takes the
/// world time for the recorded one.
#[tokio::test]
async fn a_past_recall_orders_what_held_then_by_its_start() {
    with_ledger(async |db| {
        let starting = |id, from: &str, created: &str| {
            Row::Belief(Belief {
                from: at(from),
                ..written(id, created, None)
            })
        };
        let (jan, feb, mar) = (CREATED, "2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z");
        db.seed(&[
            starting("january", jan, jan),
            starting("february-b", feb, jan),
            starting("february-a", feb, jan),
            starting("march", mar, jan),
            starting("late", jan, mar),
            starting("retracted", jan, jan),
            Row::Ending {
                edge: "e1",
                by: by("seeder").created(at(mar)),
                ended: "retracted",
                successor: None,
                effective_at: None,
                same_claim: false,
            },
            Row::Contradiction {
                edge: "k1",
                by: by("seeder").created(at(mar)),
                anomaly: "an1",
                claims: &["january", "march"],
            },
        ])
        .await;
        db.embed(MODEL, &[("january", 1.0), ("march", 0.1)]).await;
        let ledger = db.ledger_with(&[]);
        for (case, as_of, known_at, k, expected) in [
            (
                "held in February",
                Some(feb),
                None,
                9,
                &["february-a", "february-b", "january", "late"][..],
            ),
            (
                "the first two",
                Some(mar),
                None,
                2,
                &["march", "february-a"],
            ),
            (
                "as recorded in February",
                Some(mar),
                Some(feb),
                9,
                &["march", "february-a", "february-b", "january", "retracted"],
            ),
            (
                "in and as of February",
                None,
                Some(feb),
                9,
                &["february-a", "february-b", "january", "retracted"],
            ),
        ] {
            let req = RecallRequest {
                as_of: as_of.map(at),
                known_at: known_at.map(at),
                ..request(k)
            };
            let chunks = recall(&ledger, req).await;
            assert_eq!(ids(&chunks), expected, "{case}");
            assert!(chunks.iter().all(|chunk| chunk.score == 0.0), "{case}");
        }

        // The contradiction was recorded in March.
        for (known_at, expected) in [
            (None, &["february-a", "february-b", "late"][..]),
            (
                Some(feb),
                &["march", "february-a", "february-b", "january", "retracted"],
            ),
        ] {
            let req = RecallRequest {
                as_of: Some(at(mar)),
                known_at: known_at.map(at),
                exclude_contested: true,
                ..request(9)
            };
            assert_eq!(ids(&recall(&ledger, req).await), expected, "{known_at:?}");
        }
    })
    .await;
}

/// The retrieval events of `actor`: method, candidates, visibility, and each surfaced belief
/// with its score, to the five decimals that every processor's cosine agrees on.
async fn retrievals(
    db: &Db,
    actor: &str,
) -> Vec<(String, u64, String, Vec<(String, Option<f64>)>)> {
    let docs = db
        .read(&format!(
            "match $r isa retrieval-event, has retrieval-method $m, has candidate-count $n;
               ownership (owned: $r, owner: $a), has visibility $v; $a has agent-id \"{actor}\";
             fetch {{ \"m\": $m, \"n\": $n, \"v\": $v, \"items\": [
               match $s isa surfaced, links (surfacer: $r, item: $b); $b has concept-id $id;
               sort $id;
               fetch {{ \"id\": $id, \"score\": $s.similarity-score }}; ] }};"
        ))
        .await;
    docs.iter()
        .map(|doc| {
            let text = |key: &str| doc[key].as_str().unwrap().to_string();
            let items = doc["items"].as_array().unwrap().iter();
            let items = items
                .map(|i| {
                    let score = i["score"].as_f64().map(|s| (s * 1e5).round() / 1e5);
                    (i["id"].as_str().unwrap().into(), score)
                })
                .collect();
            (text("m"), doc["n"].as_u64().unwrap(), text("v"), items)
        })
        .collect()
}

/// catches: a recall that leaves no record, records what it did not return, moves the head, or
/// is forgotten by the run, whose belief is then not linked to it.
#[tokio::test]
async fn a_recall_is_recorded_for_what_it_returned() {
    with_ledger(async |db| {
        seed_among_others(
            db,
            &[
                written("near", LONG_AGO, None),
                written("next", LONG_AGO, None),
                written("last", LONG_AGO, None),
            ],
        )
        .await;
        db.embed(
            MODEL,
            &[
                ("near", 0.75),
                ("next", 0.5),
                ("last", 0.25),
                ("hidden", 1.0),
            ],
        )
        .await;
        let head = db.head().await;
        let before = db.counts().await;
        let known = "near and next";
        let ledger = db.ledger_with(&[(known, 0.0)]);

        let ctx = agent("one");
        ledger.recall(&ctx, request(2)).await.unwrap();
        assert_eq!(
            retrievals(db, "one").await,
            [(
                "hybrid".into(),
                2,
                "private".into(),
                vec![("near".into(), Some(0.75)), ("next".into(), Some(0.5))]
            )]
        );
        assert_eq!(db.head().await, head);
        assert_eq!(db.counts().await.items, before.items + 1);

        let cited = ledger
            .assert(&ctx, draft(&ctx, known, &[&mem("near")]))
            .await
            .unwrap();
        let uncited = ledger
            .assert(&ctx, draft(&ctx, known, &[&mem("last")]))
            .await
            .unwrap();
        let linked = db
            .read(
                "match informs-synthesis (synthesized: $b, retrieval: $r); $b has concept-id $id;
                 fetch { \"id\": $id };",
            )
            .await;
        let linked: Vec<MemId> = linked
            .iter()
            .map(|doc| mem(doc["id"].as_str().unwrap()))
            .collect();
        assert_eq!(linked, [cited], "and not {uncited}");

        let ctx = agent("two");
        let past = RecallRequest {
            as_of: Some(at(RUN_TIME)),
            min_tier: Some(Tier::ToolDerived),
            ..request(1)
        };
        ledger.recall(&ctx, past).await.unwrap();
        assert_eq!(
            retrievals(db, "two").await,
            [(
                "typed".into(),
                1,
                "private".into(),
                vec![("last".into(), None)]
            )]
        );
    })
    .await;
}

/// catches: a recall that returns nothing and still writes, or a request out of bounds
/// answered in part.
#[tokio::test]
async fn a_recall_without_an_answer_writes_nothing() {
    with_ledger(async |db| {
        seed_among_others(db, &[]).await;
        db.embed(MODEL, &[("hidden", 1.0)]).await;
        let ledger = db.ledger_with(&[]);
        let before = db.counts().await;
        let reader = fresh(ActorClass::Agent);
        for k in [0, 5] {
            assert_eq!(ledger.recall(&reader, request(k)).await.unwrap(), []);
        }
        let unknown = RecallRequest {
            text: "no similarity was chosen for this".into(),
            ..request(5)
        };
        let err = ledger.recall(&reader, unknown).await.unwrap_err();
        assert!(matches!(&err, EpistemicError::Embedding(_)), "{err:?}");

        let refused = |ctx: RunContext, k| {
            let ledger = &ledger;
            async move { ledger.recall(&ctx, request(k)).await.unwrap_err() }
        };
        for (err, word) in [
            (refused(host("h"), 5).await, "observations only"),
            (refused(human("a"), MAX_CHUNKS + 1).await, "max_chunks"),
        ] {
            assert!(
                matches!(&err, EpistemicError::InvalidInput(m) if m.contains(word)),
                "{err:?}"
            );
        }
        assert_eq!(db.counts().await, before);
    })
    .await;
}

/// catches: a look at the past that leaves a trace, or answers otherwise than a recorded one;
/// and a recall of the present that goes unrecorded.
#[tokio::test]
async fn an_unrecorded_recall_reads_the_past_and_writes_nothing() {
    with_ledger(async |db| {
        seed_among_others(db, &[written("one", LONG_AGO, None)]).await;
        let ledger = db.ledger_with(&[]);
        let before = db.counts().await;
        let times = [
            (Some(at(RUN_TIME)), None),
            (None, Some(at(RUN_TIME))),
            (Some(at(RUN_TIME)), Some(at(RUN_TIME))),
        ];
        let past = |(as_of, known_at)| RecallRequest {
            as_of,
            known_at,
            ..request(9)
        };
        let ctx = agent("reader");
        let mut read = Vec::new();
        for time in times {
            let chunks = ledger.recall_unrecorded(&ctx, past(time)).await.unwrap();
            assert!(ids(&chunks).contains(&"one"), "{time:?}: {chunks:?}");
            read.push(chunks);
        }
        assert_eq!(ctx.matched_retrievals(&[mem("one")]), []);

        let present = ledger.recall_unrecorded(&ctx, request(9)).await;
        assert!(
            matches!(&present, Err(EpistemicError::InvalidInput(m)) if m.starts_with("as_of: ")),
            "{present:?}"
        );
        assert_eq!(db.counts().await, before);

        for (time, unrecorded) in times.into_iter().zip(read) {
            assert_eq!(recall(&ledger, past(time)).await, unrecorded, "{time:?}");
        }
    })
    .await;
}

/// catches: a recall that moves the head, and so makes a write that is under way start again.
#[tokio::test]
async fn a_recall_does_not_disturb_a_concurrent_write() {
    with_ledger(async |db| {
        db.seed(&[Row::Belief(written("near", LONG_AGO, None))])
            .await;
        let other = Arc::new(Ledger::new(db.other_store(), None));
        let recalling = rival(move || {
            let other = Arc::clone(&other);
            async move {
                // Another run of the same actor as the writer.
                let chunks = other.recall(&human("a"), request(1)).await.unwrap();
                assert_eq!(chunks.len(), 1);
            }
        });
        let ctx = human("a");
        db.ledger()
            .observe(&ctx, "so that the actor has a node", None)
            .await
            .unwrap();
        let store = RivalStore::new(db.store.clone(), Moment::BeforeBatch, 1, recalling);
        Ledger::new(store.clone(), None)
            .assert(&ctx, draft(&ctx, "t", &[]))
            .await
            .unwrap();
        assert_eq!(store.batches(), 1);
        assert_eq!(retrievals(db, "a").await.len(), 1);
    })
    .await;
}

/// catches: a belief that recall still finds once it ended, or no longer finds by similarity
/// after its ending was withdrawn.
#[tokio::test]
async fn a_belief_brought_back_is_recalled_by_similarity_again() {
    with_ledger(async |db| {
        let embedder = AngleEmbedder::new([("kept", 0.2), ("ended", 0.8), ("successor", 0.5)]);
        let ledger = Ledger::new(db.store.clone(), Some(embedder));
        let ctx = human("reader");
        let assert = async |text| ledger.assert(&ctx, draft(&ctx, text, &[])).await.unwrap();
        assert("kept").await;
        let id = assert("ended").await;
        let texts = async || -> Vec<(String, f32)> {
            let chunks = ledger.recall(&ctx, request(9)).await.unwrap();
            chunks.into_iter().map(|c| (c.text, c.score)).collect()
        };
        let close = |found: Vec<(String, f32)>, expected: &[(&str, f32)]| {
            assert_eq!(found.len(), expected.len(), "{found:?}");
            for ((text, score), (wanted, similarity)) in found.iter().zip(expected) {
                assert_eq!(text, wanted);
                assert!((score - similarity).abs() < 1e-5, "{found:?}");
            }
        };
        close(texts().await, &[("ended", 0.8), ("kept", 0.2)]);
        let ended = ledger
            .end(
                &ctx,
                EndRequest {
                    id,
                    successor: Some(draft(&ctx, "successor", &[])),
                    effective_at: None,
                    same_claim: false,
                    reason: None,
                    max_tier: None,
                },
            )
            .await
            .unwrap();
        close(texts().await, &[("successor", 0.5), ("kept", 0.2)]);
        ledger
            .withdraw(&ctx, ended.edge.as_str(), None)
            .await
            .unwrap();
        close(texts().await, &[("ended", 0.8), ("kept", 0.2)]);
    })
    .await;
}

/// catches: a run that recalls neither version of a belief another session changed after the run
/// began, although one of them holds at the run's time.
#[tokio::test]
async fn a_run_recalls_what_held_when_it_began() {
    with_ledger(async |db| {
        let reader = human("reader");
        let mut other = human("other");
        other.occurred_at = reader.occurred_at + chrono::Duration::hours(1);
        let changed = Some(other.occurred_at);
        for (semantic, effective_at, expected) in [
            (true, None, "new"),
            (true, changed, "old"),
            (false, None, "new"),
            (false, changed, "old"),
        ] {
            let case = format!("{semantic}, {effective_at:?}");
            let [old, new] = ["old", "new"].map(|version| format!("{version}, {case}"));
            let embedder = AngleEmbedder::new([(old.as_str(), 0.8), (new.as_str(), 0.7)]);
            let ledger = Ledger::new(db.store.clone(), semantic.then_some(embedder as _));
            let team = |text: &str| Draft {
                visibility: Some(Audience::Team),
                ..draft(&other, text, &[])
            };
            let before = Draft {
                valid_from: Some(at(LONG_AGO)),
                ..team(&old)
            };
            let id = ledger.assert(&other, before).await.unwrap();
            let change = EndRequest {
                id,
                successor: Some(team(&new)),
                effective_at,
                same_claim: false,
                reason: None,
                max_tier: None,
            };
            ledger.end(&other, change).await.unwrap();

            let found = ledger.recall(&reader, request(9)).await.unwrap();
            let texts: Vec<&str> = found
                .iter()
                .filter_map(|chunk| chunk.text.strip_suffix(&format!(", {case}")))
                .collect();
            assert_eq!(texts, [expected], "{case}");
        }
    })
    .await;
}
