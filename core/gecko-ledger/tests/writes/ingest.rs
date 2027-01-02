//! `ingest` (SPEC 4.11).

use std::sync::Arc;

use gecko_extension_api::ledger::{
    ActorClass, Audience, Candidate, CandidateOutcome, IngestRequest, Ingested, Message, Related,
};
use gecko_extension_api::{Embedder, EpistemicError, MemId, RunContext};
use gecko_ledger::Ledger;
use serde_json::{Value, json};

use crate::common::angle::{AngleEmbedder, MODEL, QUERY};
use crate::common::failing::FailingStore;
use crate::common::rival::{Moment, RivalStore, rival};
use crate::common::scattered::{Scattered, scattered};
use crate::common::seed::{Belief, Row, by};
use crate::common::{CountingEmbedder, Db, RUN_TIME, agent, at, draft, fresh, human, with_ledger};

fn said(text: &str) -> Message {
    Message {
        text: text.into(),
        ..Message::default()
    }
}

fn drawn(text: &str, from: &[usize]) -> Candidate {
    Candidate {
        text: text.into(),
        from: from.to_vec(),
        confidence: None,
    }
}

fn request(messages: &[&str], candidates: Vec<Candidate>, visibility: Audience) -> IngestRequest {
    let messages = messages.iter().map(|text| said(text)).collect();
    IngestRequest::new(messages, candidates, Some(visibility)).unwrap()
}

/// A request with one message and one team candidate, [`QUERY`].
fn one() -> IngestRequest {
    request(&["m"], vec![drawn(QUERY, &[0])], Audience::Team)
}

/// What the only candidate of a request was compared with.
fn related(ingested: Ingested) -> Option<Vec<Related>> {
    match <[_; 1]>::try_from(ingested.results) {
        Ok([CandidateOutcome::Written { related, .. }]) => related,
        other => panic!("expected one written candidate, got {other:?}"),
    }
}

/// Belief `id` as it is stored, with the episodes it derives from.
async fn stored(db: &Db, id: &MemId) -> Value {
    let owned = "isa ownership, links (owned: $x, owner: $ag), has visibility $v;
                 $ag has agent-id $a; $x has title $t, has created-at $c;";
    let mut beliefs = db
        .read(&format!(
            "match $x isa belief, has concept-id \"{id}\", has method $m, has valid-from $f;
               $own {owned}
             fetch {{ \"text\": $t, \"method\": $m, \"from\": $f, \"confidence\": [$x.confidence],
                      \"to\": [$x.valid-to], \"visibility\": $v, \"owner\": $a, \"created\": $c }};"
        ))
        .await;
    assert_eq!(beliefs.len(), 1, "{id}");
    let sources = db
        .read(&format!(
            "match $b isa belief, has concept-id \"{id}\";
               derivation (derived: $b, source: $x);
               $x isa! episode, has concept-id $i, has event-time $e;
               $own {owned}
             fetch {{ \"id\": $i, \"text\": $t, \"event\": $e, \"visibility\": $v, \"owner\": $a }};"
        ))
        .await;
    let mut belief = beliefs.remove(0);
    belief["sources"] = Value::from(sources);
    belief
}

/// catches: a message stored twice, or stored though nothing cites it; a source given to the
/// wrong candidate, without who said it or at the wrong time; a person's candidate above
/// `llm-synthesis`; and an item others can see that they should not, or cannot that they should.
#[tokio::test]
async fn a_candidate_is_written_with_the_messages_it_cites() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let earlier = at("2026-02-01T00:00:00Z");
        let stamped =
            |t: gecko_extension_api::DateTime| t.format("%Y-%m-%dT%H:%M:%S%.9f").to_string();
        for (class, visibility) in [
            (ActorClass::Human, Audience::Team),
            (ActorClass::Human, Audience::Private),
            (ActorClass::Agent, Audience::Team),
            (ActorClass::Agent, Audience::Private),
        ] {
            let ctx = fresh(class);
            let messages = vec![
                Message {
                    text: "it rained".into(),
                    author: Some("Ana".into()),
                    at: Some(earlier),
                },
                said("nobody cites this"),
                said("the road is wet"),
            ];
            let candidates = vec![
                Candidate {
                    confidence: Some(0.5),
                    ..drawn("roads get wet", &[2, 0])
                },
                drawn("Ana saw rain", &[0]),
            ];
            let request = IngestRequest::new(messages, candidates, Some(visibility)).unwrap();
            let before = db.counts().await;
            let ingested = ledger.ingest(&ctx, request).await.unwrap();
            let [
                CandidateOutcome::Written {
                    id: first,
                    sources: both,
                    ..
                },
                CandidateOutcome::Written {
                    id: second,
                    sources: rain,
                    ..
                },
            ] = &ingested.results[..]
            else {
                panic!("{ingested:?}")
            };
            assert_eq!(ingested.uncited_messages, 1);
            assert_eq!(rain[..], both[1..], "one episode for one message");
            let after = db.counts().await;
            assert_eq!(after.items - before.items, 4);
            assert_eq!(after.derivations - before.derivations, 2);

            let episode = |id: &MemId, text: &str, event| {
                json!({
                    "id": id.as_str(), "text": text, "event": stamped(event),
                    "visibility": visibility.as_str(), "owner": ctx.actor.as_str(),
                })
            };
            let road = episode(&both[0], "the road is wet", at(RUN_TIME));
            let rained = episode(&both[1], "Ana: it rained", earlier);
            for (id, text, confidence, mut sources) in [
                (
                    first,
                    "roads get wet",
                    json!([0.5]),
                    vec![road, rained.clone()],
                ),
                (second, "Ana saw rain", json!([]), vec![rained]),
            ] {
                let mut belief = stored(db, id).await;
                let created = belief["created"].take();
                let by_id = |a: &Value, b: &Value| a["id"].as_str().cmp(&b["id"].as_str());
                sources.sort_by(by_id);
                belief["sources"].as_array_mut().unwrap().sort_by(by_id);
                assert_eq!(
                    belief,
                    json!({
                        "text": text, "method": "llm-synthesis", "from": stamped(at(RUN_TIME)),
                        "confidence": confidence, "to": [], "visibility": visibility.as_str(),
                        "owner": ctx.actor.as_str(), "created": null, "sources": sources,
                    })
                );
                assert!(created.is_string());
            }
        }
    })
    .await;
}

/// catches: a similar candidate whose message is left without a belief, a later candidate that
/// cites an episode never written, and candidates of one call not compared with each other.
#[tokio::test]
async fn a_candidate_like_another_writes_neither_itself_nor_its_message() {
    with_ledger(async |db| {
        let ledger = db.ledger_with(&[("again", 1.0), ("other", -1.0)]);
        let candidates = vec![
            drawn(QUERY, &[0]),
            drawn("again", &[1]),
            drawn("other", &[1]),
        ];
        let before = db.counts().await;
        let ingested = ledger
            .ingest(
                &agent("a"),
                request(&["m0", "m1", "m2"], candidates, Audience::Private),
            )
            .await
            .unwrap();
        let [
            CandidateOutcome::Written { id: first, .. },
            CandidateOutcome::Similar(duplicates),
            CandidateOutcome::Written { id: third, .. },
        ] = &ingested.results[..]
        else {
            panic!("{ingested:?}")
        };
        let found: Vec<&MemId> = duplicates.beliefs.iter().map(|d| &d.id).collect();
        assert_eq!(found, [first]);
        assert_eq!(stored(db, third).await["sources"][0]["text"], "m1");
        assert_eq!(db.counts().await.items - before.items, 4);
        assert_eq!(ingested.uncited_messages, 1);
    })
    .await;
}

/// catches: a belief hidden from the caller shown, one that is over or that a person retracted
/// told as one that holds or as a near duplicate below the threshold, a floor on what is
/// related, and "nothing was compared" told as "nothing is like it".
#[tokio::test]
async fn related_are_the_closest_that_hold_and_can_be_seen() {
    with_ledger(async |db| {
        let ledger = db.ledger_with(&[]);
        let private = || request(&["m"], vec![drawn(QUERY, &[0])], Audience::Private);
        let empty = ledger.ingest(&agent("first"), private()).await.unwrap();
        assert_eq!(
            related(empty),
            Some(vec![]),
            "there is nothing it could be like"
        );

        let similarities = [
            ("low", -0.9),
            ("b", 0.8),
            ("a", 0.8),
            ("c", 0.7),
            ("d", 0.6),
            ("hidden", 0.9),
            ("over", 0.9),
            ("retracted", 0.9),
        ];
        let mut rows: Vec<Row<'_>> = similarities
            .iter()
            .map(|(id, _)| {
                Row::Belief(Belief {
                    id,
                    visibility: if *id == "hidden" {
                        Audience::Private
                    } else {
                        Audience::Team
                    },
                    to: (*id == "over").then(|| at(RUN_TIME)),
                    ..Belief::default()
                })
            })
            .collect();
        rows.push(Row::Ending {
            edge: "e1",
            by: by("person"),
            ended: "retracted",
            successor: None,
            effective_at: None,
            same_claim: false,
        });
        db.seed(&rows).await;
        db.embed(MODEL, &similarities).await;
        for (actor, expected) in [
            (
                "a",
                [
                    ("a", 0.8),
                    ("b", 0.8),
                    ("c", 0.7),
                    ("d", 0.6),
                    ("low", -0.9),
                ],
            ),
            (
                "seeder",
                [
                    ("hidden", 0.9),
                    ("a", 0.8),
                    ("b", 0.8),
                    ("c", 0.7),
                    ("d", 0.6),
                ],
            ),
        ] {
            let ingested = ledger.ingest(&agent(actor), private()).await.unwrap();
            let related = related(ingested).expect("it was compared");
            let ids: Vec<(&str, &str)> = related
                .iter()
                .map(|r| (r.id.as_str(), r.text.as_str()))
                .collect();
            assert_eq!(ids, expected.map(|(id, _)| (id, id)), "{actor}");
            for (r, (_, similarity)) in related.iter().zip(expected) {
                assert!((r.similarity - similarity).abs() < 1e-5, "{r:?}");
            }
        }

        let embedders: [(&str, Option<Arc<dyn Embedder>>); 3] = [
            ("no embedder", None),
            (
                "one whose similarities mean nothing",
                Some(CountingEmbedder::new()),
            ),
            ("one that fails", Some(AngleEmbedder::new([]))),
        ];
        for (case, embedder) in embedders {
            let ledger = Ledger::new(db.store.clone(), embedder);
            let unknown = request(&["m"], vec![drawn("unknown", &[0])], Audience::Private);
            let ingested = ledger.ingest(&agent("a"), unknown).await.unwrap();
            assert_eq!(related(ingested), None, "{case}");
        }
    })
    .await;
}

/// catches: a candidate that was written told as an error, so that the caller sends it again;
/// a later one written after a failure; and an error with nothing written told as a success.
#[tokio::test]
async fn a_failure_after_a_write_keeps_what_was_written() {
    with_ledger(async |db| {
        let texts = [(QUERY, 1.0), ("other", 0.0), ("third", -1.0)];
        let ingest = async |ctx: &RunContext, failing| {
            let store = FailingStore::new(db.store.clone(), failing);
            let ledger = Ledger::new(store.clone(), Some(AngleEmbedder::new(texts)));
            let candidates = vec![
                drawn(QUERY, &[0]),
                drawn("other", &[0]),
                drawn("third", &[1]),
            ];
            let request = request(&["m0", "m1"], candidates, Audience::Private);
            (ledger.ingest(ctx, request).await, store.batches())
        };
        let ctx = agent("a");
        let before = db.counts().await;
        let (failed, _) = ingest(&ctx, 1).await;
        assert!(
            matches!(failed, Err(EpistemicError::Storage(_))),
            "{failed:?}"
        );
        assert_eq!(db.counts().await, before);

        let (ingested, batches) = ingest(&ctx, 2).await;
        let ingested = ingested.unwrap();
        let [
            CandidateOutcome::Written { id, .. },
            CandidateOutcome::Failed(EpistemicError::Storage(_)),
            CandidateOutcome::NotTried,
        ] = &ingested.results[..]
        else {
            panic!("{ingested:?}")
        };
        assert_eq!(stored(db, id).await["text"], QUERY);
        // The message of the one not tried is not stored either, but a candidate names it.
        assert_eq!((batches, ingested.uncited_messages), (2, 0));
        let after = db.counts().await;
        assert_eq!(after.items - before.items, 2);

        // Its first candidate is now similar to the one written, so nothing is when the second
        // fails.
        let (failed, _) = ingest(&ctx, 1).await;
        assert!(
            matches!(failed, Err(EpistemicError::Storage(_))),
            "{failed:?}"
        );
        assert_eq!(db.counts().await, after);
    })
    .await;
}

/// catches: a candidate compared with the memory as it was before another writer's belief, the
/// messages of a lost attempt left behind, and a text embedded again for each attempt.
#[tokio::test]
async fn a_lost_race_compares_again() {
    with_ledger(async |db| {
        let writes = |embedder: Option<Arc<dyn Embedder>>| {
            let other = Arc::new(Ledger::new(db.other_store(), embedder));
            rival(move || {
                let other = Arc::clone(&other);
                async move {
                    let ctx = human("rival");
                    let mut same = draft(&ctx, QUERY, &[]);
                    same.visibility = Some(Audience::Team);
                    other.assert(&ctx, same).await.unwrap();
                }
            })
        };
        let counting = CountingEmbedder::new();
        let store = RivalStore::new(db.store.clone(), Moment::BeforeBatch, 1, writes(None));
        let ledger = Ledger::new(store.clone(), Some(counting.clone()));
        ledger.ingest(&agent("a"), one()).await.unwrap();
        assert_eq!((store.batches(), counting.embedded()), (2, 1));

        let before = db.counts().await;
        let embedder = AngleEmbedder::new([]);
        let overtaking = writes(Some(embedder.clone()));
        let store = RivalStore::new(db.store.clone(), Moment::BeforeBatch, 1, overtaking);
        let ledger = Ledger::new(store, Some(embedder));
        let ingested = ledger.ingest(&agent("a"), one()).await.unwrap();
        assert!(
            matches!(&ingested.results[..], [CandidateOutcome::Similar(d)] if d.beliefs.len() == 1),
            "{ingested:?}"
        );
        assert_eq!(
            db.counts().await.items - before.items,
            1,
            "the rival's alone"
        );
    })
    .await;
}

/// catches: a candidate written beside its near duplicate, because that belief got its embedding
/// after the call began: from a rebuild, in place of none or of another model's, be they few or
/// many, or from a withdrawn ending.
#[tokio::test]
async fn a_belief_embedded_meanwhile_is_compared() {
    let rebuilt = &["missing", "mismatched"][..];
    for (case, others, near) in [
        ("rebuilt", 0, rebuilt),
        ("many rebuilt", 600, rebuilt),
        ("withdrawn", 0, &["ended"][..]),
    ] {
        let others: Vec<String> = (0..others).map(|i| format!("other{i}")).collect();
        with_ledger(async |db| {
            let belief = |id| {
                Row::Belief(Belief {
                    id,
                    ..Belief::default()
                })
            };
            let mut rows: Vec<Row<'_>> = others.iter().map(|id| belief(id.as_str())).collect();
            rows.extend([
                belief("missing"),
                belief("mismatched"),
                belief("ended"),
                Row::Ending {
                    edge: "e1",
                    by: by("seeder").class(ActorClass::Agent),
                    ended: "ended",
                    successor: None,
                    effective_at: None,
                    same_claim: false,
                },
            ]);
            db.seed(&rows).await;
            db.embed("another model", &[("mismatched", 1.0)]).await;

            let known = [
                ("missing", 0.99),
                ("mismatched", 0.98),
                ("ended", 0.97),
                ("first", -1.0),
            ];
            let unlike = others.iter().map(|id| (id.as_str(), 0.0));
            let embedder = AngleEmbedder::new(known.into_iter().chain(unlike));
            let other = Arc::new(Ledger::new(db.other_store(), Some(embedder.clone())));
            let rebuilt = 2 + others.len() as u64;
            let embedding = rival(move || {
                let other = Arc::clone(&other);
                async move {
                    if case == "withdrawn" {
                        other.withdraw(&human("rival"), "e1", None).await.unwrap();
                    } else {
                        let done = other.rebuild_embeddings(false, at(RUN_TIME)).await;
                        assert_eq!(done.unwrap().reembedded, rebuilt);
                    }
                }
            });
            // The rival acts once the first candidate has been compared.
            let store = RivalStore::new(db.store.clone(), Moment::BeforeBatch, 1, embedding);
            let ledger = Ledger::new(store, Some(embedder));
            let candidates = vec![drawn("first", &[0]), drawn(QUERY, &[0])];
            let ingested = ledger
                .ingest(&agent("a"), request(&["m"], candidates, Audience::Private))
                .await
                .unwrap();
            let [
                CandidateOutcome::Written { .. },
                CandidateOutcome::Similar(duplicates),
            ] = &ingested.results[..]
            else {
                panic!("{case}: {ingested:?}")
            };
            let found: Vec<&str> = duplicates.beliefs.iter().map(|d| d.id.as_str()).collect();
            assert_eq!(found, near, "{case}");
        })
        .await;
    }
}

/// The time the largest ingest takes in a memory of 10,000 beliefs, without the model's own.
/// `docs/KNOWN-LIMITATIONS.md` has it. Runs only with `GECKO_LEDGER_LATENCY` set.
#[tokio::test]
async fn ingest_latency_on_10k_beliefs() {
    if std::env::var_os("GECKO_LEDGER_LATENCY").is_none() {
        eprintln!("skipping: GECKO_LEDGER_LATENCY is not set");
        return;
    }
    with_ledger(async |db| {
        let ids: Vec<String> = (0..10_000).map(|i| format!("b{i:05}")).collect();
        for ids in ids.chunks(500) {
            let row = |id| {
                Row::Belief(Belief {
                    id,
                    ..Belief::default()
                })
            };
            let rows: Vec<Row<'_>> = ids.iter().map(|id| row(id.as_str())).collect();
            db.seed(&rows).await;
            let vectors = ids.iter().map(|id| (id.as_str(), scattered(id)));
            db.embed_vectors("scattered", vectors).await;
        }
        let ledger = Ledger::new(db.store.clone(), Some(Arc::new(Scattered)));
        let messages: Vec<String> = (0..100).map(|i| format!("message {i}")).collect();
        let messages: Vec<&str> = messages.iter().map(String::as_str).collect();
        let candidates = (0..20)
            .map(|i| drawn(&format!("candidate {i}"), &[5 * i, 5 * i + 1, 5 * i + 2, 5 * i + 3, 5 * i + 4]))
            .collect();
        let request = request(&messages, candidates, Audience::Team);
        let started = std::time::Instant::now();
        let ingested = ledger.ingest(&agent("a"), request).await.unwrap();
        println!("20 candidates of 5 messages: {:?}", started.elapsed());
        let compared = ingested.results.iter().filter(|r| {
            matches!(r, CandidateOutcome::Written { related: Some(related), .. } if related.len() == 5)
        });
        assert_eq!(compared.count(), 20);
    })
    .await;
}
