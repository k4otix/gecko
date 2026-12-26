//! `withdraw` (SPEC 4.7).

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use gecko_extension_api::ledger::{ActorClass, Audience, EndRequest, Ended, Method, WithdrawnKind};
use gecko_extension_api::{DateTime, Embedder, EpistemicError, MemId, RunContext};
use gecko_ledger::Ledger;
use gecko_semantic_index::StubEmbedder;
use serde_json::json;

use crate::common::refusal::Refusal;
use crate::common::rival::{Moment, RivalStore, rival};
use crate::common::seed::{Belief, By, Row, by, mem};
use crate::common::{
    CountingEmbedder, Db, RUN_TIME, agent, at, draft, host, human, refusal_of, with_ledger,
};
use crate::end::{EXTENSION, extend};

/// catches: any precondition that is missing, out of order or answered with another kind of
/// error, and a refusal that leaves a trace or pays for an embedding.
#[tokio::test]
async fn a_withdrawal_is_refused_by_the_first_check_it_fails() {
    with_ledger(async |db| {
        db.define(EXTENSION).await;
        let belief = |id, method, visibility| {
            Row::Belief(Belief {
                id,
                method,
                visibility,
                ..Belief::default()
            })
        };
        let llm = |id| belief(id, Method::LlmSynthesis, Audience::Team);
        let agents = |actor| by(actor).class(ActorClass::Agent);
        let (mine, others) = (agents("a"), agents("b"));
        let ending = |edge, by, ended, successor| Row::Ending {
            edge,
            by,
            ended,
            successor,
            effective_at: None,
            same_claim: false,
        };
        let rests_on = |edge, by, resting, assumption| Row::RestsOn {
            edge,
            by,
            resting,
            assumption,
        };
        let contradiction = |edge, by, anomaly, claims| Row::Contradiction {
            edge,
            by,
            anomaly,
            claims,
        };
        let withdrawal = |edge| Row::Withdrawal { edge, by: by("b") };
        db.seed(&[
            belief("stated", Method::HumanAssertion, Audience::Team),
            belief("stated-too", Method::HumanAssertion, Audience::Team),
            belief("hidden", Method::LlmSynthesis, Audience::Private),
            belief("hidden-too", Method::LlmSynthesis, Audience::Private),
            Row::Episode {
                id: "anothers-episode",
                by: by("b"),
            },
            llm("x"),
            llm("y"),
            llm("old1"),
            llm("old2"),
            llm("old3"),
            llm("old4"),
            llm("old5"),
            llm("old6"),
            llm("old7"),
            llm("retracted"),
            llm("scheduled"),
            llm("extended"),
            llm("extended-retracted"),
            // What the caller cannot see in full.
            ending("of-hidden", mine, "hidden", None),
            ending("to-hidden", mine, "old1", Some("hidden")),
            rests_on("hidden-rests", mine, "hidden", "x"),
            rests_on("on-hidden", mine, "x", "hidden"),
            rests_on("on-episode", mine, "x", "anothers-episode"),
            contradiction(
                "one-seen",
                mine,
                "an-one-seen",
                &["x", "hidden", "hidden-too"],
            ),
            // Whose they are.
            ending("humans", by("a"), "old2", None),
            ending("humans-hidden", by("b"), "hidden-too", None),
            ending("humans-stated", by("b"), "stated", None),
            ending("from-above", mine, "old3", Some("stated")),
            ending("of-above", mine, "stated-too", None),
            rests_on("rests-above", others, "stated", "x"),
            rests_on("anothers", others, "x", "y"),
            contradiction("anothers-claims", others, "an-anothers", &["x", "y"]),
            // What has been withdrawn, or has gone on since.
            rests_on("anothers-gone", others, "x", "stated"),
            withdrawal("anothers-gone"),
            ending("humans-gone", by("b"), "x", None),
            withdrawal("humans-gone"),
            contradiction("gone-claims", by("a"), "an-gone", &["x", "y"]),
            withdrawal("gone-claims"),
            ending("gone", mine, "old4", Some("retracted")),
            withdrawal("gone"),
            ending("to-retracted", mine, "old5", Some("retracted")),
            ending("e-retracted", mine, "retracted", None),
            ending("to-scheduled", mine, "old4", Some("scheduled")),
            Row::Ending {
                edge: "e-scheduled",
                by: mine,
                ended: "scheduled",
                successor: None,
                effective_at: Some(at("2099-01-01T00:00:00Z")),
                same_claim: false,
            },
            ending("to-extended", mine, "old6", Some("extended")),
            ending("to-both", mine, "old7", Some("extended-retracted")),
            ending("e-both", mine, "extended-retracted", None),
        ])
        .await;
        extend(db, "extended").await;
        extend(db, "extended-retracted").await;

        use Refusal::{Denied, Invalid, NotFound, Refused};
        let (host, human, agent) = (host("a"), human("a"), agent("a"));
        let not_found = |id| NotFound("id", id);
        let cases = [
            ("1", &host, "gone", Invalid("observations only")),
            ("2 missing", &human, "missing", not_found("missing")),
            ("2 no edge", &human, "x", not_found("x")),
            (
                "2 ended hidden",
                &human,
                "of-hidden",
                not_found("of-hidden"),
            ),
            (
                "2 successor hidden",
                &human,
                "to-hidden",
                not_found("to-hidden"),
            ),
            (
                "2 resting hidden",
                &human,
                "hidden-rests",
                not_found("hidden-rests"),
            ),
            (
                "2 assumption hidden",
                &human,
                "on-hidden",
                not_found("on-hidden"),
            ),
            (
                "2 episode hidden",
                &human,
                "on-episode",
                not_found("on-episode"),
            ),
            ("2 one claim", &human, "one-seen", not_found("one-seen")),
            (
                "2 by its own anomaly",
                &human,
                "an-one-seen",
                not_found("an-one-seen"),
            ),
            (
                "3 its own human run",
                &agent,
                "humans",
                Denied("a human wrote"),
            ),
            ("4 ended", &agent, "of-above", Denied("an agent may act")),
            (
                "4 successor",
                &agent,
                "from-above",
                Denied("an agent may act"),
            ),
            ("5", &agent, "anothers", Denied("declared")),
            ("6", &agent, "anothers-claims", Denied("filed")),
            ("6 by the anomaly", &agent, "an-anothers", Denied("filed")),
            (
                "7 ending",
                &human,
                "gone",
                Refused("id", "already withdrawn"),
            ),
            (
                "7 rests-on",
                &human,
                "anothers-gone",
                Refused("id", "already withdrawn"),
            ),
            (
                "7 by the anomaly",
                &human,
                "an-gone",
                Refused("id", "already withdrawn"),
            ),
            ("8", &agent, "to-retracted", Refused("id", "in force")),
            (
                "8 scheduled",
                &human,
                "to-scheduled",
                Refused("id", "in force"),
            ),
            ("9", &agent, "to-extended", Refused("id", "extension")),
            // Two at once: the earlier one answers.
            ("1 before 2", &host, "missing", Invalid("observations only")),
            (
                "2 before 3",
                &agent,
                "humans-hidden",
                not_found("humans-hidden"),
            ),
            (
                "3 before 4",
                &agent,
                "humans-stated",
                Denied("a human wrote"),
            ),
            ("3 before 7", &agent, "humans-gone", Denied("a human wrote")),
            (
                "4 before 5",
                &agent,
                "rests-above",
                Denied("an agent may act"),
            ),
            ("5 before 7", &agent, "anothers-gone", Denied("declared")),
            (
                "7 before 8",
                &human,
                "gone",
                Refused("id", "already withdrawn"),
            ),
            ("8 before 9", &human, "to-both", Refused("id", "in force")),
        ];
        let embedder = CountingEmbedder::new();
        let ledger = Ledger::new(db.store.clone(), Some(embedder.clone()));
        let before = db.counts().await;
        for (case, ctx, id, expected) in cases {
            match ledger.withdraw(ctx, id, None).await {
                Err(err) => expected.assert_is(case, &err),
                Ok(withdrawn) => panic!("{case}: expected {expected:?}, got {withdrawn:?}"),
            }
        }
        assert_eq!(db.counts().await, before);
        assert_eq!(embedder.embedded(), 0);

        let refusal = async |id: &str| {
            let err = ledger.withdraw(&human, id, None).await.unwrap_err();
            refusal_of(&err, &mem(id))
        };
        let missing = refusal("missing").await;
        for hidden in [
            "of-hidden",
            "to-hidden",
            "on-episode",
            "one-seen",
            "an-one-seen",
        ] {
            assert_eq!(refusal(hidden).await, missing, "{hidden}");
        }
    })
    .await;
}

/// The edges that `run` withdrew, with the reason given.
async fn withdrawals(db: &Db, ctx: &RunContext) -> Vec<serde_json::Value> {
    db.read(&format!(
        "match $w isa withdrawal, links (withdrawn: $e, run: $run), has created-at $at;
           $run has run-id \"{}\"; $e has edge-id $id;
         fetch {{ \"edge\": $id, \"reason\": $w.reason }};",
        ctx.run_id
    ))
    .await
}

/// catches: a withdrawal of the wrong edge, or one refused to those it is open to: an agent
/// for what it wrote itself and for any agent's ending, a human for anything, also past a claim they cannot see.
#[tokio::test]
async fn a_withdrawal_is_open_to_those_the_rules_name() {
    with_ledger(async |db| {
        let llm = |id| {
            Row::Belief(Belief {
                id,
                method: Method::LlmSynthesis,
                ..Belief::default()
            })
        };
        let agents = |actor| by(actor).class(ActorClass::Agent);
        let rests_on = |edge, by| Row::RestsOn {
            edge,
            by,
            resting: "x",
            assumption: "y",
        };
        let contradiction = |edge, by: By<'static>, anomaly, claims| Row::Contradiction {
            edge,
            by,
            anomaly,
            claims,
        };
        db.seed(&[
            llm("x"),
            llm("y"),
            llm("ended"),
            Row::Ending {
                edge: "anothers-ending",
                by: agents("b"),
                ended: "ended",
                successor: None,
                effective_at: None,
                same_claim: false,
            },
            Row::Belief(Belief {
                id: "stated",
                ..Belief::default()
            }),
            Row::Belief(Belief {
                id: "hidden",
                visibility: Audience::Private,
                ..Belief::default()
            }),
            rests_on("own-rests", agents("a")),
            rests_on("anothers-rests", agents("b")),
            contradiction("own-claims", agents("a"), "an-own", &["x", "stated"]),
            contradiction(
                "anothers-claims",
                by("b"),
                "an-anothers",
                &["x", "y", "hidden"],
            ),
        ])
        .await;
        let ledger = db.ledger();
        for (class, id, edge, kind) in [
            ("agent", "own-rests", "own-rests", WithdrawnKind::RestsOn),
            (
                "agent",
                "an-own",
                "own-claims",
                WithdrawnKind::Contradiction,
            ),
            (
                "human",
                "anothers-rests",
                "anothers-rests",
                WithdrawnKind::RestsOn,
            ),
            (
                "human",
                "anothers-claims",
                "anothers-claims",
                WithdrawnKind::Contradiction,
            ),
        ] {
            let ctx = if class == "agent" {
                agent("a")
            } else {
                human("a")
            };
            let before = db.counts().await;
            let reply = ledger.withdraw(&ctx, id, Some("moot")).await.unwrap();
            assert_eq!((reply.edge.as_str(), reply.kind), (edge, kind), "{id}");
            assert_eq!(
                (reply.restored, reply.ended_successor),
                (None, None),
                "{id}"
            );
            assert_eq!(
                withdrawals(db, &ctx).await,
                [json!({ "edge": edge, "reason": "moot" })],
                "{id}"
            );
            let after = db.counts().await;
            assert!(after.head > before.head, "{id}: the head moves");
            assert_eq!(
                (after.items, after.edges, after.withdrawals),
                (before.items, before.edges, before.withdrawals + 1),
                "{id}"
            );
        }

        // An ending is not its writer's: any agent may withdraw it within its cap.
        let reply = ledger
            .withdraw(&agent("a"), "anothers-ending", None)
            .await
            .unwrap();
        assert_eq!(reply.restored, Some(mem("ended")));
    })
    .await;
}

/// Ends `id` for `ctx`, with a successor of the text `successor` if given.
async fn end(ledger: &Ledger, ctx: &RunContext, id: &MemId, successor: Option<&str>) -> Ended {
    ledger
        .end(
            ctx,
            EndRequest {
                id: id.clone(),
                successor: successor.map(|text| draft(ctx, text, &[])),
                effective_at: None,
                same_claim: false,
                reason: None,
                max_tier: None,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("end `{id}`: {e}"))
}

/// World times before, in and after the windows of the test below.
const PROBES: [&str; 4] = [
    "2025-12-01T00:00:00Z",
    "2026-02-10T00:00:00Z",
    RUN_TIME,
    "2099-01-01T00:00:00Z",
];

/// What is believed at each of [`PROBES`], by what was recorded up to `c`.
async fn believed(db: &Db, c: Option<DateTime>) -> Vec<BTreeSet<String>> {
    let mut all = Vec::new();
    for t in PROBES {
        all.push(db.believed(at(t), c).await);
    }
    all
}

/// catches: a withdrawal that rewrites what an earlier recorded time answers, a belief that
/// comes back other than it was, a successor left holding beside it, and a chain undone
/// from the middle.
#[tokio::test]
async fn a_chain_is_withdrawn_from_the_last_and_leaves_the_past_alone() {
    with_ledger(async |db| {
        db.seed(&[Row::Belief(Belief {
            id: "one",
            from: at("2026-02-01T00:00:00Z"),
            to: Some(at("2026-04-01T00:00:00Z")),
            ..Belief::default()
        })])
        .await;
        let ledger = db.ledger();
        let ctx = human("a");
        let one = mem("one");
        let mut history = Vec::new();
        let now = async || (db.head().await, believed(db, None).await);
        history.push(now().await);
        let first = end(&ledger, &ctx, &one, Some("two")).await;
        history.push(now().await);
        let two = first.successor.unwrap();
        let second = end(&ledger, &ctx, &two, Some("three")).await;
        history.push(now().await);
        let three = second.successor.unwrap();

        let err = ledger
            .withdraw(&ctx, first.edge.as_str(), None)
            .await
            .unwrap_err();
        Refusal::Refused("id", "in force").assert_is("from the middle", &err);

        let reply = ledger
            .withdraw(&ctx, second.edge.as_str(), None)
            .await
            .unwrap();
        history.push(now().await);
        assert_eq!(
            (&reply.edge, reply.kind),
            (&second.edge, WithdrawnKind::Ending)
        );
        assert_eq!(reply.restored, Some(two.clone()));
        let (ended, end_of_three) = reply.ended_successor.expect("three ends");
        assert_eq!(ended, three);
        assert_eq!(history[3].1, history[1].1, "as before the second ending");

        // The successor of the first ending has only a withdrawn one, so it can go too.
        let reply = ledger
            .withdraw(&ctx, first.edge.as_str(), None)
            .await
            .unwrap();
        history.push(now().await);
        assert_eq!(reply.restored, Some(one.clone()));
        assert_eq!(history[4].1, history[0].1, "as before the first ending");

        // The ending that a withdrawal writes is an ordinary one, and so is a belief that
        // was brought back.
        let reply = ledger
            .withdraw(&ctx, end_of_three.as_str(), None)
            .await
            .unwrap();
        history.push(now().await);
        assert_eq!(reply.restored, Some(three.clone()));
        assert_eq!(reply.ended_successor, None);
        let holding = db.believed(at(RUN_TIME), None).await;
        assert_eq!(holding, BTreeSet::from(["one".into(), three.0.clone()]));
        end(&ledger, &ctx, &one, None).await;
        history.push(now().await);
        assert_eq!(
            db.believed(at(RUN_TIME), None).await,
            BTreeSet::from([three.0])
        );

        for (head, then) in &history {
            assert_eq!(&believed(db, *head).await, then, "as of {head:?}");
        }
    })
    .await;
}

/// The stub embedder under the name of another model, ready or not.
struct Renamed {
    stub: StubEmbedder,
    ready: bool,
}

impl Renamed {
    fn new(ready: bool) -> Arc<Self> {
        let stub = StubEmbedder::default_dim();
        Arc::new(Self { stub, ready })
    }
}

impl Embedder for Renamed {
    fn model_id(&self) -> &str {
        "renamed"
    }

    fn dim(&self) -> usize {
        self.stub.dim()
    }

    fn embed_query(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.stub.embed_query(text)
    }

    fn embed_document(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.stub.embed_document(text)
    }

    fn is_ready(&self) -> bool {
        self.ready
    }
}

/// catches: a belief brought back that recall cannot find, a successor that an agent ended left
/// for recall to compare, an embedding paid for that is already there, and a withdrawal lost
/// for want of one.
#[tokio::test]
async fn a_belief_brought_back_gets_its_embedding_again() {
    with_ledger(async |db| {
        let embedder = CountingEmbedder::new();
        let ledger = Ledger::new(db.store.clone(), Some(embedder.clone()));
        let renamed = |ready| Ledger::new(db.store.clone(), Some(Renamed::new(ready)));
        let model = Some(embedder.model_id().to_string());
        let other = Some("renamed".to_string());
        let ctx = agent("a");
        let later = Some(at("2099-01-01T00:00:00Z"));
        // (case, the withdrawing ledger, effective time, embeddings by `embedder`, the pair)
        for (case, by, effective_at, embedded, pair) in [
            ("removed", &ledger, None, 1, model.clone()),
            ("kept", &ledger, later, 0, model.clone()),
            (
                "kept from another model",
                &renamed(true),
                later,
                0,
                other.clone(),
            ),
            ("removed, another model", &renamed(true), None, 0, other),
            ("not ready", &renamed(false), None, 0, None),
            ("kept, not ready", &renamed(false), later, 0, model),
            ("no embedder", &db.ledger(), None, 0, None),
        ] {
            let old = ledger.assert(&ctx, draft(&ctx, case, &[])).await.unwrap();
            let request = EndRequest {
                id: old.clone(),
                successor: Some(draft(&ctx, "the successor", &[])),
                effective_at,
                same_claim: false,
                reason: None,
                max_tier: None,
            };
            let ended = ledger.end(&ctx, request).await.unwrap();
            let successor = ended.successor.unwrap();
            assert!(db.embedding_model(&successor).await.is_some(), "{case}");

            let before = embedder.embedded();
            by.withdraw(&ctx, ended.edge.as_str(), None)
                .await
                .unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(embedder.embedded(), before + embedded, "{case}");
            assert_eq!(db.embedding_model(&old).await, pair, "{case}");
            assert_eq!(db.embedding_model(&successor).await, None, "{case}");
        }
    })
    .await;
}

/// catches: a successor that a person gave up stripped of the embedding that warns who says it
/// again, and an embedding paid for a retracted belief that still has its own.
#[tokio::test]
async fn a_person_who_brings_a_belief_back_retracts_its_successor() {
    with_ledger(async |db| {
        let embedder = CountingEmbedder::new();
        let ledger = Ledger::new(db.store.clone(), Some(embedder.clone()));
        let ctx = human("a");
        let old = ledger.assert(&ctx, draft(&ctx, "old", &[])).await.unwrap();
        let request = EndRequest {
            id: old.clone(),
            successor: Some(draft(&ctx, "new", &[])),
            effective_at: None,
            same_claim: false,
            reason: None,
            max_tier: None,
        };
        let ended = ledger.end(&ctx, request).await.unwrap();
        let successor = ended.successor.unwrap();

        let before = embedder.embedded();
        let edge = ended.edge.as_str();
        ledger.withdraw(&ctx, edge, None).await.unwrap();
        assert_eq!(embedder.embedded(), before);
        let model = Some(embedder.model_id().to_string());
        assert_eq!(db.embedding_model(&old).await, model);
        assert_eq!(db.embedding_model(&successor).await, model);
    })
    .await;
}

/// catches: a withdrawal that commits although, after its checks, another process ended the
/// successor, which would then have two endings, or withdrew the same edge.
#[tokio::test]
async fn a_withdrawal_overtaken_by_another_write_is_checked_again() {
    with_ledger(async |db| {
        let ctx = human("a");
        for (case, word) in [("ended", "in force"), ("withdrawn", "already withdrawn")] {
            db.seed_beliefs(&[case]).await;
            let ending = end(&db.ledger(), &ctx, &mem(case), Some("successor")).await;
            let (edge, successor) = (ending.edge.clone(), ending.successor.unwrap());
            let other = Arc::new(Ledger::new(db.other_store(), None));
            let overtaking = rival(move || {
                let (other, edge, successor) =
                    (Arc::clone(&other), edge.clone(), successor.clone());
                async move {
                    let ctx = human("rival");
                    if case == "ended" {
                        end(&other, &ctx, &successor, None).await;
                    } else {
                        other.withdraw(&ctx, edge.as_str(), None).await.unwrap();
                    }
                }
            });
            let store = RivalStore::new(db.other_store(), Moment::BeforeBatch, 1, overtaking);
            let before = db.counts().await;
            let err = Ledger::new(store.clone(), None)
                .withdraw(&ctx, ending.edge.as_str(), None)
                .await
                .unwrap_err();
            Refusal::Refused("id", word).assert_is(case, &err);
            assert_eq!(store.batches(), 1, "{case}");
            let after = db.counts().await;
            assert_eq!(
                after.edges,
                before.edges + 1,
                "{case}: the rival's ending alone"
            );
        }
    })
    .await;
}

/// Uses belief `id` in every role a belief can play and no operation of the test gives it.
async fn put_to_use(db: &Db, id: &str, tag: &str) {
    let name = |what: &str| format!("{tag}-{what}");
    let [user, other, recall, anomaly] = ["user", "other", "recall", "anomaly"].map(name);
    let [rests, rested, claims, gone] = ["rests", "rested", "claims", "gone"].map(name);
    let by = by("b");
    db.seed_beliefs(&[&user, &other]).await;
    db.seed(&[
        Row::Derivation {
            derived: &user,
            sources: &[id],
        },
        Row::RestsOn {
            edge: &rests,
            by,
            resting: id,
            assumption: &user,
        },
        Row::RestsOn {
            edge: &rested,
            by,
            resting: &user,
            assumption: id,
        },
        Row::Contradiction {
            edge: &claims,
            by,
            anomaly: &anomaly,
            claims: &[id, &user],
        },
        Row::Retrieval {
            id: &recall,
            by,
            surfaced: &[id],
        },
        Row::Ending {
            edge: &gone,
            by,
            ended: id,
            successor: Some(&other),
            effective_at: None,
            same_claim: false,
        },
        Row::Withdrawal { edge: &gone, by },
    ])
    .await;
}

/// catches: a relation of the ledger's own taken for an extension's, which would refuse to
/// replace or bring back beliefs that are merely in use.
#[tokio::test]
async fn the_ledgers_own_edges_are_no_extensions() {
    with_ledger(async |db| {
        db.seed_beliefs(&["old"]).await;
        put_to_use(db, "old", "old").await;
        let ctx = human("a");
        ctx.push_retrieval(mem("old-recall"), HashSet::from(["old".into()]));
        let request = EndRequest {
            id: mem("old"),
            successor: Some(draft(&ctx, "new", &[&mem("old")])),
            effective_at: None,
            same_claim: false,
            reason: None,
            max_tier: None,
        };
        let ended = db
            .ledger()
            .end(&ctx, request)
            .await
            .expect("the end of a belief in use");
        put_to_use(db, ended.successor.unwrap().as_str(), "new").await;
        db.ledger()
            .withdraw(&ctx, ended.edge.as_str(), None)
            .await
            .expect("the withdrawal of an ending whose successor is in use");
    })
    .await;
}
