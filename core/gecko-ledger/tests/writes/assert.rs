//! `assert` (SPEC 4.4 and 4.5).

use gecko_extension_api::ledger::{ActorClass, Audience, CallOutcome, Draft, Method};
use gecko_extension_api::{Embedder, EpistemicError, MemId};
use gecko_ledger::Ledger;
use gecko_semantic_index::StubEmbedder;
use serde_json::json;
use std::collections::HashSet;
use std::sync::Arc;

use crate::common::seed::{Belief, Row, by, mem};
use crate::common::{
    CountingEmbedder, Db, RUN_TIME, agent, at, call, datetime, draft, fresh, human, refusal_of,
    with_ledger,
};

/// catches: a belief stored with the wrong owner, run, window, source or stamp, and
/// evidence hidden from an actor that has no node yet.
#[tokio::test]
async fn assert_writes_one_belief_with_owner_run_and_derivation() {
    with_ledger(async |db| {
        let embedder = CountingEmbedder::new();
        let ledger = Ledger::new(db.store.clone(), Some(embedder.clone()));
        db.seed_beliefs(&["team"]).await;

        let ctx = fresh(ActorClass::Human);
        let first = ledger
            .assert(&ctx, draft(&ctx, "it rains", &[&mem("team")]))
            .await
            .unwrap();
        let episode = ledger.observe(&ctx, "a wet street", None).await.unwrap();
        let bounded = Draft {
            confidence: Some(0.75),
            valid_from: Some(at("2026-02-01T00:00:00Z")),
            valid_to: Some(at("2026-02-02T00:00:00Z")),
            visibility: Some(Audience::Team),
            ..draft(&ctx, "it rained", &[&episode, &first])
        };
        let second = ledger.assert(&ctx, bounded).await.unwrap();

        let stored = async |id: &MemId| {
            let docs = db
                .read(&format!(
                    "match $b isa belief, has concept-id \"{id}\";
                       $own isa ownership, links (owned: $b, owner: $ag);
                       source-link (memory: $b, origin: $run); $run isa doc-run;
                     fetch {{
                       \"text\": $b.title, \"method\": $b.method, \"confidence\": $b.confidence,
                       \"from\": $b.valid-from, \"to\": $b.valid-to, \"model\": $b.embedding-model,
                       \"owner\": $ag.agent-id, \"visibility\": $own.visibility,
                       \"run\": $run.run-id, \"actor\": $run.run-actor, \"class\": $run.actor-class,
                       \"kind\": $run.run-kind
                     }};"
                ))
                .await;
            assert_eq!(docs.len(), 1, "{id}: {docs:?}");
            docs[0].clone()
        };
        let expected = |text: &str, confidence, from: &str, to, visibility: &str| {
            json!({
                "text": text, "method": "human-assertion", "confidence": confidence,
                "from": from, "to": to, "model": embedder.model_id(),
                "owner": ctx.actor.as_str(), "visibility": visibility,
                "run": ctx.run_id.to_string(), "actor": ctx.actor.as_str(), "class": "human",
                "kind": "manual",
            })
        };
        assert!(RUN_TIME.starts_with("2026-03-10T00:00:00"));
        assert_eq!(
            stored(&first).await,
            expected(
                "it rains",
                json!(null),
                "2026-03-10T00:00:00.000000000",
                json!(null),
                "private"
            )
        );
        assert_eq!(
            stored(&second).await,
            expected(
                "it rained",
                json!(0.75),
                "2026-02-01T00:00:00.000000000",
                json!("2026-02-02T00:00:00.000000000"),
                "team"
            )
        );
        assert_eq!(sources(db, &first).await, HashSet::from([mem("team")]));
        assert_eq!(
            sources(db, &second).await,
            HashSet::from([episode, first.clone()])
        );
        assert!(db.created(&first).await < db.created(&second).await);
        let after = db.counts().await;
        assert_eq!(after.head, Some(db.created(&second).await));
        assert_eq!((after.items, after.derivations, after.runs), (4, 2, 2));
    })
    .await;
}

/// The sources belief `id` was derived from.
async fn sources(db: &Db, id: &MemId) -> HashSet<MemId> {
    db.read(&format!(
        "match $b isa belief, has concept-id \"{id}\"; derivation (derived: $b, source: $s);
           $s has concept-id $c;
         fetch {{ \"id\": $c }};"
    ))
    .await
    .iter()
    .map(|doc| mem(doc["id"].as_str().unwrap()))
    .collect()
}

/// catches: citation laundering, where an agent's belief gets the tier of a tool from a
/// failed call, from someone else's, or from one that only its source cites.
#[tokio::test]
async fn an_agents_method_follows_direct_ok_observations() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let ctx = agent("a");
        let ok = ctx.push_observation(call(CallOutcome::Ok));
        let failed = ctx.push_observation(call(CallOutcome::Error));
        let seeded = |id, actor, outcome| Row::Observation {
            id,
            by: by(actor),
            outcome,
        };
        db.seed(&[
            seeded("stored-ok", "a", CallOutcome::Ok),
            seeded("stored-error", "a", CallOutcome::Error),
            seeded("anothers", "b", CallOutcome::Ok),
        ])
        .await;
        let direct = ledger
            .assert(&ctx, draft(&ctx, "direct", &[&ok]))
            .await
            .unwrap();
        assert_eq!(db.method(&direct).await, Method::ExternalTool);

        let (stored_ok, stored_error) = (mem("stored-ok"), mem("stored-error"));
        for (case, evidence, method) in [
            ("none", vec![], Method::LlmSynthesis),
            ("a failed call", vec![&failed], Method::LlmSynthesis),
            (
                "a stored failed call",
                vec![&stored_error],
                Method::LlmSynthesis,
            ),
            ("through a belief", vec![&direct], Method::LlmSynthesis),
            ("a stored call", vec![&stored_ok], Method::ExternalTool),
            (
                "one of several",
                vec![&failed, &direct, &stored_ok],
                Method::ExternalTool,
            ),
        ] {
            let id = ledger
                .assert(&ctx, draft(&ctx, case, &evidence))
                .await
                .unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(db.method(&id).await, method, "{case}");
        }

        let anothers = mem("anothers");
        let err = ledger
            .assert(&ctx, draft(&ctx, "another's", &[&anothers]))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, EpistemicError::NotFound { field: "evidence", ids, .. }
                if ids.iter().eq([&anothers])),
            "{err:?}"
        );

        // Only what an agent concluded has to leave room for doubt.
        let certain = |evidence: &[&MemId]| Draft {
            confidence: Some(1.0),
            ..draft(&ctx, "certain", evidence)
        };
        let err = ledger.assert(&ctx, certain(&[&failed])).await.unwrap_err();
        assert!(
            matches!(
                &err,
                EpistemicError::Refused {
                    field: "confidence",
                    ended: None,
                    ..
                }
            ),
            "{err:?}"
        );
        ledger.assert(&ctx, certain(&[&stored_ok])).await.unwrap();
    })
    .await;
}

/// catches: an observation written twice, written before anything cites it, or kept in the
/// run after it is stored.
#[tokio::test]
async fn a_cited_observation_is_persisted_once_and_uncited_ones_never() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let ctx = agent("a");
        let cited = ctx.push_observation(call(CallOutcome::Ok));
        let uncited = ctx.push_observation(call(CallOutcome::Ok));
        let observations = async || {
            db.read(
                "match $o isa observation, has concept-id $c;
                   $own isa ownership, links (owned: $o, owner: $ag);
                   source-link (memory: $o, origin: $run); $run isa doc-run;
                 fetch {
                   \"id\": $c, \"owner\": $ag.agent-id, \"visibility\": $own.visibility,
                   \"run\": $run.run-id, \"extension\": $o.call-extension, \"function\": $o.call-function,
                   \"outcome\": $o.call-outcome, \"size\": $o.result-size,
                   \"args\": $o.args-digest, \"result\": $o.result-digest,
                   \"summary\": $o.call-summary, \"event\": $o.event-time
                 };",
            )
            .await
        };

        ledger
            .assert(&ctx, draft(&ctx, "nothing", &[]))
            .await
            .unwrap();
        assert_eq!(observations().await, Vec::<serde_json::Value>::new());

        let first = ledger
            .assert(&ctx, draft(&ctx, "first", &[&cited]))
            .await
            .unwrap();
        let stored = observations().await;
        assert_eq!(stored.len(), 1, "{stored:?}");
        let expected = [
            ("id", json!(cited.as_str())),
            ("owner", json!("a")),
            ("visibility", json!("private")),
            ("run", json!(ctx.run_id.to_string())),
            ("extension", json!("probe")),
            ("function", json!("check")),
            ("outcome", json!("ok")),
            ("size", json!(42)),
            ("args", json!("sha256:a")),
            ("result", json!("sha256:r")),
            ("summary", json!("{\"tests\":3}")),
        ];
        for (field, value) in expected {
            assert_eq!(stored[0][field], value, "{field}");
        }
        assert_eq!(datetime(&stored[0]["event"]), ctx.occurred_at);
        assert_eq!(db.created(&cited).await, db.created(&first).await);
        let pending: Vec<MemId> = ctx.observations().into_iter().map(|o| o.id).collect();
        assert_eq!(pending, [uncited], "the stored one is held no longer");

        let second = ledger
            .assert(&ctx, draft(&ctx, "second", &[&cited]))
            .await
            .unwrap();
        assert_eq!(observations().await, stored);
        assert_eq!(sources(db, &second).await, HashSet::from([cited]));
    })
    .await;
}

/// catches: a refusal that tells a caller which ids exist, by its text, its field or how
/// many ids it lists.
#[tokio::test]
async fn hidden_and_missing_evidence_are_refused_alike() {
    with_ledger(async |db| {
        db.seed(&[
            Row::Belief(Belief {
                id: "hidden",
                visibility: Audience::Private,
                ..Belief::default()
            }),
            Row::Episode {
                id: "hidden-episode",
                by: by("b"),
            },
        ])
        .await;
        db.seed_beliefs(&["x", "y"]).await;
        db.seed(&[
            Row::Contradiction {
                edge: "c",
                by: by("a"),
                anomaly: "own-anomaly",
                claims: &["x", "y"],
            },
            Row::Retrieval {
                id: "own-retrieval",
                by: by("a"),
                surfaced: &["x"],
            },
        ])
        .await;
        let ledger = db.ledger();
        for ctx in [human("a"), agent("a")] {
            let refusal = async |id: &MemId| {
                let err = ledger
                    .assert(&ctx, draft(&ctx, "t", &[&mem("x"), id]))
                    .await
                    .unwrap_err();
                assert!(
                    matches!(&err, EpistemicError::NotFound { field: "evidence", ids, .. }
                        if ids.iter().eq([id])),
                    "{err:?}"
                );
                refusal_of(&err, id)
            };
            let missing = refusal(&mem("missing")).await;
            for hidden in ["hidden", "hidden-episode", "own-anomaly", "own-retrieval"] {
                assert_eq!(refusal(&mem(hidden)).await, missing, "{hidden}");
            }
        }

        // Several are all named, in the caller's order.
        let ctx = agent("a");
        let (hidden, missing) = (mem("hidden"), mem("missing"));
        let evidence = [&missing, &mem("x"), &hidden];
        let err = ledger
            .assert(&ctx, draft(&ctx, "t", &evidence))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, EpistemicError::NotFound { ids, .. }
                if ids.iter().eq([&missing, &hidden])),
            "{err:?}"
        );
    })
    .await;
}

/// catches: a refused call that leaves its actor's node, its run or a cited observation
/// behind, moves the head, or pays for an embedding.
#[tokio::test]
async fn a_refused_assert_writes_nothing() {
    with_ledger(async |db| {
        let embedder = CountingEmbedder::new();
        let ledger = Ledger::new(db.store.clone(), Some(embedder.clone()));
        let before = db.counts().await;
        let ctx = fresh(ActorClass::Agent);
        let ok = ctx.push_observation(call(CallOutcome::Ok));
        let failed = ctx.push_observation(call(CallOutcome::Error));
        let named = Draft {
            method: Some(Method::ExternalTool),
            ..draft(&ctx, "names a method", &[&ok])
        };
        let certain = Draft {
            confidence: Some(1.0),
            ..draft(&ctx, "too sure", &[&failed])
        };
        let unfounded = draft(&ctx, "cites nothing", &[&ok, &mem("missing")]);
        let err = ledger.assert(&ctx, named).await.unwrap_err();
        assert!(matches!(err, EpistemicError::InvalidInput(_)), "{err:?}");
        let err = ledger.assert(&ctx, certain).await.unwrap_err();
        assert!(
            matches!(
                err,
                EpistemicError::Refused {
                    field: "confidence",
                    ..
                }
            ),
            "{err:?}"
        );
        let err = ledger.assert(&ctx, unfounded).await.unwrap_err();
        assert!(matches!(err, EpistemicError::NotFound { .. }), "{err:?}");
        assert_eq!(db.counts().await, before);
        assert_eq!(embedder.embedded(), 0);
        assert_eq!(ctx.observations().len(), 2, "both can still be cited");
    })
    .await;
}

/// catches: a belief not linked to the recall that surfaced what it cites, or linked to one
/// that did not.
#[tokio::test]
async fn a_belief_is_linked_to_the_recalls_it_drew_on() {
    with_ledger(async |db| {
        db.seed_beliefs(&["x", "y"]).await;
        let recall = |id, surfaced| Row::Retrieval {
            id,
            by: by("a"),
            surfaced,
        };
        db.seed(&[
            recall("of-x", &["x"]),
            recall("of-both", &["x", "y"]),
            recall("of-y", &["y"]),
        ])
        .await;
        let ctx = agent("a");
        for (retrieval, surfaced) in [
            ("of-x", &["x"][..]),
            ("of-both", &["x", "y"]),
            ("of-y", &["y"]),
        ] {
            let surfaced = surfaced.iter().map(|id| (*id).into()).collect();
            ctx.push_retrieval(mem(retrieval), surfaced);
        }
        let id = db
            .ledger()
            .assert(&ctx, draft(&ctx, "t", &[&mem("x")]))
            .await
            .unwrap();
        let mut linked: Vec<String> = db
            .read(&format!(
                "match $b isa belief, has concept-id \"{id}\";
                   informs-synthesis (synthesized: $b, retrieval: $r); $r has concept-id $c;
                 fetch {{ \"id\": $c }};"
            ))
            .await
            .iter()
            .map(|doc| doc["id"].as_str().unwrap().to_string())
            .collect();
        linked.sort();
        assert_eq!(linked, ["of-both", "of-x"]);
    })
    .await;
}

/// An embedder that cannot embed, in one of four ways.
#[derive(Debug, Clone, Copy)]
enum Broken {
    NotReady,
    Fails,
    Panics,
    TooNarrow,
}

impl Embedder for Broken {
    fn model_id(&self) -> &str {
        "broken"
    }

    fn dim(&self) -> usize {
        1024
    }

    fn embed_query(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.embed_document(text)
    }

    fn embed_document(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        match self {
            Self::NotReady => StubEmbedder::default_dim().embed_document(text),
            Self::Fails => Err(EpistemicError::Embedding("no".into())),
            Self::Panics => panic!("the embedder panics"),
            Self::TooNarrow => StubEmbedder::new(8).embed_document(text),
        }
    }

    fn is_ready(&self) -> bool {
        !matches!(self, Self::NotReady)
    }
}

/// catches: a belief lost because its embedding, which can be rebuilt, could not be had.
#[tokio::test]
async fn an_embedder_that_cannot_embed_refuses_nothing() {
    with_ledger(async |db| {
        let ctx = human("a");
        for broken in [
            Broken::NotReady,
            Broken::Fails,
            Broken::Panics,
            Broken::TooNarrow,
        ] {
            let ledger = Ledger::new(db.store.clone(), Some(Arc::new(broken)));
            ledger
                .assert(&ctx, draft(&ctx, "t", &[]))
                .await
                .unwrap_or_else(|e| panic!("{broken:?}: {e}"));
        }
        assert_eq!(db.counts().await.items, 4);
        let embedded = db
            .read("match $b isa belief, has embedding-model $m; fetch { \"m\": $m };")
            .await;
        assert_eq!(embedded, Vec::<serde_json::Value>::new());
    })
    .await;
}
