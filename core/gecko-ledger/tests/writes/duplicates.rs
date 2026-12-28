//! Near duplicates and `replaces` (SPEC 4.5).

use std::sync::Arc;

use gecko_extension_api::ledger::{
    ActorClass, AssertRequest, Asserted, Audience, CallOutcome, Draft, EndRequest, NearDuplicates,
    Retraction,
};
use gecko_extension_api::{EndedBelief, EndedState, EpistemicError, MemId};
use gecko_ledger::{Ledger, Thresholds};

use crate::common::angle::{AngleEmbedder, MODEL, QUERY};
use crate::common::refusal::Refusal;
use crate::common::rival::{Moment, RivalStore, rival};
use crate::common::seed::{Belief, CREATED, Row, by, mem};
use crate::common::{
    CountingEmbedder, Db, RUN_TIME, agent, at, call, draft, host, human, with_ledger,
};

fn request(draft: Draft) -> AssertRequest {
    AssertRequest {
        draft,
        ..AssertRequest::default()
    }
}

fn duplicates(asserted: Asserted) -> NearDuplicates {
    match asserted {
        Asserted::NearDuplicates(duplicates) => duplicates,
        other => panic!("expected near duplicates, got {other:?}"),
    }
}

fn written(asserted: Asserted) -> MemId {
    match asserted {
        Asserted::Written(id) => id,
        other => panic!("expected a new belief, got {other:?}"),
    }
}

/// Beliefs as similar to [`QUERY`] as given, of which "hidden", "over" and "ended", by an agent,
/// are what they say.
async fn seed(db: &Db, similarities: &[(&str, f64)]) {
    let mut rows: Vec<Row<'_>> = similarities
        .iter()
        .map(|(id, _)| {
            let plain = Belief {
                id,
                ..Belief::default()
            };
            Row::Belief(match *id {
                "hidden" => Belief {
                    visibility: Audience::Private,
                    ..plain
                },
                "over" => Belief {
                    to: Some(at(RUN_TIME)),
                    ..plain
                },
                _ => plain,
            })
        })
        .collect();
    if similarities.iter().any(|(id, _)| *id == "ended") {
        rows.push(Row::Ending {
            edge: "e1",
            by: by("seeder").class(ActorClass::Agent),
            ended: "ended",
            successor: None,
            effective_at: None,
            same_claim: false,
        });
    }
    db.seed(&rows).await;
    db.embed(MODEL, similarities).await;
}

/// catches: near duplicates out of order or below the threshold, one that is over, one hidden
/// from the caller told of, and an answer that wrote something or lost what the run holds.
#[tokio::test]
async fn near_duplicates_are_returned_and_nothing_is_written() {
    with_ledger(async |db| {
        seed(
            db,
            &[
                ("close", 0.93),
                ("same-b", 0.99),
                ("same-a", 0.99),
                ("apart", 0.91),
                ("hidden", 1.0),
                ("ended", 1.0),
                ("over", 1.0),
            ],
        )
        .await;
        let ledger = db.ledger_with(&[("unlike", -0.5)]);
        let ctx = agent("a");
        let observed = ctx.push_observation(call(CallOutcome::Ok));
        let new = || draft(&ctx, QUERY, &[&observed]);
        let before = db.counts().await;

        let found = duplicates(ledger.assert_request(&ctx, request(new())).await.unwrap());
        let expected = [("same-a", 0.99), ("same-b", 0.99), ("close", 0.93)];
        assert_eq!(found.beliefs.len(), expected.len(), "{found:?}");
        for (duplicate, (id, similarity)) in found.beliefs.iter().zip(expected) {
            assert_eq!((duplicate.id.as_str(), duplicate.text.as_str()), (id, id));
            assert!((duplicate.similarity - similarity).abs() < 1e-5);
        }
        assert!(!found.more);
        assert_eq!(db.counts().await, before);
        assert_eq!(ctx.observations().len(), 1, "it can still be cited");

        let strict = db
            .ledger_with(&[])
            .with_thresholds(Thresholds::new(-1.0, 0.98).unwrap());
        let found = duplicates(strict.assert_request(&ctx, request(new())).await.unwrap());
        assert_eq!(found.beliefs.len(), 2, "at least 0.98: {found:?}");

        // Written all the same when asked to, and by the form that never compares.
        let proceeding = AssertRequest {
            proceed: true,
            ..request(new())
        };
        written(ledger.assert_request(&ctx, proceeding).await.unwrap());
        assert!(ctx.observations().is_empty(), "written with the belief");
        ledger.assert(&ctx, draft(&ctx, QUERY, &[])).await.unwrap();
        assert_eq!(db.counts().await.items, before.items + 3);

        let observed = ctx.push_observation(call(CallOutcome::Ok));
        let unlike = request(draft(&ctx, "unlike", &[&observed]));
        written(ledger.assert_request(&ctx, unlike).await.unwrap());
        assert!(ctx.observations().is_empty(), "written with the belief");
    })
    .await;
}

/// catches: a belief just short of the threshold taken for a near duplicate, by the slack of the
/// search that finds it.
#[tokio::test]
async fn a_near_duplicate_is_held_to_every_decimal() {
    with_ledger(async |db| {
        seed(db, &[("near", 0.9205), ("short", 0.9195)]).await;
        let ctx = agent("a");
        let new = request(draft(&ctx, QUERY, &[]));
        let found = duplicates(db.ledger_with(&[]).assert_request(&ctx, new).await.unwrap());
        let ids: Vec<&str> = found.beliefs.iter().map(|b| b.id.as_str()).collect();
        assert_eq!(ids, ["near"]);
    })
    .await;
}

/// catches: a caller learning of a belief hidden from them, by a duplicate, by the flag for
/// more, or by a draft that is not written.
#[tokio::test]
async fn a_hidden_near_duplicate_is_not_told_of() {
    with_ledger(async |db| {
        seed(db, &[("hidden", 1.0)]).await;
        let ledger = db.ledger_with(&[]);
        let ctx = human("a");
        let first = written(
            ledger
                .assert_request(&ctx, request(draft(&ctx, QUERY, &[])))
                .await
                .unwrap(),
        );
        let new = || request(draft(&ctx, QUERY, &[]));
        let found = duplicates(ledger.assert_request(&ctx, new()).await.unwrap());
        assert_eq!(found.beliefs[0].id, first);

        // Ten at most are named.
        for named in 2..=11 {
            let proceeding = AssertRequest {
                proceed: true,
                ..new()
            };
            written(ledger.assert_request(&ctx, proceeding).await.unwrap());
            let found = duplicates(ledger.assert_request(&ctx, new()).await.unwrap());
            assert_eq!(
                (found.beliefs.len(), found.more),
                (named.min(10), named > 10)
            );
        }
    })
    .await;
}

/// catches: a draft that is refused, answered with what resembles it instead of its refusal.
#[tokio::test]
async fn a_refused_draft_is_not_compared() {
    with_ledger(async |db| {
        seed(db, &[("same", 1.0)]).await;
        let ledger = db.ledger_with(&[]);
        let ctx = agent("a");
        let certain = Draft {
            confidence: Some(1.0),
            ..draft(&ctx, QUERY, &[])
        };
        for (case, refused, expected) in [
            (
                "evidence that is not there",
                draft(&ctx, QUERY, &[&mem("nowhere")]),
                Refusal::NotFound("evidence", "nowhere"),
            ),
            (
                "certain without a receipt",
                certain,
                Refusal::Refused("confidence", "confidence"),
            ),
        ] {
            let err = ledger.assert_request(&ctx, request(refused)).await;
            expected.assert_is(case, &err.unwrap_err());
        }
    })
    .await;
}

/// catches: an embedder whose similarities mean nothing holding back a belief.
#[tokio::test]
async fn a_stand_in_embedder_finds_no_near_duplicates() {
    with_ledger(async |db| {
        let ledger = Ledger::new(db.store.clone(), Some(CountingEmbedder::new()));
        let ctx = human("a");
        for _ in 0..2 {
            let new = request(draft(&ctx, "the same text", &[]));
            written(ledger.assert_request(&ctx, new).await.unwrap());
        }
    })
    .await;
}

/// catches: a near duplicate that another process wrote after the check, looked for on a
/// snapshot older than the one the write goes by.
#[tokio::test]
async fn a_near_duplicate_written_meanwhile_is_noticed() {
    with_ledger(async |db| {
        let embedder = AngleEmbedder::new([]);
        let other = Arc::new(Ledger::new(db.other_store(), Some(embedder.clone())));
        let overtaking = rival(move || {
            let other = Arc::clone(&other);
            async move {
                let ctx = human("rival");
                let theirs = Draft {
                    visibility: Some(Audience::Team),
                    ..draft(&ctx, QUERY, &[])
                };
                other.assert(&ctx, theirs).await.unwrap();
            }
        });
        let store = RivalStore::new(db.store.clone(), Moment::BeforeBatch, 1, overtaking);
        let ctx = human("a");
        let new = request(draft(&ctx, QUERY, &[]));
        let ledger = Ledger::new(store, Some(embedder));
        let found = duplicates(ledger.assert_request(&ctx, new).await.unwrap());
        assert_eq!(found.beliefs.len(), 1);
    })
    .await;
}

/// catches: `replaces` that writes the new belief beside the old one, in a batch of its own,
/// without a rule of `end`, or held back because the two are alike.
#[tokio::test]
async fn a_replacement_ends_the_old_belief_in_the_same_batch() {
    with_ledger(async |db| {
        seed(db, &[("old", 1.0)]).await;
        let store = RivalStore::new(db.store.clone(), Moment::BeforeBatch, 0, rival(|| async {}));
        let ledger = Ledger::new(store.clone(), Some(AngleEmbedder::new([])));
        let ctx = human("a");
        let replacing = |draft| AssertRequest {
            replaces: Some(mem("old")),
            ..request(draft)
        };

        let before = db.counts().await;
        let low = agent("a");
        for (case, ctx, req, expected) in [
            (
                "both",
                &ctx,
                AssertRequest {
                    proceed: true,
                    ..replacing(draft(&ctx, QUERY, &[]))
                },
                Refusal::Invalid("proceed"),
            ),
            (
                "the host",
                &host("a"),
                replacing(draft(&ctx, QUERY, &[])),
                Refusal::Invalid("observations only"),
            ),
            (
                "above the cap",
                &low,
                replacing(draft(&low, QUERY, &[])),
                Refusal::Denied("user-stated"),
            ),
        ] {
            let err = ledger.assert_request(ctx, req).await.unwrap_err();
            expected.assert_is(case, &err);
        }
        assert_eq!((db.counts().await, store.batches()), (before, 0));

        let asserted = ledger
            .assert_request(&ctx, replacing(draft(&ctx, QUERY, &[])))
            .await
            .unwrap();
        let Asserted::Replaced(ended) = asserted else {
            panic!("expected a replacement, got {asserted:?}");
        };
        assert_eq!((ended.id.as_str(), ended.effective_at), ("old", None));
        let new = ended.successor.unwrap();
        assert_eq!(store.batches(), 1);
        assert_eq!(
            db.believed(at(RUN_TIME), None).await,
            [new.0.clone()].into()
        );

        let again = ledger
            .assert_request(&ctx, replacing(draft(&ctx, QUERY, &[])))
            .await;
        let err: EpistemicError = again.unwrap_err();
        Refusal::Ended(EndedBelief {
            id: mem("old"),
            state: EndedState::Superseded {
                successor: Some(new),
            },
            edge: Some(ended.edge),
            effective_at: None,
        })
        .assert_is("again", &err);
    })
    .await;
}

fn ending<'a>(ended: &'a str, successor: Option<&'a str>) -> Row<'a> {
    Row::Ending {
        edge: ended,
        by: by("person"),
        ended,
        successor,
        effective_at: None,
        same_claim: false,
    }
}

/// catches: an agent not told that a person retracted what it is about to say, or told so of a
/// belief that was true once, that was only reworded, that an agent ended, whose ending was
/// undone or that it cannot see; a hidden successor named; and a person held back by a
/// retraction.
#[tokio::test]
async fn an_agent_is_told_what_a_person_retracted() {
    with_ledger(async |db| {
        let beliefs = [
            ("retracted", 0.99),
            ("replaced", 0.98),
            ("replaced-unseen", 0.97),
            ("undone", 0.96),
            ("holds", 0.95),
            ("dated", 1.0),
            ("reworded", 1.0),
            ("by-an-agent", 1.0),
            ("private", 1.0),
            ("unlike", 0.91),
            ("next", 0.5),
            ("next-unseen", 0.5),
        ];
        let mut rows: Vec<Row<'_>> = beliefs
            .iter()
            .map(|(id, _)| {
                let unseen = ["private", "next-unseen"].contains(id);
                Row::Belief(Belief {
                    id,
                    visibility: if unseen {
                        Audience::Private
                    } else {
                        Audience::Team
                    },
                    ..Belief::default()
                })
            })
            .collect();
        rows.extend([
            ending("retracted", None),
            ending("replaced", Some("next")),
            ending("replaced-unseen", Some("next-unseen")),
            ending("undone", None),
            Row::Withdrawal {
                edge: "undone",
                by: by("person"),
            },
            Row::Ending {
                edge: "dated",
                by: by("person"),
                ended: "dated",
                successor: None,
                effective_at: Some(at("2026-02-01T00:00:00Z")),
                same_claim: false,
            },
            Row::Ending {
                edge: "reworded",
                by: by("person"),
                ended: "reworded",
                successor: Some("next"),
                effective_at: None,
                same_claim: true,
            },
            Row::Ending {
                edge: "by-an-agent",
                by: by("person").class(ActorClass::Agent),
                ended: "by-an-agent",
                successor: None,
                effective_at: None,
                same_claim: false,
            },
            ending("private", None),
            ending("unlike", None),
        ]);
        db.seed(&rows).await;
        db.embed(MODEL, &beliefs).await;
        let ledger = db.ledger_with(&[]);

        let retraction = |edge: &str, successor: Option<&str>| {
            Some(Retraction {
                edge: edge.into(),
                ender: "person".into(),
                at: at(CREATED),
                reason: None,
                successor: successor.map(mem),
            })
        };
        let holding = [("undone", None), ("holds", None)];
        let told = [
            ("retracted", retraction("retracted", None)),
            ("replaced", retraction("replaced", Some("next"))),
            ("replaced-unseen", retraction("replaced-unseen", None)),
        ];
        let before = db.counts().await;
        for (ctx, expected) in [
            (human("a"), holding.to_vec()),
            (agent("a"), told.into_iter().chain(holding).collect()),
        ] {
            let new = request(draft(&ctx, QUERY, &[]));
            let found = duplicates(ledger.assert_request(&ctx, new).await.unwrap());
            let found: Vec<(&str, Option<Retraction>)> = found
                .beliefs
                .iter()
                .map(|b| (b.id.as_str(), b.retracted.clone()))
                .collect();
            assert_eq!(found, expected, "{:?}", ctx.class);
        }
        assert_eq!(db.counts().await, before);

        let ctx = agent("a");
        let proceeding = AssertRequest {
            proceed: true,
            ..request(draft(&ctx, QUERY, &[]))
        };
        written(ledger.assert_request(&ctx, proceeding).await.unwrap());
    })
    .await;
}

/// catches: retracted beliefs left out of the ten at most or of the flag for more, and the two
/// kinds listed one after the other and not by similarity and then id.
#[tokio::test]
async fn retracted_and_holding_beliefs_share_one_list() {
    with_ledger(async |db| {
        let near = [
            ("a-holds", 0.99),
            ("b-retracted", 0.99),
            ("c-holds", 0.98),
            ("d-retracted", 0.97),
            ("e-holds", 0.965),
            ("f-retracted", 0.96),
            ("g-holds", 0.955),
            ("h-retracted", 0.95),
            ("i-holds", 0.945),
            ("j-retracted", 0.94),
        ];
        let expected: Vec<&str> = near.iter().map(|(id, _)| *id).collect();
        let seed = async |ids: &[(&str, f64)]| {
            let mut rows = Vec::new();
            for (id, _) in ids {
                rows.push(Row::Belief(Belief {
                    id,
                    ..Belief::default()
                }));
                if id.ends_with("retracted") {
                    rows.push(ending(id, None));
                }
            }
            db.seed(&rows).await;
            db.embed(MODEL, ids).await;
        };
        let ledger = db.ledger_with(&[]);
        let ctx = agent("a");
        for (more, seeded) in [(false, &near[..]), (true, &[("k-retracted", 0.93)][..])] {
            seed(seeded).await;
            let new = request(draft(&ctx, QUERY, &[]));
            let found = duplicates(ledger.assert_request(&ctx, new).await.unwrap());
            let ids: Vec<&str> = found.beliefs.iter().map(|b| b.id.as_str()).collect();
            assert_eq!((ids, found.more), (expected.clone(), more));
        }
    })
    .await;
}

/// catches: a warning lost with the embedding of the retracted belief, when it is ended or by
/// a rebuild, and a reason not passed on.
#[tokio::test]
async fn the_warning_outlives_the_retraction_and_a_rebuild() {
    with_ledger(async |db| {
        let ledger = db.ledger_with(&[]);
        let person = human("person");
        let theirs = Draft {
            visibility: Some(Audience::Team),
            ..draft(&person, QUERY, &[])
        };
        let id = ledger.assert(&person, theirs).await.unwrap();
        let retract = EndRequest {
            id: id.clone(),
            successor: None,
            effective_at: None,
            same_claim: false,
            reason: Some("it was a guess".into()),
            max_tier: None,
        };
        ledger.end(&person, retract).await.unwrap();
        for case in ["ended", "rebuilt"] {
            let ctx = agent("a");
            let new = request(draft(&ctx, QUERY, &[]));
            let found = duplicates(ledger.assert_request(&ctx, new).await.unwrap());
            let [told] = found.beliefs.as_slice() else {
                panic!("{case}: {found:?}");
            };
            let retraction = told.retracted.as_ref().expect(case);
            assert_eq!(
                (&told.id, retraction.reason.as_deref()),
                (&id, Some("it was a guess")),
                "{case}"
            );
            let now = ctx.occurred_at;
            ledger.rebuild_embeddings(false, now).await.unwrap();
        }
    })
    .await;
}
