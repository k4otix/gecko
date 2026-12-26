//! Near duplicates and `replaces` (SPEC 4.5).

use std::sync::Arc;

use gecko_extension_api::ledger::{
    AssertRequest, Asserted, Audience, CallOutcome, Draft, NearDuplicates,
};
use gecko_extension_api::{EndedBelief, EndedState, EpistemicError, MemId};
use gecko_ledger::{Ledger, Thresholds};

use crate::common::angle::{AngleEmbedder, MODEL, QUERY};
use crate::common::refusal::Refusal;
use crate::common::rival::{Moment, RivalStore, rival};
use crate::common::seed::{Belief, Row, by, mem};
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

/// Beliefs as similar to [`QUERY`] as given, of which "hidden", "ended" and "over" are what
/// they say.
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
            by: by("seeder"),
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
                ("close", 0.96),
                ("same-b", 0.99),
                ("same-a", 0.99),
                ("apart", 0.94),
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
        let expected = [("same-a", 0.99), ("same-b", 0.99), ("close", 0.96)];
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
        })
        .assert_is("again", &err);
    })
    .await;
}
