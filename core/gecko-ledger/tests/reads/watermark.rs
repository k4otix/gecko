//! `knowledge_watermark` (SPEC 5.11).

use gecko_extension_api::ledger::{CallOutcome, EndRequest};
use gecko_ledger::reads::{KnowledgeWatermark, Measure, knowledge_watermark};

use crate::common::seed::{Row, by, mem};
use crate::common::{Db, call, draft, host, human, with_ledger};
use crate::views::write;

fn measures(w: &KnowledgeWatermark) -> [(&'static str, Measure); 7] {
    [
        ("beliefs", w.beliefs),
        ("endings", w.endings),
        ("withdrawals", w.withdrawals),
        ("rests_on", w.rests_on),
        ("anomalies", w.anomalies),
        ("episodes", w.episodes),
        ("bundles", w.bundles),
    ]
}

/// The last watermark read of a database.
struct Watched<'a> {
    db: &'a Db,
    last: KnowledgeWatermark,
}

impl Watched<'_> {
    /// Checks that since the last look each of `moved` grew by the count beside it and got a
    /// later stamp, and that nothing else changed.
    async fn expect(&mut self, what: &str, moved: &[(&str, u64)]) {
        let now = knowledge_watermark(&*self.db.store)
            .await
            .expect("a watermark");
        for ((name, before), (_, after)) in measures(&self.last).into_iter().zip(measures(&now)) {
            match moved.iter().find(|(moved, _)| *moved == name) {
                Some((_, by)) => {
                    assert_eq!(after.count, before.count + by, "{name} after {what}");
                    assert!(after.latest > before.latest, "{name} after {what}: {now:?}");
                }
                None => assert_eq!(after, before, "{name} after {what}"),
            }
        }
        self.last = now;
    }
}

/// catches: a kind of write that leaves the watermark where it was, so a client never reads
/// again, and a recall that moves it, so every client does.
#[tokio::test]
async fn the_watermark_moves_with_each_write_and_not_with_a_recall() {
    with_ledger(async |db| {
        let last = knowledge_watermark(&*db.store).await.expect("a watermark");
        for (name, measure) in measures(&last) {
            let none = Measure {
                count: 0,
                latest: None,
            };
            assert_eq!(measure, none, "{name} of an empty ledger");
        }
        let mut watched = Watched { db, last };
        let ledger = db.ledger();
        let ctx = human("ann");

        ledger.observe(&ctx, "seen", None).await.unwrap();
        watched.expect("observe", &[("episodes", 1)]).await;
        ledger
            .host_observe(&host("ann"), vec![call(CallOutcome::Ok)])
            .await
            .unwrap();
        watched.expect("host_observe", &[("episodes", 1)]).await;
        let a = ledger.assert(&ctx, draft(&ctx, "a", &[])).await.unwrap();
        watched.expect("assert", &[("beliefs", 1)]).await;
        let b = ledger.assert(&ctx, draft(&ctx, "b", &[&a])).await.unwrap();
        watched.expect("a citing assert", &[("beliefs", 1)]).await;
        ledger
            .rests_on(&ctx, &a, std::slice::from_ref(&b))
            .await
            .unwrap();
        watched.expect("rests_on", &[("rests_on", 1)]).await;
        ledger.contest(&ctx, &[a.clone(), b.clone()]).await.unwrap();
        watched.expect("contest", &[("anomalies", 1)]).await;
        let end = |successor| EndRequest {
            id: a.clone(),
            successor,
            effective_at: None,
            same_claim: false,
            reason: None,
            max_tier: None,
        };
        let ended = ledger.end(&ctx, end(None)).await.unwrap();
        watched.expect("end", &[("endings", 1)]).await;
        ledger
            .withdraw(&ctx, ended.edge.as_str(), None)
            .await
            .unwrap();
        watched.expect("withdraw", &[("withdrawals", 1)]).await;
        ledger
            .end(&ctx, end(Some(draft(&ctx, "c", &[]))))
            .await
            .unwrap();
        watched
            .expect("replace", &[("beliefs", 1), ("endings", 1)])
            .await;

        write(
            db,
            "insert $b isa bundle, has bundle-name \"docs\", has synced-at 2026-01-01T00:00:00;",
        )
        .await;
        watched.expect("a sync", &[("bundles", 1)]).await;
        write(
            db,
            "match $b isa bundle, has bundle-name \"docs\";
             update $b has synced-at 2026-01-02T00:00:00;",
        )
        .await;
        watched.expect("another sync", &[("bundles", 0)]).await;

        // It comes with a run, an actor and, being raw, a move of the head.
        let recall = Row::Retrieval {
            id: "recall",
            by: by("someone-new").created(crate::common::at("2030-01-01T00:00:00Z")),
            surfaced: &[b.as_str()],
        };
        db.seed(&[recall]).await;
        watched.expect("a recall", &[]).await;
        assert_eq!(
            db.created(&mem("recall")).await,
            crate::common::at("2030-01-01T00:00:00Z")
        );
    })
    .await;
}
