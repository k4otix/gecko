//! `observe` (SPEC 4.2).

use std::sync::Arc;

use gecko_extension_api::EpistemicError;
use gecko_extension_api::ledger::{ActorClass, Candidate, IngestRequest, Message};
use gecko_ledger::Ledger;
use serde_json::json;

use crate::common::rival::{RivalClock, rival};
use crate::common::{RUN_TIME, agent, at, fresh, host, with_ledger};

/// catches: an episode others can see, one that takes the wrong time, or one that moves the
/// head and so makes every concurrent writer start again.
#[tokio::test]
async fn observe_writes_a_private_episode_and_leaves_the_head() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let before = db.counts().await;
        let ctx = agent("a");
        let now = ledger.observe(&ctx, "it rained", None).await.unwrap();
        let earlier = at("2026-02-01T00:00:00Z");
        let then = ledger.observe(&ctx, "it froze", Some(earlier)).await.unwrap();

        for (id, text, event_time) in [(&now, "it rained", at(RUN_TIME)), (&then, "it froze", earlier)] {
            let docs = db
                .read(&format!(
                    "match $x isa! episode, has concept-id \"{id}\", has title $t, has event-time $e;
                       $own isa ownership, links (owned: $x, owner: $ag), has visibility $v;
                       $ag has agent-id $a;
                       source-link (memory: $x, origin: $run); $run isa doc-run, has run-id $r;
                     fetch {{ \"text\": $t, \"event\": $e, \"visibility\": $v, \"owner\": $a, \"run\": $r }};"
                ))
                .await;
            assert_eq!(
                docs,
                [json!({
                    "text": text,
                    "event": event_time.format("%Y-%m-%dT%H:%M:%S%.9f").to_string(),
                    "visibility": "private",
                    "owner": "a",
                    "run": ctx.run_id.to_string(),
                })]
            );
        }
        let after = db.counts().await;
        assert_eq!((after.items, after.runs, after.agents), (2, 1, 1));
        assert_eq!(after.head, before.head);
    })
    .await;
}

/// catches: a host run writing what only a caller can report.
#[tokio::test]
async fn a_host_run_neither_observes_nor_asserts_nor_ingests() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let before = db.counts().await;
        let ctx = host("h");
        let draft = crate::common::draft(&ctx, "a claim", &[]);
        let message = Message {
            text: "it rained".into(),
            ..Message::default()
        };
        let candidate = Candidate {
            text: "a claim".into(),
            from: vec![0],
            confidence: None,
        };
        let ingest = IngestRequest::new(vec![message], vec![candidate], None).unwrap();
        for err in [
            ledger.observe(&ctx, "it rained", None).await.unwrap_err(),
            ledger.assert(&ctx, draft).await.unwrap_err(),
            ledger.ingest(&ctx, ingest).await.unwrap_err(),
        ] {
            assert!(
                matches!(&err, EpistemicError::InvalidInput(m) if m.contains("host")),
                "{err:?}"
            );
        }
        assert_eq!(db.counts().await, before);
    })
    .await;
}

/// catches: an episode lost to a storage error because another process wrote the same
/// actor's first item at the same moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_processes_can_write_an_actors_first_episode_at_once() {
    with_ledger(async |db| {
        let ctx = fresh(ActorClass::Agent);
        let other = Arc::new(Ledger::new(db.other_store(), None));
        let same_actor = agent(ctx.actor.as_str());
        let clock = RivalClock::new(rival(move || {
            let (other, ctx) = (Arc::clone(&other), same_actor.clone());
            async move {
                other.observe(&ctx, "the rival's", None).await.unwrap();
            }
        }));
        let ledger = Ledger::new(db.store_with_clock(clock).await, None);
        ledger
            .observe(&ctx, "mine", None)
            .await
            .expect("the retry commits");
        let after = db.counts().await;
        assert_eq!((after.items, after.agents, after.runs), (2, 1, 2));
    })
    .await;
}
