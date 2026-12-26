//! `host_observe` (SPEC 4.3).

use gecko_extension_api::ledger::{CallOutcome, ObservationDraft};
use gecko_extension_api::{EpistemicError, MemId};
use serde_json::json;

use crate::common::{Counts, RUN_TIME, agent, at, call, datetime, host, human, with_ledger};

/// catches: an observation others can see, one stored with another call's digest, size or
/// outcome, ids returned in another order, one left in the run's scratch to be written
/// twice, or one that moves the head.
#[tokio::test]
async fn host_observe_writes_each_call_at_once_and_leaves_the_head() {
    with_ledger(async |db| {
        let before = db.counts().await;
        let ctx = host("a");
        let drafts = vec![
            call(CallOutcome::Error),
            ObservationDraft {
                extension: "gecko".into(),
                function: "other".into(),
                args_digest: "sha256:b".into(),
                result_digest: "sha256:s".into(),
                result_size: 7,
                outcome: CallOutcome::Ok,
                summary: json!({ "tests": 4 }),
            },
        ];
        let ids = db.ledger().host_observe(&ctx, drafts).await.unwrap();
        assert_eq!(ids.len(), 2);

        let run = ctx.run_id.to_string();
        let stored = async |id: &MemId| {
            let docs = db
                .read(&format!(
                    "match $o isa observation, has concept-id \"{id}\";
                       $own isa ownership, links (owned: $o, owner: $ag);
                       source-link (memory: $o, origin: $run); $run isa doc-run;
                     fetch {{
                       \"owner\": $ag.agent-id, \"visibility\": $own.visibility,
                       \"run\": $run.run-id, \"class\": $run.actor-class,
                       \"call\": $o.title, \"outcome\": $o.call-outcome, \"size\": $o.result-size,
                       \"args\": $o.args-digest, \"result\": $o.result-digest,
                       \"summary\": $o.call-summary, \"event\": $o.event-time
                     }};"
                ))
                .await;
            assert_eq!(docs.len(), 1, "one observation `{id}`: {docs:?}");
            let mut doc = docs[0].clone();
            let event = doc.as_object_mut().unwrap().remove("event").unwrap();
            assert_eq!(datetime(&event), at(RUN_TIME));
            doc
        };
        assert_eq!(
            stored(&ids[0]).await,
            json!({
                "owner": "a", "visibility": "private", "run": run, "class": "host",
                "call": "probe:check", "outcome": "error", "size": 42,
                "args": "sha256:a", "result": "sha256:r", "summary": "{\"tests\":3}",
            })
        );
        assert_eq!(
            stored(&ids[1]).await,
            json!({
                "owner": "a", "visibility": "private", "run": run, "class": "host",
                "call": "gecko:other", "outcome": "ok", "size": 7,
                "args": "sha256:b", "result": "sha256:s", "summary": "{\"tests\":4}",
            })
        );
        assert_eq!(ctx.observations(), []);
        assert_eq!(
            db.counts().await,
            Counts {
                items: 2,
                agents: 1,
                runs: 1,
                ..before
            }
        );
    })
    .await;
}

/// catches: a caller forging a receipt, or a call without any draft leaving a run behind.
#[tokio::test]
async fn only_a_host_run_writes_observations() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let before = db.counts().await;
        for ctx in [agent("a"), human("a")] {
            let err = ledger
                .host_observe(&ctx, vec![call(CallOutcome::Ok)])
                .await
                .unwrap_err();
            assert!(
                matches!(&err, EpistemicError::InvalidInput(m) if m.contains("host")),
                "{err:?}"
            );
        }
        let none = ledger.host_observe(&host("a"), Vec::new()).await.unwrap();
        assert_eq!(none, []);
        assert_eq!(db.counts().await, before);
    })
    .await;
}
