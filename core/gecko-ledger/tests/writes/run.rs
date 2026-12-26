//! The run every batch is written by (SPEC 2.1, 3.2).

use std::collections::BTreeSet;

use gecko_extension_api::ledger::ActorClass;
use gecko_extension_api::{ConceptId, EpistemicError, ProvenanceSource, RunContext};

use crate::common::{agent, draft, with_ledger};

/// catches: a tool or concept of a later call lost, stored twice, or refused because the run
/// is already there.
#[tokio::test]
async fn a_run_gathers_the_tools_and_the_concept_of_its_calls() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let session = agent("a");
        let tool = |name: &str| RunContext {
            source: ProvenanceSource::Tool { name: name.into() },
            ..session.clone()
        };
        for name in ["observe", "assert", "observe"] {
            ledger.observe(&tool(name), "t", None).await.unwrap();
        }
        let playbook = RunContext {
            source: ProvenanceSource::ExecutableDoc {
                concept_id: ConceptId::new("playbooks/p"),
            },
            ..agent("a")
        };
        for text in ["one", "two"] {
            let draft = draft(&playbook, text, &[]);
            ledger.assert(&playbook, draft).await.unwrap();
        }

        let facts: BTreeSet<(String, String, String)> = db
            .read(
                "match $r isa doc-run, has run-kind $k; $r has $f;
                   { $f isa run-tool; } or { $f isa run-concept; };
                 fetch { \"run\": $r.run-id, \"kind\": $k, \"fact\": $f };",
            )
            .await
            .iter()
            .map(|doc| {
                let field = |name: &str| doc[name].as_str().unwrap().to_string();
                (field("run"), field("kind"), field("fact"))
            })
            .collect();
        let fact = |run: &RunContext, kind: &str, fact: &str| {
            (run.run_id.to_string(), kind.to_string(), fact.to_string())
        };
        assert_eq!(
            facts,
            BTreeSet::from([
                fact(&session, "tool", "observe"),
                fact(&session, "tool", "assert"),
                fact(&playbook, "executable-doc", "playbooks/p"),
            ])
        );
        assert_eq!(db.counts().await.runs, 2);
    })
    .await;
}

/// catches: a run stored as an agent's writing on as a human's, so that its edges are
/// judged by an authority it did not have, or a run taken for another playbook's.
#[tokio::test]
async fn a_run_keeps_its_class_and_concept() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let playbook = |id: &str| ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new(id),
        };
        let ctx = RunContext {
            source: playbook("playbooks/p"),
            ..agent("a")
        };
        ledger.assert(&ctx, draft(&ctx, "t", &[])).await.unwrap();
        let before = db.counts().await;
        let raised = ctx.clone().with_class(ActorClass::Human);
        let moved = RunContext {
            source: playbook("playbooks/q"),
            ..ctx
        };
        for other in [raised, moved] {
            let err = ledger
                .assert(&other, draft(&other, "t", &[]))
                .await
                .unwrap_err();
            assert!(matches!(err, EpistemicError::Storage(_)), "{err:?}");
            assert_eq!(db.counts().await, before);
        }
    })
    .await;
}
