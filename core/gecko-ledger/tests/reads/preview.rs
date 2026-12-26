//! `blast_radius_preview`. What is in a blast radius is tested with `blast_radius`.

use gecko_extension_api::ledger::Method;
use gecko_extension_api::{ActorId, EpistemicError, GraphSnapshots, GraphStore, GraphWrite};
use gecko_ledger::reads::{self, BlastPreviewView, PREVIEW_CAP, ReadScope};
use serde_json::{json, to_value};

use crate::common::seed::{Belief, Row, by, mem};
use crate::common::{Db, RUN_TIME, at, refusal_of, with_ledger};
use crate::views::{History, READER};

async fn try_preview(db: &Db, id: &str) -> Result<BlastPreviewView, EpistemicError> {
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let actor = ActorId::new(READER);
    let scope = ReadScope::new(&*snapshot, &actor, at(RUN_TIME));
    reads::blast_radius_preview(&scope, &mem(id)).await
}

/// catches: a field that is wrong or named otherwise than in the contract, a dependent
/// missing, a hidden one shown or counted, a hidden target told from a missing one, and a
/// list cut without saying so.
#[tokio::test]
async fn a_preview_lists_what_depends_on_the_target() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.belief(Belief {
            id: "target",
            method: Method::ExternalTool,
            ..Belief::default()
        });
        h.beliefs(&["far"]);
        h.belief(Belief {
            id: "near",
            by: by("ann"),
            method: Method::LlmSynthesis,
            ..Belief::default()
        });
        h.private("hidden", "stranger");
        h.cites("near", &["target"]);
        h.cites("hidden", &["target"]);
        h.rests("far", "near");
        h.end("target", Some("2026-04-01T00:00:00Z"));
        h.rows.push(Row::Episode {
            id: "episode",
            by: by(READER),
        });
        db.seed(&h.rows).await;

        let dependent = |id: &str, method: &str, tier: &str, owner: &str| {
            json!({
                "id": id, "text": id, "method": method, "entrenchment": tier,
                "owners": [owner], "visibility": "team",
            })
        };
        assert_eq!(
            to_value(try_preview(db, "target").await.unwrap()).unwrap(),
            json!({
                "target": {
                    "id": "target", "method": "external-tool", "entrenchment": "tool-derived",
                    "holds_now": true, "state": "retracted",
                },
                "dependents": [
                    dependent("far", "human-assertion", "user-stated", "seeder"),
                    dependent("near", "llm-synthesis", "llm", "ann"),
                ],
                "dependents_total": 2,
                "truncated": false,
            })
        );

        let mut texts = Vec::new();
        for id in ["hidden", "missing", "episode"] {
            let err = try_preview(db, id).await.unwrap_err();
            assert!(
                matches!(err, EpistemicError::NotFound { field: "id", .. }),
                "{err:?}"
            );
            texts.push(refusal_of(&err, &mem(id)));
        }
        assert!(texts.iter().all(|text| *text == texts[0]), "{texts:?}");

        let ids: Vec<String> = (0..=PREVIEW_CAP).map(|i| format!("many-{i:03}")).collect();
        let write = GraphWrite {
            rows: ids.iter().map(|id| vec![id.as_str().into()]).collect(),
            ..GraphWrite::single(
                "given $id: string;
                 match
                   $far isa belief, has concept-id \"far\"; $ag isa agent, has agent-id \"ann\";
                   $run isa doc-run, has run-id \"seed-ann-human\";
                 insert
                   $b isa belief, has concept-id == $id, has title == $id,
                     has method \"llm-synthesis\", has created-at 2026-01-01T00:00:00,
                     has valid-from 2026-01-01T00:00:00;
                   source-link (memory: $b, origin: $run);
                   ownership (owned: $b, owner: $ag), has visibility \"team\";
                   derivation (derived: $b, source: $far);",
                vec!["id".into()],
                vec!["".into()],
            )
        };
        db.store.write(&[write]).await.expect("many dependents");
        let preview = try_preview(db, "far").await.unwrap();
        let listed: Vec<&str> = preview.dependents.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(listed, ids[..PREVIEW_CAP]);
        assert_eq!((preview.dependents_total, preview.truncated), (501, true));
    })
    .await;
}
