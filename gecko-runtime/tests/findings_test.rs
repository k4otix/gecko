//! Threat hunts and what they found, against live TypeDB (`localhost:1729`) beside the
//! walkthrough's ATT&CK. Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use common::cyber::{documents, hunt, on, refused, rule, seeded, sync, sync_as, walkthrough};
use gecko_runtime::{Audience, ClaimOpts, Database, PlaybookListOpts, RunOpts};
use serde_json::Value;

/// Every stored `hunt-procedure`, as the hunt's id and the procedure's, sorted.
async fn hunted(db: &Database) -> Vec<(String, String)> {
    let text = |v: &Value| v.as_str().expect("a string").to_string();
    let mut out: Vec<_> = documents(
        db,
        "match $r isa hunt-procedure, links (hunt: $h, hunted-procedure: $p); \
         fetch { \"hunt\": $h.concept-id, \"procedure\": $p.concept-id };",
    )
    .await
    .iter()
    .map(|d| (text(&d["hunt"]), text(&d["procedure"])))
    .collect();
    out.sort();
    out
}

fn pairs(of: &[(&str, &str)]) -> Vec<(String, String)> {
    of.iter()
        .map(|(h, p)| (h.to_string(), p.to_string()))
        .collect()
}

/// Every concept's id and file hash, sorted.
async fn concepts(db: &Database) -> Vec<String> {
    let all = "match $c isa concept, has concept-id $i; \
               fetch { \"id\": $i, \"hash\": $c.file-hash, \"retired\": $c.retired-at };";
    let mut out: Vec<_> = documents(db, all)
        .await
        .iter()
        .map(Value::to_string)
        .collect();
    out.sort();
    out
}

/// catches: a first sync refused because the graph lacks the procedure, a stale link kept,
/// and links that pile up.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_syncs_with_its_procedures() {
    let (db, _cleanup) = seeded("gecko_hunts_synced", &walkthrough::bundle()).await;
    let files = |listed: &str| {
        [
            ("h.md", hunt(listed)),
            ("p.md", on("[T1053.005]")),
            ("q.md", on("[T1059.001]")),
        ]
    };
    for _ in 0..2 {
        sync(&db, &files("[p, ' p ']")).await.expect("sync");
        assert_eq!(hunted(&db).await, pairs(&[("h", "p")]));
    }
    let stored = documents(
        &db,
        "match $h isa threat-hunt; fetch { \"id\": $h.concept-id, \"of\": $h.hunt-hypothesis };",
    )
    .await;
    let expected = serde_json::json!({ "id": "h", "of": "Someone persists this way" });
    assert_eq!(stored, [expected]);

    sync(&db, &files("[p, q]")).await.expect("sync with q too");
    assert_eq!(hunted(&db).await, pairs(&[("h", "p"), ("h", "q")]));
    sync(&db, &files("[q]")).await.expect("sync without p");
    assert_eq!(hunted(&db).await, pairs(&[("h", "q")]));
}

/// catches: a hunt accepted that lists a procedure whose file is gone, or another document;
/// and a refused bundle half-written.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_on_a_missing_procedure_is_refused() {
    let (db, _cleanup) = seeded("gecko_hunts_refused", &walkthrough::bundle()).await;
    let ways = [("d.md", rule()), ("gone.md", on("[T1053.005]"))];
    sync(&db, &ways).await.expect("sync");
    let through_gone = ClaimOpts {
        logic_id: "d".into(),
        technique_id: "T1053.005".into(),
        procedure_id: Some("gone".into()),
        method: None,
        confidence: 0.8,
        evidence: vec![],
        visibility: Audience::Private,
        source: common::tool("cyber_claim"),
    };
    let hunter = common::agent(&db, "hunter");
    hunter.claim(through_gone).await.expect("a claim");
    sync(&db, &ways[..1]).await.expect("sync without `gone`");
    let good = [("h.md", hunt("[mine]")), ("mine.md", on("[T1053.005]"))];
    sync_as(&db, "hunts", &good).await.expect("a good hunt");

    let before = concepts(&db).await;
    let own = || ("mine.md", on("[T1053.005]"));
    for (files, message) in [
        (
            vec![("h.md", hunt("[r]")), ("r.md", rule()), own()],
            "h.md: `procedures`: 'r' is not an attack-procedure",
        ),
        (
            vec![("h.md", hunt("[mine, absent]")), own()],
            "h.md: `procedures`: no procedure 'absent' in this bundle or in another one of this \
             database",
        ),
        (
            vec![("h.md", hunt("[mine]"))],
            "h.md: `procedures`: no procedure 'mine' in this bundle or in another one of this \
             database",
        ),
        (
            vec![("h.md", hunt("[d]")), own()],
            "h.md: `procedures`: 'd' is not an attack-procedure in bundle 'ways'; if its file now \
             says so, sync that bundle first",
        ),
        (
            vec![("h.md", hunt("[gone]")), own()],
            "h.md: `procedures`: 'gone' is retired: its file is gone from bundle 'ways'",
        ),
    ] {
        let envelope = refused(sync_as(&db, "hunts", &files).await);
        assert_eq!(envelope.message, message);
        assert_eq!(concepts(&db).await, before, "{message}");
    }
}

/// catches: links across bundles refused, or lost without a word.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_lists_a_procedure_of_another_bundle() {
    let (db, _cleanup) = seeded("gecko_hunts_across", &walkthrough::bundle()).await;
    let ways = [("p.md", on("[T1053.005]"))];
    let hunts = [("h.md", hunt("[p]"))];
    sync(&db, &ways).await.expect("sync the procedures");
    sync_as(&db, "hunts", &hunts).await.expect("sync the hunts");
    assert_eq!(hunted(&db).await, pairs(&[("h", "p")]));

    sync(&db, &[("p.md", rule())]).await.expect("retype p");
    assert_eq!(hunted(&db).await, pairs(&[]));
    let envelope = refused(sync_as(&db, "hunts", &hunts).await);
    assert!(
        envelope.message.contains("sync that bundle first"),
        "{envelope:?}"
    );

    sync(&db, &ways).await.expect("p is a procedure again");
    sync_as(&db, "hunts", &hunts)
        .await
        .expect("sync the hunts again");
    assert_eq!(hunted(&db).await, pairs(&[("h", "p")]));
}

/// catches: a hunt left out of the playbook reads for being a subtype.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_with_a_program_runs() {
    let (db, _cleanup) = seeded("gecko_hunts_run", &walkthrough::bundle()).await;
    let program = hunt("[p]").replace("title: A search", "title: A search\nengine: quickjs")
        + "\n```javascript\n({ looked: true })\n```\n";
    let files = [("h.md", program), ("p.md", on("[T1053.005]"))];
    sync(&db, &files).await.expect("sync");
    assert_eq!(hunted(&db).await, pairs(&[("h", "p")]));
    let run = db
        .run_playbook("h", RunOpts::cli(false))
        .await
        .expect("run");
    assert_eq!(run.execution.output["looked"], true);
    let listed = db
        .playbook_list(PlaybookListOpts::default())
        .await
        .expect("list");
    let ids: Vec<_> = listed.playbooks.iter().map(|p| &p.concept_id).collect();
    assert_eq!(ids, ["h"]);
}
