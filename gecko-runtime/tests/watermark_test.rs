//! `Database::watermark` against live TypeDB (`localhost:1729`): every change to the
//! knowledge in a database moves the token, and nothing that only records an audit
//! trail does. The test uses a throwaway database; the real `gecko` database is
//! never reached.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use gecko_runtime::config::ExtSel;
use gecko_runtime::{Database, EndOpts, GeckoConfig, GeckoRuntime, Method, RecallOpts, Surface};

#[cfg(feature = "cyber")]
#[path = "../../gecko-bin/tests/common/walkthrough.rs"]
mod walkthrough;

/// A runtime with semantic recall and the check `passes`, run in `cwd`.
fn checking(cwd: &Path) -> GeckoRuntime {
    let toml = format!("[check.passes]\ncommand = [\"true\"]\ncwd = {cwd:?}\nenv = [\"PATH\"]\n");
    let checks = GeckoConfig::parse(&toml, "gecko.toml".as_ref()).expect("a config");
    let enabled = if cfg!(feature = "cyber") {
        vec!["cyber".to_string()]
    } else {
        vec![]
    };
    runtime_of(GeckoConfig {
        extensions: ExtSel { enabled },
        checks: checks.checks,
        ..config(Some("stub"))
    })
}

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

async fn token(db: &Database) -> String {
    let w = db.watermark().await.expect("watermark");
    assert_eq!(w.database, db.name());
    assert_eq!(w.token.len(), 64, "{}", w.token);
    assert!(w.token.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    w.token
}

/// Asserts the token moved since `before`, and returns the new one.
async fn moved(db: &Database, before: &str, what: &str) -> String {
    let after = token(db).await;
    assert_ne!(after, before, "{what} left the watermark where it was");
    after
}

#[tokio::test(flavor = "multi_thread")]
async fn every_knowledge_change_moves_the_watermark_and_a_recall_does_not() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (db, _cleanup) = fresh(&checking(tmp.path()), "gecko_watermark").await;
    let s = db.mem_session(Surface::Http);

    let mut t = token(&db).await;
    let a = observe(&s, "host a beacons at night").await;
    t = moved(&db, &t, "observe").await;
    let b = assert(&s, "host a is compromised", &[&a]).await;
    t = moved(&db, &t, "assert").await;
    let c = assert(&s, "host b is compromised", &[&a]).await;
    t = moved(&db, &t, "a second assert").await;
    let ended = s
        .end(EndOpts {
            successor: Some(draft(
                "host a was compromised",
                &[],
                Some(Method::HumanAssertion),
            )),
            ..end_opts(&b)
        })
        .await
        .expect("end with a successor");
    let successor = ended.successor.expect("a successor");
    t = moved(&db, &t, "end with a successor").await;
    let contested = contest(&s, &successor, &c).await;
    t = moved(&db, &t, "contest").await;
    rests_on(&s, &c, &successor).await;
    t = moved(&db, &t, "rests_on").await;
    let gone = end(&s, &successor).await;
    t = moved(&db, &t, "end").await;
    for (id, what) in [
        (&gone.edge_id, "an ending"),
        (&contested.anomaly, "a contradiction"),
    ] {
        s.withdraw(withdraw_opts(id)).await.expect("withdraw");
        t = moved(&db, &t, &format!("withdrawing {what}")).await;
    }
    #[cfg(unix)]
    {
        let checked = s
            .check("passes", tool("check"), std::future::pending())
            .await;
        checked.expect("check");
        t = moved(&db, &t, "check").await;
    }

    let sample = repo("sample-bundle");
    db.sync_okf(&sample).await.expect("sync the sample bundle");
    t = moved(&db, &t, "the first sync").await;
    db.sync_okf(&sample).await.expect("sync it again");
    t = moved(&db, &t, "an unchanged second sync").await;

    #[cfg(feature = "cyber")]
    {
        let stix = tmp.path().join("attack.json");
        std::fs::write(&stix, walkthrough::bundle()).expect("write the fixture");
        db.sync_stix(&stix, None).await.expect("sync ATT&CK");
        t = moved(&db, &t, "a STIX sync").await;
        db.sync_sensors(&repo("extensions/cyber-gecko/sample-sensors.yaml"), None)
            .await
            .expect("sync the sensor file");
        t = moved(&db, &t, "a sensors sync").await;
        db.sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
            .await
            .expect("sync the sample detections");
        t = moved(&db, &t, "a detections sync").await;
        s.claim(gecko_runtime::ClaimOpts {
            logic_id: "detections/encoded_powershell".into(),
            technique_id: "T1059.001".into(),
            procedure_id: None,
            method: Some(Method::LlmSynthesis),
            confidence: 0.8,
            evidence: vec![a.clone()],
            visibility: gecko_runtime::Audience::Private,
            source: tool("cyber_claim"),
        })
        .await
        .expect("claim");
        t = moved(&db, &t, "claim").await;
        s.disposition(gecko_runtime::DispositionOpts {
            logic_id: "detections/encoded_powershell".into(),
            verdict: gecko_runtime::DetectionVerdict::TruePositive,
            method: Some(Method::ExternalTool),
            evidence: vec![],
            visibility: gecko_runtime::Audience::Private,
            source: tool("cyber_disposition"),
        })
        .await
        .expect("disposition");
        t = moved(&db, &t, "disposition").await;
    }

    // Audit records are not knowledge: a recall writes its own record and
    // what it surfaced, and a run that writes nothing writes a run record.
    let recalled = db
        .recall(
            Surface::Http,
            RecallOpts {
                text: Some("host a".into()),
                as_of: None,
                known_at: None,
                max_chunks: std::num::NonZeroUsize::new(10),
                min_tier: None,
                edge_kind: None,
                exclude_contested: false,
                source: tool("recall"),
            },
        )
        .await
        .expect("recall");
    assert!(!recalled.chunks.is_empty(), "the recall surfaced nothing");
    assert_eq!(token(&db).await, t, "a recall moved the watermark");

    let okf = tmp.path().join("quiet");
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{"name":"quiet"}"#).unwrap();
    std::fs::write(
        okf.join("playbooks/quiet.md"),
        "---\ntype: playbook\ntitle: quiet\nengine: quickjs\n---\n\n# quiet\n\n\
         ```javascript\n({ result: 1 })\n```\n",
    )
    .unwrap();
    db.sync_okf(&okf).await.expect("sync the quiet bundle");
    t = moved(&db, &t, "syncing the quiet bundle").await;
    let run = db
        .run_playbook("playbooks/quiet", gecko_runtime::RunOpts::cli(false))
        .await
        .expect("run");
    assert!(run.execution.success(), "{run:?}");
    assert_eq!(token(&db).await, t, "a read-only run moved the watermark");
}
