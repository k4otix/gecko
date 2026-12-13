//! `Database::watermark` against live TypeDB (`localhost:1729`): every change to the
//! knowledge in a database moves the token, and nothing that only records an audit
//! trail does. The test uses a throwaway database; the real `gecko` database is
//! never reached.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_runtime::config::{ExtSel, SemanticIndexConfig};
use gecko_runtime::{
    ConnectionOpts, ContestOpts, Database, DerivationMethod, DeriveOpts, Entrenchment, GeckoConfig,
    GeckoRuntime, ProvenanceSource, RecallOpts, RememberOpts, RestsOnOpts, RetractOpts,
    SupersedeMode, SupersedeOpts,
};

#[cfg(feature = "cyber")]
#[path = "../../gecko-bin/tests/common/walkthrough.rs"]
mod walkthrough;

const LIVE: &str = "127.0.0.1:1729";

fn unique(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{ts}_{}", std::process::id())
}

/// Deletes the database `0` when dropped, so a failing test leaves none behind.
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let name = self.0.clone();
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async {
                let conn = Arc::new(SharedConnection::new(DbConfig {
                    address: LIVE.to_string(),
                    database: String::new(),
                    username: "admin".to_string(),
                    password: "password".to_string(),
                    tls: TlsMode::Disabled,
                }));
                let _ = conn.router(&name).delete_database(&name).await;
            });
        })
        .join();
    }
}

fn runtime(index_dir: &Path) -> GeckoRuntime {
    let enabled = if cfg!(feature = "cyber") {
        vec!["cyber".to_string()]
    } else {
        vec![]
    };
    GeckoRuntime::new(
        GeckoConfig {
            extensions: ExtSel { enabled },
            semantic_index: SemanticIndexConfig {
                enabled: true,
                dir: Some(index_dir.display().to_string()),
                embedder: "stub".to_string(),
                ..SemanticIndexConfig::default()
            },
            ..GeckoConfig::default()
        },
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
}

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

fn tool(name: &str) -> ProvenanceSource {
    ProvenanceSource::Tool { name: name.into() }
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
    let name = unique("gecko_watermark");
    let _cleanup = Cleanup(name.clone());
    let tmp = tempfile::tempdir().expect("tempdir");
    let db = runtime(&tmp.path().join("index")).database(&name);
    db.schema_init(None).await.expect("schema");
    let s = db.mem_session();

    let mut t = token(&db).await;
    let a = s
        .remember(RememberOpts {
            text: "host a beacons at night".into(),
            event_time: None,
            source: tool("remember"),
        })
        .await
        .expect("remember")
        .id;
    t = moved(&db, &t, "remember").await;

    let derive = |text: &str, evidence: Vec<String>| DeriveOpts {
        visibility: None,
        text: text.into(),
        evidence,
        method: DerivationMethod::LlmSynthesis,
        confidence: Some(0.5),
        valid_from: None,
        valid_to: None,
        source: tool("derive"),
    };
    let b = s
        .derive(derive("host a is compromised", vec![a.clone()]))
        .await
        .expect("derive")
        .id;
    t = moved(&db, &t, "derive").await;
    let c = s
        .derive(derive("host b is compromised", vec![a.clone()]))
        .await
        .expect("derive")
        .id;
    t = moved(&db, &t, "a second derive").await;

    let sup = s
        .supersede(SupersedeOpts {
            visibility: None,
            old: b.clone(),
            text: "host a was compromised".into(),
            reason: Some("cleaned".into()),
            confidence: Some(0.6),
            valid_from: None,
            valid_to: None,
            mode: SupersedeMode::Correction,
            tier: gecko_runtime::SupersedeTier::Entrenchment(Entrenchment::Llm),
            source: tool("supersede"),
        })
        .await
        .expect("supersede")
        .id;
    t = moved(&db, &t, "supersede").await;

    let d = s
        .derive(derive("host c is compromised", vec![a.clone()]))
        .await
        .expect("derive")
        .id;
    t = moved(&db, &t, "a third derive").await;
    s.supersede(SupersedeOpts {
        visibility: None,
        old: d,
        text: "host b was compromised until the rebuild".into(),
        reason: Some("world changed".into()),
        confidence: Some(0.6),
        valid_from: None,
        valid_to: None,
        mode: SupersedeMode::WorldChange,
        tier: gecko_runtime::SupersedeTier::Entrenchment(Entrenchment::Llm),
        source: tool("supersede"),
    })
    .await
    .expect("a world-change supersede");
    t = moved(&db, &t, "a world-change supersede").await;

    s.contest(ContestOpts {
        claims: vec![sup.clone(), c.clone()],
        source: tool("contest"),
    })
    .await
    .expect("contest");
    t = moved(&db, &t, "contest").await;

    s.rests_on(RestsOnOpts {
        resting: c.clone(),
        assumptions: vec![sup.clone()],
        source: tool("rests_on"),
    })
    .await
    .expect("rests_on");
    t = moved(&db, &t, "rests_on").await;

    s.retract(RetractOpts {
        id: sup.clone(),
        reason: Some("wrong".into()),
        max_entrenchment: Some(Entrenchment::ToolDerived),
        source: tool("retract"),
    })
    .await
    .expect("retract");
    t = moved(&db, &t, "retract").await;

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
            method: DerivationMethod::LlmSynthesis,
            confidence: 0.8,
            evidence: vec![a.clone()],
            visibility: gecko_runtime::Visibility::Private,
            source: tool("cyber_claim"),
        })
        .await
        .expect("claim");
        t = moved(&db, &t, "claim").await;
        s.disposition(gecko_runtime::DispositionOpts {
            logic_id: "detections/encoded_powershell".into(),
            verdict: gecko_runtime::DetectionVerdict::TruePositive,
            method: DerivationMethod::ExternalTool,
            evidence: vec![],
            visibility: gecko_runtime::Visibility::Private,
            source: tool("cyber_disposition"),
        })
        .await
        .expect("disposition");
        t = moved(&db, &t, "disposition").await;
    }

    // Audit records are not knowledge: a recall writes a retrieval event and
    // surfaced edges, and a run that writes nothing writes a run record.
    let recalled = db
        .recall(RecallOpts {
            text: Some("host a".into()),
            as_of: None,
            known_at: None,
            max_chunks: std::num::NonZeroUsize::new(10),
            source: tool("recall"),
        })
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
    let run = db.run_playbook("playbooks/quiet", None).await.expect("run");
    assert!(run.execution.success(), "{run:?}");
    assert_eq!(token(&db).await, t, "a read-only run moved the watermark");
}
