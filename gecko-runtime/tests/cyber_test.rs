//! The cyber detect operations on `Database` and `MemSession`, over a live TypeDB
//! holding the cyber walkthrough: ATT&CK, the sample detections and the sample
//! sensor file.
#![cfg(feature = "cyber")]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_runtime::config::ExtSel;
use gecko_runtime::{ConnectionOpts, Database, ErrorCode, GeckoConfig, GeckoRuntime, RuntimeError};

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

fn config(enabled: &[&str]) -> GeckoConfig {
    GeckoConfig {
        extensions: ExtSel {
            enabled: enabled.iter().map(|e| e.to_string()).collect(),
        },
        ..GeckoConfig::default()
    }
}

fn runtime_at(address: &str, config: GeckoConfig) -> GeckoRuntime {
    GeckoRuntime::new(
        config,
        ConnectionOpts {
            address: Some(address.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
}

fn cyber_runtime() -> GeckoRuntime {
    runtime_at(LIVE, config(&["cyber"]))
}

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

/// Syncs the walkthrough ATT&CK bundle, the sample detections and, when `sensors`,
/// the sample sensor file into `db`.
async fn seed(db: &Database, sensors: bool) -> tempfile::TempDir {
    db.schema_init(None).await.expect("schema with cyber");
    let tmp = tempfile::tempdir().expect("tempdir");
    let stix = tmp.path().join("attack.json");
    std::fs::write(&stix, walkthrough::bundle()).expect("write the fixture");
    db.sync_stix(&stix, None).await.expect("sync ATT&CK");
    if sensors {
        db.sync_sensors(&repo("extensions/cyber-gecko/sample-sensors.yaml"), None)
            .await
            .expect("sync sensors");
    }
    db.sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
        .await
        .expect("sync the sample detections");
    tmp
}

fn code(err: &RuntimeError) -> ErrorCode {
    err.to_envelope().code
}

#[tokio::test(flavor = "multi_thread")]
async fn coverage_gaps_lists_the_unclaimed_techniques() {
    let name = unique("gecko_cyber_gaps");
    let _cleanup = Cleanup(name.clone());
    let db = cyber_runtime().database(&name);
    let _tmp = seed(&db, true).await;

    let outcome = db.coverage_gaps().await.expect("coverage gaps");
    assert_eq!(outcome.database, name);
    assert!(
        outcome
            .report
            .undetected_techniques
            .iter()
            .any(|t| t.attack_id.as_deref() == Some("T1059.001")),
        "{outcome:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn blinded_and_recommend_sources_run_on_the_walkthrough() {
    let name = unique("gecko_cyber_blind");
    let _cleanup = Cleanup(name.clone());
    let rt = cyber_runtime();
    let db = rt.database(&name);
    let _tmp = seed(&db, true).await;

    let blinded = db.blinded().await.expect("blinded");
    assert_eq!(blinded.database, name);
    let recommended = db.recommend_sources().await.expect("recommend sources");
    assert_eq!(recommended.database, name);
    let precision = db
        .precision(gecko_runtime::PrecisionOpts {
            logic_id: "detections/encoded_powershell".into(),
            window: gecko_runtime::PrecisionWindow::new(86_400).unwrap(),
        })
        .await
        .expect("precision");
    assert_eq!(precision.report.true_positives, 0);
    assert_eq!(rt.index_reconciles(&name), None, "no read opened the index");
}

#[tokio::test(flavor = "multi_thread")]
async fn blinded_without_a_sensor_file_is_not_found() {
    let name = unique("gecko_cyber_nosensors");
    let _cleanup = Cleanup(name.clone());
    let db = cyber_runtime().database(&name);
    let _tmp = seed(&db, false).await;

    match db.blinded().await.expect_err("no sensor file") {
        RuntimeError::NotFound { resource, id, .. } => {
            assert_eq!(resource, "sensor-file");
            assert_eq!(id, name);
        }
        other => panic!("expected NotFound, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn precision_of_an_unknown_logic_is_zero() {
    let name = unique("gecko_cyber_prec");
    let _cleanup = Cleanup(name.clone());
    let db = cyber_runtime().database(&name);
    db.schema_init(None).await.expect("schema with cyber");

    let outcome = db
        .precision(gecko_runtime::PrecisionOpts {
            logic_id: "detections/none".into(),
            window: gecko_runtime::PrecisionWindow::new(60).unwrap(),
        })
        .await
        .expect("precision");
    assert_eq!(outcome.report.true_positives, 0);
    assert_eq!(outcome.report.false_positives, 0);
    assert_eq!(outcome.report.precision, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn cyber_reads_without_cyber_enabled_are_a_config_error() {
    let db = runtime_at("127.0.0.1:1", config(&[])).database("gecko_cyber_off");
    let err = db.coverage_gaps().await.expect_err("cyber is off");
    let envelope = err.to_envelope();
    assert_eq!(envelope.code, ErrorCode::ConfigError);
    assert_eq!(envelope.field.as_deref(), Some("extensions.enabled"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cyber_read_on_a_lost_server_is_unreachable() {
    let db = runtime_at("127.0.0.1:1", config(&["cyber"])).database("gecko_cyber_lost");
    let err = db.coverage_gaps().await.expect_err("no server");
    assert_eq!(code(&err), ErrorCode::TypedbUnreachable, "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cyber_read_without_the_cyber_schema_is_a_storage_error() {
    let name = unique("gecko_cyber_noschema");
    let _cleanup = Cleanup(name.clone());
    runtime_at(LIVE, config(&[]))
        .database(&name)
        .schema_init(None)
        .await
        .expect("core schema");

    let err = cyber_runtime()
        .database(&name)
        .coverage_gaps()
        .await
        .expect_err("no cyber schema");
    assert_eq!(code(&err), ErrorCode::StorageError, "{err:?}");
}

mod writes {
    use gecko_runtime::config::SemanticIndexConfig;
    use gecko_runtime::{
        ClaimOpts, DerivationMethod, DeriveOpts, DetectionVerdict, DispositionOpts, MemSession,
        PrecisionOpts, PrecisionWindow, ProvenanceSource, QueryOpts, QueryPayload, RecallOpts,
        RememberOpts,
    };
    use serde_json::{Value, json};

    use super::*;

    fn tool(name: &str) -> ProvenanceSource {
        ProvenanceSource::Tool { name: name.into() }
    }

    /// A cyber runtime whose stub semantic index keeps its files in `dir`, so a
    /// session's recall is recorded and linked.
    fn indexed_runtime(dir: &Path) -> GeckoRuntime {
        runtime_at(
            LIVE,
            GeckoConfig {
                semantic_index: SemanticIndexConfig {
                    enabled: true,
                    dir: Some(dir.display().to_string()),
                    embedder: "stub".into(),
                    ..SemanticIndexConfig::default()
                },
                ..config(&["cyber"])
            },
        )
    }

    fn claim_opts(logic: &str, technique: &str, evidence: Vec<String>) -> ClaimOpts {
        ClaimOpts {
            logic_id: logic.into(),
            technique_id: technique.into(),
            method: DerivationMethod::LlmSynthesis,
            confidence: 0.8,
            evidence,
            source: tool("cyber_claim"),
        }
    }

    fn disposition_opts(logic: &str) -> DispositionOpts {
        DispositionOpts {
            logic_id: logic.into(),
            verdict: DetectionVerdict::TruePositive,
            method: DerivationMethod::ExternalTool,
            evidence: vec![],
            source: tool("cyber_disposition"),
        }
    }

    async fn rows(db: &Database, tql: &str) -> usize {
        match db
            .query(tql, QueryOpts::default())
            .await
            .expect("query")
            .payload
        {
            QueryPayload::Rows { rows } => rows.len(),
            QueryPayload::Documents { documents } => documents.len(),
            QueryPayload::Ok => 0,
        }
    }

    /// A belief derived from a remembered episode, then recalled in `s`.
    async fn recalled_belief(s: &MemSession) -> String {
        let ep = s
            .remember(RememberOpts {
                text: "powershell ran an encoded command".into(),
                event_time: None,
                source: tool("remember"),
            })
            .await
            .expect("remember")
            .id;
        let belief = s
            .derive(DeriveOpts {
                text: "encoded powershell ran on host-7".into(),
                evidence: vec![ep],
                method: DerivationMethod::LlmSynthesis,
                confidence: Some(0.5),
                valid_from: None,
                valid_to: None,
                source: tool("derive"),
            })
            .await
            .expect("derive")
            .id;
        let recalled = s
            .recall(RecallOpts {
                text: Some("encoded powershell".into()),
                as_of: None,
                known_at: None,
                max_chunks: None,
                source: tool("recall"),
            })
            .await
            .expect("recall");
        assert!(
            recalled.chunks.iter().any(|c| c.id == belief),
            "{recalled:?}"
        );
        belief
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_claim_citing_a_recalled_belief_links_to_the_recall() {
        let name = unique("gecko_cyber_claimlink");
        let _cleanup = Cleanup(name.clone());
        let idx = tempfile::tempdir().unwrap();
        let rt = indexed_runtime(idx.path());
        let db = rt.database(&name);
        let _tmp = seed(&db, true).await;
        let s = db.mem_session();
        let belief = recalled_belief(&s).await;

        let claim = s
            .claim(claim_opts(
                "detections/encoded_powershell",
                "T1059.001",
                vec![belief],
            ))
            .await
            .expect("claim");
        assert!(claim.reply.belief_id.starts_with("mem/bel/"), "{claim:?}");
        assert_eq!(claim.run_id, s.run_id().to_string());
        assert_eq!(claim.database, name);
        let id = &claim.reply.belief_id;
        assert_eq!(
            rows(
                &db,
                &format!(
                    r#"match $b isa belief, has concept-id "{id}";
                       $i isa informs-synthesis, links (synthesized: $b);"#
                ),
            )
            .await,
            1
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_disposition_counts_toward_precision() {
        let name = unique("gecko_cyber_verdict");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let s = db.mem_session();

        let outcome = s
            .disposition(disposition_opts("detections/encoded_powershell"))
            .await
            .expect("disposition");
        assert_eq!(outcome.reply.verdict, DetectionVerdict::TruePositive);
        let precision = db
            .precision(PrecisionOpts {
                logic_id: "detections/encoded_powershell".into(),
                window: PrecisionWindow::new(86_400).unwrap(),
            })
            .await
            .expect("precision");
        assert_eq!(precision.report.true_positives, 1);
        assert_eq!(precision.report.precision, Some(1.0));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_claim_on_a_missing_logic_is_not_found() {
        let name = unique("gecko_cyber_nologic");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;

        match db
            .mem_session()
            .claim(claim_opts("detections/none", "T1059.001", vec![]))
            .await
            .expect_err("no such logic")
        {
            RuntimeError::NotFound { resource, id, .. } => {
                assert_eq!(resource, "detection-logic");
                assert_eq!(id, "detections/none");
            }
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    /// The walkthrough bundle plus `T9999`, revoked by `T1059.001`.
    fn with_revoked_technique() -> String {
        let mut bundle: Value = serde_json::from_str(&walkthrough::bundle()).unwrap();
        let objects = bundle["objects"].as_array_mut().unwrap();
        let live = objects
            .iter()
            .find(|o| o["external_references"][0]["external_id"] == "T1059.001")
            .expect("T1059.001")["id"]
            .clone();
        let revoked_id = "attack-pattern--70000000-0000-4000-8000-000000000001";
        objects.push(json!({
            "type": "attack-pattern",
            "id": revoked_id,
            "name": "Old PowerShell",
            "external_references": [{ "source_name": "mitre-attack", "external_id": "T9999" }],
            "x_mitre_platforms": ["Windows"],
            "x_mitre_is_subtechnique": false,
            "kill_chain_phases": [],
            "revoked": true,
        }));
        objects.push(json!({
            "type": "relationship",
            "id": "relationship--70000000-0000-4000-8000-000000000002",
            "relationship_type": "revoked-by",
            "source_ref": revoked_id,
            "target_ref": live,
        }));
        bundle.to_string()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_claim_on_a_retired_technique_names_its_replacement() {
        let name = unique("gecko_cyber_revoked");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        db.schema_init(None).await.expect("schema with cyber");
        let tmp = tempfile::tempdir().unwrap();
        let stix = tmp.path().join("attack.json");
        std::fs::write(&stix, with_revoked_technique()).unwrap();
        db.sync_stix(&stix, None).await.expect("sync ATT&CK");
        db.sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
            .await
            .expect("sync the sample detections");

        match db
            .mem_session()
            .claim(claim_opts("detections/encoded_powershell", "T9999", vec![]))
            .await
            .expect_err("a revoked technique")
        {
            RuntimeError::InvalidInput { field, message } => {
                assert_eq!(field, "technique_id");
                assert!(message.contains("'T1059.001'"), "{message}");
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn writes_without_the_cyber_schema_fail_by_kind() {
        let name = unique("gecko_cyber_noschema_w");
        let _cleanup = Cleanup(name.clone());
        let core = runtime_at(LIVE, config(&[])).database(&name);
        core.schema_init(None).await.expect("core schema");
        core.sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
            .await
            .expect("sync the sample detections");
        let s = cyber_runtime().database(&name).mem_session();

        let err = s
            .claim(claim_opts(
                "detections/encoded_powershell",
                "T1059.001",
                vec![],
            ))
            .await
            .expect_err("no cyber schema");
        assert_eq!(code(&err), ErrorCode::StorageError, "{err:?}");
        match s
            .disposition(disposition_opts("detections/encoded_powershell"))
            .await
            .expect_err("no cyber schema")
        {
            RuntimeError::InvalidInput { message, .. } => {
                assert!(message.contains("alert-disposition"), "{message}");
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cyber_write_on_a_lost_server_is_unreachable() {
        let s = runtime_at("127.0.0.1:1", config(&["cyber"]))
            .database("gecko_cyber_lost_w")
            .mem_session();
        let err = s
            .claim(claim_opts("detections/d", "T1059.001", vec![]))
            .await
            .expect_err("no server");
        assert_eq!(code(&err), ErrorCode::TypedbUnreachable, "{err:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bad_claim_is_refused_before_connecting() {
        let s = runtime_at("127.0.0.1:1", config(&["cyber"]))
            .database("gecko_cyber_bad_w")
            .mem_session();
        let mut opts = claim_opts("detections/d", "T1059.001", vec![]);
        opts.confidence = 1.0;
        match s.claim(opts).await.expect_err("an overconfident llm") {
            RuntimeError::InvalidInput { field, .. } => assert_eq!(field, "confidence"),
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }
}
