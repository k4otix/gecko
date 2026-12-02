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
