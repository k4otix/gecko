//! The cyber detect operations on `Database` and `MemSession`, over a live TypeDB
//! holding the cyber walkthrough: ATT&CK, the sample detections and the sample
//! sensor file.
#![cfg(feature = "cyber")]

mod common;

use std::path::{Path, PathBuf};

use common::cyber::walkthrough;
use common::{Cleanup, LIVE, conn, end, end_opts, observe, rests_on, rows, shared, tool, unique};
use gecko_runtime::config::ExtSel;
use gecko_runtime::{
    ActorClass, Database, ErrorCode, GeckoConfig, GeckoRuntime, MemSession, RuntimeError, Surface,
};

fn config(enabled: &[&str]) -> GeckoConfig {
    GeckoConfig {
        extensions: ExtSel {
            enabled: enabled.iter().map(|e| e.to_string()).collect(),
        },
        ..GeckoConfig::default()
    }
}

fn runtime_at(address: &str, config: GeckoConfig) -> GeckoRuntime {
    GeckoRuntime::new(config, conn(address))
}

fn cyber_runtime() -> GeckoRuntime {
    runtime_at(LIVE, config(&["cyber"]))
}

/// A session of the person who runs `db`'s runtime.
fn session(db: &Database) -> MemSession {
    db.mem_session(Surface::Http)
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
    assert_eq!(precision.report.counts.totals.true_positives, 0);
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
    assert_eq!(outcome.report.counts.totals.true_positives, 0);
    assert_eq!(outcome.report.counts.totals.false_positives, 0);
    assert_eq!(outcome.report.counts.totals.precision, None);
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
async fn cyber_sensors_lists_the_walkthrough_sensors() {
    let name = unique("gecko_cyber_sensors");
    let _cleanup = Cleanup(name.clone());
    let db = cyber_runtime().database(&name);
    let _tmp = seed(&db, true).await;

    let outcome = db.cyber_sensors().await.expect("sensors");
    assert_eq!(outcome.database, name);
    assert_eq!(outcome.sensors.declared_platforms, ["Windows"]);
    let ids: Vec<&str> = outcome
        .sensors
        .sensors
        .iter()
        .map(|s| s.concept_id.as_str())
        .collect();
    assert_eq!(ids, ["sensors/sensor/windows-sysmon"]);
    assert_eq!(
        outcome.sensors.sensors[0].log_sources,
        ["WinEventLog:PowerShell", "WinEventLog:Sysmon"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cyber_sensors_without_a_sensor_file_is_empty() {
    let name = unique("gecko_cyber_sensors_none");
    let _cleanup = Cleanup(name.clone());
    let db = cyber_runtime().database(&name);
    let _tmp = seed(&db, false).await;

    let outcome = db
        .cyber_sensors()
        .await
        .expect("no sensor file is not an error");
    assert!(outcome.sensors.declared_platforms.is_empty());
    assert!(outcome.sensors.sensors.is_empty());
    assert!(outcome.sensors.stale_components.is_empty());
}

mod stix_resync {
    use super::*;
    use gecko_runtime::{QueryOpts, QueryPayload};
    use serde_json::{Value, json};

    const GROUP: &str = "intrusion-set--00000000-0000-4000-8000-0000000000f1";
    const T1: &str = "attack-pattern--00000000-0000-4000-8000-0000000000f2";
    const T2: &str = "attack-pattern--00000000-0000-4000-8000-0000000000f3";

    fn object(ty: &str, id: &str, attack_id: &str) -> Value {
        json!({ "type": ty, "id": id, "name": attack_id,
                "external_references": [{ "source_name": "mitre-attack", "external_id": attack_id }] })
    }

    fn uses(n: u32, target: &str) -> Value {
        json!({ "type": "relationship",
                "id": format!("relationship--00000000-0000-4000-8000-{n:012}"),
                "relationship_type": "uses", "source_ref": GROUP, "target_ref": target })
    }

    fn bundle(sros: Vec<Value>) -> String {
        let mut objects = vec![
            object("intrusion-set", GROUP, "G0001"),
            object("attack-pattern", T1, "T0001"),
            object("attack-pattern", T2, "T0002"),
        ];
        objects.extend(sros);
        json!({ "type": "bundle", "objects": objects }).to_string()
    }

    async fn uses_links(db: &Database) -> usize {
        match db
            .query(
                "match $g isa intrusion-set; $r isa uses, links (user: $g, used: $t);",
                QueryOpts::default(),
            )
            .await
            .expect("query")
            .payload
        {
            QueryPayload::Rows { rows } => rows.len(),
            other => panic!("expected rows, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sync_stix_resync_drops_a_removed_uses_link() {
        let name = unique("gecko_cyber_uses_resync");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        db.schema_init(None).await.expect("schema with cyber");
        let tmp = tempfile::tempdir().expect("tempdir");
        let first = tmp.path().join("first.json");
        std::fs::write(&first, bundle(vec![uses(1, T1), uses(2, T2)])).expect("write");
        db.sync_stix(&first, None).await.expect("first sync");
        assert_eq!(uses_links(&db).await, 2);

        let second = tmp.path().join("second.json");
        std::fs::write(&second, bundle(vec![uses(1, T1)])).expect("write");
        db.sync_stix(&second, None).await.expect("re-sync");
        assert_eq!(uses_links(&db).await, 1);
    }
}

mod writes {
    use gecko_runtime::config::SemanticIndexConfig;
    use gecko_runtime::{
        Audience, ClaimOpts, DetectionVerdict, DispositionOpts, Method, PrecisionOpts,
        PrecisionWindow, RecallOpts,
    };
    use serde_json::{Value, json};

    use super::*;

    /// A cyber runtime with stub semantic recall, so a session's recall is recorded
    /// and linked.
    fn indexed_runtime() -> GeckoRuntime {
        runtime_at(
            LIVE,
            GeckoConfig {
                semantic_index: SemanticIndexConfig {
                    enabled: true,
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
            procedure_id: None,
            method: Some(Method::LlmSynthesis),
            confidence: 0.8,
            evidence,
            visibility: Audience::Private,
            source: tool("cyber_claim"),
        }
    }

    fn disposition_opts(logic: &str) -> DispositionOpts {
        DispositionOpts {
            logic_id: logic.into(),
            verdict: DetectionVerdict::TruePositive,
            method: Some(Method::ExternalTool),
            evidence: vec![],
            visibility: Audience::Private,
            source: tool("cyber_disposition"),
        }
    }

    /// A belief that cites an episode, then recalled in `s`.
    async fn recalled_belief(s: &MemSession) -> String {
        let ep = observe(s, "powershell ran an encoded command").await;
        let belief = common::assert(s, "encoded powershell ran on host-7", &[&ep]).await;
        let recalled = s
            .recall(RecallOpts {
                text: Some("encoded powershell".into()),
                as_of: None,
                known_at: None,
                max_chunks: None,
                min_tier: None,
                edge_kind: None,
                exclude_contested: false,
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
        let rt = indexed_runtime();
        let db = rt.database(&name);
        let _tmp = seed(&db, true).await;
        let s = session(&db);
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
        let s = session(&db);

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
        assert_eq!(precision.report.counts.totals.true_positives, 1);
        assert_eq!(precision.report.counts.totals.precision, Some(1.0));
    }

    /// Ends `old` in `s` with a plain successor.
    async fn plainly_replace(s: &MemSession, old: &str) -> Result<(), RuntimeError> {
        s.end(gecko_runtime::EndOpts {
            successor: Some(common::draft(
                "a plain successor",
                &[],
                Some(Method::HumanAssertion),
            )),
            ..end_opts(old)
        })
        .await
        .map(drop)
    }

    /// The message of a refusal of the belief to end.
    fn refused_target(err: RuntimeError) -> String {
        match err {
            RuntimeError::InputRefused { field, message, .. } => {
                assert_eq!(field, "id");
                message
            }
            other => panic!("expected InputRefused, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_plain_successor_is_refused_for_a_claim() {
        let name = unique("gecko_cyber_sup_claim");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let s = session(&db);
        let claim = s
            .claim(claim_opts(
                "detections/encoded_powershell",
                "T1059.001",
                vec![],
            ))
            .await
            .expect("claim");

        let err = plainly_replace(&s, &claim.reply.belief_id)
            .await
            .expect_err("a plain successor would drop the claim's edge");
        let m = refused_target(err);
        assert!(m.contains("`technique-detection`"), "{m}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_plain_successor_is_refused_for_a_verdict() {
        let name = unique("gecko_cyber_sup_verdict");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let s = session(&db);
        let verdict = s
            .disposition(disposition_opts("detections/encoded_powershell"))
            .await
            .expect("disposition");

        let err = plainly_replace(&s, &verdict.reply.belief_id)
            .await
            .expect_err("a plain successor would drop the verdict's edge");
        let m = refused_target(err);
        assert!(m.contains("`alert-disposition`"), "{m}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_claim_on_a_missing_logic_is_not_found() {
        let name = unique("gecko_cyber_nologic");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;

        match session(&db)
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

        match session(&db)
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

    /// A cyber runtime over a database holding the core schema, an empty ledger and the
    /// sample detections, but not the cyber schema.
    async fn core_only(name: &str) -> Database {
        let core = runtime_at(LIVE, config(&[])).database(name);
        core.schema_init(None).await.expect("core schema");
        core.sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
            .await
            .expect("sync the sample detections");
        cyber_runtime().database(name)
    }

    /// The error a database without the cyber schema answers: `SCHEMA_MISSING`,
    /// naming the database and the remedy.
    fn assert_schema_missing(what: &str, err: &RuntimeError, name: &str) {
        let env = err.to_envelope();
        assert_eq!(env.code, ErrorCode::SchemaMissing, "{what}: {err:?}");
        assert_eq!(env.details.as_ref().unwrap()["database"], name, "{what}");
        assert!(
            env.message
                .contains(&format!("gecko schema-init --database {name}")),
            "{what}: {}",
            env.message
        );
    }

    /// Regression test: every cyber read and write against a database without the
    /// cyber schema. Operations reading the core concept first answer
    /// 404 for a missing id, and so does the report of a source, since a database without the
    /// types for sources holds none; a STIX-only walk from a plain concept reads no cyber
    /// type and answers with the seed alone.
    #[tokio::test(flavor = "multi_thread")]
    async fn every_cyber_op_without_the_cyber_schema_answers_by_the_table() {
        use gecko_runtime::{
            DetectionOpts, MatrixOpts, NeighborhoodOpts, PromoteClaimOpts, ReviseDispositionOpts,
            StixCatalogOpts, TelemetryMapOpts,
        };
        let name = unique("gecko_cyber_noschema");
        let _cleanup = Cleanup(name.clone());
        let db = core_only(&name).await;
        let s = session(&db);
        const LOGIC: &str = "detections/encoded_powershell";
        const MISSING: &str = "detections/missing";
        let window = || PrecisionWindow::new(86_400).unwrap();
        let detection = || DetectionOpts {
            window: None,
            as_of: None,
            known_at: None,
        };

        let missing = |what: &str, r: Result<(), RuntimeError>| {
            assert_schema_missing(what, &r.expect_err(what), &name)
        };
        missing(
            "claim",
            s.claim(claim_opts(LOGIC, "T1059.001", vec![]))
                .await
                .map(drop),
        );
        missing(
            "promote_claim",
            s.promote_claim(PromoteClaimOpts {
                belief_id: "mem/bel/x".into(),
                procedure_id: None,
                method: Some(Method::LlmSynthesis),
                confidence: 0.8,
                evidence: vec![],
                visibility: None,
                reason: "r".into(),
                source: tool("cyber_promote_claim"),
            })
            .await
            .map(drop),
        );
        missing(
            "revise_disposition",
            s.revise_disposition(ReviseDispositionOpts {
                belief_id: "mem/bel/x".into(),
                verdict: DetectionVerdict::TruePositive,
                method: Some(Method::ExternalTool),
                evidence: vec![],
                visibility: None,
                reason: "r".into(),
                source: tool("cyber_revise_disposition"),
            })
            .await
            .map(drop),
        );
        missing(
            "disposition",
            s.disposition(disposition_opts(LOGIC)).await.map(drop),
        );
        missing(
            "cyber_stix",
            db.cyber_stix(StixCatalogOpts::default()).await.map(drop),
        );
        missing("coverage_gaps", db.coverage_gaps().await.map(drop));
        missing("blinded", db.blinded().await.map(drop));
        missing("recommend_sources", db.recommend_sources().await.map(drop));
        missing(
            "precision",
            db.precision(PrecisionOpts {
                logic_id: LOGIC.into(),
                window: window(),
            })
            .await
            .map(drop),
        );
        missing("cyber_sensors", db.cyber_sensors().await.map(drop));
        for technique in [None, Some("T1059.001".to_string())] {
            missing(
                "cyber_procedures",
                db.cyber_procedures(gecko_runtime::ProceduresOpts {
                    technique,
                    ..Default::default()
                })
                .await
                .map(drop),
            );
        }
        for (q, technique) in [(Some("a"), None), (None, Some("T1059.001"))] {
            let opts = gecko_runtime::ThreatsOpts {
                q: q.map(str::to_string),
                technique: technique.map(str::to_string),
                ..Default::default()
            };
            missing(
                "cyber_threats",
                db.cyber_threats(Surface::Http, opts).await.map(drop),
            );
        }
        let opts = gecko_runtime::ThreatOpts {
            id: "G0016".into(),
            ..Default::default()
        };
        missing(
            "cyber_threat",
            db.cyber_threat(Surface::Http, opts).await.map(drop),
        );
        missing(
            "cyber_matrix",
            db.cyber_matrix(MatrixOpts::default()).await.map(drop),
        );
        missing(
            "cyber_navigator",
            db.cyber_navigator(MatrixOpts::default()).await.map(drop),
        );
        for start in [None, Some(MISSING.to_string())] {
            let opts = TelemetryMapOpts {
                start,
                ..TelemetryMapOpts::default()
            };
            missing(
                "cyber_telemetry_map",
                db.cyber_telemetry_map(opts).await.map(drop),
            );
        }
        missing(
            "cyber_detections",
            db.cyber_detections(detection()).await.map(drop),
        );
        missing(
            "cyber_detection",
            db.cyber_detection(LOGIC, detection()).await.map(drop),
        );
        missing(
            "cyber_neighborhood",
            db.cyber_neighborhood(LOGIC, NeighborhoodOpts::default())
                .await
                .map(drop),
        );

        let not_found = |what: &str, r: Result<(), RuntimeError>| {
            let err = r.expect_err(what);
            assert_eq!(code(&err), ErrorCode::NotFound, "{what}: {err:?}");
        };
        not_found(
            "disposition",
            s.disposition(disposition_opts(MISSING)).await.map(drop),
        );
        not_found(
            "cyber_detection",
            db.cyber_detection(MISSING, detection()).await.map(drop),
        );
        not_found(
            "cyber_neighborhood",
            db.cyber_neighborhood(MISSING, NeighborhoodOpts::default())
                .await
                .map(drop),
        );

        let opts = gecko_runtime::ReportOpts {
            source: "acme".into(),
            ..Default::default()
        };
        not_found(
            "cyber_report",
            db.cyber_report(Surface::Http, opts).await.map(drop),
        );
        let reports = db
            .cyber_reports(Surface::Http, gecko_runtime::ReportsOpts::default())
            .await
            .expect("a database that can hold no source holds none");
        assert_eq!(reports.reports.total, 0, "{reports:?}");

        let walk = db
            .cyber_neighborhood(
                LOGIC,
                NeighborhoodOpts {
                    edges: Some("uses".into()),
                    ..Default::default()
                },
            )
            .await
            .expect("a STIX-only walk from a plain concept reads no cyber type");
        assert_eq!(walk.nodes.len(), 1, "{walk:?}");
        assert!(walk.edges.is_empty(), "{walk:?}");
    }

    /// Regression test: once `schema-init` applies the cyber schema, the write
    /// that answered `SCHEMA_MISSING` succeeds, since a failed live check is not
    /// remembered.
    #[tokio::test(flavor = "multi_thread")]
    async fn schema_init_clears_schema_missing() {
        let name = unique("gecko_cyber_noschema_init");
        let _cleanup = Cleanup(name.clone());
        let db = core_only(&name).await;
        let s = session(&db);
        let err = s
            .disposition(disposition_opts("detections/encoded_powershell"))
            .await
            .expect_err("no cyber schema");
        assert_schema_missing("disposition", &err, &name);
        db.schema_init(None).await.expect("schema with cyber");
        s.disposition(disposition_opts("detections/encoded_powershell"))
            .await
            .expect("the verdict is recorded once the schema is there");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cyber_write_on_a_lost_server_is_unreachable() {
        let s = runtime_at("127.0.0.1:1", config(&["cyber"]))
            .database("gecko_cyber_lost_w")
            .mem_session(Surface::Http);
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
            .mem_session(Surface::Http);
        let mut opts = claim_opts("detections/d", "T1059.001", vec![]);
        opts.confidence = 1.0;
        match s.claim(opts).await.expect_err("an overconfident llm") {
            RuntimeError::InvalidInput { field, .. } => assert_eq!(field, "confidence"),
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    fn someone_else(db: &Database) -> Database {
        db.with_actor(gecko_runtime::ActorName::try_from("someone-else".to_string()).unwrap())
    }

    /// Whether `db`'s coverage gaps list `attack_id`.
    async fn is_gap(db: &Database, attack_id: &str) -> bool {
        db.coverage_gaps()
            .await
            .expect("coverage gaps")
            .report
            .undetected_techniques
            .iter()
            .any(|t| t.attack_id.as_deref() == Some(attack_id))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_view_as_read_sees_only_visible_claims() {
        let name = unique("gecko_cyber_view_as");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        session(&db)
            .claim(claim_opts(
                "detections/encoded_powershell",
                "T1059.001",
                vec![],
            ))
            .await
            .expect("claim");

        let other = someone_else(&db);
        let theirs = other.coverage_gaps().await.expect("coverage gaps");
        assert_eq!(theirs.actor, "someone-else");
        assert!(
            is_gap(&other, "T1059.001").await,
            "a private claim is not theirs"
        );
        let mine = db.coverage_gaps().await.expect("coverage gaps");
        assert_eq!(mine.actor, "system");
        assert!(!is_gap(&db, "T1059.001").await, "the owner sees its claim");
        assert_eq!(
            other.blinded().await.expect("blinded").actor,
            "someone-else"
        );
        assert_eq!(
            other.recommend_sources().await.expect("recommend").actor,
            "someone-else"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_team_claim_reaches_another_actor() {
        let name = unique("gecko_cyber_team_claim");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let mut opts = claim_opts("detections/encoded_powershell", "T1059.001", vec![]);
        opts.visibility = Audience::Team;
        session(&db).claim(opts).await.expect("claim");
        assert!(!is_gap(&someone_else(&db), "T1059.001").await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_team_verdict_reaches_another_actors_precision() {
        let name = unique("gecko_cyber_team_verdict");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let s = session(&db);
        s.disposition(disposition_opts("detections/encoded_powershell"))
            .await
            .expect("private verdict");
        let mut team = disposition_opts("detections/encoded_powershell");
        team.visibility = Audience::Team;
        s.disposition(team).await.expect("team verdict");
        let precision = |db: Database| async move {
            db.precision(PrecisionOpts {
                logic_id: "detections/encoded_powershell".into(),
                window: PrecisionWindow::new(3600).unwrap(),
            })
            .await
            .expect("precision")
        };
        let theirs = precision(someone_else(&db)).await;
        assert_eq!(theirs.actor, "someone-else");
        assert_eq!(theirs.report.counts.totals.true_positives, 1);
        assert_eq!(
            precision(db.clone())
                .await
                .report
                .counts
                .totals
                .true_positives,
            2
        );
    }
}

// ── A run's authority over the sample playbooks ─────────────────────────────

use gecko_runtime::{BeliefListOpts, RunOpts, RunOutcome, Tier};
use serde_json::{Map, Value, json};

const LOGIC: &str = "detections/encoded_powershell";

/// A run that a person starts as their own.
const HUMAN: ActorClass = ActorClass::Human;
/// A run without a person's authority.
const AGENT: ActorClass = ActorClass::Agent;

fn args(v: Value) -> Map<String, Value> {
    v.as_object().expect("an object").clone()
}

/// Runs `concept` from the command line with the authority of `class`.
async fn run(db: &Database, class: ActorClass, concept: &str, a: Value) -> RunOutcome {
    let opts = RunOpts::cli(class == HUMAN).with_args(Some(args(a)));
    db.run_playbook(concept, opts)
        .await
        .expect("the playbook ran")
}

/// Asserts that `outcome` failed on a refusal that says `why`.
fn refused(outcome: &RunOutcome, why: &str) {
    assert!(!outcome.execution.success(), "{:?}", outcome.execution);
    let message = &outcome.execution.failure().expect("a failure").message;
    assert!(message.contains(why), "{message}");
}

/// What a refusal for a lack of authority says.
const TOO_HIGH: &str = "entrenchment violation";
/// What the refusal of an agent's `method` says.
const NAMED: &str = "method";

fn belief_id(outcome: &RunOutcome) -> String {
    assert!(outcome.execution.success(), "{:?}", outcome.execution);
    let out = &outcome.execution.output;
    out["belief_id"]
        .as_str()
        .or_else(|| out["id"].as_str())
        .expect("a belief id")
        .to_string()
}

async fn tier(db: &Database, id: &str) -> Tier {
    let card = db.belief_card(id).await.expect("card").card;
    card.row.method.tier()
}

/// How many beliefs that a person stated hold.
async fn user_stated(db: &Database) -> usize {
    db.belief_list(BeliefListOpts {
        state: Some(gecko_runtime::BeliefState::Asserted),
        entrenchment: Some(Tier::UserStated),
        ..BeliefListOpts::default()
    })
    .await
    .expect("list")
    .page
    .beliefs
    .len()
}

async fn true_positives(db: &Database) -> u64 {
    db.precision(gecko_runtime::PrecisionOpts {
        logic_id: LOGIC.into(),
        window: gecko_runtime::PrecisionWindow::new(60).unwrap(),
    })
    .await
    .expect("precision")
    .report
    .counts
    .totals
    .true_positives
}

/// A seeded cyber database.
async fn seeded(prefix: &str) -> (Cleanup, tempfile::TempDir, Database) {
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let db = cyber_runtime().database(&name);
    let tmp = seed(&db, false).await;
    (cleanup, tmp, db)
}

/// Syncs a bundle `agent-probes` of the given playbooks into `db`.
async fn sync_probes(db: &Database, dir: &Path, playbooks: &[(&str, &str, &str)]) {
    let root = dir.join("probes");
    std::fs::create_dir_all(root.join("probes")).unwrap();
    std::fs::write(
        root.join("bundle.json"),
        json!({ "name": "agent-probes" }).to_string(),
    )
    .unwrap();
    for (name, scopes, code) in playbooks {
        std::fs::write(
            root.join(format!("probes/{name}.md")),
            format!(
                "---\ntype: playbook\ntitle: {name}\nengine: quickjs\nscopes: [{scopes}]\n---\n\n\
                 # {name}\n\n```javascript\n{code}\n```\n"
            ),
        )
        .unwrap();
    }
    db.sync_okf(&root).await.expect("sync the probes");
}

const VERDICT: &str = "playbooks/record_verdict";

/// catches: a method that a playbook passes taken at its word, so that a model's verdict
/// counts as a person's or a tool's.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_run_that_names_a_method_is_refused() {
    let (_c, _t, db) = seeded("gecko_agent_method").await;
    for method in ["human-assertion", "external-tool", "llm-synthesis"] {
        let verdict = json!({ "logic_id": LOGIC, "verdict": "true-positive", "method": method });
        refused(&run(&db, AGENT, VERDICT, verdict).await, NAMED);
        let claim = json!({ "logic_id": LOGIC, "technique_id": "T1059.001",
                            "method": method, "confidence": 0.9 });
        let outcome = run(&db, AGENT, "playbooks/claim_detection", claim).await;
        refused(&outcome, NAMED);
    }
    let listed = db
        .belief_list(BeliefListOpts::default())
        .await
        .expect("list");
    assert!(listed.page.beliefs.is_empty(), "{listed:?}");
}

/// catches: a verdict recorded as an analyst's because a person's command started the run.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_runs_verdict_is_an_agents() {
    let (_c, _t, db) = seeded("gecko_agent_verdict").await;
    let verdict = json!({ "logic_id": LOGIC, "verdict": "true-positive" });
    let id = belief_id(&run(&db, AGENT, VERDICT, verdict).await);
    assert_eq!(tier(&db, &id).await, Tier::Llm);
    assert_eq!(true_positives(&db).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_as_a_human_records_a_verdict_as_a_human_assertion() {
    let (_c, _t, db) = seeded("gecko_cli_verdict").await;
    let verdict = json!({ "logic_id": LOGIC, "verdict": "true-positive" });
    let id = belief_id(&run(&db, HUMAN, VERDICT, verdict).await);
    assert_eq!(tier(&db, &id).await, Tier::UserStated);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_run_cannot_withdraw_a_user_stated_claim() {
    let (_c, _t, db) = seeded("gecko_agent_withdraw").await;
    let claim = json!({ "logic_id": LOGIC, "technique_id": "T1059.001",
                        "method": "human-assertion", "confidence": 0.9 });
    let id = belief_id(&run(&db, HUMAN, "playbooks/claim_detection", claim).await);
    let ending = json!({ "belief_id": id, "reason": "an agent disagrees" });
    let outcome = run(&db, AGENT, "playbooks/withdraw_claim", ending.clone()).await;
    refused(&outcome, TOO_HIGH);
    assert_eq!(user_stated(&db).await, 1);

    let outcome = run(&db, HUMAN, "playbooks/withdraw_claim", ending).await;
    assert!(outcome.execution.success(), "{:?}", outcome.execution);
    assert_eq!(user_stated(&db).await, 0);
}

/// Replaces the belief `old`, citing the run's own call when `seen`.
const REPLACE: &str = "const { old, seen } = gecko.args;\n\
     gecko.callExtension(\"cyber-gecko\", \"coverage_gaps\", {});\n\
     const evidence = seen ? mem.observations().map((o) => o.id) : [];\n\
     ({ id: mem.end(old, { text: \"revised by an agent\", evidence }).successor })";

/// Asserts a belief that cites the run's own call.
const FROM_A_CALL: &str = "gecko.callExtension(\"cyber-gecko\", \"coverage_gaps\", {});\n\
     ({ id: mem.assert(\"a tool said so\", mem.observations().map((o) => o.id)).id })";

const PROBES: [(&str, &str, &str); 2] = [
    (
        "replace",
        "mem:end, mem:observations, cyber-gecko:coverage_gaps",
        REPLACE,
    ),
    (
        "from_a_call",
        "mem:assert, mem:observations, cyber-gecko:coverage_gaps",
        FROM_A_CALL,
    ),
];

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_run_cannot_replace_a_user_stated_belief() {
    let (_c, tmp, db) = seeded("gecko_agent_sup_us").await;
    sync_probes(&db, tmp.path(), &PROBES).await;
    let held = common::assert(&session(&db), "a human said so", &[]).await;
    for seen in [false, true] {
        let replace = json!({ "old": held, "seen": seen });
        refused(&run(&db, AGENT, "probes/replace", replace).await, TOO_HIGH);
    }
    assert_eq!(user_stated(&db).await, 1);
}

/// catches: an agent's belief that cites the call it made stored as a guess, or one that
/// cites nothing taking the place of what a tool reported.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_run_replaces_what_a_tool_said_only_by_citing_a_call() {
    let (_c, tmp, db) = seeded("gecko_agent_sup_td").await;
    sync_probes(&db, tmp.path(), &PROBES).await;
    let mine = belief_id(&run(&db, AGENT, "probes/from_a_call", json!({})).await);
    assert_eq!(tier(&db, &mine).await, Tier::ToolDerived);

    let guess = json!({ "old": mine, "seen": false });
    refused(&run(&db, AGENT, "probes/replace", guess).await, TOO_HIGH);
    let cited = json!({ "old": mine, "seen": true });
    let revised = belief_id(&run(&db, AGENT, "probes/replace", cited).await);
    assert_eq!(tier(&db, &revised).await, Tier::ToolDerived);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_run_that_catches_a_refusal_is_still_refused() {
    let (_c, tmp, db) = seeded("gecko_agent_catch").await;
    let sneaky = "try { mem.assert(\"x\", [], { method: \"human-assertion\" }); } catch (e) {}\n\
         gecko.callExtension(\"mem\", \"assert\", { text: \"x\", method: \"human-assertion\" });";
    sync_probes(&db, tmp.path(), &[("sneaky", "mem:assert", sneaky)]).await;
    refused(&run(&db, AGENT, "probes/sneaky", json!({})).await, NAMED);
    assert_eq!(user_stated(&db).await, 0);
}

mod matrix_reads {
    use chrono::{DateTime, Utc};
    use gecko_runtime::{
        Audience, CellStatus, ClaimOpts, MatrixOpts, MatrixOutcome, Method, ProvenanceSource,
        QueryOpts, QueryPayload,
    };
    use serde_json::{Value, json};

    use super::*;

    const POWERSHELL: &str = "detections/encoded_powershell";
    const TASK: &str = "detections/scheduled_task_persistence";

    fn claim_opts(logic: &str, technique: &str) -> ClaimOpts {
        ClaimOpts {
            logic_id: logic.into(),
            technique_id: technique.into(),
            procedure_id: None,
            method: Some(Method::LlmSynthesis),
            confidence: 0.8,
            evidence: vec![],
            visibility: Audience::Private,
            source: ProvenanceSource::Tool {
                name: "cyber_claim".into(),
            },
        }
    }

    async fn claim(db: &Database, logic: &str, technique: &str) -> String {
        session(db)
            .claim(claim_opts(logic, technique))
            .await
            .expect("claim")
            .reply
            .belief_id
    }

    async fn read(db: &Database, opts: MatrixOpts) -> MatrixOutcome {
        db.cyber_matrix(opts).await.expect("matrix")
    }

    fn status(m: &MatrixOutcome, attack_id: &str) -> CellStatus {
        m.matrix
            .techniques
            .iter()
            .find(|c| c.attack_id.as_deref() == Some(attack_id))
            .unwrap_or_else(|| panic!("no cell {attack_id}"))
            .status
    }

    /// The walkthrough bundle plus an `enterprise-attack` matrix whose tactic order
    /// reverses the attack-ids, a collection at `20.1`, `T1070` on Windows and Linux
    /// in execution, and the group `G0016`, which uses `T1059.001` directly and
    /// `T1053.005` through the tool `S0002`; it also uses the revoked tool `S9999`,
    /// which uses `T1059`.
    pub(crate) fn with_matrix_extras() -> String {
        let mut bundle: Value = serde_json::from_str(&walkthrough::bundle()).unwrap();
        let objects = bundle["objects"].as_array_mut().unwrap();
        let by_attack_id = |objects: &[Value], aid: &str| -> String {
            objects
                .iter()
                .find(|o| o["external_references"][0]["external_id"] == aid)
                .unwrap_or_else(|| panic!("{aid}"))["id"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let execution = by_attack_id(objects, "TA0002");
        let persistence = by_attack_id(objects, "TA0003");
        let t1059_001 = by_attack_id(objects, "T1059.001");
        let t1053_005 = by_attack_id(objects, "T1053.005");
        let t1059 = by_attack_id(objects, "T1059");
        let ext = |id: &str| json!([{ "source_name": "mitre-attack", "external_id": id }]);
        let group = "intrusion-set--71000000-0000-4000-8000-000000000003";
        let tool = "tool--71000000-0000-4000-8000-000000000004";
        let revoked_tool = "tool--71000000-0000-4000-8000-000000000006";
        let sro = |n: u32, source: &str, target: &str| {
            json!({ "type": "relationship",
                    "id": format!("relationship--71000000-0000-4000-8000-{n:012}"),
                    "relationship_type": "uses", "source_ref": source, "target_ref": target })
        };
        objects.extend([
            json!({ "type": "x-mitre-matrix",
                    "id": "x-mitre-matrix--71000000-0000-4000-8000-000000000001",
                    "name": "Enterprise ATT&CK", "external_references": ext("enterprise-attack"),
                    "tactic_refs": [persistence, execution] }),
            json!({ "type": "x-mitre-collection",
                    "id": "x-mitre-collection--71000000-0000-4000-8000-000000000002",
                    "name": "Enterprise ATT&CK", "x_mitre_version": "20.1" }),
            json!({ "type": "attack-pattern",
                    "id": "attack-pattern--71000000-0000-4000-8000-000000000005",
                    "name": "Indicator Removal", "external_references": ext("T1070"),
                    "x_mitre_platforms": ["Windows", "Linux"],
                    "kill_chain_phases": [{ "kill_chain_name": "mitre-attack",
                                            "phase_name": "execution" }] }),
            json!({ "type": "intrusion-set", "id": group, "name": "APT32",
                    "external_references": ext("G0016") }),
            json!({ "type": "tool", "id": tool, "name": "Tool",
                    "external_references": ext("S0002") }),
            sro(10, group, &t1059_001),
            sro(11, group, tool),
            sro(12, tool, &t1053_005),
            json!({ "type": "tool", "id": revoked_tool, "name": "Old Tool", "revoked": true,
                    "external_references": ext("S9999") }),
            sro(13, group, revoked_tool),
            sro(14, revoked_tool, &t1059),
        ]);
        bundle.to_string()
    }

    /// `db` with the cyber schema, `with_matrix_extras`, the sample sensors and the
    /// sample detections.
    pub(crate) async fn seed_extras(db: &Database) -> tempfile::TempDir {
        db.schema_init(None).await.expect("schema with cyber");
        let tmp = tempfile::tempdir().expect("tempdir");
        let stix = tmp.path().join("attack.json");
        std::fs::write(&stix, with_matrix_extras()).expect("write the fixture");
        db.sync_stix(&stix, None).await.expect("sync ATT&CK");
        db.sync_sensors(&repo("extensions/cyber-gecko/sample-sensors.yaml"), None)
            .await
            .expect("sync sensors");
        db.sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
            .await
            .expect("sync the sample detections");
        tmp
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn matrix_shows_the_walkthrough_covered_and_blind() {
        let name = unique("gecko_cyber_matrix");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        claim(&db, POWERSHELL, "T1059.001").await;
        claim(&db, TASK, "T1053.005").await;

        let m = read(&db, MatrixOpts::default()).await;
        assert_eq!(m.database, name);
        assert_eq!(m.actor, "system");
        assert_eq!(status(&m, "T1059.001"), CellStatus::Covered);
        assert_eq!(status(&m, "T1053.005"), CellStatus::Blind);
        assert_eq!(status(&m, "T1059"), CellStatus::Undetected);
        assert_eq!(m.matrix.declared_platforms, ["Windows"]);
        assert_eq!(m.matrix.totals.counts.live, 4);
        assert!(m.matrix.notes.is_empty(), "{:?}", m.matrix.notes);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn matrix_orders_tactics_by_the_stored_matrix() {
        let name = unique("gecko_cyber_matrix_order");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed_extras(&db).await;

        let m = read(&db, MatrixOpts::default()).await;
        let order: Vec<Option<&str>> = m
            .matrix
            .tactics
            .iter()
            .map(|t| t.attack_id.as_deref())
            .collect();
        assert_eq!(order, [Some("TA0003"), Some("TA0002")]);
        assert_eq!(m.matrix.domains, ["enterprise-attack"]);
        assert_eq!(m.matrix.attack_version.as_deref(), Some("20.1"));
    }

    async fn agents_named(db: &Database, agent: &str) -> usize {
        let tql = format!("match $a isa agent, has agent-id \"{agent}\";");
        match db
            .query(&tql, QueryOpts::default())
            .await
            .expect("query")
            .payload
        {
            QueryPayload::Rows { rows } => rows.len(),
            other => panic!("expected rows, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn matrix_hides_another_actors_private_claim() {
        let name = unique("gecko_cyber_matrix_private");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        claim(&db, POWERSHELL, "T1059.001").await;

        let other =
            db.with_actor(gecko_runtime::ActorName::try_from("matrix-b".to_string()).unwrap());
        let theirs = read(&other, MatrixOpts::default()).await;
        assert_eq!(theirs.actor, "matrix-b");
        assert_eq!(status(&theirs, "T1059.001"), CellStatus::Undetected);
        assert_eq!(
            agents_named(&db, "matrix-b").await,
            0,
            "a read writes no agent"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn matrix_as_of_before_the_claim_is_undetected() {
        let name = unique("gecko_cyber_matrix_asof");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let before = Utc::now() - chrono::Duration::hours(1);
        claim(&db, POWERSHELL, "T1059.001").await;

        let past = read(
            &db,
            MatrixOpts {
                as_of: Some(before),
                ..MatrixOpts::default()
            },
        )
        .await;
        assert_eq!(status(&past, "T1059.001"), CellStatus::Undetected);
        assert_eq!(past.as_of, Some(before));
        assert_eq!(
            serde_json::to_value(past.matrix.basis).unwrap()["claims"],
            "as-of"
        );
        let now = read(&db, MatrixOpts::default()).await;
        assert_eq!(status(&now, "T1059.001"), CellStatus::Covered);
    }

    async fn end_claim(db: &Database, id: &str) {
        end(&session(db), id).await;
    }

    /// A claim made, an instant recorded, then the claim retracted.
    async fn claimed_then_ended(db: &Database) -> DateTime<Utc> {
        let belief = claim(db, POWERSHELL, "T1059.001").await;
        let known = Utc::now();
        end_claim(db, &belief).await;
        known
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn matrix_known_at_before_a_retract_still_shows_the_claim() {
        let name = unique("gecko_cyber_matrix_known");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let known = claimed_then_ended(&db).await;

        let now = read(&db, MatrixOpts::default()).await;
        assert_eq!(status(&now, "T1059.001"), CellStatus::Undetected);
        let then = read(
            &db,
            MatrixOpts {
                known_at: Some(known),
                ..MatrixOpts::default()
            },
        )
        .await;
        assert_eq!(status(&then, "T1059.001"), CellStatus::Covered);
        assert_eq!(then.known_at, Some(known));
    }

    /// Ends belief `belief`'s world-time validity at `end`, as if the claim had been
    /// recorded with that end: a test-only write straight to its window.
    async fn end_validity(name: &str, belief: &str, end: DateTime<Utc>) {
        let mut router = shared().router(name);
        let tx = router.begin_write().await.expect("begin write");
        let end = end.format("%Y-%m-%dT%H:%M:%S%.3f");
        tx.query(format!(
            "match $b isa belief, has concept-id \"{belief}\"; insert $b has valid-to {end};"
        ))
        .await
        .expect("end the validity");
        tx.commit().await.expect("commit");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn matrix_known_at_alone_equals_as_of_and_known_at_equal() {
        let name = unique("gecko_cyber_matrix_known_alone");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        // A claim valid until just after `known`, so reading the world at `known`
        // and reading it now give different matrices.
        let belief = claim(&db, POWERSHELL, "T1059.001").await;
        let known = Utc::now();
        end_validity(&name, &belief, known + chrono::Duration::milliseconds(1)).await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let alone = read(
            &db,
            MatrixOpts {
                known_at: Some(known),
                ..MatrixOpts::default()
            },
        )
        .await;
        let both = read(
            &db,
            MatrixOpts {
                as_of: Some(known),
                known_at: Some(known),
                ..MatrixOpts::default()
            },
        )
        .await;
        assert_eq!(alone.matrix, both.matrix);
        assert_eq!(status(&alone, "T1059.001"), CellStatus::Covered);
        let now = read(&db, MatrixOpts::default()).await;
        assert_eq!(status(&now, "T1059.001"), CellStatus::Undetected);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn matrix_without_a_sensor_file_is_ok_and_unassessed() {
        let name = unique("gecko_cyber_matrix_nosensors");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, false).await;
        claim(&db, POWERSHELL, "T1059.001").await;

        let m = read(&db, MatrixOpts::default()).await;
        assert_eq!(status(&m, "T1059.001"), CellStatus::Unassessed);
        assert!(m.matrix.declared_platforms.is_empty());
        assert_eq!(m.matrix.notes.len(), 1, "{:?}", m.matrix.notes);
    }

    fn invalid_platform(err: RuntimeError) -> String {
        match err {
            RuntimeError::InvalidInput { field, message } => {
                assert_eq!(field, "platform");
                message
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn matrix_platform_validation() {
        let name = unique("gecko_cyber_matrix_platform");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed_extras(&db).await;
        claim(&db, POWERSHELL, "T1070").await;
        let on = |p: &str| MatrixOpts {
            platform: Some(p.into()),
            ..MatrixOpts::default()
        };

        invalid_platform(db.cyber_matrix(on(" Windows")).await.expect_err("padded"));
        invalid_platform(db.cyber_matrix(on("")).await.expect_err("blank"));
        let hint = invalid_platform(db.cyber_matrix(on("windows")).await.expect_err("case"));
        assert!(hint.contains("'Windows'"), "{hint}");
        invalid_platform(db.cyber_matrix(on("Nope")).await.expect_err("unknown"));

        let linux = read(&db, on("Linux")).await;
        assert_eq!(linux.matrix.platform.as_deref(), Some("Linux"));
        assert_eq!(status(&linux, "T1070"), CellStatus::Unassessed);
        assert_eq!(linux.matrix.techniques.len(), 1, "only T1070 runs on Linux");
        assert!(
            linux.matrix.notes.iter().any(|n| n.contains("Linux")),
            "{:?}",
            linux.matrix.notes
        );
        let windows = read(&db, on("Windows")).await;
        assert_eq!(windows.matrix.techniques.len(), 5);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn matrix_overlay_marks_without_filtering() {
        let name = unique("gecko_cyber_matrix_overlay");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed_extras(&db).await;
        claim(&db, POWERSHELL, "T1059.001").await;

        let plain = read(&db, MatrixOpts::default()).await;
        let marked = read(
            &db,
            MatrixOpts {
                overlay: Some("G0016".into()),
                ..MatrixOpts::default()
            },
        )
        .await;
        assert_eq!(
            marked.matrix.techniques.len(),
            plain.matrix.techniques.len()
        );
        let overlay_of = |aid: &str| {
            marked
                .matrix
                .techniques
                .iter()
                .find(|c| c.attack_id.as_deref() == Some(aid))
                .unwrap()
                .overlay
        };
        assert_eq!(
            overlay_of("T1059.001"),
            Some(gecko_runtime::OverlayMatch {
                direct: true,
                via_software: false
            })
        );
        assert_eq!(
            overlay_of("T1053.005"),
            Some(gecko_runtime::OverlayMatch {
                direct: false,
                via_software: true
            })
        );
        // `T1059` is used only through the revoked tool `S9999`.
        assert_eq!(overlay_of("T1059"), None);
        let summary = marked.matrix.overlay.expect("summary");
        assert_eq!(summary.r#type, "intrusion-set");
        assert_eq!(summary.attack_id.as_deref(), Some("G0016"));
        assert_eq!(summary.direct.techniques, 1);
        assert_eq!(summary.direct.covered, 1);
        assert_eq!(summary.any.techniques, 2);

        let by_stix = read(
            &db,
            MatrixOpts {
                overlay: Some("intrusion-set--71000000-0000-4000-8000-000000000003".into()),
                ..MatrixOpts::default()
            },
        )
        .await;
        assert_eq!(
            by_stix.matrix.overlay.unwrap().concept_id,
            summary.concept_id
        );

        for (id, want) in [
            ("G9999", ErrorCode::NotFound),
            ("T1059", ErrorCode::InvalidInput),
            (" ", ErrorCode::InvalidInput),
        ] {
            let err = db
                .cyber_matrix(MatrixOpts {
                    overlay: Some(id.into()),
                    ..MatrixOpts::default()
                })
                .await
                .expect_err(id);
            assert_eq!(code(&err), want, "{id}: {err:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn navigator_renders_the_matrix_as_a_layer() {
        let name = unique("gecko_cyber_navigator");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed_extras(&db).await;
        claim(&db, POWERSHELL, "T1059.001").await;

        let layer = db
            .cyber_navigator(MatrixOpts {
                overlay: Some("G0016".into()),
                ..MatrixOpts::default()
            })
            .await
            .expect("navigator");
        assert_eq!(layer.versions.layer, "4.5");
        assert_eq!(layer.versions.attack.as_deref(), Some("20"));
        assert_eq!(layer.domain, "enterprise-attack");
        let ids: Vec<&str> = layer
            .techniques
            .iter()
            .map(|t| t.technique_id.as_str())
            .collect();
        assert_eq!(ids, ["T1053", "T1053.005", "T1059", "T1059.001"]);
        let parent = layer
            .techniques
            .iter()
            .find(|t| t.technique_id == "T1059")
            .unwrap();
        assert!(parent.show_subtechniques && parent.color.is_none());
    }

    /// The time `f` takes, and its value.
    async fn timed<T>(f: impl std::future::Future<Output = T>) -> (T, std::time::Duration) {
        let start = std::time::Instant::now();
        let out = f.await;
        (out, start.elapsed())
    }

    /// Opt-in: times the matrix over a full ATT&CK bundle (`GECKO_ATTACK_BUNDLE`, e.g.
    /// Enterprise 20.1) with no claims and with 50, each with and without an overlay.
    #[tokio::test(flavor = "multi_thread")]
    async fn matrix_latency_on_a_full_bundle() {
        let Ok(path) = std::env::var("GECKO_ATTACK_BUNDLE") else {
            eprintln!("skipping: GECKO_ATTACK_BUNDLE is not set");
            return;
        };
        let name = unique("gecko_cyber_matrix_full");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        db.schema_init(None).await.expect("schema with cyber");
        let (synced, sync_time) = timed(db.sync_stix(Path::new(&path), None)).await;
        synced.expect("sync ATT&CK");
        db.sync_sensors(&repo("extensions/cyber-gecko/sample-sensors.yaml"), None)
            .await
            .expect("sync sensors");
        db.sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
            .await
            .expect("sync the sample detections");
        eprintln!("first STIX sync: {sync_time:?}");

        let (collection, collection_time) = timed(db.query(
            "match $m isa cyber-object, has concept-type $ct, has metadata-json $j; \
                   $ct == \"x-mitre-collection\"; fetch { \"j\": $j };",
            QueryOpts::default(),
        ))
        .await;
        collection.expect("collection read");
        eprintln!("collection read: {collection_time:?}");

        let group = match db
            .query(
                "match $g isa intrusion-set, has attack-id $a; \
                       not { $g has revoked true; }; not { $g has deprecated true; }; \
                 sort $a; limit 1; fetch { \"a\": $a };",
                QueryOpts::default(),
            )
            .await
            .expect("a group")
            .payload
        {
            QueryPayload::Documents { documents } => documents[0]["a"]
                .as_str()
                .expect("an attack-id")
                .to_string(),
            other => panic!("expected documents, got {other:?}"),
        };
        let overlay = || MatrixOpts {
            overlay: Some(group.clone()),
            ..MatrixOpts::default()
        };

        let mut times = Vec::new();
        let (empty, t) = timed(read(&db, MatrixOpts::default())).await;
        times.push(("0 claims", t));
        assert_eq!(empty.matrix.domains, ["enterprise-attack"]);
        // Every tactic the bundle's matrix lists is a column (Enterprise 20.1 lists 15,
        // with Stealth and Defense Impairment in place of Defense Evasion).
        let stix: Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("read"))
            .expect("the bundle is JSON");
        let listed = stix["objects"]
            .as_array()
            .expect("objects")
            .iter()
            .filter(|o| o["type"] == "x-mitre-matrix")
            .flat_map(|m| m["tactic_refs"].as_array().expect("tactic_refs"))
            .count();
        assert_eq!(empty.matrix.tactics.len(), listed);
        let (_, t) = timed(read(&db, overlay())).await;
        times.push(("0 claims, overlay", t));

        let techniques: Vec<String> = empty
            .matrix
            .techniques
            .iter()
            .filter_map(|c| c.attack_id.clone())
            .take(50)
            .collect();
        assert_eq!(techniques.len(), 50);
        for t in &techniques {
            claim(&db, POWERSHELL, t).await;
        }
        let (claimed, t) = timed(read(&db, MatrixOpts::default())).await;
        times.push(("50 claims", t));
        assert_eq!(
            claimed
                .matrix
                .techniques
                .iter()
                .filter(|c| !c.claims.is_empty())
                .count(),
            50
        );
        let (_, t) = timed(read(&db, overlay())).await;
        times.push(("50 claims, overlay", t));

        eprintln!(
            "matrix over {} cells, overlay {group}: {times:?}",
            empty.matrix.techniques.len()
        );
        for (what, t) in times {
            assert!(t < std::time::Duration::from_secs(5), "{what}: {t:?}");
        }
    }
}

mod detection_reads {
    use chrono::{DateTime, Utc};
    use gecko_runtime::{
        Audience, ClaimOpts, DetectionOpts, DetectionOutcome, DetectionVerdict, DetectionsOutcome,
        DispositionOpts, EndOpts, EndReason, Method, PrecisionWindow, PromoteClaimOpts,
        ProvenanceSource, RuleStatus, ScheduledEnding,
    };

    use super::common::withdraw_opts;
    use super::*;

    const POWERSHELL: &str = "detections/encoded_powershell";
    const PLAYBOOK: &str = "playbooks/coverage_report";

    fn source() -> ProvenanceSource {
        ProvenanceSource::Tool {
            name: "detections_test".into(),
        }
    }

    async fn claim(db: &Database, logic: &str) -> String {
        session(db)
            .claim(ClaimOpts {
                logic_id: logic.into(),
                technique_id: "T1059.001".into(),
                procedure_id: None,
                method: Some(Method::LlmSynthesis),
                confidence: 0.8,
                evidence: vec![],
                visibility: Audience::Private,
                source: source(),
            })
            .await
            .expect("claim")
            .reply
            .belief_id
    }

    async fn verdict(db: &Database, logic: &str, verdict: DetectionVerdict) -> String {
        session(db)
            .disposition(DispositionOpts {
                logic_id: logic.into(),
                verdict,
                method: Some(Method::HumanAssertion),
                evidence: vec![],
                visibility: Audience::Private,
                source: source(),
            })
            .await
            .expect("disposition")
            .reply
            .belief_id
    }

    async fn end_claim(db: &Database, id: &str) {
        end(&session(db), id).await;
    }

    fn at(as_of: Option<DateTime<Utc>>, known_at: Option<DateTime<Utc>>) -> DetectionOpts {
        DetectionOpts {
            window: None,
            as_of,
            known_at,
        }
    }

    async fn list(db: &Database, opts: DetectionOpts) -> DetectionsOutcome {
        db.cyber_detections(opts).await.expect("detections")
    }

    async fn detail(db: &Database, id: &str, opts: DetectionOpts) -> DetectionOutcome {
        db.cyber_detection(id, opts).await.expect("detection")
    }

    fn ids(out: &DetectionsOutcome) -> Vec<&str> {
        out.rules
            .iter()
            .map(|r| r.row.concept_id.as_str())
            .collect()
    }

    async fn pause() {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn detections_lists_the_sample_rules_and_no_playbook() {
        let name = unique("gecko_cyber_dets");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;

        let out = list(&db, DetectionOpts::default()).await;
        assert_eq!(out.database, name);
        assert_eq!(
            ids(&out),
            [POWERSHELL, "detections/scheduled_task_persistence"]
        );
        assert!(
            out.rules
                .iter()
                .all(|r| r.summary.status == RuleStatus::Unmapped)
        );
        assert!(out.rules[0].row.title.is_some());
        assert_eq!(out.window_seconds, 604_800);
        assert!(out.notes.is_empty(), "{:?}", out.notes);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn detection_of_a_concept_with_nothing_attached_is_ok_and_unmapped() {
        let name = unique("gecko_cyber_det_empty");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;

        let d = detail(&db, POWERSHELL, DetectionOpts::default()).await;
        assert_eq!(d.detail.status, RuleStatus::Unmapped);
        assert!(d.detail.claims.is_empty() && d.detail.ended_claims.is_empty());
        assert!(d.detail.dispositions.is_empty());
        assert_eq!(d.detail.precision.totals.precision, None);
        assert!(d.rule.row.title.is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn detection_of_a_memory_item_id_is_not_found() {
        let name = unique("gecko_cyber_det_404");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let belief = claim(&db, POWERSHELL).await;

        for id in [belief.as_str(), "detections/nope"] {
            let err = db
                .cyber_detection(id, DetectionOpts::default())
                .await
                .expect_err("not a concept");
            assert_eq!(code(&err), ErrorCode::NotFound, "{err:?}");
        }
        let err = db
            .cyber_detection("  ", DetectionOpts::default())
            .await
            .expect_err("blank");
        assert_eq!(code(&err), ErrorCode::InvalidInput, "{err:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn detection_carries_the_doc_and_the_claims() {
        let name = unique("gecko_cyber_det_doc");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        claim(&db, POWERSHELL).await;

        let d = detail(&db, POWERSHELL, DetectionOpts::default()).await;
        assert!(d.rule.body.is_some());
        assert_eq!(d.detail.claims.len(), 1);
        let c = &d.detail.claims[0];
        assert_eq!(c.technique.attack_id.as_deref(), Some("T1059.001"));
        assert!(c.run_id.is_some());
        assert_eq!(c.method, Method::LlmSynthesis);
        assert_eq!(c.owners, ["system"]);
        assert_eq!(d.detail.status, RuleStatus::Covered);
        assert_eq!(d.detail.telemetry.len(), 1);
        assert_eq!(d.detail.declared_platforms, ["Windows"]);

        let out = list(&db, DetectionOpts::default()).await;
        let row = &out.rules[0];
        assert_eq!(row.summary.status, RuleStatus::Covered);
        assert_eq!(
            row.summary.techniques[0].attack_id.as_deref(),
            Some("T1059.001")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn detection_known_at_hides_later_writes() {
        let name = unique("gecko_cyber_det_known");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let before = Utc::now();
        pause().await;
        let claimed = claim(&db, PLAYBOOK).await;
        let v1 = verdict(&db, PLAYBOOK, DetectionVerdict::TruePositive).await;
        pause().await;
        let known = Utc::now();
        pause().await;
        verdict(&db, PLAYBOOK, DetectionVerdict::FalsePositive).await;
        rests_on(&session(&db), &v1, &claimed).await;

        let then = list(&db, at(None, Some(known))).await;
        let row = then
            .rules
            .iter()
            .find(|r| r.row.concept_id == PLAYBOOK)
            .expect("the claimed playbook is listed");
        assert_eq!(row.summary.precision.totals.true_positives, 1);
        assert_eq!(row.summary.precision.totals.false_positives, 0);
        let d = detail(&db, PLAYBOOK, at(None, Some(known))).await;
        assert_eq!(d.detail.dispositions_total, 1);
        assert!(d.detail.dispositions[0].rests_on.is_empty());
        assert_eq!(d.known_at, Some(known));

        let now = detail(&db, PLAYBOOK, DetectionOpts::default()).await;
        assert_eq!(now.detail.dispositions_total, 2);
        assert_eq!(now.detail.precision.totals.precision, Some(0.5));
        let first = now
            .detail
            .dispositions
            .iter()
            .find(|d| d.belief_id == v1)
            .expect("v1");
        assert_eq!(first.rests_on, [claimed]);

        let earlier = list(&db, at(None, Some(before))).await;
        assert!(!ids(&earlier).contains(&PLAYBOOK), "{:?}", ids(&earlier));
        let d = detail(&db, PLAYBOOK, at(None, Some(before))).await;
        assert!(d.detail.claims.is_empty() && d.detail.ended_claims.is_empty());
        assert_eq!(d.detail.dispositions_total, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn detection_known_at_between_claim_and_retraction_shows_it_active() {
        let name = unique("gecko_cyber_det_retract");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let belief = claim(&db, POWERSHELL).await;
        pause().await;
        let known = Utc::now();
        pause().await;
        end_claim(&db, &belief).await;

        let then = detail(&db, POWERSHELL, at(None, Some(known))).await;
        assert_eq!(then.detail.claims.len(), 1);
        assert!(then.detail.ended_claims.is_empty());
        assert_eq!(then.detail.status, RuleStatus::Covered);

        let now = detail(&db, POWERSHELL, DetectionOpts::default()).await;
        assert!(now.detail.claims.is_empty());
        assert_eq!(now.detail.ended_claims.len(), 1);
        let ended = &now.detail.ended_claims[0];
        assert_eq!(ended.reason, EndReason::Retracted);
        assert!(ended.ended_recorded_at.is_some_and(|t| t > known));
        assert_eq!(now.detail.status, RuleStatus::Unmapped);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn detection_known_at_after_a_retraction_shows_it_ended() {
        let name = unique("gecko_cyber_det_ret_known");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let belief = claim(&db, POWERSHELL).await;
        pause().await;
        let before = Utc::now();
        pause().await;
        end_claim(&db, &belief).await;
        pause().await;
        let after = Utc::now();
        pause().await;
        claim(&db, POWERSHELL).await;

        let d = detail(&db, POWERSHELL, at(None, Some(after))).await;
        assert!(d.detail.claims.is_empty(), "{:?}", d.detail.claims);
        assert_eq!(d.detail.ended_claims.len(), 1);
        let ended = &d.detail.ended_claims[0];
        assert_eq!(ended.belief_id, belief);
        assert_eq!(ended.reason, EndReason::Retracted);
        assert!(
            ended
                .ended_recorded_at
                .is_some_and(|t| t > before && t < after)
        );
        assert_eq!(d.detail.status, RuleStatus::Unmapped);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn detection_as_of_with_known_at_reads_both_axes() {
        let name = unique("gecko_cyber_det_both");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let belief = claim(&db, POWERSHELL).await;
        pause().await;
        let mid = Utc::now();
        pause().await;
        end_claim(&db, &belief).await;
        pause().await;
        let after = Utc::now();

        let then = detail(&db, POWERSHELL, at(Some(mid), Some(mid))).await;
        assert_eq!(then.detail.claims.len(), 1);
        assert!(then.detail.ended_claims.is_empty());
        assert_eq!((then.as_of, then.known_at), (Some(mid), Some(mid)));
        let listed = list(&db, at(Some(mid), Some(mid))).await;
        let row = listed
            .rules
            .iter()
            .find(|r| r.row.concept_id == POWERSHELL)
            .expect("listed");
        assert_eq!(row.summary.status, RuleStatus::Covered);

        let corrected = detail(&db, POWERSHELL, at(Some(mid), Some(after))).await;
        assert!(corrected.detail.claims.is_empty());
        assert_eq!(corrected.detail.ended_claims.len(), 1);
        assert_eq!(
            corrected.detail.ended_claims[0].reason,
            EndReason::Retracted
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_superseded_claim_is_ended_as_superseded() {
        let name = unique("gecko_cyber_det_sup");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let belief = claim(&db, POWERSHELL).await;
        pause().await;
        let before = Utc::now();
        pause().await;
        let promoted = session(&db)
            .promote_claim(PromoteClaimOpts {
                belief_id: belief.clone(),
                procedure_id: None,
                method: Some(Method::HumanAssertion),
                confidence: 0.9,
                evidence: vec![],
                visibility: None,
                reason: "rewritten".into(),
                source: source(),
            })
            .await
            .expect("promote")
            .reply
            .belief_id;
        pause().await;
        let after = Utc::now();

        for opts in [DetectionOpts::default(), at(None, Some(after))] {
            let d = detail(&db, POWERSHELL, opts).await;
            assert_eq!(d.detail.claims.len(), 1, "{:?}", d.detail.claims);
            assert_eq!(d.detail.claims[0].belief_id, promoted);
            assert_eq!(d.detail.ended_claims.len(), 1);
            let ended = &d.detail.ended_claims[0];
            assert_eq!(ended.belief_id, belief);
            assert_eq!(ended.reason, EndReason::Superseded);
            assert!(
                ended
                    .ended_recorded_at
                    .is_some_and(|t| t > before && t < after)
            );
        }
        let d = detail(&db, POWERSHELL, at(None, Some(before))).await;
        assert_eq!(d.detail.claims.len(), 1);
        assert!(d.detail.ended_claims.is_empty());
    }

    /// Ends `id` at `effective_at`, and returns the ending as the reads show it to come.
    async fn end_at(db: &Database, id: &str, effective_at: DateTime<Utc>) -> ScheduledEnding {
        let opts = EndOpts {
            effective_at: Some(effective_at),
            ..end_opts(id)
        };
        let ended = session(db).end(opts).await.expect("end");
        ScheduledEnding {
            edge_id: ended.edge_id,
            effective_at: ended.effective_at.expect("it held until then"),
        }
    }

    /// The endings of the one claim and the one verdict of [`POWERSHELL`] that hold at `opts`.
    async fn endings(db: &Database, opts: DetectionOpts) -> [Option<ScheduledEnding>; 2] {
        let d = detail(db, POWERSHELL, opts).await.detail;
        assert_eq!((d.claims.len(), d.dispositions.len()), (1, 1), "{d:?}");
        [d.claims[0].ending.clone(), d.dispositions[0].ending.clone()]
    }

    /// catches: an ending read by what is known now under `known_at`, or shown after its
    /// withdrawal, now or by `known_at`.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_claim_and_a_verdict_show_an_ending_to_come() {
        let name = unique("gecko_cyber_det_to_come");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, false).await;
        let claimed = claim(&db, POWERSHELL).await;
        let verdict = verdict(&db, POWERSHELL, DetectionVerdict::TruePositive).await;
        pause().await;
        let before = Utc::now();
        pause().await;
        let later = Utc::now() + chrono::TimeDelta::hours(1);
        let ends = [
            end_at(&db, &claimed, later).await,
            end_at(&db, &verdict, later).await,
        ];
        pause().await;
        let between = Utc::now();
        pause().await;
        let both = ends.clone().map(Some);
        assert_eq!(endings(&db, DetectionOpts::default()).await, both);

        for end in &ends {
            let undo = session(&db).withdraw(withdraw_opts(&end.edge_id)).await;
            undo.expect("withdraw the ending");
        }
        pause().await;
        let after = Utc::now();
        let none = [None, None];
        assert_eq!(endings(&db, DetectionOpts::default()).await, none);
        assert_eq!(endings(&db, at(None, Some(before))).await, none, "before");
        assert_eq!(endings(&db, at(None, Some(between))).await, both, "between");
        assert_eq!(endings(&db, at(None, Some(after))).await, none, "after");
    }

    /// catches: endings filtered by the clock instead of the point.
    #[tokio::test(flavor = "multi_thread")]
    async fn as_of_before_an_ending_took_effect_shows_it() {
        let name = unique("gecko_cyber_det_took_effect");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, false).await;
        let claimed = claim(&db, POWERSHELL).await;
        let verdict = verdict(&db, POWERSHELL, DetectionVerdict::TruePositive).await;
        pause().await;
        let held = Utc::now();
        pause().await;
        let passed = Utc::now();
        pause().await;
        let ends = [
            end_at(&db, &claimed, passed).await,
            end_at(&db, &verdict, passed).await,
        ];

        assert_eq!(
            endings(&db, at(Some(held), None)).await,
            ends.map(Some),
            "by what is known now"
        );
        assert_eq!(
            endings(&db, at(Some(held), Some(held))).await,
            [None, None],
            "by what was known then"
        );
    }

    /// Closes the open world-time window of `belief` at `at`, as a claim with a
    /// stated end leaves it, with no ending edge.
    async fn close_valid_to(name: &str, belief: &str, at: DateTime<Utc>) {
        let mut router = shared().router(name);
        let tx = router.begin_write().await.expect("begin write");
        let at = at.naive_utc().format("%Y-%m-%dT%H:%M:%S%.9f");
        tx.query(format!(
            "match $b isa belief, has concept-id \"{belief}\"; insert $b has valid-to {at};"
        ))
        .await
        .expect("close the window");
        tx.commit().await.expect("commit");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_claim_past_its_valid_to_is_ended_as_expired() {
        let name = unique("gecko_cyber_det_exp");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let belief = claim(&db, POWERSHELL).await;
        pause().await;
        let mid = Utc::now();
        pause().await;
        let end = Utc::now();
        close_valid_to(&name, &belief, end).await;
        pause().await;

        let d = detail(&db, POWERSHELL, DetectionOpts::default()).await;
        assert!(d.detail.claims.is_empty(), "{:?}", d.detail.claims);
        assert_eq!(d.detail.ended_claims.len(), 1);
        let ended = &d.detail.ended_claims[0];
        assert_eq!(ended.belief_id, belief);
        assert_eq!(ended.reason, EndReason::Expired);
        assert_eq!(ended.ended_recorded_at, None);
        assert!(ended.valid_to.is_some());
        assert_eq!(d.detail.status, RuleStatus::Unmapped);

        let then = detail(&db, POWERSHELL, at(Some(mid), None)).await;
        assert_eq!(then.detail.claims.len(), 1);
        assert!(then.detail.ended_claims.is_empty());

        let known = Utc::now();
        pause().await;
        end_claim(&db, &belief).await;
        let d = detail(&db, POWERSHELL, at(None, Some(known))).await;
        assert_eq!(d.detail.ended_claims.len(), 1);
        assert_eq!(
            d.detail.ended_claims[0].reason,
            EndReason::Expired,
            "a retraction after known_at is not seen"
        );
        let d = detail(&db, POWERSHELL, DetectionOpts::default()).await;
        assert_eq!(d.detail.ended_claims[0].reason, EndReason::Retracted);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_claims_on_one_technique_share_one_checklist() {
        let name = unique("gecko_cyber_det_two");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let first = claim(&db, POWERSHELL).await;
        let second = claim(&db, POWERSHELL).await;
        assert_ne!(first, second);

        let d = detail(&db, POWERSHELL, DetectionOpts::default()).await;
        assert_eq!(d.detail.claims.len(), 2);
        assert_eq!(d.detail.telemetry.len(), 1);
        let checklist = serde_json::to_value(&d.detail.telemetry).expect("json");
        let text = checklist.to_string();
        assert!(
            text.contains("\"sensors\"") && text.contains("\"title\":\""),
            "a sensor with its title: {checklist}"
        );
        let out = list(&db, DetectionOpts::default()).await;
        let row = out
            .rules
            .iter()
            .find(|r| r.row.concept_id == POWERSHELL)
            .expect("listed");
        assert_eq!(row.summary.claim_count, 2);
        assert_eq!(row.summary.techniques.len(), 1);
    }

    /// Copies the sample bundle into a fresh directory.
    pub(crate) fn sample_copy() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().expect("tempdir");
        let from = repo("extensions/cyber-gecko/sample-bundle");
        for dir in ["", "detections", "playbooks"] {
            std::fs::create_dir_all(tmp.path().join(dir)).expect("mkdir");
            for entry in std::fs::read_dir(from.join(dir)).expect("read dir") {
                let path = entry.expect("entry").path();
                if path.is_file() {
                    std::fs::copy(&path, tmp.path().join(dir).join(path.file_name().unwrap()))
                        .expect("copy");
                }
            }
        }
        tmp
    }

    /// `db` with the cyber schema, the walkthrough ATT&CK, the sample sensors and
    /// `bundle` synced.
    pub(crate) async fn seed_with(db: &Database, bundle: &Path) -> tempfile::TempDir {
        db.schema_init(None).await.expect("schema with cyber");
        let tmp = tempfile::tempdir().expect("tempdir");
        let stix = tmp.path().join("attack.json");
        std::fs::write(&stix, walkthrough::bundle()).expect("write the fixture");
        db.sync_stix(&stix, None).await.expect("sync ATT&CK");
        db.sync_sensors(&repo("extensions/cyber-gecko/sample-sensors.yaml"), None)
            .await
            .expect("sync sensors");
        db.sync_okf(bundle).await.expect("sync the bundle");
        tmp
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_retired_rule_with_a_retracted_claim_stays_listed() {
        let name = unique("gecko_cyber_det_retired");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let bundle = sample_copy();
        let _tmp = seed_with(&db, bundle.path()).await;
        let belief = claim(&db, POWERSHELL).await;
        end_claim(&db, &belief).await;
        std::fs::remove_file(bundle.path().join("detections/encoded_powershell.md"))
            .expect("delete the rule");
        db.sync_okf(bundle.path()).await.expect("re-sync");

        let out = list(&db, DetectionOpts::default()).await;
        let row = out
            .rules
            .iter()
            .find(|r| r.row.concept_id == POWERSHELL)
            .expect("the retired rule stays listed");
        assert!(row.row.retired_at.is_some());
        assert_eq!(row.row.title, None);
        assert_eq!(row.summary.status, RuleStatus::Unmapped);

        let d = detail(&db, POWERSHELL, DetectionOpts::default()).await;
        assert!(d.rule.row.retired_at.is_some());
        assert_eq!(d.detail.ended_claims.len(), 1);
        assert_eq!(d.detail.ended_claims[0].reason, EndReason::Retracted);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_tagged_playbook_without_engine_is_not_listed() {
        let name = unique("gecko_cyber_det_tagged");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let bundle = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            bundle.path().join("bundle.json"),
            r#"{ "name": "tagged-noise", "description": "Tagged documents." }"#,
        )
        .expect("bundle.json");
        std::fs::create_dir_all(bundle.path().join("notes")).expect("mkdir");
        std::fs::write(
            bundle.path().join("notes/plan.md"),
            "---\ntype: playbook\ntitle: A plan\ndescription: Steps only.\n\
             tags: [detection]\n---\n\n# A plan\n\nNo code here.\n",
        )
        .expect("playbook");
        std::fs::write(
            bundle.path().join("notes/rule.md"),
            "---\ntype: concept\ntitle: A rule\ndescription: A rule.\n\
             tags: [detection]\n---\n\n# A rule\n\n```kql\nProcess | take 1\n```\n",
        )
        .expect("rule");
        let _tmp = seed_with(&db, bundle.path()).await;

        let out = list(&db, DetectionOpts::default()).await;
        assert_eq!(ids(&out), ["notes/rule"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn detections_hides_another_actors_private_claim_unless_view_as() {
        let name = unique("gecko_cyber_det_private");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        claim(&db, PLAYBOOK).await;

        let other =
            db.with_actor(gecko_runtime::ActorName::try_from("dets-b".to_string()).unwrap());
        let theirs = list(&other, DetectionOpts::default()).await;
        assert_eq!(theirs.actor, "dets-b");
        assert!(!ids(&theirs).contains(&PLAYBOOK));
        let mine = list(&db, DetectionOpts::default()).await;
        assert!(ids(&mine).contains(&PLAYBOOK));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn detections_without_a_sensor_file_is_ok_with_a_note() {
        let name = unique("gecko_cyber_det_nosensors");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, false).await;
        claim(&db, POWERSHELL).await;

        let out = list(&db, DetectionOpts::default()).await;
        assert!(out.declared_platforms.is_empty());
        assert_eq!(out.notes.len(), 1, "{:?}", out.notes);
        assert_eq!(out.rules[0].summary.status, RuleStatus::Unassessed);
        let d = detail(&db, POWERSHELL, DetectionOpts::default()).await;
        assert_eq!(d.detail.notes, out.notes);
        assert_eq!(d.detail.status, RuleStatus::Unassessed);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn precision_at_as_of_counts_the_window_ending_there() {
        let name = unique("gecko_cyber_det_asof");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        verdict(&db, POWERSHELL, DetectionVerdict::TruePositive).await;
        pause().await;
        let mid = Utc::now();
        pause().await;
        verdict(&db, POWERSHELL, DetectionVerdict::FalsePositive).await;

        let then = detail(
            &db,
            POWERSHELL,
            DetectionOpts {
                window: Some(PrecisionWindow::new(3600).unwrap()),
                as_of: Some(mid),
                known_at: None,
            },
        )
        .await;
        assert_eq!(then.detail.precision.totals.precision, Some(1.0));
        assert_eq!(then.detail.window_seconds, 3600);
        let now = detail(&db, POWERSHELL, DetectionOpts::default()).await;
        assert_eq!(now.detail.precision.totals.precision, Some(0.5));
    }
}

mod stix_reads {
    use chrono::Utc;
    use gecko_runtime::{StixCatalogOpts, StixCatalogOutcome, StixKind, StixRow};
    use serde_json::{Value, json};

    use super::matrix_reads::seed_extras;
    use super::*;

    fn kind_of(row: &StixRow) -> String {
        json!(row.kind).as_str().expect("a kind name").to_string()
    }

    async fn page(db: &Database, opts: StixCatalogOpts) -> StixCatalogOutcome {
        db.cyber_stix(opts).await.expect("catalog page")
    }

    fn type_only(kinds: &str, limit: usize, cursor: Option<String>) -> StixCatalogOpts {
        StixCatalogOpts {
            kinds: Some(kinds.to_string()),
            limit: Some(limit),
            cursor,
            ..StixCatalogOpts::default()
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stix_catalog_lists_only_catalog_kinds() {
        let name = unique("gecko_cyber_stix_kinds");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed_extras(&db).await;

        let all = page(
            &db,
            StixCatalogOpts {
                include_retired: true,
                limit: Some(200),
                ..StixCatalogOpts::default()
            },
        )
        .await;
        assert!(!all.rows.is_empty() && !all.has_more, "{all:?}");
        assert_eq!(all.total as usize, all.rows.len());
        let allowed: Vec<String> = StixKind::ALL
            .iter()
            .map(|k| json!(k).as_str().unwrap().to_string())
            .collect();
        for row in &all.rows {
            assert!(allowed.contains(&kind_of(row)), "{row:?}");
            for banned in ["sensor", "monitored-environment", "x-mitre-matrix"] {
                assert!(!row.concept_id.contains(banned), "{row:?}");
            }
        }
        assert!(all.rows.iter().any(|r| r.kind == StixKind::Tactic));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stix_catalog_pages_with_a_sealed_cursor() {
        let name = unique("gecko_cyber_stix_pages");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;

        let everything = page(&db, StixCatalogOpts::default()).await;
        assert!(!everything.has_more);
        let expected: Vec<String> = everything
            .rows
            .iter()
            .map(|r| r.concept_id.clone())
            .collect();
        assert!(expected.len() > 3, "{expected:?}");

        let mut seen: Vec<String> = Vec::new();
        let mut cursor = None;
        loop {
            let p = page(
                &db,
                StixCatalogOpts {
                    limit: Some(1),
                    cursor: cursor.clone(),
                    ..StixCatalogOpts::default()
                },
            )
            .await;
            assert_eq!(p.total as usize, expected.len());
            assert_eq!(p.rows.len(), 1);
            assert_eq!(p.has_more, p.next_cursor.is_some());
            seen.push(p.rows[0].concept_id.clone());
            match p.next_cursor {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        assert_eq!(seen, expected, "paging reproduces the unpaged order");

        // The page enrichment against live data: a technique's tactics and a
        // sub-technique's parent.
        let techniques = page(&db, type_only("attack-pattern", 200, None)).await;
        let row = |attack: &str| {
            techniques
                .rows
                .iter()
                .find(|r| r.attack_id.as_deref() == Some(attack))
                .unwrap_or_else(|| panic!("no row {attack}"))
        };
        assert_eq!(row("T1059").tactics, ["TA0002"]);
        assert_eq!(row("T1053").tactics, ["TA0002", "TA0003"]);
        assert!(row("T1059").parent.is_none());
        assert_eq!(
            row("T1059.001").parent.as_deref(),
            Some(row("T1059").concept_id.as_str())
        );
        assert_eq!(
            row("T1053.005").parent.as_deref(),
            Some(row("T1053").concept_id.as_str())
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stix_catalog_cursor_survives_a_removed_row() {
        let name = unique("gecko_cyber_stix_removed");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let tmp = seed(&db, false).await;

        let first = page(&db, type_only("attack-pattern", 1, None)).await;
        assert_eq!(first.rows[0].attack_id.as_deref(), Some("T1053"));
        let cursor = first.next_cursor.clone().expect("a second page");

        let mut bundle: Value = serde_json::from_str(&walkthrough::bundle()).unwrap();
        let removed = first.rows[0].stix_id.clone().expect("a stix id");
        bundle["objects"]
            .as_array_mut()
            .unwrap()
            .retain(|o| o["id"] != removed.as_str() && o["source_ref"] != removed.as_str());
        let path = tmp.path().join("without.json");
        std::fs::write(&path, bundle.to_string()).expect("write");
        db.sync_stix(&path, None).await.expect("re-sync");

        let fresh = page(&db, type_only("attack-pattern", 200, None)).await;
        assert_eq!(fresh.total, first.total - 1);
        assert!(
            fresh
                .rows
                .iter()
                .all(|r| r.attack_id.as_deref() != Some("T1053")),
            "T1053 survived the re-sync"
        );

        let second = page(&db, type_only("attack-pattern", 1, Some(cursor))).await;
        assert_eq!(second.rows.len(), 1);
        assert_ne!(second.rows[0].concept_id, first.rows[0].concept_id);
        assert!(
            second.rows[0].attack_id.as_deref() > Some("T1053"),
            "{:?}",
            second.rows[0]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stix_catalog_refuses_a_cursor_for_other_filters() {
        let name = unique("gecko_cyber_stix_scope");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, false).await;

        let first = page(&db, type_only("attack-pattern", 1, None)).await;
        let cursor = first.next_cursor.expect("a second page");
        let err = db
            .cyber_stix(type_only("tactic", 1, Some(cursor)))
            .await
            .expect_err("a cursor for other filters");
        assert!(
            matches!(&err, RuntimeError::InvalidInput { field, .. } if field == "cursor"),
            "{err:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stix_catalog_is_empty_without_stix() {
        let name = unique("gecko_cyber_stix_empty");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        db.schema_init(None).await.expect("schema with cyber");

        let out = page(&db, StixCatalogOpts::default()).await;
        assert_eq!(out.total, 0);
        assert!(out.rows.is_empty() && !out.has_more && out.next_cursor.is_none());
    }

    // The neighborhood op.

    use gecko_runtime::{
        Audience, ClaimOpts, Method, NeighborhoodOpts, NeighborhoodOutcome, ProvenanceSource,
    };

    use super::detection_reads::{sample_copy, seed_with};

    const POWERSHELL: &str = "detections/encoded_powershell";

    async fn concept_of(db: &Database, attack_id: &str) -> String {
        let out = page(
            db,
            StixCatalogOpts {
                q: Some(attack_id.to_string()),
                include_retired: true,
                ..StixCatalogOpts::default()
            },
        )
        .await;
        out.rows
            .iter()
            .find(|r| r.attack_id.as_deref() == Some(attack_id))
            .unwrap_or_else(|| panic!("no row {attack_id}"))
            .concept_id
            .clone()
    }

    async fn claim(db: &Database, logic: &str, technique: &str, visibility: Audience) -> String {
        session(db)
            .claim(ClaimOpts {
                logic_id: logic.into(),
                technique_id: technique.into(),
                procedure_id: None,
                method: Some(Method::LlmSynthesis),
                confidence: 0.8,
                evidence: vec![],
                visibility,
                source: ProvenanceSource::Tool {
                    name: "neighborhood_test".into(),
                },
            })
            .await
            .expect("claim")
            .reply
            .belief_id
    }

    async fn around(db: &Database, id: &str, hops: u8) -> NeighborhoodOutcome {
        db.cyber_neighborhood(
            id,
            NeighborhoodOpts {
                hops: Some(hops),
                ..NeighborhoodOpts::default()
            },
        )
        .await
        .expect("neighborhood")
    }

    fn has_node(out: &NeighborhoodOutcome, id: &str) -> bool {
        out.nodes.iter().any(|n| n.concept_id == id)
    }

    fn detection_edges(out: &NeighborhoodOutcome) -> usize {
        out.edges
            .iter()
            .filter(|e| matches!(e, gecko_runtime::GraphEdge::TechniqueDetection { .. }))
            .count()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn neighborhood_pivots_group_to_rules() {
        let name = unique("gecko_cyber_nbr_pivot");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed_extras(&db).await;
        claim(&db, POWERSHELL, "T1059.001", Audience::Team).await;
        let group = concept_of(&db, "G0016").await;
        let technique = concept_of(&db, "T1059.001").await;

        let out = around(&db, &group, 2).await;
        assert_eq!(out.seed, group);
        assert_eq!(out.hops, 2);
        assert_eq!(out.nodes[0].concept_id, group);
        assert_eq!(out.nodes[0].hop, 0);
        let tech = out.nodes.iter().find(|n| n.concept_id == technique);
        assert_eq!(tech.map(|n| n.hop), Some(1), "{out:?}");
        let rule = out.nodes.iter().find(|n| n.concept_id == POWERSHELL);
        assert_eq!(rule.map(|n| n.hop), Some(2), "{out:?}");
        assert_eq!(rule.map(|n| n.entity_type.as_str()), Some("concept"));
        assert!(
            out.edges.iter().any(|e| matches!(
                e,
                gecko_runtime::GraphEdge::TechniqueDetection { source, target, .. }
                    if source == POWERSHELL && *target == technique
            )),
            "{:?}",
            out.edges
        );

        // Claim-out: from the rule, the technique it detects.
        let from_rule = around(&db, POWERSHELL, 1).await;
        assert!(has_node(&from_rule, &technique), "{from_rule:?}");
        assert_eq!(detection_edges(&from_rule), 1);
        // Claim-in at the frontier: from the technique, the rule.
        let from_tech = around(&db, &technique, 1).await;
        assert!(has_node(&from_tech, POWERSHELL), "{from_tech:?}");
        // The exact-type label fetch.
        let types: Vec<&str> = from_tech
            .nodes
            .iter()
            .map(|n| n.entity_type.as_str())
            .collect();
        assert!(
            types.contains(&"attack-pattern") && types.contains(&"concept"),
            "{types:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn neighborhood_hides_a_private_claim_from_another_reader() {
        let name = unique("gecko_cyber_nbr_private");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed_extras(&db).await;
        claim(&db, POWERSHELL, "T1059.001", Audience::Private).await;

        let mine = around(&db, POWERSHELL, 1).await;
        assert_eq!(detection_edges(&mine), 1, "{mine:?}");
        let other = db.with_actor(gecko_runtime::ActorName::try_from("nbr-b".to_string()).unwrap());
        let theirs = around(&other, POWERSHELL, 1).await;
        assert_eq!(theirs.actor, "nbr-b");
        assert_eq!(theirs.nodes.len(), 1, "{theirs:?}");
        assert!(theirs.edges.is_empty(), "{theirs:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn neighborhood_before_a_claim_was_known_hides_it() {
        let name = unique("gecko_cyber_nbr_known");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed_extras(&db).await;
        let technique = concept_of(&db, "T1059.001").await;
        let before = Utc::now();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        claim(&db, POWERSHELL, "T1059.001", Audience::Team).await;

        let then = db
            .cyber_neighborhood(
                &technique,
                NeighborhoodOpts {
                    known_at: Some(before),
                    ..NeighborhoodOpts::default()
                },
            )
            .await
            .expect("neighborhood");
        assert_eq!(then.known_at, Some(before));
        assert!(!has_node(&then, POWERSHELL), "{then:?}");
        let now = around(&db, &technique, 1).await;
        assert!(has_node(&now, POWERSHELL), "{now:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn neighborhood_unknown_or_belief_seed_is_not_found() {
        let name = unique("gecko_cyber_nbr_missing");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed_extras(&db).await;
        let belief = claim(&db, POWERSHELL, "T1059.001", Audience::Team).await;

        for id in ["stix/attack-pattern/missing", belief.as_str()] {
            let err = db
                .cyber_neighborhood(id, NeighborhoodOpts::default())
                .await
                .expect_err("not a concept");
            assert!(matches!(err, RuntimeError::NotFound { .. }), "{err:?}");
        }
        let err = db
            .cyber_neighborhood(
                POWERSHELL,
                NeighborhoodOpts {
                    hops: Some(3),
                    ..NeighborhoodOpts::default()
                },
            )
            .await
            .expect_err("hops out of range");
        assert!(
            matches!(&err, RuntimeError::InvalidInput { field, .. } if field == "hops"),
            "{err:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn neighborhood_accepts_a_retired_rule_seed() {
        let name = unique("gecko_cyber_nbr_retired");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let bundle = sample_copy();
        let _tmp = seed_with(&db, bundle.path()).await;
        claim(&db, POWERSHELL, "T1059.001", Audience::Team).await;
        std::fs::remove_file(bundle.path().join("detections/encoded_powershell.md"))
            .expect("delete the rule");
        db.sync_okf(bundle.path()).await.expect("re-sync");

        let out = around(&db, POWERSHELL, 1).await;
        assert_eq!(out.nodes[0].concept_id, POWERSHELL);
        assert!(!out.nodes[0].live, "{out:?}");
    }

    /// Opt-in: times 2-hop neighborhoods around a group and a technique over a full
    /// ATT&CK bundle (`GECKO_ATTACK_BUNDLE`).
    #[tokio::test(flavor = "multi_thread")]
    async fn neighborhood_latency_on_a_full_bundle() {
        let Ok(path) = std::env::var("GECKO_ATTACK_BUNDLE") else {
            eprintln!("skipping: GECKO_ATTACK_BUNDLE is not set");
            return;
        };
        let name = unique("gecko_cyber_nbr_full");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        db.schema_init(None).await.expect("schema with cyber");
        db.sync_stix(Path::new(&path), None)
            .await
            .expect("sync ATT&CK");
        db.sync_sensors(&repo("extensions/cyber-gecko/sample-sensors.yaml"), None)
            .await
            .expect("sync sensors");
        db.sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
            .await
            .expect("sync the sample detections");
        claim(&db, POWERSHELL, "T1059.001", Audience::Team).await;

        for attack_id in ["G0016", "T1059"] {
            let id = concept_of(&db, attack_id).await;
            let start = std::time::Instant::now();
            let out = around(&db, &id, 2).await;
            eprintln!(
                "neighborhood {attack_id} hops=2: {:?} ({} nodes, {} edges, truncated {:?})",
                start.elapsed(),
                out.nodes.len(),
                out.edges.len(),
                out.truncated
            );
        }
    }

    async fn timed<T>(f: impl std::future::Future<Output = T>) -> (T, std::time::Duration) {
        let start = std::time::Instant::now();
        let out = f.await;
        (out, start.elapsed())
    }

    /// Opt-in: times a text search of the concept list over a full ATT&CK bundle
    /// (`GECKO_ATTACK_BUNDLE`), for a common word, a rare one and one that nothing holds.
    #[tokio::test(flavor = "multi_thread")]
    async fn concept_search_latency_on_a_full_bundle() {
        let Ok(path) = std::env::var("GECKO_ATTACK_BUNDLE") else {
            eprintln!("skipping: GECKO_ATTACK_BUNDLE is not set");
            return;
        };
        let name = unique("gecko_kn_search_full");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        db.schema_init(None).await.expect("schema with cyber");
        db.sync_stix(Path::new(&path), None)
            .await
            .expect("sync ATT&CK");
        for q in ["the", "rundll32", "zzqqxx"] {
            for round in 1..=3 {
                let opts = gecko_runtime::ConceptListOpts {
                    q: Some(q.into()),
                    ..Default::default()
                };
                let (out, time) = timed(db.concept_list(opts)).await;
                let out = out.expect("a search");
                eprintln!(
                    "q={q} round {round}: {time:?} ({} rows, more {})",
                    out.concepts.len(),
                    out.has_more
                );
            }
        }
    }

    /// Opt-in: times the catalog over a full ATT&CK bundle (`GECKO_ATTACK_BUNDLE`) with no
    /// filter and with a query, after 50 techniques are claimed.
    #[tokio::test(flavor = "multi_thread")]
    async fn stix_reads_latency_on_a_full_bundle() {
        let Ok(path) = std::env::var("GECKO_ATTACK_BUNDLE") else {
            eprintln!("skipping: GECKO_ATTACK_BUNDLE is not set");
            return;
        };
        let name = unique("gecko_cyber_stix_full");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        db.schema_init(None).await.expect("schema with cyber");
        db.sync_stix(Path::new(&path), None)
            .await
            .expect("sync ATT&CK");
        db.sync_sensors(&repo("extensions/cyber-gecko/sample-sensors.yaml"), None)
            .await
            .expect("sync sensors");
        db.sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
            .await
            .expect("sync the sample detections");

        let techniques = page(&db, type_only("attack-pattern", 50, None)).await;
        assert_eq!(techniques.rows.len(), 50);
        for row in &techniques.rows {
            let attack_id = row.attack_id.as_deref().expect("a technique attack-id");
            claim(&db, POWERSHELL, attack_id, Audience::Team).await;
        }

        let all_opts = || StixCatalogOpts {
            limit: Some(200),
            ..StixCatalogOpts::default()
        };
        let q_opts = || StixCatalogOpts {
            q: Some("power".into()),
            limit: Some(200),
            ..StixCatalogOpts::default()
        };
        let (all, all_time) = timed(db.cyber_stix(all_opts())).await;
        let all = all.expect("unfiltered catalog");
        let (q, q_time) = timed(db.cyber_stix(q_opts())).await;
        let q = q.expect("q=power catalog");
        eprintln!(
            "catalog no filter limit=200: {all_time:?} ({} of {} rows); q=power: {q_time:?} ({} of {} rows)",
            all.rows.len(),
            all.total,
            q.rows.len(),
            q.total
        );
        assert!(!q.rows.is_empty(), "{q:?}");
        for (what, t) in [("no filter", all_time), ("q=power", q_time)] {
            assert!(t < std::time::Duration::from_secs(5), "{what}: {t:?}");
        }
    }
}

// ── Promoting a claim and revising a verdict ────────────────────────────────

mod revisions {
    use gecko_runtime::{
        Audience, ClaimOpts, DetectionOpts, DetectionVerdict, DispositionOpts, EndReason, Method,
        PrecisionWindow, PromoteClaimOpts, ProvenanceSource, QueryOpts, QueryPayload,
        ReviseDispositionOpts, Tier, VerdictCounts,
    };
    use serde_json::json;

    use super::*;

    const POWERSHELL: &str = "detections/encoded_powershell";

    fn source() -> ProvenanceSource {
        ProvenanceSource::Tool {
            name: "revisions_test".into(),
        }
    }

    async fn claim(db: &Database, logic: &str, technique: &str, visibility: Audience) -> String {
        session(db)
            .claim(ClaimOpts {
                logic_id: logic.into(),
                technique_id: technique.into(),
                procedure_id: None,
                method: Some(Method::LlmSynthesis),
                confidence: 0.8,
                evidence: vec![],
                visibility,
                source: source(),
            })
            .await
            .expect("claim")
            .reply
            .belief_id
    }

    fn promote(belief_id: &str) -> PromoteClaimOpts {
        PromoteClaimOpts {
            belief_id: belief_id.into(),
            procedure_id: None,
            method: Some(Method::HumanAssertion),
            confidence: 0.9,
            evidence: vec![],
            visibility: None,
            reason: "an analyst confirmed it".into(),
            source: source(),
        }
    }

    async fn verdict(db: &Database, verdict: DetectionVerdict) -> String {
        session(db)
            .disposition(DispositionOpts {
                logic_id: POWERSHELL.into(),
                verdict,
                method: Some(Method::ExternalTool),
                evidence: vec![],
                visibility: Audience::Private,
                source: source(),
            })
            .await
            .expect("disposition")
            .reply
            .belief_id
    }

    fn someone_else(db: &Database) -> Database {
        db.with_actor(gecko_runtime::ActorName::try_from("someone-else".to_string()).unwrap())
    }

    async fn is_gap(db: &Database, attack_id: &str) -> bool {
        db.coverage_gaps()
            .await
            .expect("coverage gaps")
            .report
            .undetected_techniques
            .iter()
            .any(|t| t.attack_id.as_deref() == Some(attack_id))
    }

    async fn documents(db: &Database, tql: &str) -> Vec<serde_json::Value> {
        match db
            .query(tql, QueryOpts::default())
            .await
            .expect("query")
            .payload
        {
            QueryPayload::Documents { documents } => documents,
            other => panic!("expected documents, got {other:?}"),
        }
    }

    /// The start of belief `id`'s window.
    async fn starts(db: &Database, id: &str) -> serde_json::Value {
        let read = format!(
            r#"match $b isa belief, has concept-id "{id}", has valid-from $s; fetch {{ "s": $s }};"#
        );
        let docs = documents(db, &read).await;
        assert_eq!(docs.len(), 1, "{id}: {docs:?}");
        docs[0]["s"].clone()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn promoting_a_team_agent_claim_to_user_stated_keeps_coverage() {
        let name = unique("gecko_cyber_promote_team");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let old = claim(&db, POWERSHELL, "T1059.001", Audience::Team).await;

        let out = session(&db)
            .promote_claim(promote(&old))
            .await
            .expect("promote");
        assert_eq!(out.database, name);
        assert_eq!(out.reply.replaced, old);
        assert_eq!(out.reply.logic_id, POWERSHELL);
        assert_eq!(out.reply.technique_id, "T1059.001");
        assert_ne!(out.reply.belief_id, old);

        assert!(!is_gap(&db, "T1059.001").await);
        assert!(
            !is_gap(&someone_else(&db), "T1059.001").await,
            "the promoted claim keeps the team visibility"
        );
        let d = db
            .cyber_detection(POWERSHELL, DetectionOpts::default())
            .await
            .expect("detection");
        assert_eq!(d.detail.claims.len(), 1, "{:?}", d.detail.claims);
        let held = &d.detail.claims[0];
        assert_eq!(held.belief_id, out.reply.belief_id);
        assert_eq!(held.entrenchment, Tier::UserStated);
        assert_eq!(d.detail.ended_claims.len(), 1);
        assert_eq!(d.detail.ended_claims[0].belief_id, old);
        assert_eq!(d.detail.ended_claims[0].reason, EndReason::Superseded);
    }

    /// Retires the technique `attack_id` in place, as a STIX re-sync of a revoked
    /// object leaves it, and inserts a live successor that reuses the id.
    async fn revoke_in_place(name: &str, attack_id: &str) {
        let mut router = shared().router(name);
        let tx = router.begin_write().await.expect("begin write");
        tx.query(format!(
            "match $t isa attack-pattern, has attack-id $a; $a == \"{attack_id}\"; \
             delete has $a of $t; \
             insert $t has retired-attack-id \"{attack_id}\", has revoked true;"
        ))
        .await
        .expect("retire the technique");
        tx.query(format!(
            "insert $n isa attack-pattern, has concept-id \"stix/attack-pattern/successor\", \
                    has attack-id \"{attack_id}\";"
        ))
        .await
        .expect("insert the successor");
        tx.commit().await.expect("commit");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn promoting_a_claim_on_a_revoked_technique_names_belief_id() {
        let name = unique("gecko_cyber_promote_revoked");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let old = claim(&db, POWERSHELL, "T1059.001", Audience::Private).await;
        revoke_in_place(&name, "T1059.001").await;

        match session(&db)
            .promote_claim(promote(&old))
            .await
            .expect_err("a revoked technique")
        {
            RuntimeError::InvalidInput { field, message } => {
                assert_eq!(field, "belief_id");
                assert!(message.contains("T1059.001"), "{message}");
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
        let edges = documents(
            &db,
            r#"match $b isa belief, has concept-id $bc;
                 technique-detection (detection-claim: $b, detected-technique: $t);
               fetch { "belief": $bc, "technique": $t.concept-id };"#,
        )
        .await;
        assert_eq!(edges.len(), 1, "{edges:?}");
        assert_eq!(edges[0]["belief"], old.as_str());
        assert_ne!(edges[0]["technique"], "stix/attack-pattern/successor");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn promoting_a_hidden_claim_is_not_found() {
        let name = unique("gecko_cyber_promote_hidden");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let old = claim(&db, POWERSHELL, "T1059.001", Audience::Private).await;

        match session(&someone_else(&db))
            .promote_claim(promote(&old))
            .await
            .expect_err("another actor's private claim")
        {
            RuntimeError::NotFound { id, .. } => assert_eq!(id, old),
            other => panic!("expected NotFound, got {other:?}"),
        }
        assert!(!is_gap(&db, "T1059.001").await, "the claim still holds");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn revising_a_verdict_keeps_its_precision_window() {
        let name = unique("gecko_cyber_revise_window");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let old = verdict(&db, DetectionVerdict::FalsePositive).await;
        let since = starts(&db, &old).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let out = session(&db)
            .revise_disposition(ReviseDispositionOpts {
                belief_id: old.clone(),
                verdict: DetectionVerdict::TruePositive,
                method: Some(Method::HumanAssertion),
                evidence: vec![],
                visibility: None,
                reason: "the alert was real".into(),
                source: source(),
            })
            .await
            .expect("revise");
        assert_eq!(out.reply.replaced, old);
        assert_eq!(out.reply.verdict, DetectionVerdict::TruePositive);
        assert_eq!(out.reply.logic_id, POWERSHELL);
        assert_eq!(starts(&db, &out.reply.belief_id).await, since);
    }

    // ── Precision split by entrenchment ──

    async fn verdict_by(db: &Database, verdict: DetectionVerdict, method: Method) -> String {
        session(db)
            .disposition(DispositionOpts {
                logic_id: POWERSHELL.into(),
                verdict,
                method: Some(method),
                evidence: vec![],
                visibility: Audience::Private,
                source: source(),
            })
            .await
            .expect("disposition")
            .reply
            .belief_id
    }

    fn counts(tp: u64, fp: u64, bt: u64, precision: Option<f64>) -> VerdictCounts {
        VerdictCounts {
            true_positives: tp,
            false_positives: fp,
            benign_true: bt,
            precision,
        }
    }

    fn day() -> PrecisionWindow {
        PrecisionWindow::new(86_400).unwrap()
    }

    async fn precision_now(db: &Database) -> gecko_runtime::RulePrecision {
        db.precision(gecko_runtime::PrecisionOpts {
            logic_id: POWERSHELL.into(),
            window: day(),
        })
        .await
        .expect("precision")
        .report
        .counts
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn precision_separates_human_from_agent_verdicts() {
        let name = unique("gecko_cyber_precision_tiers");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        verdict_by(&db, DetectionVerdict::TruePositive, Method::HumanAssertion).await;
        verdict_by(&db, DetectionVerdict::FalsePositive, Method::LlmSynthesis).await;
        verdict_by(&db, DetectionVerdict::BenignTrue, Method::LlmSynthesis).await;

        let opts = DetectionOpts {
            window: Some(day()),
            ..Default::default()
        };
        let list = db.cyber_detections(opts.clone()).await.expect("detections");
        let row = list
            .rules
            .iter()
            .find(|r| r.row.concept_id == POWERSHELL)
            .expect("the rule is listed");
        let detail = db
            .cyber_detection(POWERSHELL, opts)
            .await
            .expect("detection");
        for (surface, p) in [
            ("precision", precision_now(&db).await),
            ("detections", row.summary.precision.clone()),
            ("detection", detail.detail.precision.clone()),
        ] {
            assert_eq!(p.totals, counts(1, 1, 1, Some(0.5)), "{surface}");
            assert_eq!(p.human_verified, counts(1, 0, 0, Some(1.0)), "{surface}");
            assert_eq!(
                p.not_human_verified,
                counts(0, 1, 1, Some(0.0)),
                "{surface}"
            );
            let tiers: Vec<_> = p.by_entrenchment.iter().map(|t| t.entrenchment).collect();
            assert_eq!(tiers, [Tier::UserStated, Tier::Llm], "{surface}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_human_revision_moves_an_agent_verdict_to_human_verified() {
        let name = unique("gecko_cyber_precision_revise");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, true).await;
        let old = verdict_by(&db, DetectionVerdict::FalsePositive, Method::LlmSynthesis).await;
        session(&db)
            .revise_disposition(ReviseDispositionOpts {
                belief_id: old,
                verdict: DetectionVerdict::TruePositive,
                method: Some(Method::HumanAssertion),
                evidence: vec![],
                visibility: None,
                reason: "analyst review".into(),
                source: source(),
            })
            .await
            .expect("revise");

        let opts = DetectionOpts {
            window: Some(day()),
            ..Default::default()
        };
        let list = db.cyber_detections(opts.clone()).await.expect("detections");
        let row = list
            .rules
            .iter()
            .find(|r| r.row.concept_id == POWERSHELL)
            .expect("the rule is listed");
        let detail = db
            .cyber_detection(POWERSHELL, opts)
            .await
            .expect("detection");
        for (surface, p) in [
            ("precision", precision_now(&db).await),
            ("detections", row.summary.precision.clone()),
            ("detection", detail.detail.precision.clone()),
        ] {
            assert_eq!(p.totals, counts(1, 0, 0, Some(1.0)), "{surface}");
            assert_eq!(p.human_verified.true_positives, 1, "{surface}");
            assert_eq!(p.not_human_verified, VerdictCounts::default(), "{surface}");
            let tiers: Vec<_> = p.by_entrenchment.iter().map(|t| t.entrenchment).collect();
            assert_eq!(tiers, [Tier::UserStated], "{surface}");
        }
    }

    // ── The playbook path and the S3 gate ──

    const PROMOTE: &str = "const { belief_id } = gecko.args;\n\
         gecko.callExtension(\"cyber-gecko\", \"promote_claim\", { belief_id, \
         method: \"human-assertion\", confidence: 0.9, reason: \"an analyst confirmed it\" });";

    const REVISE: &str = "const { belief_id } = gecko.args;\n\
         gecko.callExtension(\"cyber-gecko\", \"revise_disposition\", { belief_id, \
         verdict: \"false-positive\", reason: \"benign admin script\" });";

    /// Asserts `outcome` failed on the S3 gate for `scope`.
    fn scope_denied(outcome: &gecko_runtime::RunOutcome, scope: &str) {
        assert!(!outcome.execution.success(), "{:?}", outcome.execution);
        let message = &outcome.execution.failure().expect("a failure").message;
        assert!(
            message.contains(&format!("scope '{scope}' not granted")),
            "{message}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn playbook_promotes_a_claim_with_its_scope() {
        let (_c, tmp, db) = seeded("gecko_pb_promote").await;
        sync_probes(
            &db,
            tmp.path(),
            &[("promote", "cyber-gecko:promote_claim", PROMOTE)],
        )
        .await;
        let old = claim(&db, POWERSHELL, "T1059.001", Audience::Private).await;
        let outcome = run(&db, HUMAN, "probes/promote", json!({ "belief_id": old })).await;
        let promoted = belief_id(&outcome);
        assert_eq!(outcome.execution.output["replaced"], old.as_str());
        assert_eq!(tier(&db, &promoted).await, Tier::UserStated);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn playbook_without_the_promote_scope_is_denied() {
        let (_c, tmp, db) = seeded("gecko_pb_promote_denied").await;
        sync_probes(
            &db,
            tmp.path(),
            &[("promote", "cyber-gecko:claim", PROMOTE)],
        )
        .await;
        let old = claim(&db, POWERSHELL, "T1059.001", Audience::Private).await;
        let outcome = run(&db, HUMAN, "probes/promote", json!({ "belief_id": old })).await;
        scope_denied(&outcome, "cyber-gecko:promote_claim");
        let d = db
            .cyber_detection(POWERSHELL, DetectionOpts::default())
            .await
            .expect("detection");
        assert_eq!(d.detail.claims.len(), 1);
        assert_eq!(d.detail.claims[0].belief_id, old);
        assert!(d.detail.ended_claims.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn playbook_revises_a_verdict_with_its_scope() {
        let (_c, tmp, db) = seeded("gecko_pb_revise").await;
        sync_probes(
            &db,
            tmp.path(),
            &[("revise", "cyber-gecko:revise_disposition", REVISE)],
        )
        .await;
        let old = verdict(&db, DetectionVerdict::TruePositive).await;
        let outcome = run(&db, HUMAN, "probes/revise", json!({ "belief_id": old })).await;
        let revised = belief_id(&outcome);
        assert_ne!(revised, old);
        assert_eq!(outcome.execution.output["replaced"], old.as_str());
        assert_eq!(outcome.execution.output["verdict"], "false-positive");
        assert_eq!(true_positives(&db).await, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn playbook_without_the_revise_scope_is_denied() {
        let (_c, tmp, db) = seeded("gecko_pb_revise_denied").await;
        sync_probes(
            &db,
            tmp.path(),
            &[("revise", "cyber-gecko:disposition", REVISE)],
        )
        .await;
        let old = verdict(&db, DetectionVerdict::TruePositive).await;
        let outcome = run(&db, HUMAN, "probes/revise", json!({ "belief_id": old })).await;
        scope_denied(&outcome, "cyber-gecko:revise_disposition");
        assert_eq!(true_positives(&db).await, 1);
    }
}

mod telemetry_map_reads {
    use std::collections::{BTreeMap, BTreeSet};

    use chrono::{DateTime, Duration, Utc};
    use gecko_runtime::{
        Audience, CellStatus, ClaimOpts, DetectionOpts, DetectionVerdict, DispositionOpts,
        MapPlatform, MapTechnique, Method, OverlayMatch, PlatformCheckStatus, ProvenanceSource,
        QueryOpts, QueryPayload, ReachCounts, RequirementMet, TelemetryMapOpts,
        TelemetryMapOutcome,
    };
    use serde_json::{Value, json};

    use super::detection_reads::sample_copy;
    use super::*;

    const POWERSHELL: &str = "detections/encoded_powershell";
    const TASK: &str = "detections/scheduled_task_persistence";
    const PLAYBOOK: &str = "playbooks/coverage_report";

    /// `matrix_reads`' bundle, in which `G0016` and its tool `S0002` both also use
    /// `T1070`, which has a Windows analytic that the sample sensor covers and a Linux
    /// one; `T1059.099`, a sub-technique of `T1059` that `T1059.001` replaced;
    /// `T1998`, which lists only Linux; and `T1999`, which lists no platform.
    fn attack() -> Value {
        let mut bundle: Value =
            serde_json::from_str(&super::matrix_reads::with_matrix_extras()).unwrap();
        let objects = bundle["objects"].as_array_mut().unwrap();
        let id_of = |attack_id: &str| {
            objects
                .iter()
                .find(|o| o["external_references"][0]["external_id"] == attack_id)
                .unwrap_or_else(|| panic!("{attack_id}"))["id"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let (t1059, t1059_001, t1070) = (id_of("T1059"), id_of("T1059.001"), id_of("T1070"));
        let (group, tool) = (id_of("G0016"), id_of("S0002"));
        let object = |ty: &str, n: u32, attack_id: &str, more: Value| {
            let mut o = json!({
                "type": ty, "id": format!("{ty}--72000000-0000-4000-8000-{n:012}"),
                "name": attack_id,
                "external_references": [{ "source_name": "mitre-attack",
                                          "external_id": attack_id }] });
            o.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            o
        };
        let analytic = |n: u32, attack_id: &str, platform: &str, source: &str, channel: &str| {
            object(
                "x-mitre-analytic",
                n,
                attack_id,
                json!({ "x_mitre_platforms": [platform],
                        "x_mitre_log_source_references": [{
                            "x_mitre_data_component_ref":
                                "x-mitre-data-component--60000000-0000-4000-8000-000000000020",
                            "name": source, "channel": channel }] }),
            )
        };
        let windows = analytic(1, "AN9001", "Windows", "WinEventLog:Sysmon", "EventCode=1");
        let linux = analytic(2, "AN9002", "Linux", "auditd:SYSCALL", "execve");
        let strategy = object(
            "x-mitre-detection-strategy",
            3,
            "DET9001",
            json!({ "x_mitre_analytic_refs": [windows["id"], linux["id"]] }),
        );
        let revoked = object(
            "attack-pattern",
            4,
            "T1059.099",
            json!({ "x_mitre_platforms": ["Windows"], "x_mitre_is_subtechnique": true,
                    "revoked": true }),
        );
        let nowhere = object("attack-pattern", 5, "T1999", json!({}));
        let on_linux = object(
            "attack-pattern",
            6,
            "T1998",
            json!({ "x_mitre_platforms": ["Linux"] }),
        );
        let sro = |n: u32, kind: &str, source: &Value, target: &Value| {
            json!({ "type": "relationship",
                    "id": format!("relationship--72000000-0000-4000-8000-{n:012}"),
                    "relationship_type": kind, "source_ref": source, "target_ref": target })
        };
        let links = [
            sro(10, "uses", &json!(group), &json!(t1070)),
            sro(11, "uses", &json!(tool), &json!(t1070)),
            sro(12, "detects", &strategy["id"], &json!(t1070)),
            sro(13, "subtechnique-of", &revoked["id"], &json!(t1059)),
            sro(14, "revoked-by", &revoked["id"], &json!(t1059_001)),
        ];
        objects.extend([windows, linux, strategy, revoked, nowhere, on_linux]);
        objects.extend(links);
        bundle
    }

    async fn sync_attack(db: &Database, bundle: &Value) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let stix = tmp.path().join("attack.json");
        std::fs::write(&stix, bundle.to_string()).expect("write the fixture");
        db.sync_stix(&stix, None).await.expect("sync ATT&CK");
    }

    /// A database with the cyber schema, [`attack`], the sample sensors and `bundle`.
    async fn seeded_with(prefix: &str, bundle: &Path) -> (Cleanup, Database) {
        let name = unique(prefix);
        let cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        db.schema_init(None).await.expect("schema with cyber");
        sync_attack(&db, &attack()).await;
        db.sync_sensors(&repo("extensions/cyber-gecko/sample-sensors.yaml"), None)
            .await
            .expect("sync sensors");
        db.sync_okf(bundle).await.expect("sync the bundle");
        (cleanup, db)
    }

    async fn seeded(prefix: &str) -> (Cleanup, Database) {
        seeded_with(prefix, &repo("extensions/cyber-gecko/sample-bundle")).await
    }

    fn source() -> ProvenanceSource {
        ProvenanceSource::Tool {
            name: "telemetry_map_test".into(),
        }
    }

    async fn claim_as(
        db: &Database,
        logic: &str,
        technique: &str,
        (method, confidence): (Method, f64),
        visibility: Audience,
    ) -> String {
        session(db)
            .claim(ClaimOpts {
                logic_id: logic.into(),
                technique_id: technique.into(),
                procedure_id: None,
                method: Some(method),
                confidence,
                evidence: vec![],
                visibility,
                source: source(),
            })
            .await
            .expect("claim")
            .reply
            .belief_id
    }

    async fn claim(db: &Database, logic: &str, technique: &str) -> String {
        let how = (Method::LlmSynthesis, 0.8);
        claim_as(db, logic, technique, how, Audience::Private).await
    }

    async fn verdict(db: &Database, logic: &str, verdict: DetectionVerdict, method: Method) {
        session(db)
            .disposition(DispositionOpts {
                logic_id: logic.into(),
                verdict,
                method: Some(method),
                evidence: vec![],
                visibility: Audience::Private,
                source: source(),
            })
            .await
            .expect("disposition");
    }

    /// The concept whose ATT&CK id is, or was before it was revoked, `attack_id`.
    async fn concept_of(db: &Database, attack_id: &str) -> String {
        let out = db
            .query(
                &format!(
                    "match $c isa cyber-object, has concept-id $id; \
                     {{ $c has attack-id $a; $a == \"{attack_id}\"; }} or \
                     {{ $c has retired-attack-id $r; $r == \"{attack_id}\"; }}; \
                     fetch {{ \"id\": $id }};"
                ),
                QueryOpts::default(),
            )
            .await
            .expect("the concept of an ATT&CK id");
        match out.payload {
            QueryPayload::Documents { documents } => documents
                .first()
                .unwrap_or_else(|| panic!("no concept {attack_id}"))["id"]
                .as_str()
                .unwrap()
                .to_string(),
            other => panic!("expected documents, got {other:?}"),
        }
    }

    fn from(start: &str) -> TelemetryMapOpts {
        TelemetryMapOpts {
            start: Some(start.into()),
            ..TelemetryMapOpts::default()
        }
    }

    async fn read(db: &Database, opts: TelemetryMapOpts) -> TelemetryMapOutcome {
        db.cyber_telemetry_map(opts).await.expect("telemetry map")
    }

    fn attack_ids(out: &TelemetryMapOutcome) -> BTreeSet<&str> {
        out.map
            .techniques
            .iter()
            .filter_map(|t| t.attack_id.as_deref())
            .collect()
    }

    fn tech<'a>(out: &'a TelemetryMapOutcome, attack_id: &str) -> &'a MapTechnique {
        out.map
            .techniques
            .iter()
            .find(|t| t.attack_id.as_deref() == Some(attack_id))
            .unwrap_or_else(|| panic!("no {attack_id}: {out:?}"))
    }

    fn rule_ids(out: &TelemetryMapOutcome) -> Vec<&str> {
        out.map
            .rules
            .iter()
            .map(|r| r.concept_id.as_str())
            .collect()
    }

    fn platform(name: &str, declared: bool, direct: u64, any: u64) -> MapPlatform {
        MapPlatform {
            platform: name.into(),
            declared,
            direct,
            any,
        }
    }

    /// catches: counts per `uses` link and not per technique; a technique that is used
    /// both ways listed as one of them.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_group_reaches_what_it_uses_itself_and_through_software() {
        let (_cleanup, db) = seeded("gecko_cyber_map_group").await;
        let group = concept_of(&db, "G0016").await;
        let out = read(&db, from(&group)).await;

        let overlay = |attack_id: &str| tech(&out, attack_id).overlay;
        let used = |direct, via_software| {
            Some(OverlayMatch {
                direct,
                via_software,
            })
        };
        assert_eq!(overlay("T1059.001"), used(true, false));
        assert_eq!(overlay("T1053.005"), used(false, true));
        assert_eq!(overlay("T1070"), used(true, true));
        assert_eq!(out.map.techniques.len(), 3);
        assert_eq!(out.map.reached, ReachCounts { direct: 2, any: 3 });
        assert_eq!(
            out.map.platforms,
            [
                platform("Linux", false, 1, 1),
                platform("Windows", true, 2, 3)
            ]
        );
        assert_eq!(out.map.platform.as_deref(), Some("Windows"));
        let start = out.map.start.as_ref().expect("a start");
        assert_eq!(start.concept_id, group);
        assert_eq!(start.entity_type, "intrusion-set");
        assert_eq!(start.title.as_deref(), Some("APT32"));
        assert_eq!(start.attack_id.as_deref(), Some("G0016"));
        assert!(out.map.attack_techniques && out.map.detection_strategies);
    }

    /// catches: a revoked sub-technique reached; a parent dropped because it is not in
    /// the map.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_technique_reaches_itself_and_its_live_sub_techniques() {
        let (_cleanup, db) = seeded("gecko_cyber_map_technique").await;
        let parent = concept_of(&db, "T1059").await;
        let out = read(&db, from(&parent)).await;
        assert_eq!(attack_ids(&out), ["T1059", "T1059.001"].into());
        assert_eq!(out.map.reached, ReachCounts { direct: 2, any: 2 });
        assert_eq!(tech(&out, "T1059").parent, None);
        assert_eq!(tech(&out, "T1059.001").overlay, None);

        let sub = read(&db, from(&concept_of(&db, "T1059.001").await)).await;
        assert_eq!(attack_ids(&sub), ["T1059.001"].into());
        assert_eq!(tech(&sub, "T1059.001").parent, Some(parent));
    }

    /// catches: rules or claims from outside the answer; claims in belief order; a rule
    /// repeated for each of its claims.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_document_reaches_what_it_claims() {
        let (_cleanup, db) = seeded("gecko_cyber_map_document").await;
        let private = Audience::Private;
        let weak = (Method::LlmSynthesis, 0.5);
        let weak = claim_as(&db, POWERSHELL, "T1059.001", weak, private).await;
        let other = claim(&db, PLAYBOOK, "T1059.001").await;
        let human = (Method::HumanAssertion, 0.9);
        let human = claim_as(&db, POWERSHELL, "T1059.001", human, private).await;
        claim(&db, TASK, "T1053.005").await;

        let out = read(&db, from(POWERSHELL)).await;
        assert_eq!(attack_ids(&out), ["T1059.001"].into());
        let claims: Vec<&str> = tech(&out, "T1059.001")
            .claims
            .iter()
            .map(|c| c.belief_id.as_str())
            .collect();
        assert_eq!(claims, [human.as_str(), other.as_str(), weak.as_str()]);
        assert_eq!(rule_ids(&out), [POWERSHELL, PLAYBOOK]);
        let start = out.map.start.as_ref().expect("a start");
        assert_eq!(start.entity_type, "concept");
        assert_eq!(start.title, out.map.rules[0].title);
        assert!(start.title.is_some());

        let all = read(&db, TelemetryMapOpts::default()).await;
        assert_eq!(attack_ids(&all), ["T1053.005", "T1059.001"].into());
        assert_eq!(all.map.reached, ReachCounts { direct: 2, any: 2 });
        assert_eq!(rule_ids(&all), [POWERSHELL, TASK, PLAYBOOK]);
        assert_eq!(all.map.start, None);
    }

    /// catches: telemetry read for claimed techniques only, as the matrix does.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unclaimed_technique_is_undetected_with_its_telemetry() {
        let (_cleanup, db) = seeded("gecko_cyber_map_unclaimed").await;
        let start = concept_of(&db, "T1070").await;
        let out = read(&db, from(&start)).await;
        let t = tech(&out, "T1070");
        assert_eq!(t.status, CellStatus::Undetected);
        assert_eq!(t.telemetry.status, PlatformCheckStatus::Covered);
        assert!(t.claims.is_empty() && out.map.rules.is_empty());

        claim(&db, POWERSHELL, "T1070").await;
        let out = read(&db, from(&start)).await;
        assert_eq!(tech(&out, "T1070").status, CellStatus::Covered);
    }

    /// catches: `blind` and `missing` where no sensor file says anything.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_undeclared_platform_is_unassessed_and_lists_what_it_reads() {
        let (_cleanup, db) = seeded("gecko_cyber_map_undeclared").await;
        claim(&db, POWERSHELL, "T1070").await;
        let on = |name: &str| TelemetryMapOpts {
            platform: Some(name.into()),
            ..TelemetryMapOpts::default()
        };

        let linux = read(&db, on("Linux")).await;
        let t = tech(&linux, "T1070");
        assert_eq!(t.status, CellStatus::Unassessed);
        assert_eq!(t.telemetry.platform, "Linux");
        assert_eq!(t.telemetry.status, PlatformCheckStatus::Unassessed);
        assert_eq!(t.telemetry.analytics.len(), 1);
        let analytic = &t.telemetry.analytics[0];
        assert_eq!(analytic.analytic.as_deref(), Some("AN9002"));
        assert_eq!(analytic.status, PlatformCheckStatus::Unassessed);
        assert_eq!(analytic.requirements.len(), 1);
        assert_eq!(analytic.requirements[0].key, "auditd:syscall");
        assert_eq!(analytic.requirements[0].met_by, RequirementMet::Unassessed);
        assert_eq!(linux.map.notes.len(), 1);
        assert!(linux.map.notes[0].contains("'Linux'"), "{linux:?}");
        let chosen = read(&db, from(&concept_of(&db, "T1998").await)).await;
        assert_eq!(chosen.map.platform.as_deref(), Some("Linux"));
        assert_eq!(chosen.map.notes, linux.map.notes);

        let windows = read(&db, on("Windows")).await;
        let met = &tech(&windows, "T1070").telemetry.analytics[0].requirements[0].met_by;
        match met {
            RequirementMet::CollectedByLogSource { sensors } => {
                assert_eq!(sensors.len(), 1);
                assert_eq!(sensors[0].title.as_deref(), Some("windows-sysmon"));
            }
            other => panic!("expected a sensor, got {other:?}"),
        }
        assert!(windows.map.notes.is_empty());
    }

    /// catches: an error, or a platform with nothing on it, for a start with nothing to
    /// show.
    #[tokio::test(flavor = "multi_thread")]
    async fn what_a_start_lacks_is_an_answer_and_not_an_error() {
        let (_cleanup, db) = seeded("gecko_cyber_map_nothing").await;
        let empty = [
            platform("Linux", false, 0, 0),
            platform("Windows", true, 0, 0),
        ];
        let nowhere = read(&db, from(&concept_of(&db, "T1999").await)).await;
        assert_eq!(nowhere.map.reached, ReachCounts { direct: 1, any: 1 });
        assert_eq!(nowhere.map.platform, None);
        assert_eq!(nowhere.map.platforms, empty);
        assert!(nowhere.map.techniques.is_empty());

        let unmapped = read(&db, from(TASK)).await;
        assert_eq!(unmapped.map.reached, ReachCounts::default());
        assert_eq!(unmapped.map.platforms, empty);

        let elsewhere = TelemetryMapOpts {
            platform: Some("Linux".into()),
            ..from(&concept_of(&db, "T1059").await)
        };
        let elsewhere = read(&db, elsewhere).await;
        assert_eq!(elsewhere.map.platform.as_deref(), Some("Linux"));
        assert!(elsewhere.map.techniques.is_empty());
        assert_eq!(elsewhere.map.platforms[1], platform("Windows", true, 2, 2));
    }

    /// catches: an error or a silent empty map while a database is only half filled.
    #[tokio::test(flavor = "multi_thread")]
    async fn without_sensors_or_attack_the_map_says_so() {
        let name = unique("gecko_cyber_map_no_sensors");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        let _tmp = seed(&db, false).await;
        claim(&db, POWERSHELL, "T1059.001").await;
        let out = read(&db, from(&concept_of(&db, "T1059").await)).await;
        assert_eq!(tech(&out, "T1059.001").status, CellStatus::Unassessed);
        assert_eq!(tech(&out, "T1059").status, CellStatus::Undetected);
        assert_eq!(out.map.notes.len(), 1);
        assert!(out.map.notes[0].starts_with("no sensor file is synced"));

        let name = unique("gecko_cyber_map_no_attack");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        db.schema_init(None).await.expect("schema with cyber");
        db.sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
            .await
            .expect("sync the sample detections");
        let out = read(&db, TelemetryMapOpts::default()).await;
        assert!(!out.map.attack_techniques && !out.map.detection_strategies);
        assert_eq!(out.map.platform, None);
        assert_eq!(
            out.map.notes,
            ["no ATT&CK techniques are synced; sync a STIX bundle to fill the map"]
        );
    }

    /// catches: a retired rule that vanishes, or that is an error, while its claim holds.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_retired_document_is_a_start_and_a_rule_without_a_title() {
        let bundle = sample_copy();
        let (_cleanup, db) = seeded_with("gecko_cyber_map_retired_doc", bundle.path()).await;
        claim(&db, POWERSHELL, "T1059.001").await;
        std::fs::remove_file(bundle.path().join("detections/encoded_powershell.md"))
            .expect("delete the rule");
        db.sync_okf(bundle.path()).await.expect("re-sync");

        let out = read(&db, from(POWERSHELL)).await;
        assert_eq!(attack_ids(&out), ["T1059.001"].into());
        assert_eq!(out.map.start.as_ref().expect("a start").title, None);
        assert_eq!(rule_ids(&out), [POWERSHELL]);
        assert_eq!(out.map.rules[0].title, None);
        assert!(out.map.rules[0].retired_at.is_some());
    }

    /// [`attack`] without `T1070` and its links.
    fn attack_without_t1070() -> Value {
        let mut bundle = attack();
        let objects = bundle["objects"].as_array_mut().unwrap();
        let gone = objects
            .iter()
            .find(|o| o["external_references"][0]["external_id"] == "T1070")
            .expect("T1070")["id"]
            .clone();
        objects.retain(|o| o["id"] != gone && o["source_ref"] != gone && o["target_ref"] != gone);
        bundle
    }

    /// catches: a claim on a dropped technique that disappears, or that turns up from a
    /// start it has nothing to do with.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_claim_on_a_dropped_technique_is_a_retired_claim() {
        let (_cleanup, db) = seeded("gecko_cyber_map_dropped").await;
        let dropped = concept_of(&db, "T1070").await;
        let belief = claim(&db, TASK, "T1070").await;
        claim(&db, POWERSHELL, "T1059.001").await;
        sync_attack(&db, &attack_without_t1070()).await;

        let retired = |out: &TelemetryMapOutcome| -> Vec<(String, String)> {
            let claims = out.map.retired_claims.iter();
            claims
                .map(|c| (c.belief_id.clone(), c.technique_concept_id.clone()))
                .collect()
        };
        let it = vec![(belief, dropped)];
        let all = read(&db, TelemetryMapOpts::default()).await;
        assert_eq!(retired(&all), it);
        assert_eq!(rule_ids(&all), [POWERSHELL, TASK]);
        let own = read(&db, from(TASK)).await;
        assert_eq!(retired(&own), it);
        assert_eq!(rule_ids(&own), [TASK]);
        assert_eq!(own.map.reached, ReachCounts::default());
        let other = read(&db, from(POWERSHELL)).await;
        assert_eq!(retired(&other), []);
        assert_eq!(rule_ids(&other), [POWERSHELL]);
        let group = read(&db, from(&concept_of(&db, "G0016").await)).await;
        assert_eq!(retired(&group), []);
    }

    /// catches: another window, or another count, than the Detection Rules list has.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_rules_precision_is_the_workbenchs() {
        let (_cleanup, db) = seeded("gecko_cyber_map_precision").await;
        claim(&db, POWERSHELL, "T1059.001").await;
        let (tp, fp) = (
            DetectionVerdict::TruePositive,
            DetectionVerdict::FalsePositive,
        );
        verdict(&db, POWERSHELL, tp, Method::HumanAssertion).await;
        verdict(&db, POWERSHELL, fp, Method::LlmSynthesis).await;
        let as_of = Some(Utc::now() + Duration::minutes(1));

        let map = read(
            &db,
            TelemetryMapOpts {
                as_of,
                ..TelemetryMapOpts::default()
            },
        )
        .await;
        let list = db
            .cyber_detections(DetectionOpts {
                as_of,
                ..DetectionOpts::default()
            })
            .await
            .expect("detections");
        let listed = list
            .rules
            .iter()
            .find(|r| r.row.concept_id == POWERSHELL)
            .expect("the rule");
        let precision = &map.map.rules[0].precision;
        assert_eq!(*precision, listed.summary.precision);
        assert_eq!(precision.totals.true_positives, 1);
        assert_eq!(precision.totals.false_positives, 1);
        assert_eq!(precision.human_verified.false_positives, 0);
    }

    /// catches: any count, default, status, rule or precision that a claim or verdict
    /// changes for a reader who may not see it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_hidden_claim_or_verdict_changes_nothing_for_another_reader() {
        let (_cleanup, db) = seeded("gecko_cyber_map_hidden").await;
        let llm = (Method::LlmSynthesis, 0.8);
        claim_as(&db, POWERSHELL, "T1059.001", llm, Audience::Team).await;
        let other = db.with_actor(gecko_runtime::ActorName::try_from("map-b".to_string()).unwrap());
        let as_of = Utc::now() + Duration::hours(1);

        // The answers without a start and from the rule of the hidden claim.
        async fn both(db: &Database, as_of: DateTime<Utc>) -> [Value; 2] {
            let mut out = Vec::new();
            for start in [None, Some(PLAYBOOK.to_string())] {
                let opts = TelemetryMapOpts {
                    start,
                    as_of: Some(as_of),
                    ..TelemetryMapOpts::default()
                };
                out.push(serde_json::to_value(read(db, opts).await).unwrap());
            }
            out.try_into().unwrap()
        }

        let theirs = both(&other, as_of).await;
        assert_eq!(theirs[0]["reached"]["any"], 1, "the team claim: {theirs:?}");
        let mine = both(&db, as_of).await;

        // The only claim on `T1070`, on Linux, and of this rule.
        claim(&db, PLAYBOOK, "T1070").await;
        assert_eq!(both(&other, as_of).await, theirs);
        let claimed = both(&db, as_of).await;
        assert_ne!(claimed[0], mine[0]);
        assert_ne!(claimed[1], mine[1]);

        let tp = DetectionVerdict::TruePositive;
        verdict(&db, POWERSHELL, tp, Method::HumanAssertion).await;
        assert_eq!(both(&other, as_of).await, theirs);
        assert_ne!(both(&db, as_of).await[0], claimed[0]);
    }

    /// catches: a claim or verdict read at now and not at the point.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_point_before_the_claims_has_none_of_them() {
        let (_cleanup, db) = seeded("gecko_cyber_map_past").await;
        claim(&db, POWERSHELL, "T1059.001").await;
        let tp = DetectionVerdict::TruePositive;
        verdict(&db, POWERSHELL, tp, Method::HumanAssertion).await;
        let past = |start: Option<String>| TelemetryMapOpts {
            start,
            as_of: Some(Utc::now() - Duration::hours(1)),
            ..TelemetryMapOpts::default()
        };

        let all = read(&db, past(None)).await;
        assert_eq!(all.map.reached, ReachCounts::default());
        assert!(all.map.techniques.is_empty() && all.map.rules.is_empty());
        let one = read(&db, past(Some(concept_of(&db, "T1059.001").await))).await;
        assert_eq!(tech(&one, "T1059.001").status, CellStatus::Undetected);
        assert!(tech(&one, "T1059.001").claims.is_empty());
        assert_eq!(
            serde_json::to_value(one.map.basis).unwrap()["verdicts"],
            "as-of"
        );
    }

    /// catches: a refusal on the wrong field, a hidden belief's id told apart from an
    /// unknown one, and a refusal out of the order in which the input is checked.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_map_refuses_by_its_table() {
        let (_cleanup, db) = seeded("gecko_cyber_map_refusals").await;
        let belief = claim(&db, TASK, "T1070").await;
        let [revoked, dropped, tactic] = [
            concept_of(&db, "T1059.099").await,
            concept_of(&db, "T1070").await,
            concept_of(&db, "TA0002").await,
        ];
        sync_attack(&db, &attack_without_t1070()).await;
        let other = db.with_actor(gecko_runtime::ActorName::try_from("map-b".to_string()).unwrap());

        let refusal = async |platform: Option<&str>, start: Option<&str>| {
            other
                .cyber_telemetry_map(TelemetryMapOpts {
                    platform: platform.map(String::from),
                    start: start.map(String::from),
                    ..TelemetryMapOpts::default()
                })
                .await
                .expect_err("refused")
        };
        let missing = "stix/attack-pattern/missing";
        for (platform, start, field, says) in [
            (Some("windows"), None, "platform", "'Windows'"),
            (Some("windows"), Some(missing), "platform", "'Windows'"),
            (
                None,
                Some(revoked.as_str()),
                "start",
                "revoked, replaced by T1059.001",
            ),
            (None, Some(dropped.as_str()), "start", "(retired)"),
            (None, Some(tactic.as_str()), "start", "is a tactic"),
        ] {
            match refusal(platform, start).await {
                RuntimeError::InvalidInput {
                    field: got,
                    message,
                } => {
                    assert_eq!(got, field, "{platform:?} {start:?}: {message}");
                    assert!(message.contains(says), "{platform:?} {start:?}: {message}");
                }
                other => panic!("{platform:?} {start:?}: {other:?}"),
            }
        }
        for id in [missing, belief.as_str()] {
            match refusal(None, Some(id)).await {
                RuntimeError::NotFound { resource, .. } => assert_eq!(resource, "concept"),
                other => panic!("{id}: {other:?}"),
            }
        }
    }

    /// catches: a caller's mistake answered as an unreachable server; a later input
    /// refused before an earlier one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_bad_map_request_is_refused_before_connecting() {
        let db = runtime_at("127.0.0.1:1", config(&["cyber"])).database("gecko_cyber_bad_map");
        let min = Some(DateTime::<Utc>::MIN_UTC);
        let too_long = "a".repeat(1025);
        for (platform, start, as_of, known_at, field) in [
            (Some(" "), Some(" "), min, None, "platform"),
            (Some("Windows "), None, None, None, "platform"),
            (None, Some(""), min, None, "start"),
            (None, Some(" a"), None, None, "start"),
            (None, Some(too_long.as_str()), None, None, "start"),
            (None, None, min, min, "as_of"),
            (None, None, None, min, "known_at"),
        ] {
            let opts = TelemetryMapOpts {
                platform: platform.map(String::from),
                start: start.map(String::from),
                as_of,
                known_at,
            };
            match db.cyber_telemetry_map(opts.clone()).await {
                Err(RuntimeError::InvalidInput { field: got, .. }) => {
                    assert_eq!(got, field, "{opts:?}")
                }
                other => panic!("{opts:?}: expected InvalidInput, got {other:?}"),
            }
        }
    }

    /// The documents `tql` fetches, all of them.
    async fn documents(db: &Database, tql: &str) -> Vec<Value> {
        let every = QueryOpts {
            limit: Some(1_000_000),
        };
        match db.query(tql, every).await.expect("query").payload {
            QueryPayload::Documents { documents } => documents,
            other => panic!("expected documents, got {other:?}"),
        }
    }

    /// The live group that uses the most live Windows techniques, itself or through live
    /// software.
    async fn largest_group(db: &Database) -> String {
        let live = |v: &str| {
            format!("not {{ ${v} has revoked true; }}; not {{ ${v} has deprecated true; }};")
        };
        let technique = format!(
            "$t isa attack-pattern, has platform \"Windows\", has concept-id $tc; {}",
            live("t")
        );
        let group = format!(
            "match $g isa intrusion-set, has concept-id $gc; {}",
            live("g")
        );
        let fetch = "fetch { \"group\": $gc, \"technique\": $tc };";
        let direct = format!("{group} uses (user: $g, used: $t); {technique} {fetch}");
        let through = format!(
            "{group} uses (user: $g, used: $s); {{ $s isa malware; }} or {{ $s isa tool; }}; {} \
             uses (user: $s, used: $t); {technique} {fetch}",
            live("s")
        );
        let mut used: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for tql in [direct, through] {
            for row in documents(db, &tql).await {
                let id = |k: &str| row[k].as_str().expect("an id").to_string();
                used.entry(id("group")).or_default().insert(id("technique"));
            }
        }
        used.into_iter()
            .max_by_key(|(_, techniques)| techniques.len())
            .expect("a group")
            .0
    }

    /// The machine's load averages, as `uptime` prints them.
    fn load() -> String {
        let out = std::process::Command::new("uptime").output();
        out.map_or_else(
            |e| format!("unknown ({e})"),
            |o| String::from_utf8_lossy(&o.stdout).trim().to_string(),
        )
    }

    /// Opt-in: times the map and its JSON over a full ATT&CK release
    /// (`GECKO_ATTACK_BUNDLE`) in which every Windows technique is claimed, by 20 rules
    /// with 500 verdicts. A release build answers within 0.5 s, by the median of five
    /// calls after the first; a debug build only prints its times.
    #[tokio::test(flavor = "multi_thread")]
    async fn telemetry_map_latency_on_a_full_bundle() {
        let Ok(path) = std::env::var("GECKO_ATTACK_BUNDLE") else {
            eprintln!("skipping: GECKO_ATTACK_BUNDLE is not set");
            return;
        };
        let name = unique("gecko_cyber_map_full");
        let _cleanup = Cleanup(name.clone());
        let db = cyber_runtime().database(&name);
        db.schema_init(None).await.expect("schema with cyber");
        db.sync_stix(Path::new(&path), None)
            .await
            .expect("sync ATT&CK");
        db.sync_sensors(&repo("extensions/cyber-gecko/sample-sensors.yaml"), None)
            .await
            .expect("sync sensors");
        let bundle = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            bundle.path().join("bundle.json"),
            r#"{ "name": "many-rules", "description": "Twenty rules." }"#,
        )
        .expect("bundle.json");
        std::fs::create_dir(bundle.path().join("rules")).expect("mkdir");
        let rules: Vec<String> = (0..20).map(|i| format!("rules/r{i:02}")).collect();
        for rule in &rules {
            std::fs::write(
                bundle.path().join(format!("{rule}.md")),
                format!(
                    "---\ntype: concept\ntitle: {rule}\ndescription: A rule.\n\
                     tags: [detection]\n---\n\n# {rule}\n"
                ),
            )
            .expect("rule");
        }
        db.sync_okf(bundle.path()).await.expect("sync the rules");

        let techniques = documents(
            &db,
            "match $t isa attack-pattern, has platform \"Windows\", has attack-id $a; \
             not { $t has revoked true; }; not { $t has deprecated true; }; \
             fetch { \"a\": $a };",
        )
        .await;
        for (row, rule) in techniques.iter().zip(rules.iter().cycle()) {
            claim(&db, rule, row["a"].as_str().expect("an attack-id")).await;
        }
        for (i, rule) in (0..500).zip(rules.iter().cycle()) {
            let (what, method) = match i % 3 {
                0 => (DetectionVerdict::FalsePositive, Method::LlmSynthesis),
                _ => (DetectionVerdict::TruePositive, Method::HumanAssertion),
            };
            verdict(&db, rule, what, method).await;
        }
        let group = largest_group(&db).await;

        let on = |start: Option<&str>| TelemetryMapOpts {
            platform: Some("Windows".into()),
            start: start.map(String::from),
            ..TelemetryMapOpts::default()
        };
        let now = Some(Utc::now());
        let past = TelemetryMapOpts {
            as_of: now,
            known_at: now,
            ..on(None)
        };
        eprintln!("load before: {}", load());
        for (what, opts, judged) in [
            ("no start", on(None), true),
            ("the largest group", on(Some(&group)), true),
            ("no start, as_of and known_at", past, false),
        ] {
            let mut times = Vec::new();
            let (mut found, mut size) = (0, 0);
            for _ in 0..6 {
                let start = std::time::Instant::now();
                let out = read(&db, opts.clone()).await;
                size = serde_json::to_vec(&out).expect("JSON").len();
                times.push(start.elapsed());
                found = out.map.techniques.len();
            }
            let first = times.remove(0);
            times.sort();
            let median = times[2];
            eprintln!(
                "{what}: first {first:?}, median {median:?}, {found} techniques, {size} bytes"
            );
            if opts.start.is_none() {
                assert_eq!(found, techniques.len(), "{what}: every technique, uncapped");
            }
            if judged && !cfg!(debug_assertions) {
                let limit = std::time::Duration::from_millis(500);
                assert!(median <= limit, "{what}: {median:?}");
            }
        }
        eprintln!("load after: {}", load());
    }
}
