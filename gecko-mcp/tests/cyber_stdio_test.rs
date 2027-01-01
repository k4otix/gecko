//! The Stage 2 gate over stdio, against live TypeDB (`localhost:1729`): an agent
//! recalls, asserts, claims detections, records a verdict and runs the cyber
//! detection analysis through the `gecko-mcp` binary. The database is seeded in
//! process first (ATT&CK, the sample detections, the sample sensor file): loading
//! them is an operator's ingestion, not the agent's loop.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

#[allow(dead_code)]
mod common;
use common::{Rig, Settings, TestDb, call, spawn_mcp, success};

#[path = "../../gecko-bin/tests/common/walkthrough.rs"]
mod walkthrough;

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

/// Syncs the walkthrough ATT&CK bundle, the sample sensor file and the sample
/// detections into `db` through the rig's cyber runtime.
async fn seed(rig: &Rig, db: &TestDb) {
    seed_attack(rig, db, &walkthrough::bundle()).await;
}

/// As [`seed`], with `attack` as the ATT&CK bundle.
async fn seed_attack(rig: &Rig, db: &TestDb, attack: &str) {
    let handle = rig.runtime().database(db.name.clone());
    handle.schema_init(None).await.expect("schema with cyber");
    let tmp = tempfile::tempdir().expect("tempdir");
    let stix = tmp.path().join("attack.json");
    std::fs::write(&stix, attack).expect("write the fixture");
    handle.sync_stix(&stix, None).await.expect("sync ATT&CK");
    handle
        .sync_sensors(&repo("extensions/cyber-gecko/sample-sensors.yaml"), None)
        .await
        .expect("sync sensors");
    handle
        .sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
        .await
        .expect("sync the sample detections");
}

fn attack_ids(list: &Value) -> Vec<&str> {
    list.as_array()
        .expect("a list")
        .iter()
        .filter_map(|row| row["attack_id"].as_str())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_runs_the_detection_loop_over_stdio() {
    let rig = Rig::with(Settings {
        extensions: r#"["cyber"]"#.to_string(),
        mcp: Some("allow_writes = true".to_string()),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_cyber_gate");
    seed(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let gaps = success(&call(&client, "cyber_coverage_gaps", json!({})).await);
    assert!(
        attack_ids(&gaps["undetected_techniques"]).contains(&"T1059.001"),
        "{gaps}"
    );

    let ep = success(
        &call(
            &client,
            "observe",
            json!({"text": "powershell ran an encoded command on host-7"}),
        )
        .await,
    );
    let belief = success(
        &call(
            &client,
            "assert",
            json!({"text": "encoded powershell ran on host-7", "evidence": [ep["id"]]}),
        )
        .await,
    );
    let recalled = success(&call(&client, "recall", json!({"text": "encoded powershell"})).await);
    assert!(
        recalled["chunks"]
            .as_array()
            .expect("chunks")
            .iter()
            .any(|c| c["id"] == belief["id"]),
        "{recalled}"
    );

    let claim = success(
        &call(
            &client,
            "cyber_claim",
            json!({
                "logic_id": "detections/encoded_powershell",
                "technique_id": "T1059.001",
                "confidence": 0.8,
                "evidence": [belief["id"]],
            }),
        )
        .await,
    );
    assert_eq!(claim["run_id"], ep["run_id"], "{claim}");
    success(
        &call(
            &client,
            "cyber_claim",
            json!({
                "logic_id": "detections/scheduled_task_persistence",
                "technique_id": "T1053.005",
                "confidence": 0.8,
            }),
        )
        .await,
    );
    let verdict = success(
        &call(
            &client,
            "cyber_disposition",
            json!({"logic_id": "detections/encoded_powershell", "verdict": "true-positive"}),
        )
        .await,
    );
    assert_eq!(verdict["verdict"], "true-positive", "{verdict}");

    let gaps = success(&call(&client, "cyber_coverage_gaps", json!({})).await);
    assert!(
        !attack_ids(&gaps["undetected_techniques"]).contains(&"T1059.001"),
        "{gaps}"
    );
    let blinded = success(&call(&client, "cyber_blinded", json!({})).await);
    assert!(
        blinded["blinded_detections"]
            .as_array()
            .expect("blinded detections")
            .iter()
            .any(|d| d["technique"] == "T1053.005"),
        "{blinded}"
    );
    let recommended = success(&call(&client, "cyber_recommend_sources", json!({})).await);
    assert!(
        recommended["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .flat_map(|s| s["add"].as_array().expect("add").iter())
            .any(|a| a["log_source"] == "WinEventLog:Security"),
        "{recommended}"
    );
    rig.runtime()
        .database(db.name.clone())
        .mem_session(gecko_runtime::Surface::Http)
        .disposition(gecko_runtime::DispositionOpts {
            logic_id: "detections/encoded_powershell".into(),
            verdict: gecko_runtime::DetectionVerdict::FalsePositive,
            method: Some(gecko_runtime::Method::HumanAssertion),
            evidence: vec![],
            visibility: gecko_runtime::Audience::Team,
            source: gecko_runtime::ProvenanceSource::Manual,
        })
        .await
        .expect("an analyst's verdict");
    let precision = success(
        &call(
            &client,
            "cyber_precision",
            json!({"logic_id": "detections/encoded_powershell", "window": 86400}),
        )
        .await,
    );
    assert_eq!(precision["precision"], json!(0.5), "{precision}");
    assert_eq!(
        precision["human_verified"]["false_positives"], 1,
        "{precision}"
    );
    assert_eq!(
        precision["by_entrenchment"],
        json!([
            {"entrenchment": "user-stated", "true_positives": 0, "false_positives": 1,
             "benign_true": 0, "precision": 0.0},
            {"entrenchment": "llm", "true_positives": 1, "false_positives": 0,
             "benign_true": 0, "precision": 1.0},
        ]),
        "{precision}"
    );
    let prov = success(&call(&client, "provenance", json!({"id": claim["belief_id"]})).await);
    assert_eq!(
        prov["retrievals"].as_array().map(Vec::len),
        Some(1),
        "{prov}"
    );
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn run_of_record_verdict_over_mcp_is_an_agents_and_names_no_method() {
    let rig = Rig::with(Settings {
        extensions: r#"["cyber"]"#.to_string(),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_cyber_verdict_run");
    seed(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;
    let mut args = json!({ "logic_id": LOGIC, "verdict": "true-positive" });

    let run = success(
        &call(
            &client,
            "run",
            json!({ "concept_id": "playbooks/record_verdict", "args": args }),
        )
        .await,
    );
    assert_eq!(run["execution"]["success"], true, "{run}");
    let id = run["execution"]["output"]["belief_id"].clone();
    let card = success(&call(&client, "belief", json!({ "id": id })).await);
    assert_eq!(card["entrenchment"], "llm", "{card}");

    args["method"] = json!("human-assertion");
    let result = call(
        &client,
        "run",
        json!({ "concept_id": "playbooks/record_verdict", "args": args }),
    )
    .await;
    let body = common::error_body(&result);
    assert_eq!(body["execution"]["success"], false, "{body}");
    let message = body["execution"]["failure"]["message"]
        .as_str()
        .unwrap_or_default();
    assert!(message.contains("method"), "{body}");
    client.cancel().await.expect("client closes");
}

/// The visibility of belief `id`, as the server's actor reads it.
async fn visibility(rig: &Rig, db: &TestDb, id: &Value) -> Value {
    let card = rig
        .runtime()
        .database(db.name.clone())
        .belief_card(id.as_str().expect("a belief id"))
        .await
        .expect("the card");
    serde_json::to_value(card).expect("json")["visibility"].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn cyber_claim_and_disposition_accept_a_visibility() {
    let rig = Rig::with(Settings {
        extensions: r#"["cyber"]"#.to_string(),
        mcp: Some("allow_writes = true".to_string()),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_cyber_visibility");
    seed(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let claim = success(
        &call(
            &client,
            "cyber_claim",
            json!({ "logic_id": "detections/encoded_powershell", "technique_id": "T1059.001",
                    "confidence": 0.8, "visibility": "team" }),
        )
        .await,
    );
    let verdict = success(
        &call(
            &client,
            "cyber_disposition",
            json!({ "logic_id": "detections/encoded_powershell", "verdict": "true-positive",
                    "visibility": "team" }),
        )
        .await,
    );
    let refused = call(
        &client,
        "cyber_claim",
        json!({ "logic_id": "detections/encoded_powershell", "technique_id": "T1059.001",
                "confidence": 0.8, "visibility": "shared" }),
    )
    .await;
    let body = common::error_body(&refused);
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
    assert_eq!(body["error"]["field"], "visibility", "{body}");
    client.cancel().await.expect("client closes");

    assert_eq!(visibility(&rig, &db, &claim["belief_id"]).await, "team");
    assert_eq!(visibility(&rig, &db, &verdict["belief_id"]).await, "team");
}

const LOGIC: &str = "detections/encoded_powershell";

async fn writes_rig(name: &str) -> (Rig, TestDb) {
    let rig = Rig::with(Settings {
        extensions: r#"["cyber"]"#.to_string(),
        mcp: Some("allow_writes = true".to_string()),
        ..Settings::default()
    });
    let db = TestDb::new(name);
    seed(&rig, &db).await;
    (rig, db)
}

#[tokio::test(flavor = "multi_thread")]
async fn cyber_promote_claim_round_trip_over_stdio() {
    let (rig, db) = writes_rig("mcp_cyber_promote").await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;
    let claim = success(
        &call(
            &client,
            "cyber_claim",
            json!({ "logic_id": LOGIC, "technique_id": "T1059.001", "confidence": 0.8 }),
        )
        .await,
    );
    let promoted = success(
        &call(
            &client,
            "cyber_promote_claim",
            json!({ "belief_id": claim["belief_id"], "confidence": 0.9,
                    "reason": "a sandbox run confirmed it" }),
        )
        .await,
    );
    assert_ne!(promoted["belief_id"], claim["belief_id"], "{promoted}");
    assert_eq!(promoted["replaced"], claim["belief_id"], "{promoted}");
    assert!(promoted["edge_id"].is_string(), "{promoted}");
    assert_eq!(promoted["run_id"], claim["run_id"], "{promoted}");
    client.cancel().await.expect("client closes");
}

/// catches: an agent's own claim stored as certain, which only its evidence, read at the
/// write, can rule out.
#[tokio::test(flavor = "multi_thread")]
async fn cyber_claim_refuses_certainty_without_a_cited_call() {
    let (rig, db) = writes_rig("mcp_cyber_certain").await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;
    let refused = call(
        &client,
        "cyber_claim",
        json!({ "logic_id": LOGIC, "technique_id": "T1059.001", "confidence": 1.0 }),
    )
    .await;
    let body = common::error_body(&refused);
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
    assert_eq!(body["error"]["field"], "confidence", "{body}");
    let message = body["error"]["message"].as_str().expect("a message");
    assert!(message.contains("confidence below 1.0"), "{body}");
    client.cancel().await.expect("client closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn cyber_promote_claim_without_visibility_inherits_team() {
    let (rig, db) = writes_rig("mcp_cyber_promote_team").await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;
    let claim = success(
        &call(
            &client,
            "cyber_claim",
            json!({ "logic_id": LOGIC, "technique_id": "T1059.001", "confidence": 0.8,
                    "visibility": "team" }),
        )
        .await,
    );
    let promoted = success(
        &call(
            &client,
            "cyber_promote_claim",
            json!({ "belief_id": claim["belief_id"], "confidence": 0.9, "reason": "confirmed" }),
        )
        .await,
    );
    client.cancel().await.expect("client closes");
    assert_eq!(visibility(&rig, &db, &promoted["belief_id"]).await, "team");
}

#[tokio::test(flavor = "multi_thread")]
async fn cyber_revise_disposition_round_trip_over_stdio() {
    let (rig, db) = writes_rig("mcp_cyber_revise").await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;
    let verdict = success(
        &call(
            &client,
            "cyber_disposition",
            json!({ "logic_id": LOGIC, "verdict": "false-positive" }),
        )
        .await,
    );
    let revised = success(
        &call(
            &client,
            "cyber_revise_disposition",
            json!({ "belief_id": verdict["belief_id"], "verdict": "true-positive",
                    "reason": "the alert was real" }),
        )
        .await,
    );
    assert_eq!(revised["verdict"], "true-positive", "{revised}");
    assert_ne!(revised["belief_id"], verdict["belief_id"], "{revised}");
    client.cancel().await.expect("client closes");
}

/// Regression test: a cyber tool on a database without the cyber schema fails with
/// `SCHEMA_MISSING`, naming the database and `schema-init`.
#[tokio::test(flavor = "multi_thread")]
async fn a_cyber_tool_without_the_cyber_schema_is_schema_missing() {
    let rig = Rig::with(Settings {
        extensions: r#"["cyber"]"#.to_string(),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_cyber_noschema");
    common::setup(&rig, &db).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let result = call(&client, "cyber_coverage_gaps", json!({})).await;
    assert_eq!(common::error_code(&result), "SCHEMA_MISSING");
    let body = common::error_body(&result);
    assert_eq!(
        body["error"]["details"]["database"],
        db.name.as_str(),
        "{body}"
    );
    let message = body["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains(&format!("gecko schema-init --database {}", db.name)),
        "{message}"
    );
    client.cancel().await.expect("client closes");
}

/// catches: a tool that is not offered, or an argument parsed and not passed on.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_goes_from_a_name_to_what_we_have() {
    let rig = Rig::with(Settings {
        extensions: r#"["cyber"]"#.to_string(),
        mcp: Some("allow_writes = true".to_string()),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_cyber_threats");
    seed_attack(&rig, &db, &walkthrough::bundle_with_group()).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;
    let before = chrono::Utc::now().to_rfc3339();
    let claim = json!({ "logic_id": "detections/encoded_powershell",
                        "technique_id": "T1059.001", "confidence": 0.8 });
    let claim = success(&call(&client, "cyber_claim", claim).await);

    let found = success(&call(&client, "cyber_threats", json!({ "q": "cozy" })).await);
    assert_eq!(found["total"], 1, "{found}");
    assert_eq!(found["threats"][0]["matched_name"], "Cozy Bear", "{found}");
    let args = json!({ "technique": "T1059.001", "kinds": ["malware"] });
    let malware = success(&call(&client, "cyber_threats", args).await);
    assert_eq!(malware["threats"], json!([]), "{malware}");

    let id = &found["threats"][0]["id"];
    let threat = success(&call(&client, "cyber_threat", json!({ "id": id })).await);
    let technique = &threat["techniques"][0];
    assert_eq!(technique["attack_id"], "T1059.001", "{threat}");
    assert_eq!(technique["claims"][0]["belief_id"], claim["belief_id"]);
    for time in ["known_at", "as_of"] {
        let mut args = json!({ "id": id });
        args[time] = json!(before);
        let then = success(&call(&client, "cyber_threat", args).await);
        assert_eq!(then["techniques"][0]["claims"], json!([]), "{time}: {then}");
    }
    client.cancel().await.expect("client closes");
}

/// catches: MCP on a person's side, a setting that does not reach it, or a switch parsed and
/// not passed on.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_is_kept_from_a_restricted_source() {
    let db = TestDb::new("mcp_cyber_restricted");
    let rig = |tables: &str| {
        Rig::with(Settings {
            extensions: r#"["cyber"]"#.to_string(),
            tables: tables.to_string(),
            ..Settings::default()
        })
    };
    let kept = rig("");
    seed_attack(&kept, &db, &walkthrough::bundle_with_group()).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let file = tmp.path().join("red.json");
    std::fs::write(&file, walkthrough::red_report()).expect("write the file");
    let source = kept.runtime().database(db.name.clone());
    source.sync_intel(&file, "red").await.expect("a red source");

    let allowed = rig("\n[intel]\nagents_read_restricted = true\n");
    for (rig, withheld, total) in [(&kept, 1, 0), (&allowed, 0, 1)] {
        let client = spawn_mcp(rig, &db.name, &[]).await;
        let args = json!({ "technique": "T1053.005", "include_named_together": true });
        let found = success(&call(&client, "cyber_threats", args).await);
        assert_eq!(found["withheld_sources"], withheld, "{found}");
        assert_eq!(found["total"], total, "{found}");
        let args = json!({ "id": "G0016", "include_named_together": true });
        let threat = success(&call(&client, "cyber_threat", args).await);
        assert_eq!(threat["withheld_sources"], withheld, "{threat}");
        assert_eq!(
            threat["techniques"].as_array().map(Vec::len),
            Some(1 + total),
            "{threat}"
        );
        for args in [json!({}), json!({ "q": "red" })] {
            let listed = success(&call(&client, "cyber_reports", args).await);
            assert_eq!(listed["withheld_sources"], withheld, "{listed}");
            assert_eq!(listed["total"], total, "{listed}");
            let rows = listed["reports"].as_array().expect("rows");
            let markings = rows.iter().map(|r| (&r["source"], &r["marking"]));
            let red = (&json!("intel/red"), &json!("red"));
            assert_eq!(markings.collect::<Vec<_>>(), vec![red; total], "{listed}");
        }
        let args = json!({ "id": "red", "as_of": "2026-01-01T00:00:00Z" });
        let one = call(&client, "cyber_report", args).await;
        if total == 0 {
            assert_eq!(common::error_code(&one), "NOT_FOUND");
        } else {
            let one = success(&one);
            assert_eq!(one["sources"][1]["marking"], "red", "{one}");
            assert_eq!(one["basis"]["claims"], "as-of", "{one}");
        }
        let refused = call(&client, "cyber_report", json!({ "id": "../x" })).await;
        let refused = common::error_body(&refused);
        assert_eq!(refused["error"]["field"], "id", "{refused}");
        client.cancel().await.expect("client closes");
    }
}

/// catches: a flow read on a person's side, or a time or the source's own argument lost.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_reads_a_flow() {
    let db = TestDb::new("mcp_cyber_flow");
    let rig = |tables: &str| {
        Rig::with(Settings {
            extensions: r#"["cyber"]"#.to_string(),
            tables: tables.to_string(),
            ..Settings::default()
        })
    };
    let kept = rig("");
    seed_attack(&kept, &db, &walkthrough::bundle()).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let file = tmp.path().join("red.json");
    std::fs::write(&file, walkthrough::red_flow()).expect("write the file");
    let source = kept.runtime().database(db.name.clone());
    source.sync_intel(&file, "red").await.expect("a red source");

    let client = spawn_mcp(&kept, &db.name, &[]).await;
    let withheld = call(&client, "cyber_flow", json!({ "id": "red" })).await;
    assert_eq!(common::error_code(&withheld), "NOT_FOUND");
    let refused = call(&client, "cyber_flow", json!({ "id": "../x" })).await;
    let refused = common::error_body(&refused);
    assert_eq!(refused["error"]["field"], "id", "{refused}");
    client.cancel().await.expect("client closes");

    let allowed = rig("\n[intel]\nagents_read_restricted = true\n");
    let client = spawn_mcp(&allowed, &db.name, &[]).await;
    let args = json!({ "id": "red", "as_of": "2026-01-01T00:00:00Z" });
    let found = success(&call(&client, "cyber_flow", args).await);
    assert_eq!(found["steps"][0]["name"], "A step", "{found}");
    assert_eq!(found["sources"][1]["marking"], "red", "{found}");
    assert_eq!(found["basis"]["claims"], "as-of", "{found}");
    client.cancel().await.expect("client closes");
}

/// catches: a filter parsed and not passed on, or a list that reads as every way there is.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_lists_procedures() {
    let rig = Rig::with(Settings {
        extensions: r#"["cyber"]"#.to_string(),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_cyber_procedures");
    seed(&rig, &db).await;
    rig.runtime()
        .database(db.name.clone())
        .sync_okf(&repo("extensions/cyber-gecko/sample-procedures"))
        .await
        .expect("sync the sample procedures");
    let client = spawn_mcp(&rig, &db.name, &[]).await;

    let all = success(&call(&client, "cyber_procedures", json!({})).await);
    assert_eq!(all["procedures"].as_array().map(Vec::len), Some(2), "{all}");
    let args = json!({ "technique": "T1053.005" });
    let one = success(&call(&client, "cyber_procedures", args).await);
    assert_eq!(one["procedures"], all["procedures"]);
    assert_eq!(one["other_ways"], "unknown", "{one}");
    let args = json!({ "technique": "T1059.001" });
    let none = success(&call(&client, "cyber_procedures", args).await);
    assert_eq!(none["procedures"], json!([]), "{none}");
    client.cancel().await.expect("client closes");
}

/// catches: `procedure_id` parsed and not passed on, by a claim or by a promotion, `known_at`
/// likewise, and a tool that lets an agent name its method.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_claims_through_a_procedure() {
    let (rig, db) = writes_rig("mcp_cyber_through").await;
    rig.runtime()
        .database(db.name.clone())
        .sync_okf(&repo("extensions/cyber-gecko/sample-procedures"))
        .await
        .expect("sync the sample procedures");
    let client = spawn_mcp(&rig, &db.name, &[]).await;
    let before = chrono::Utc::now().to_rfc3339();
    let way = "procedures/schtasks_create";
    let task = json!({ "logic_id": "detections/scheduled_task_persistence",
                       "technique_id": "T1053.005", "confidence": 0.8 });
    let with = |base: &Value, field: &str, value: Value| {
        let mut args = base.clone();
        args[field] = value;
        args
    };

    let through = with(&task, "procedure_id", json!(way));
    let claim = success(&call(&client, "cyber_claim", through.clone()).await);
    assert_eq!(claim["procedure"]["concept_id"], way, "{claim}");
    let named = call(
        &client,
        "cyber_claim",
        with(&through, "method", json!("human-assertion")),
    );
    let body = common::error_body(&named.await);
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");

    let technique = json!({ "technique": "T1053.005" });
    let claims = |list: &Value| {
        let rows = list["procedures"].as_array().expect("procedures").iter();
        let row = rows.clone().find(|p| p["concept_id"] == way);
        let claims = row.expect("the procedure")["claims"].as_array().cloned();
        claims.expect("claims").len()
    };
    let now = success(&call(&client, "cyber_procedures", technique.clone()).await);
    assert_eq!(claims(&now), 1, "{now}");
    for time in ["known_at", "as_of"] {
        let args = with(&technique, time, json!(before));
        let then = success(&call(&client, "cyber_procedures", args).await);
        assert_eq!(claims(&then), 0, "{time}: {then}");
    }

    let plain = success(&call(&client, "cyber_claim", task).await);
    assert_eq!(plain["procedure"], Value::Null, "{plain}");
    let promotion = json!({ "belief_id": plain["belief_id"], "procedure_id": way,
                            "confidence": 0.9, "reason": "a test run showed the way it sees" });
    let promoted = success(&call(&client, "cyber_promote_claim", promotion).await);
    assert_eq!(promoted["procedure"]["concept_id"], way, "{promoted}");
    assert_eq!(promoted["undermined"], json!([]), "{promoted}");
    client.cancel().await.expect("client closes");
}

/// Syncs the sample procedures, and a bundle of one hunt, `look`, over the way with
/// `schtasks.exe`.
async fn sync_hunt(db: &gecko_runtime::Database) {
    db.sync_okf(&repo("extensions/cyber-gecko/sample-procedures"))
        .await
        .expect("sync the sample procedures");
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("bundle.json"), r#"{"name":"looks"}"#).expect("write");
    let hunt = "---\ntype: threat-hunt\ntitle: A look\nhypothesis: Someone persists this way\n\
                procedures: [procedures/schtasks_create]\n---\nWhere to look.\n";
    std::fs::write(dir.path().join("look.md"), hunt).expect("write");
    db.sync_okf(dir.path()).await.expect("sync the hunt");
}

/// `finding` holds every field of `sent` that a read shows under the same name.
fn assert_says(finding: &Value, sent: &Value) {
    for field in [
        "platform",
        "outcome",
        "location",
        "log_sources",
        "not_examined",
        "inconclusive_because",
        "confidence",
        "visibility",
    ] {
        assert_eq!(finding[field], sent[field], "{field}: {finding}");
    }
    assert_eq!(finding["hunt"]["concept_id"], sent["hunt_id"], "{finding}");
    let day = |date: &Value, time: &str| json!(format!("{}{time}", date.as_str().expect("a date")));
    assert_eq!(
        finding["from"],
        day(&sent["from"], "T00:00:00Z"),
        "{finding}"
    );
    assert_eq!(
        finding["to"],
        day(&sent["to"], "T23:59:59.999Z"),
        "{finding}"
    );
}

/// The belief ids of the findings in `list`.
fn found(list: &Value) -> Vec<&str> {
    let findings = list["findings"].as_array().expect("findings").iter();
    findings
        .map(|f| f["belief_id"].as_str().expect("an id"))
        .collect()
}

/// catches: an argument of a finding tool parsed and not passed on, and one that lets an
/// agent name its method.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_records_a_finding() {
    let cwd = tempfile::tempdir().expect("tempdir");
    let rig = Rig::with(Settings {
        extensions: r#"["cyber"]"#.to_string(),
        mcp: Some("allow_writes = true".to_string()),
        tables: format!(
            "\n[check.search]\ncommand = [\"/bin/sh\", \"-c\", \"echo none\"]\ncwd = {}\n",
            Value::from(cwd.path().to_str().expect("a utf-8 path"))
        ),
        ..Settings::default()
    });
    let db = TestDb::new("mcp_cyber_findings");
    seed(&rig, &db).await;
    sync_hunt(&rig.runtime().database(db.name.clone())).await;
    let client = spawn_mcp(&rig, &db.name, &[]).await;
    let way = "procedures/schtasks_create";
    let read = async |args: Value| success(&call(&client, "cyber_findings", args).await);

    let searched = success(&call(&client, "check", json!({ "name": "search" })).await);
    let mut clean = json!({
        "procedure_id": way, "hunt_id": "look", "platform": "Windows",
        "outcome": "not-observed", "from": "2026-11-01", "to": "2026-11-30",
        "location": "servers", "log_sources": ["WinEventLog:Sysmon"],
        "not_examined": "workstations", "confidence": 0.9,
        "evidence": [searched["observation"]], "visibility": "team",
    });
    let recorded = success(&call(&client, "cyber_record_finding", clean.clone()).await);
    assert_eq!(recorded["sensor_check"], "collected", "{recorded}");
    let clean_id = recorded["belief_id"].as_str().expect("an id");
    for (filter, id) in [
        ("procedure", way),
        ("technique", "T1053.005"),
        ("hunt", "look"),
    ] {
        let list = read(json!({ filter: id })).await;
        assert_eq!(found(&list), [clean_id], "{filter}: {list}");
        assert_says(&list["findings"][0], &clean);
        // It cites a call that succeeded.
        assert_eq!(list["findings"][0]["method"], "external-tool");
    }

    let mut seen = clean.clone();
    seen["outcome"] = json!("observed");
    for field in ["hunt_id", "not_examined", "evidence", "visibility"] {
        seen.as_object_mut().expect("an object").remove(field);
    }
    let sighting = success(&call(&client, "cyber_record_finding", seen).await);
    let sighting = sighting["belief_id"].as_str().expect("an id");
    let between = chrono::Utc::now().to_rfc3339();
    let mut revision = json!({
        "belief_id": sighting, "hunt_id": "look", "platform": "Windows",
        "outcome": "inconclusive", "from": "2026-11-02", "to": "2026-11-29",
        "location": "domain controllers",
        "log_sources": ["WinEventLog:Security", "WinEventLog:Sysmon"],
        "not_examined": "laptops", "inconclusive_because": "the log was cut",
        "confidence": 0.7, "visibility": "team", "reason": "the log was cut on the 3rd",
    });
    let revised = success(&call(&client, "cyber_revise_finding", revision.clone()).await);
    assert_eq!(revised["replaced"], sighting, "{revised}");
    let revised = revised["belief_id"].as_str().expect("an id");
    let now = read(json!({ "hunt": "look" })).await;
    assert_eq!(found(&now), [clean_id, revised], "{now}");
    assert_says(&now["findings"][1], &revision);
    assert_eq!(now["findings"][1]["method"], "llm-synthesis", "{now}");
    let then = read(json!({ "procedure": way, "known_at": between })).await;
    assert!(found(&then).contains(&sighting), "{then}");
    let long_ago = read(json!({ "procedure": way, "as_of": "2026-01-01T00:00:00Z" })).await;
    assert_eq!(found(&long_ago), Vec::<&str>::new(), "{long_ago}");

    revision["belief_id"] = json!(revised);
    for (tool, args) in [
        ("cyber_record_finding", &mut clean),
        ("cyber_revise_finding", &mut revision),
    ] {
        args["evidence"] = json!(["mem/bel/absent"]);
        let refused = common::error_body(&call(&client, tool, args.clone()).await);
        assert!(
            refused.to_string().contains("mem/bel/absent"),
            "{tool}: {refused}"
        );
        args["method"] = json!("human-assertion");
        let refused = common::error_body(&call(&client, tool, args.clone()).await);
        assert_eq!(
            refused["error"]["code"], "INVALID_INPUT",
            "{tool}: {refused}"
        );
        assert!(refused.to_string().contains("method"), "{tool}: {refused}");
    }
    for args in [&mut clean, &mut revision] {
        let args = args.as_object_mut().expect("an object");
        args.remove("method");
        args.remove("evidence");
    }
    revision["reason"] = json!(" ");
    let refused = call(&client, "cyber_revise_finding", revision).await;
    let refused = common::error_body(&refused);
    assert_eq!(refused["error"]["field"], "reason", "{refused}");
    clean["outcome"] = json!("inconclusive");
    clean["inconclusive_because"] = json!("the log was cut");
    let unsure = success(&call(&client, "cyber_record_finding", clean).await);
    let said = unsure["text"].as_str().expect("a text");
    assert!(
        said.contains("Nothing can be said: the log was cut."),
        "{said}"
    );
    let refused = common::error_body(&call(&client, "cyber_findings", json!({})).await);
    assert_eq!(refused["error"]["field"], "procedure", "{refused}");
    client.cancel().await.expect("client closes");
}
