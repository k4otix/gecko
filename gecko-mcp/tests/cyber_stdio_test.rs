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
    let handle = rig.runtime().database(db.name.clone());
    handle.schema_init(None).await.expect("schema with cyber");
    let tmp = tempfile::tempdir().expect("tempdir");
    let stix = tmp.path().join("attack.json");
    std::fs::write(&stix, walkthrough::bundle()).expect("write the fixture");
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
