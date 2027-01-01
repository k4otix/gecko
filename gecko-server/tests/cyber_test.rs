//! The cyber routes against live TypeDB (`localhost:1729`), over the sample
//! detections and a small ATT&CK bundle, each test in its own throwaway database.

mod common;
#[path = "../../gecko-bin/tests/common/walkthrough.rs"]
mod walkthrough;

use std::path::{Path, PathBuf};

use axum::http::Method;
use common::{
    Throwaway, accepted, conn, created, finished, send, state, state_with, throwaway_name,
};
use gecko_runtime::config::ExtSel;
use gecko_runtime::policy::AllowedRoots;
use gecko_runtime::{ErrorCode, GeckoConfig, GeckoRuntime};
use gecko_server::config::ServerConfig;
use gecko_server::jobs::JobState;
use gecko_server::locks::{HoldKind, Holder};
use serde_json::{Value, json};

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

fn cyber_runtime() -> GeckoRuntime {
    let cfg = GeckoConfig {
        extensions: ExtSel {
            enabled: vec!["cyber".to_string()],
        },
        ..GeckoConfig::default()
    };
    GeckoRuntime::new(cfg, conn())
}

/// A database holding ATT&CK, the sample sensors and the sample detections.
async fn seeded() -> Throwaway {
    seeded_with(&walkthrough::bundle()).await
}

/// As [`seeded`], with `attack` as the ATT&CK bundle.
async fn seeded_with(attack: &str) -> Throwaway {
    let guard = Throwaway(throwaway_name());
    let db = cyber_runtime().database(guard.0.clone());
    db.schema_init(None).await.expect("schema with cyber");
    let tmp = tempfile::tempdir().expect("tempdir");
    let stix = tmp.path().join("attack.json");
    std::fs::write(&stix, attack).expect("write the fixture");
    db.sync_stix(&stix, None).await.expect("sync ATT&CK");
    db.sync_sensors(&repo("extensions/cyber-gecko/sample-sensors.yaml"), None)
        .await
        .expect("sync sensors");
    db.sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
        .await
        .expect("sync the sample detections");
    guard
}

async fn cyber(method: Method, name: &str, tail: &str, body: Option<Value>) -> (u16, Value) {
    send(
        state_with(cyber_runtime(), ServerConfig::default()),
        method,
        &format!("/api/v1/db/{name}/cyber/{tail}"),
        body,
    )
    .await
}

fn undetected(report: &Value) -> Vec<&str> {
    report["undetected_techniques"]
        .as_array()
        .expect("undetected_techniques")
        .iter()
        .filter_map(|t| t["attack_id"].as_str())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn coverage_gaps_reads() {
    let db = seeded().await;
    let (status, gaps) = cyber(Method::GET, &db.0, "coverage-gaps", None).await;
    assert_eq!(status, 200, "{gaps}");
    assert_eq!(gaps["database"], db.0.as_str());
    assert!(undetected(&gaps).contains(&"T1059.001"), "{gaps}");
    let (status, blinded) = cyber(Method::GET, &db.0, "blinded", None).await;
    assert_eq!(status, 200, "{blinded}");
    assert_eq!(blinded["database"], db.0.as_str());
    assert!(blinded["blinded_detections"].is_array(), "{blinded}");
    assert!(blinded["stale_sensor_components"].is_array(), "{blinded}");
    let (status, steps) = cyber(Method::GET, &db.0, "recommend-sources", None).await;
    assert_eq!(status, 200, "{steps}");
    assert_eq!(steps["database"], db.0.as_str());
    assert!(steps["steps"].is_array(), "{steps}");
    assert!(steps["unfixable"].is_array(), "{steps}");
}

#[tokio::test(flavor = "multi_thread")]
async fn claim_then_disposition_round_trip() {
    let db = seeded().await;
    let logic = "detections/encoded_powershell";
    let (status, claim) = cyber(
        Method::POST,
        &db.0,
        "claim",
        Some(json!({
            "logic_id": logic,
            "technique_id": "T1059.001",
            "method": "external-tool",
            "confidence": 0.8,
            "evidence": [],
        })),
    )
    .await;
    assert_eq!(status, 200, "{claim}");
    assert!(claim["run_id"].is_string(), "{claim}");

    let (_, gaps) = cyber(Method::GET, &db.0, "coverage-gaps", None).await;
    assert!(!undetected(&gaps).contains(&"T1059.001"), "{gaps}");

    let (status, verdict) = cyber(
        Method::POST,
        &db.0,
        "disposition",
        Some(json!({
            "logic_id": logic,
            "verdict": "true-positive",
            "method": "external-tool",
        })),
    )
    .await;
    assert_eq!(status, 200, "{verdict}");
    assert_eq!(verdict["verdict"], "true-positive");

    let (status, human) = cyber(
        Method::POST,
        &db.0,
        "disposition",
        Some(json!({
            "logic_id": logic,
            "verdict": "false-positive",
            "method": "human-assertion",
        })),
    )
    .await;
    assert_eq!(status, 200, "{human}");

    let (status, precision) = cyber(
        Method::GET,
        &db.0,
        &format!("precision?id={logic}&window=86400"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{precision}");
    assert_eq!(precision["precision"], json!(0.5), "{precision}");
    assert_eq!(
        precision["human_verified"]["false_positives"], 1,
        "{precision}"
    );
    let tiers = |p: &Value| -> Vec<Value> {
        p["by_entrenchment"]
            .as_array()
            .expect("by_entrenchment")
            .iter()
            .map(|t| t["entrenchment"].clone())
            .collect()
    };
    let expected = vec![json!("user-stated"), json!("tool-derived")];
    assert_eq!(tiers(&precision), expected, "{precision}");

    let (status, list) = cyber(Method::GET, &db.0, "detections?window=86400", None).await;
    assert_eq!(status, 200, "{list}");
    let row = list["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|r| r["concept_id"] == logic)
        .expect("the rule is listed")
        .clone();
    assert_eq!(tiers(&row["precision"]), expected, "{row}");
    let (status, detail) = cyber(
        Method::GET,
        &db.0,
        &format!("detection?id={logic}&window=86400"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{detail}");
    assert_eq!(tiers(&detail["precision"]), expected, "{detail}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cyber_write_is_refused_while_the_database_is_held_exclusively() {
    let db = seeded().await;
    let st = state_with(cyber_runtime(), ServerConfig::default());
    let _hold = st
        .locks
        .try_exclusive(&db.0, Holder::request(HoldKind::MemoryWrite))
        .expect("exclusive hold");
    let (status, body) = send(
        st,
        Method::POST,
        &format!("/api/v1/db/{}/cyber/disposition", db.0),
        Some(json!({"logic_id": "detections/x", "verdict": "true-positive", "method": "external-tool"})),
    )
    .await;
    assert_eq!(status, 409, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cyber_body_naming_an_actor_is_refused() {
    let db = seeded().await;
    let (status, body) = cyber(
        Method::POST,
        &db.0,
        "claim",
        Some(json!({
            "logic_id": "detections/encoded_powershell",
            "technique_id": "T1059.001",
            "method": "external-tool",
            "confidence": 0.8,
            "actor": "mallory",
        })),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_JSON", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cyber_routes_are_disabled_when_cyber_is_not_enabled() {
    let db = created().await;
    for tail in [
        "coverage-gaps",
        "blinded",
        "recommend-sources",
        "precision?id=x&window=60",
    ] {
        let (status, body) = send(
            state(ServerConfig::default()),
            Method::GET,
            &format!("/api/v1/db/{}/cyber/{tail}", db.0),
            None,
        )
        .await;
        assert_eq!(status, 403, "{tail}: {body}");
        assert_eq!(body["error"]["code"], "FEATURE_DISABLED", "{body}");
    }
    for (tail, body) in [
        (
            "claim",
            json!({"logic_id": "a", "technique_id": "T1", "method": "external-tool", "confidence": 0.5}),
        ),
        (
            "disposition",
            json!({"logic_id": "a", "verdict": "true-positive", "method": "external-tool"}),
        ),
        (
            "claim/promote",
            json!({"belief_id": "mem/bel-x", "method": "external-tool", "confidence": 0.5, "reason": "r"}),
        ),
        (
            "disposition/revise",
            json!({"belief_id": "mem/bel-x", "verdict": "true-positive", "method": "external-tool", "reason": "r"}),
        ),
    ] {
        let (status, body) = send(
            state(ServerConfig::default()),
            Method::POST,
            &format!("/api/v1/db/{}/cyber/{tail}", db.0),
            Some(body),
        )
        .await;
        assert_eq!(status, 403, "{tail}: {body}");
        assert_eq!(body["error"]["code"], "FEATURE_DISABLED", "{body}");
    }
    let unknown = throwaway_name();
    for (method, tail, body) in [
        (Method::GET, "blinded", None),
        (Method::GET, "precision?id=x&window=60", None),
        (
            Method::POST,
            "claim",
            Some(
                json!({"logic_id": "a", "technique_id": "T1", "method": "external-tool", "confidence": 0.5}),
            ),
        ),
    ] {
        let (status, body) = send(
            state(ServerConfig::default()),
            method,
            &format!("/api/v1/db/{unknown}/cyber/{tail}"),
            body,
        )
        .await;
        assert_eq!(
            status, 403,
            "a disabled route on an unknown database: {tail}: {body}"
        );
        assert_eq!(body["error"]["code"], "FEATURE_DISABLED", "{body}");
    }
    let (status, body) = cyber(Method::GET, &unknown, "blinded", None).await;
    assert_eq!(status, 404, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn precision_refuses_a_bad_window() {
    let db = seeded().await;
    for q in [
        "id=detections/x&window=0",
        "id=detections/x&window=99999999999999",
        "id=detections/x&window=abc",
    ] {
        let (status, body) = cyber(Method::GET, &db.0, &format!("precision?{q}"), None).await;
        assert_eq!(status, 400, "{q}: {body}");
        assert_eq!(body["error"]["field"], "window", "{body}");
    }
    let (status, body) = cyber(Method::GET, &db.0, "precision?id=%20&window=60", None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "id", "{body}");
}

/// The visibility of belief `id`, read as the configured actor through the belief list.
async fn visibility_of(name: &str, id: &str) -> String {
    for visibility in ["private", "team"] {
        let (status, page) = send(
            state_with(cyber_runtime(), ServerConfig::default()),
            Method::GET,
            &format!("/api/v1/db/{name}/memory/beliefs?visibility={visibility}&limit=100"),
            None,
        )
        .await;
        assert_eq!(status, 200, "{page}");
        if page["beliefs"]
            .as_array()
            .expect("beliefs")
            .iter()
            .any(|b| b["id"] == id)
        {
            return visibility.to_string();
        }
    }
    panic!("belief {id} not listed");
}

fn claim_body(visibility: Option<&str>) -> Value {
    let mut body = json!({
        "logic_id": "detections/encoded_powershell",
        "technique_id": "T1059.001",
        "method": "external-tool",
        "confidence": 0.8,
    });
    if let Some(v) = visibility {
        body["visibility"] = json!(v);
    }
    body
}

#[tokio::test(flavor = "multi_thread")]
async fn view_as_an_unknown_actor_sees_team_claims_only() {
    let db = seeded().await;
    let (status, claim) = cyber(Method::POST, &db.0, "claim", Some(claim_body(None))).await;
    assert_eq!(status, 200, "{claim}");
    let (status, verdict) = cyber(
        Method::POST,
        &db.0,
        "disposition",
        Some(
            json!({ "logic_id": "detections/encoded_powershell", "verdict": "true-positive",
                     "method": "human-assertion" }),
        ),
    )
    .await;
    assert_eq!(status, 200, "{verdict}");

    let (status, gaps) = cyber(Method::GET, &db.0, "coverage-gaps?view_as=nobody", None).await;
    assert_eq!(status, 200, "{gaps}");
    assert_eq!(gaps["actor"], "nobody");
    assert!(
        undetected(&gaps).contains(&"T1059.001"),
        "a private claim: {gaps}"
    );
    for tail in ["blinded?view_as=nobody", "recommend-sources?view_as=nobody"] {
        let (status, body) = cyber(Method::GET, &db.0, tail, None).await;
        assert_eq!(status, 200, "{tail}: {body}");
        assert_eq!(body["actor"], "nobody", "{tail}");
    }
    let (status, precision) = cyber(
        Method::GET,
        &db.0,
        "precision?id=detections/encoded_powershell&window=86400&view_as=nobody",
        None,
    )
    .await;
    assert_eq!(status, 200, "{precision}");
    assert_eq!(precision["actor"], "nobody");
    assert_eq!(
        precision["true_positives"], 0,
        "a private verdict: {precision}"
    );
    assert_eq!(precision["by_entrenchment"], json!([]), "{precision}");
    assert_eq!(
        precision["human_verified"]["true_positives"], 0,
        "{precision}"
    );
    let (status, list) = cyber(
        Method::GET,
        &db.0,
        "detections?window=86400&view_as=nobody",
        None,
    )
    .await;
    assert_eq!(status, 200, "{list}");
    for rule in list["rules"].as_array().expect("rules") {
        assert_eq!(rule["precision"]["by_entrenchment"], json!([]), "{rule}");
    }
    let (status, detail) = cyber(
        Method::GET,
        &db.0,
        "detection?id=detections/encoded_powershell&window=86400&view_as=nobody",
        None,
    )
    .await;
    assert_eq!(status, 200, "{detail}");
    assert_eq!(
        detail["precision"]["by_entrenchment"],
        json!([]),
        "{detail}"
    );
    assert_eq!(
        detail["precision"]["human_verified"]["true_positives"], 0,
        "{detail}"
    );

    let (status, _) = cyber(Method::POST, &db.0, "claim", Some(claim_body(Some("team")))).await;
    assert_eq!(status, 200);
    let (_, gaps) = cyber(Method::GET, &db.0, "coverage-gaps?view_as=nobody", None).await;
    assert!(
        !undetected(&gaps).contains(&"T1059.001"),
        "a team claim: {gaps}"
    );
    let (_, mine) = cyber(Method::GET, &db.0, "coverage-gaps", None).await;
    assert_eq!(mine["actor"], "system");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_claim_visibility_is_refused() {
    let db = seeded().await;
    let (status, body) = cyber(
        Method::POST,
        &db.0,
        "claim",
        Some(claim_body(Some("public"))),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_JSON", "{body}");
    let message = body["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("visibility") && message.contains("unknown value `public`"),
        "{message}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn team_claims_and_verdicts_round_trip() {
    let db = seeded().await;
    let (status, claim) = cyber(Method::POST, &db.0, "claim", Some(claim_body(Some("team")))).await;
    assert_eq!(status, 200, "{claim}");
    assert_eq!(
        visibility_of(&db.0, claim["belief_id"].as_str().unwrap()).await,
        "team"
    );
    let (status, verdict) = cyber(
        Method::POST,
        &db.0,
        "disposition",
        Some(
            json!({ "logic_id": "detections/encoded_powershell", "verdict": "true-positive",
                     "method": "external-tool", "visibility": "team" }),
        ),
    )
    .await;
    assert_eq!(status, 200, "{verdict}");
    assert_eq!(
        visibility_of(&db.0, verdict["belief_id"].as_str().unwrap()).await,
        "team"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sensors_reads_the_sensor_file() {
    let db = seeded().await;
    let (status, body) = cyber(Method::GET, &db.0, "sensors", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], db.0.as_str());
    assert_eq!(body["declared_platforms"], json!(["Windows"]), "{body}");
    assert_eq!(
        body["sensors"][0]["concept_id"], "sensors/sensor/windows-sysmon",
        "{body}"
    );
    assert!(body["stale_components"].is_array(), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sensors_refuses_view_as() {
    let db = seeded().await;
    let (status, body) = cyber(Method::GET, &db.0, "sensors?view_as=x", None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
    assert_eq!(body["error"]["field"], "view_as", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sensors_without_cyber_is_feature_disabled() {
    let db = created().await;
    let (status, body) = send(
        state(ServerConfig::default()),
        Method::GET,
        &format!("/api/v1/db/{}/cyber/sensors", db.0),
        None,
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "FEATURE_DISABLED", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_accepts_view_as_and_names_the_actor() {
    let db = seeded().await;
    let (status, m) = cyber(Method::GET, &db.0, "matrix", None).await;
    assert_eq!(status, 200, "{m}");
    assert_eq!(m["database"], db.0.as_str());
    assert_eq!(m["basis"]["claims"], "current", "{m}");
    assert!(
        m["techniques"].as_array().is_some_and(|t| !t.is_empty()),
        "{m}"
    );
    let (status, theirs) = cyber(Method::GET, &db.0, "matrix?view_as=bob", None).await;
    assert_eq!(status, 200, "{theirs}");
    assert_eq!(theirs["actor"], "bob");
    let (status, past) = cyber(
        Method::GET,
        &db.0,
        "matrix?as_of=2020-01-01T00:00:00Z",
        None,
    )
    .await;
    assert_eq!(status, 200, "{past}");
    assert_eq!(past["basis"]["claims"], "as-of", "{past}");
    assert_eq!(past["as_of"], "2020-01-01T00:00:00Z", "{past}");
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_overlay_unknown_is_404_and_wrong_type_is_400() {
    let db = seeded().await;
    let (status, body) = cyber(Method::GET, &db.0, "matrix?overlay=G9999", None).await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"]["code"], "NOT_FOUND", "{body}");
    let (status, body) = cyber(Method::GET, &db.0, "matrix?overlay=T1059", None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "overlay", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_bad_platform_is_400() {
    let db = seeded().await;
    let (status, body) = cyber(Method::GET, &db.0, "matrix?platform=windows", None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
    assert_eq!(body["error"]["field"], "platform", "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("'Windows'")),
        "{body}"
    );
    let (status, body) = cyber(Method::GET, &db.0, "matrix?platform=Windows", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["platform"], "Windows", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_blank_overlay_is_400() {
    let db = seeded().await;
    let (status, body) = cyber(Method::GET, &db.0, "matrix?overlay=", None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "overlay", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn navigator_body_is_the_layer_without_an_envelope() {
    let db = seeded().await;
    let (status, layer) = cyber(Method::GET, &db.0, "matrix/navigator?view_as=bob", None).await;
    assert_eq!(status, 200, "{layer}");
    assert_eq!(layer["versions"]["layer"], "4.5", "{layer}");
    assert_eq!(layer["versions"]["navigator"], "5.3.2", "{layer}");
    assert_eq!(layer["domain"], "enterprise-attack", "{layer}");
    assert!(layer.get("database").is_none(), "{layer}");
    assert!(layer["techniques"].is_array(), "{layer}");
    assert!(layer["legendItems"].is_array(), "{layer}");
}

/// catches: a query parameter that is not passed on.
#[tokio::test(flavor = "multi_thread")]
async fn telemetry_map_reads_as_the_viewer_at_a_point() {
    let db = seeded().await;
    let claim = json!({
        "logic_id": "detections/encoded_powershell",
        "technique_id": "T1059.001",
        "confidence": 0.8,
        "method": "llm-synthesis",
        "visibility": "private",
    });
    let (status, body) = cyber(Method::POST, &db.0, "claim", Some(claim)).await;
    assert_eq!(status, 200, "{body}");

    let map =
        async |query: &str| cyber(Method::GET, &db.0, &format!("telemetry-map{query}"), None).await;
    let count = |m: &Value| m["techniques"].as_array().map(Vec::len);
    let (status, mine) = map("").await;
    assert_eq!(status, 200, "{mine}");
    assert_eq!(mine["database"], db.0.as_str());
    assert_eq!(mine["basis"]["claims"], "current", "{mine}");
    assert_eq!(count(&mine), Some(1), "{mine}");
    let (status, theirs) = map("?view_as=bob").await;
    assert_eq!(status, 200, "{theirs}");
    assert_eq!(theirs["actor"], "bob");
    assert_eq!(count(&theirs), Some(0), "{theirs}");
    let (status, past) = map("?as_of=2020-01-01T00:00:00Z").await;
    assert_eq!(status, 200, "{past}");
    assert_eq!(past["as_of"], "2020-01-01T00:00:00Z", "{past}");
    assert_eq!(past["basis"]["claims"], "as-of", "{past}");
    let (status, known) = map("?known_at=2020-01-01T00:00:00Z").await;
    assert_eq!(status, 200, "{known}");
    assert_eq!(known["basis"]["claims"], "as-recorded", "{known}");
    let (status, body) = map("?platform=windows").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "platform", "{body}");
    let (status, body) = map("?start=nope").await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"]["code"], "NOT_FOUND", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn matrix_routes_without_cyber_are_feature_disabled() {
    let db = created().await;
    for tail in ["matrix", "matrix/navigator", "telemetry-map"] {
        let (status, body) = send(
            state(ServerConfig::default()),
            Method::GET,
            &format!("/api/v1/db/{}/cyber/{tail}", db.0),
            None,
        )
        .await;
        assert_eq!(status, 403, "{tail}: {body}");
        assert_eq!(body["error"]["code"], "FEATURE_DISABLED", "{body}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn detections_accepts_view_as_and_names_the_actor() {
    let db = seeded().await;
    let (status, out) = cyber(Method::GET, &db.0, "detections", None).await;
    assert_eq!(status, 200, "{out}");
    assert_eq!(out["database"], db.0.as_str());
    assert_eq!(out["basis"]["claims"], "current", "{out}");
    assert_eq!(out["window_seconds"], 604_800, "{out}");
    let rules = out["rules"].as_array().expect("rules");
    assert!(
        rules
            .iter()
            .any(|r| r["concept_id"] == "detections/encoded_powershell"),
        "{out}"
    );
    let (status, theirs) = cyber(Method::GET, &db.0, "detections?view_as=bob", None).await;
    assert_eq!(status, 200, "{theirs}");
    assert_eq!(theirs["actor"], "bob");
    let (status, one) = cyber(
        Method::GET,
        &db.0,
        "detection?id=detections/encoded_powershell&view_as=bob",
        None,
    )
    .await;
    assert_eq!(status, 200, "{one}");
    assert_eq!(one["actor"], "bob");
    assert_eq!(one["rule"]["concept_id"], "detections/encoded_powershell");
}

#[tokio::test(flavor = "multi_thread")]
async fn detections_window_zero_is_invalid() {
    let db = seeded().await;
    for route in ["detections?", "detection?id=detections/encoded_powershell&"] {
        for w in ["0", "abc", "3155760001"] {
            let tail = format!("{route}window={w}");
            let (status, body) = cyber(Method::GET, &db.0, &tail, None).await;
            assert_eq!(status, 400, "{tail}: {body}");
            assert_eq!(body["error"]["field"], "window", "{tail}: {body}");
        }
    }
    let (status, body) = cyber(Method::GET, &db.0, "detection?id=%20", None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "id", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn detections_window_before_the_earliest_time_is_invalid() {
    let db = seeded().await;
    let earliest =
        chrono::DateTime::<chrono::Utc>::MIN_UTC.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    for route in ["detections?", "detection?id=detections/missing&"] {
        let tail = format!("{route}as_of={earliest}&window=60");
        let (status, body) = cyber(Method::GET, &db.0, &tail, None).await;
        assert_eq!(status, 400, "{tail}: {body}");
        assert_eq!(body["error"]["field"], "window", "{tail}: {body}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn detection_unknown_id_is_404() {
    let db = seeded().await;
    let (status, body) = cyber(Method::GET, &db.0, "detection?id=detections/nope", None).await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"]["code"], "NOT_FOUND", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn detections_is_403_without_cyber() {
    let db = created().await;
    for tail in ["detections", "detection?id=x"] {
        let (status, body) = send(
            state(ServerConfig::default()),
            Method::GET,
            &format!("/api/v1/db/{}/cyber/{tail}", db.0),
            None,
        )
        .await;
        assert_eq!(status, 403, "{tail}: {body}");
        assert_eq!(body["error"]["code"], "FEATURE_DISABLED", "{body}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn detection_echoes_as_of_and_known_at() {
    let db = seeded().await;
    let (status, one) = cyber(
        Method::GET,
        &db.0,
        "detection?id=detections/encoded_powershell&as_of=2020-01-01T00:00:00Z&known_at=2021-01-01T00:00:00Z&window=60",
        None,
    )
    .await;
    assert_eq!(status, 200, "{one}");
    assert_eq!(one["as_of"], "2020-01-01T00:00:00Z", "{one}");
    assert_eq!(one["known_at"], "2021-01-01T00:00:00Z", "{one}");
    assert_eq!(one["basis"]["claims"], "as-recorded", "{one}");
    assert_eq!(one["window_seconds"], 60, "{one}");
    assert_eq!(one["status"], "unmapped", "{one}");
}

/// The `concept_id` of the first catalog row.
async fn first_stix_id(name: &str) -> String {
    let (status, page) = cyber(Method::GET, name, "stix?type=attack-pattern&limit=1", None).await;
    assert_eq!(status, 200, "{page}");
    page["rows"][0]["concept_id"]
        .as_str()
        .expect("a catalog row")
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn stix_catalog_lists_and_pages() {
    let db = seeded().await;
    let app = state_with(cyber_runtime(), ServerConfig::default());
    let path = format!("/api/v1/db/{}/cyber/stix", db.0);
    let (status, page) = send(app.clone(), Method::GET, &format!("{path}?limit=2"), None).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["database"], db.0.as_str());
    assert_eq!(page["rows"].as_array().map(Vec::len), Some(2), "{page}");
    let total = page["total"].as_u64().expect("total");
    assert!(total > 2, "{page}");
    assert_eq!(page["has_more"], true, "{page}");
    let cursor = page["next_cursor"].as_str().expect("a next cursor");
    let (status, next) = send(
        app.clone(),
        Method::GET,
        &format!("{path}?limit=2&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{next}");
    assert_eq!(next["total"], page["total"], "{next}");
    assert_ne!(next["rows"], page["rows"], "{next}");
    let (status, all) = send(app, Method::GET, &format!("{path}?limit=200"), None).await;
    assert_eq!(status, 200, "{all}");
    assert_eq!(all["has_more"], false, "{all}");
    assert!(all["next_cursor"].is_null(), "{all}");
}

#[tokio::test(flavor = "multi_thread")]
async fn stix_catalog_refuses_view_as() {
    let db = seeded().await;
    let (status, body) = cyber(Method::GET, &db.0, "stix?view_as=x", None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "view_as", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn stix_catalog_bad_type_is_400() {
    let db = seeded().await;
    let (status, body) = cyber(Method::GET, &db.0, "stix?type=sensor", None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
    assert_eq!(body["error"]["field"], "type", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn stix_catalog_foreign_cursor_is_400() {
    let db = seeded().await;
    let app = state_with(cyber_runtime(), ServerConfig::default());
    let path = format!("/api/v1/db/{}/cyber/stix", db.0);
    let (status, page) = send(
        app.clone(),
        Method::GET,
        &format!("{path}?type=attack-pattern&limit=1"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{page}");
    let cursor = page["next_cursor"].as_str().expect("a next cursor");
    let (status, body) = send(
        app,
        Method::GET,
        &format!("{path}?type=tactic&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "cursor", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn neighborhood_accepts_view_as_and_names_the_actor() {
    let db = seeded().await;
    let seed = first_stix_id(&db.0).await;
    let tail = format!("stix/neighborhood?id={seed}");
    let (status, n) = cyber(Method::GET, &db.0, &tail, None).await;
    assert_eq!(status, 200, "{n}");
    assert_eq!(n["database"], db.0.as_str());
    assert_eq!(n["seed"], seed.as_str(), "{n}");
    assert_eq!(n["nodes"][0]["concept_id"], seed.as_str(), "{n}");
    assert_eq!(n["basis"]["claims"], "current", "{n}");
    let (status, theirs) = cyber(Method::GET, &db.0, &format!("{tail}&view_as=bob"), None).await;
    assert_eq!(status, 200, "{theirs}");
    assert_eq!(theirs["actor"], "bob");
}

#[tokio::test(flavor = "multi_thread")]
async fn neighborhood_unknown_seed_is_404() {
    let db = seeded().await;
    let (status, body) = cyber(
        Method::GET,
        &db.0,
        "stix/neighborhood?id=stix/attack-pattern/nope",
        None,
    )
    .await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"]["code"], "NOT_FOUND", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn neighborhood_blank_seed_is_400() {
    let db = seeded().await;
    let (status, body) = cyber(Method::GET, &db.0, "stix/neighborhood?id=%20", None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "id", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn neighborhood_bad_params_are_400() {
    let db = seeded().await;
    let seed = first_stix_id(&db.0).await;
    for (param, field) in [
        ("hops=3", "hops"),
        ("edges=uses,uses", "edges"),
        ("edges=", "edges"),
    ] {
        let tail = format!("stix/neighborhood?id={seed}&{param}");
        let (status, body) = cyber(Method::GET, &db.0, &tail, None).await;
        assert_eq!(status, 400, "{param}: {body}");
        assert_eq!(body["error"]["field"], field, "{param}: {body}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn neighborhood_hops_out_of_u8_is_400() {
    let db = seeded().await;
    let seed = first_stix_id(&db.0).await;
    for hops in ["300", "x"] {
        let tail = format!("stix/neighborhood?id={seed}&hops={hops}");
        let (status, body) = cyber(Method::GET, &db.0, &tail, None).await;
        assert_eq!(status, 400, "{hops}: {body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{hops}: {body}");
        assert_eq!(body["error"]["field"], "hops", "{hops}: {body}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stix_routes_are_403_without_cyber() {
    let db = created().await;
    for tail in ["stix", "stix/neighborhood?id=x"] {
        let (status, body) = send(
            state(ServerConfig::default()),
            Method::GET,
            &format!("/api/v1/db/{}/cyber/{tail}", db.0),
            None,
        )
        .await;
        assert_eq!(status, 403, "{tail}: {body}");
        assert_eq!(body["error"]["code"], "FEATURE_DISABLED", "{body}");
    }
}

const PROMOTE_LOGIC: &str = "detections/encoded_powershell";

/// Claims `PROMOTE_LOGIC` detects T1059.001 by `method`, returning the belief id.
async fn claim_by(db: &str, method: &str) -> String {
    let (status, claim) = cyber(
        Method::POST,
        db,
        "claim",
        Some(json!({
            "logic_id": PROMOTE_LOGIC,
            "technique_id": "T1059.001",
            "method": method,
            "confidence": 0.6,
        })),
    )
    .await;
    assert_eq!(status, 200, "{claim}");
    claim["belief_id"].as_str().expect("belief id").to_string()
}

/// The ending of belief `id`, from its card.
async fn ending_of(db: &str, id: &str) -> Value {
    let (status, card) = send(
        state_with(cyber_runtime(), ServerConfig::default()),
        Method::GET,
        &format!("/api/v1/db/{db}/memory/belief?id={id}"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{card}");
    card["ending"].clone()
}

fn promote_body(belief_id: &str, method: &str) -> Value {
    json!({
        "belief_id": belief_id,
        "method": method,
        "confidence": 0.9,
        "reason": "confirmed against the alert",
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn promote_claim_route_round_trip() {
    let db = seeded().await;
    let old = claim_by(&db.0, "external-tool").await;
    let (status, body) = cyber(
        Method::POST,
        &db.0,
        "claim/promote",
        Some(promote_body(&old, "external-tool")),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["replaced"], old, "{body}");
    assert_eq!(
        ending_of(&db.0, &old).await["edge_id"],
        body["edge_id"],
        "{body}"
    );
    assert_eq!(body["logic_id"], PROMOTE_LOGIC, "{body}");
    assert_eq!(body["technique_id"], "T1059.001", "{body}");
    assert_ne!(body["belief_id"], old, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn revise_disposition_route_round_trip() {
    let db = seeded().await;
    let (status, first) = cyber(
        Method::POST,
        &db.0,
        "disposition",
        Some(json!({
            "logic_id": PROMOTE_LOGIC,
            "verdict": "false-positive",
            "method": "external-tool",
        })),
    )
    .await;
    assert_eq!(status, 200, "{first}");
    let old = first["belief_id"].as_str().expect("belief id");
    let (status, body) = cyber(
        Method::POST,
        &db.0,
        "disposition/revise",
        Some(json!({
            "belief_id": old,
            "verdict": "true-positive",
            "method": "external-tool",
            "reason": "the analyst reopened the alert",
        })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["replaced"], old, "{body}");
    assert_eq!(
        ending_of(&db.0, old).await["edge_id"],
        body["edge_id"],
        "{body}"
    );
    assert_eq!(body["verdict"], "true-positive", "{body}");
    assert_eq!(body["logic_id"], PROMOTE_LOGIC, "{body}");
    assert_ne!(body["belief_id"], old, "{body}");
}

/// catches: a refusal on the ledger's `id`, which the body does not have; a `404` for a claim
/// or verdict that has an ending; details without the ending's edge; and a stale promotion
/// that does not say what replaced the claim.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_revision_names_the_ending_over_http() {
    let db = seeded().await;
    let claim = claim_by(&db.0, "external-tool").await;
    let replaced = claim_by(&db.0, "external-tool").await;
    let (status, verdict) = cyber(
        Method::POST,
        &db.0,
        "disposition",
        Some(json!({
            "logic_id": PROMOTE_LOGIC,
            "verdict": "false-positive",
            "method": "external-tool",
        })),
    )
    .await;
    assert_eq!(status, 200, "{verdict}");
    let verdict = verdict["belief_id"].as_str().expect("belief id");
    let to_come = chrono::Utc::now() + chrono::TimeDelta::hours(1);
    let end = async |id: &str| {
        let (status, ended) = send(
            state_with(cyber_runtime(), ServerConfig::default()),
            Method::POST,
            &format!("/api/v1/db/{}/memory/end?id={id}", db.0),
            Some(json!({ "effective_at": to_come, "reason": "the rule is being replaced" })),
        )
        .await;
        assert_eq!(status, 200, "{ended}");
        ended["edge_id"].clone()
    };
    let claim_edge = end(&claim).await;
    let verdict_edge = end(verdict).await;
    let promote = |id: &str| promote_body(id, "external-tool");
    let (status, promoted) = cyber(
        Method::POST,
        &db.0,
        "claim/promote",
        Some(promote(&replaced)),
    )
    .await;
    assert_eq!(status, 200, "{promoted}");

    let revise = json!({
        "belief_id": verdict,
        "verdict": "true-positive",
        "method": "external-tool",
        "reason": "the analyst reopened the alert",
    });
    let cases = [
        (
            "claim/promote",
            promote(&claim),
            json!({ "id": claim, "state": "retracted", "edge_id": claim_edge, "effective_at": to_come }),
        ),
        (
            "disposition/revise",
            revise,
            json!({ "id": verdict, "state": "retracted", "edge_id": verdict_edge, "effective_at": to_come }),
        ),
        (
            "claim/promote",
            promote(&replaced),
            json!({ "id": replaced, "state": "superseded", "successor": promoted["belief_id"],
                    "edge_id": promoted["edge_id"] }),
        ),
    ];
    for (route, body, details) in cases {
        let (status, body) = cyber(Method::POST, &db.0, route, Some(body)).await;
        assert_eq!(status, 400, "{route}: {body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{route}: {body}");
        assert_eq!(body["error"]["field"], "belief_id", "{route}: {body}");
        assert_eq!(body["error"]["details"], details, "{route}: {body}");
    }
}

/// Each revision of a verdict that rests on a mapping rests on it too, so ending
/// the mapping still flags the verdict that holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_revised_verdict_stays_in_its_mappings_blast_radius() {
    let db = seeded().await;
    let mapping = claim_by(&db.0, "external-tool").await;
    let (status, first) = cyber(
        Method::POST,
        &db.0,
        "disposition",
        Some(json!({
            "logic_id": PROMOTE_LOGIC,
            "verdict": "false-positive",
            "method": "external-tool",
        })),
    )
    .await;
    assert_eq!(status, 200, "{first}");
    let mut verdict = first["belief_id"].as_str().expect("belief id").to_string();
    let memory = async |method, tail: String, body| {
        send(
            state_with(cyber_runtime(), ServerConfig::default()),
            method,
            &format!("/api/v1/db/{}/memory/{tail}", db.0),
            body,
        )
        .await
    };
    let (status, linked) = memory(
        Method::POST,
        "rests-on".to_string(),
        Some(json!({"resting": verdict, "assumptions": [mapping]})),
    )
    .await;
    assert_eq!(status, 200, "{linked}");

    for revised in ["true-positive", "benign-true"] {
        let (status, body) = cyber(
            Method::POST,
            &db.0,
            "disposition/revise",
            Some(json!({
                "belief_id": verdict,
                "verdict": revised,
                "method": "external-tool",
                "reason": "the analyst reopened the alert",
            })),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        verdict = body["belief_id"].as_str().expect("belief id").to_string();

        let (status, blast) = memory(Method::GET, format!("blast-radius?id={mapping}"), None).await;
        assert_eq!(status, 200, "{blast}");
        let dependents: Vec<&str> = blast["dependents"]
            .as_array()
            .expect("dependents")
            .iter()
            .filter_map(|d| d["id"].as_str())
            .collect();
        assert_eq!(dependents, [verdict.as_str()], "after {revised}: {blast}");
    }
}

/// A verdict that rests on a claim is undermined by ending the claim's promotion.
/// catches: the mark lost on the write path of a belief that carries a domain edge.
#[tokio::test(flavor = "multi_thread")]
async fn ending_a_promoted_claim_flags_its_verdict() {
    let db = seeded().await;
    let claim = claim_by(&db.0, "external-tool").await;
    let (status, verdict) = cyber(
        Method::POST,
        &db.0,
        "disposition",
        Some(json!({
            "logic_id": PROMOTE_LOGIC,
            "verdict": "true-positive",
            "method": "external-tool",
        })),
    )
    .await;
    assert_eq!(status, 200, "{verdict}");
    let verdict = &verdict["belief_id"];
    let memory = async |method, tail: String, body| {
        let (status, out) = send(
            state_with(cyber_runtime(), ServerConfig::default()),
            method,
            &format!("/api/v1/db/{}/memory/{tail}", db.0),
            body,
        )
        .await;
        assert_eq!(status, 200, "{tail}: {out}");
        out
    };
    memory(
        Method::POST,
        "rests-on".to_string(),
        Some(json!({"resting": verdict, "assumptions": [claim]})),
    )
    .await;
    let (status, promoted) = cyber(
        Method::POST,
        &db.0,
        "claim/promote",
        Some(promote_body(&claim, "human-assertion")),
    )
    .await;
    assert_eq!(status, 200, "{promoted}");
    let promoted = promoted["belief_id"].as_str().expect("belief id");

    let preview = memory(Method::GET, format!("blast-radius?id={promoted}"), None).await;
    let dependents: Vec<&Value> = preview["dependents"]
        .as_array()
        .expect("dependents")
        .iter()
        .map(|d| &d["id"])
        .collect();
    assert_eq!(dependents, [verdict], "{preview}");
    let out = memory(Method::POST, format!("end?id={promoted}"), Some(json!({}))).await;
    assert_eq!(
        out["undermined"],
        json!([{"id": verdict, "undermined": "refuted"}]),
        "{out}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn promote_claim_refuses_unknown_fields() {
    let db = seeded().await;
    let old = claim_by(&db.0, "external-tool").await;
    let mut body = promote_body(&old, "external-tool");
    body["actor"] = json!("someone-else");
    let (status, body) = cyber(Method::POST, &db.0, "claim/promote", Some(body)).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_JSON", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn promote_claim_blank_reason_is_invalid_input() {
    let db = seeded().await;
    let old = claim_by(&db.0, "external-tool").await;
    let mut body = promote_body(&old, "external-tool");
    body["reason"] = json!("   ");
    let (status, body) = cyber(Method::POST, &db.0, "claim/promote", Some(body)).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn promote_claim_downgrade_is_entrenchment_violation() {
    let db = seeded().await;
    let old = claim_by(&db.0, "human-assertion").await;
    let (status, body) = cyber(
        Method::POST,
        &db.0,
        "claim/promote",
        Some(promote_body(&old, "llm-synthesis")),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "ENTRENCHMENT_VIOLATION", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_end_gives_a_claim_no_successor() {
    let db = seeded().await;
    let old = claim_by(&db.0, "external-tool").await;
    let (status, body) = send(
        state_with(cyber_runtime(), ServerConfig::default()),
        Method::POST,
        &format!("/api/v1/db/{}/memory/end?id={old}", db.0),
        Some(json!({
            "successor": {"text": "rewritten", "method": "human-assertion"},
            "reason": "x",
        })),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
    assert_eq!(body["error"]["field"], "id", "{body}");
}

/// Regression test: a cyber route on a database without the cyber schema answers
/// `409 SCHEMA_MISSING`, naming the database and `schema-init`.
#[tokio::test(flavor = "multi_thread")]
async fn a_cyber_route_without_the_cyber_schema_is_409_schema_missing() {
    let db = Throwaway(throwaway_name());
    common::runtime()
        .database(db.0.clone())
        .schema_init(None)
        .await
        .expect("core schema");
    let (status, body) = cyber(Method::GET, &db.0, "coverage-gaps", None).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "SCHEMA_MISSING", "{body}");
    assert_eq!(
        body["error"]["details"]["database"],
        db.0.as_str(),
        "{body}"
    );
    let message = body["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains(&format!("gecko schema-init --database {}", db.0)),
        "{message}"
    );
}

/// catches: a cyber write that flattens the refusal of its evidence to a 500.
#[tokio::test(flavor = "multi_thread")]
async fn cyber_writes_name_unusable_evidence() {
    let db = seeded().await;
    let claim = claim_by(&db.0, "external-tool").await;
    let disposition = json!({
        "logic_id": PROMOTE_LOGIC,
        "verdict": "false-positive",
        "method": "external-tool",
    });
    let (status, verdict) = cyber(
        Method::POST,
        &db.0,
        "disposition",
        Some(disposition.clone()),
    )
    .await;
    assert_eq!(status, 200, "{verdict}");
    let revision = json!({
        "belief_id": verdict["belief_id"],
        "verdict": "true-positive",
        "method": "external-tool",
        "reason": "reopened",
    });
    let gone = "mem/ep/NOPE";
    for (route, mut body) in [
        ("claim", claim_body(None)),
        ("claim/promote", promote_body(&claim, "external-tool")),
        ("disposition", disposition),
        ("disposition/revise", revision),
    ] {
        body["evidence"] = json!([gone]);
        let (status, out) = cyber(Method::POST, &db.0, route, Some(body)).await;
        assert_eq!(status, 404, "{route}: {out}");
        assert_eq!(out["error"]["code"], "NOT_FOUND", "{route}: {out}");
        assert_eq!(out["error"]["field"], "evidence", "{route}: {out}");
        assert_eq!(
            out["error"]["details"],
            json!({"resource": "memory-item", "id": gone, "ids": [gone]}),
            "{route}"
        );
    }
}

/// catches: a private claim shown to another reader, a reader named on a read that has none,
/// or a parameter parsed and not passed on.
#[tokio::test(flavor = "multi_thread")]
async fn threats_over_http() {
    let db = seeded_with(&walkthrough::bundle_with_group()).await;
    let before = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ");
    let (status, claim) = cyber(Method::POST, &db.0, "claim", Some(claim_body(None))).await;
    assert_eq!(status, 200, "{claim}");
    let get = async |tail: &str| cyber(Method::GET, &db.0, tail, None).await;

    let (status, found) = get("threats?q=cozy").await;
    assert_eq!(status, 200, "{found}");
    assert_eq!(found["threats"][0]["matched_name"], "Cozy Bear", "{found}");
    let users = "threats?technique=T1059.001&kinds=";
    let (status, all) = get(&format!("{users}intrusion-set,malware")).await;
    assert_eq!((status, &all["total"]), (200, &json!(1)), "{all}");
    let (status, none) = get(&format!("{users}malware,tool")).await;
    assert_eq!((status, &none["total"]), (200, &json!(0)), "{none}");
    let (status, body) = get("threats?q=cozy&view_as=nobody").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "view_as", "{body}");

    let id = found["threats"][0]["id"].as_str().expect("an id");
    let claims = async |query: &str| {
        let (status, threat) = get(&format!("threat?id={id}{query}")).await;
        assert_eq!(status, 200, "{query}: {threat}");
        assert_eq!(threat["techniques"][0]["attack_id"], "T1059.001");
        threat["techniques"][0]["claims"].clone()
    };
    assert_eq!(claims("").await[0]["belief_id"], claim["belief_id"]);
    for query in [
        "&view_as=nobody".to_string(),
        format!("&as_of={before}"),
        format!("&known_at={before}"),
    ] {
        assert_eq!(claims(&query).await, json!([]), "{query}");
    }
    let (status, body) = get("threat?id=G9999").await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"]["code"], "NOT_FOUND", "{body}");
}

/// catches: a person refused a restricted source, a reader taken for an agent by the name in
/// `view_as`, or a switch parsed and not passed on.
#[tokio::test(flavor = "multi_thread")]
async fn a_restricted_source_over_http() {
    let db = seeded_with(&walkthrough::bundle_with_group()).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let file = tmp.path().join("red.json");
    std::fs::write(&file, walkthrough::red_report()).expect("write the file");
    let source = cyber_runtime().database(db.0.clone());
    source.sync_intel(&file, "red").await.expect("a red source");
    let get = async |tail: &str| {
        let (status, body) = cyber(Method::GET, &db.0, tail, None).await;
        assert_eq!(status, 200, "{tail}: {body}");
        assert_eq!(body["withheld_sources"], 0, "{tail}: {body}");
        body
    };
    let together = "technique=T1053.005&include_named_together=";
    let found = get(&format!("threats?{together}true")).await;
    assert_eq!(
        found["threats"][0]["named_together"][0]["source"],
        "intel/red"
    );
    let found = get(&format!("threats?{together}false")).await;
    assert_eq!(
        (&found["total"], &found["named_together_only"]),
        (&json!(0), &json!(1))
    );
    for reader in ["", "&view_as=agent:x"] {
        let threat = get(&format!(
            "threat?id=G0016&include_named_together=true{reader}"
        ))
        .await;
        let last = threat["techniques"].as_array().and_then(|t| t.last());
        assert_eq!(
            last.expect("a technique")["attack_id"],
            "T1053.005",
            "{threat}"
        );
        assert_eq!(threat["sources"][1]["marking"], "red", "{threat}");
    }
    let found = get("reports?q=intel/red&limit=1").await;
    assert_eq!(found["total"], 1, "{found}");
    let row = &found["reports"][0];
    assert_eq!(
        (&row["marking"], &row["matched"]["kind"]),
        (&json!("red"), &json!("source"))
    );
    for reader in ["", "&view_as=agent:x&as_of=2026-01-01T00:00:00Z"] {
        let one = get(&format!("report?source=red{reader}")).await;
        assert_eq!(one["sources"][1]["marking"], "red", "{one}");
        let basis = if reader.is_empty() {
            "current"
        } else {
            "as-of"
        };
        assert_eq!(one["basis"]["claims"], basis, "{one}");
    }
    for (query, field) in [
        ("reports?q=%20", "q"),
        ("reports?limit=0", "limit"),
        ("report?source=../x", "source"),
    ] {
        let (status, body) = cyber(Method::GET, &db.0, query, None).await;
        assert_eq!((status, &body["error"]["field"]), (400, &json!(field)));
    }
}

/// catches: a person refused a restricted flow, or a parameter parsed and not passed on.
#[tokio::test(flavor = "multi_thread")]
async fn a_flow_over_http() {
    let db = seeded().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let file = tmp.path().join("red.json");
    std::fs::write(&file, walkthrough::red_flow()).expect("write the file");
    let source = cyber_runtime().database(db.0.clone());
    source.sync_intel(&file, "red").await.expect("a red source");
    for (reader, actor, basis) in [
        ("", None, "current"),
        (
            "&view_as=agent:x&as_of=2026-01-01T00:00:00Z",
            Some("agent:x"),
            "as-of",
        ),
    ] {
        let tail = format!("flow?source=red{reader}");
        let (status, found) = cyber(Method::GET, &db.0, &tail, None).await;
        assert_eq!(status, 200, "{found}");
        assert_eq!(found["steps"][0]["name"], "A step", "{found}");
        assert_eq!(found["sources"][1]["marking"], "red", "{found}");
        assert_eq!(found["basis"]["claims"], basis, "{found}");
        assert!(actor.is_none_or(|actor| found["actor"] == actor), "{found}");
    }
    let (status, body) = cyber(Method::GET, &db.0, "flow?source=../x", None).await;
    assert_eq!((status, &body["error"]["field"]), (400, &json!("source")));
}

/// catches: a parameter parsed and not passed on, or a refused bundle whose job ends well.
#[tokio::test(flavor = "multi_thread")]
async fn procedures_over_http() {
    let db = seeded().await;
    cyber_runtime()
        .database(db.0.clone())
        .sync_okf(&repo("extensions/cyber-gecko/sample-procedures"))
        .await
        .expect("sync the sample procedures");

    let (status, all) = cyber(Method::GET, &db.0, "procedures", None).await;
    assert_eq!(status, 200, "{all}");
    assert_eq!(all["database"], db.0.as_str());
    assert_eq!(all["procedures"].as_array().map(Vec::len), Some(2), "{all}");
    assert!(all.get("other_ways").is_none(), "{all}");

    let one = "procedures?technique=T1053.005";
    let (status, listed) = cyber(Method::GET, &db.0, one, None).await;
    assert_eq!(status, 200, "{listed}");
    assert_eq!(listed["procedures"], all["procedures"]);
    assert_eq!(listed["other_ways"], "unknown");

    let other = "procedures?technique=T1059.001";
    let (status, none) = cyber(Method::GET, &db.0, other, None).await;
    assert_eq!(status, 200, "{none}");
    assert_eq!(none["procedures"], json!([]));

    let (status, body) = cyber(Method::GET, &db.0, "procedures?technique=T9999", None).await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"]["code"], "NOT_FOUND");
    let (status, body) = cyber(Method::GET, &db.0, "procedures?technique=%20", None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "technique");
}

/// catches: `procedure_id` parsed and not passed on, by a claim or by a promotion; `known_at`
/// or `as_of` likewise; and a private claim listed to another reader.
#[tokio::test(flavor = "multi_thread")]
async fn a_claims_procedure_over_http() {
    let db = seeded().await;
    cyber_runtime()
        .database(db.0.clone())
        .sync_okf(&repo("extensions/cyber-gecko/sample-procedures"))
        .await
        .expect("sync the sample procedures");
    let before = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ");
    let way = "procedures/schtasks_create";
    let task = |procedure: Option<&str>| {
        let mut body = claim_body(None);
        body["logic_id"] = json!("detections/scheduled_task_persistence");
        body["technique_id"] = json!("T1053.005");
        if let Some(id) = procedure {
            body["procedure_id"] = json!(id);
        }
        body
    };

    let (status, through) = cyber(Method::POST, &db.0, "claim", Some(task(Some(way)))).await;
    assert_eq!(status, 200, "{through}");
    assert_eq!(through["procedure"]["concept_id"], way, "{through}");

    let read = async |query: &str| {
        let tail = format!("procedures?technique=T1053.005{query}");
        let (status, body) = cyber(Method::GET, &db.0, &tail, None).await;
        assert_eq!(status, 200, "{body}");
        body
    };
    let claims = |list: &Value| -> Vec<String> {
        let rows = list["procedures"].as_array().expect("procedures").iter();
        rows.flat_map(|p| p["claims"].as_array().expect("claims").clone())
            .map(|c| c["belief_id"].as_str().expect("an id").to_string())
            .collect()
    };
    let listed = read("").await;
    assert_eq!(
        claims(&listed),
        [through["belief_id"].as_str().expect("an id")]
    );
    for query in [
        "&view_as=nobody".to_string(),
        format!("&known_at={before}"),
        format!("&as_of={before}"),
    ] {
        let listed = read(&query).await;
        assert_eq!(claims(&listed), Vec::<String>::new(), "{query}: {listed}");
    }

    let (status, plain) = cyber(Method::POST, &db.0, "claim", Some(task(None))).await;
    assert_eq!(status, 200, "{plain}");
    assert_eq!(plain["procedure"], Value::Null, "{plain}");
    let mut promotion = json!({
        "belief_id": plain["belief_id"], "method": "external-tool", "confidence": 0.9,
        "reason": "a test run showed the way it sees",
    });
    promotion["procedure_id"] = json!(way);
    let (status, promoted) = cyber(Method::POST, &db.0, "claim/promote", Some(promotion)).await;
    assert_eq!(status, 200, "{promoted}");
    assert_eq!(promoted["procedure"]["concept_id"], way, "{promoted}");
    assert_eq!(promoted["undermined"], json!([]), "{promoted}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_procedure_fails_its_sync_job() {
    let db = seeded().await;
    let root = tempfile::tempdir().expect("tempdir");
    std::fs::write(root.path().join("bundle.json"), r#"{"name":"ways"}"#).expect("write");
    std::fs::write(
        root.path().join("p.md"),
        "---\ntype: attack-procedure\ntechniques: [T9999]\nplatforms: [Windows]\n\
         visible_in: [WinEventLog:Security]\n---\nA way.\n",
    )
    .expect("write");
    let roots = AllowedRoots::new("allowed_roots", &[root.path().to_path_buf()]).expect("roots");
    let state = state_with(cyber_runtime(), ServerConfig::default()).with_roots(roots);

    let (status, body) = send(
        state.clone(),
        Method::POST,
        "/api/v1/sync/okf",
        Some(json!({ "path": root.path(), "database": db.0 })),
    )
    .await;
    let record = finished(&state, accepted(status, &body, "sync_okf")).await;
    let JobState::Failed { error, .. } = record.state else {
        panic!("expected a failed job, got {:?}", record.state);
    };
    assert_eq!(error.code, ErrorCode::InvalidInput, "{error:?}");
    assert!(error.message.contains("p.md"), "{error:?}");
    assert!(error.message.contains("'T9999'"), "{error:?}");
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

/// catches: an argument of a finding, a revision or a read parsed and not passed on.
#[tokio::test(flavor = "multi_thread")]
async fn findings_over_http() {
    let db = seeded().await;
    sync_hunt(&cyber_runtime().database(db.0.clone())).await;
    let way = "procedures/schtasks_create";
    let post =
        async |tail: &str, body: &Value| cyber(Method::POST, &db.0, tail, Some(body.clone())).await;
    let read = async |query: &str| {
        let (status, body) = cyber(Method::GET, &db.0, &format!("findings?{query}"), None).await;
        assert_eq!(status, 200, "{query}: {body}");
        body
    };

    let clean = json!({
        "procedure_id": way, "hunt_id": "look", "platform": "Windows",
        "outcome": "not-observed", "from": "2026-11-01", "to": "2026-11-30",
        "location": "servers", "log_sources": ["WinEventLog:Sysmon"],
        "not_examined": "workstations", "method": "external-tool", "confidence": 0.9,
        "evidence": [], "visibility": "team",
    });
    let (status, recorded) = post("finding", &clean).await;
    assert_eq!(status, 200, "{recorded}");
    assert_eq!(recorded["sensor_check"], "collected", "{recorded}");
    let clean_id = recorded["belief_id"].as_str().expect("an id");
    for filter in [
        format!("procedure={way}"),
        "technique=T1053.005".to_string(),
        "hunt=look".to_string(),
    ] {
        let list = read(&format!("{filter}&view_as=nobody")).await;
        assert_eq!(found(&list), [clean_id], "{filter}: {list}");
        assert_eq!(list["actor"], "nobody");
        assert_says(&list["findings"][0], &clean);
        assert_eq!(list["findings"][0]["method"], "external-tool");
        assert_eq!(list["findings"][0]["text"], recorded["text"]);
    }

    let mut seen = clean.clone();
    seen["outcome"] = json!("observed");
    seen["visibility"] = json!("private");
    for field in ["hunt_id", "not_examined"] {
        seen.as_object_mut().expect("an object").remove(field);
    }
    let (status, sighting) = post("finding", &seen).await;
    assert_eq!(status, 200, "{sighting}");
    let sighting = sighting["belief_id"].as_str().expect("an id");
    let between = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ");
    let mut revision = json!({
        "belief_id": sighting, "hunt_id": "look", "platform": "Windows",
        "outcome": "inconclusive", "from": "2026-11-02", "to": "2026-11-29",
        "location": "domain controllers",
        "log_sources": ["WinEventLog:Security", "WinEventLog:Sysmon"],
        "not_examined": "laptops", "inconclusive_because": "the log was cut",
        "method": "human-assertion", "confidence": 0.7, "evidence": [], "visibility": "team",
        "reason": "the log was cut on the 3rd",
    });
    let (status, revised) = post("finding/revise", &revision).await;
    assert_eq!(status, 200, "{revised}");
    assert_eq!(revised["replaced"], sighting, "{revised}");
    let now = read("hunt=look&view_as=nobody").await;
    let revised = revised["belief_id"].as_str().expect("an id");
    assert_eq!(found(&now), [clean_id, revised], "{now}");
    assert_says(&now["findings"][1], &revision);
    assert_eq!(now["findings"][1]["method"], "human-assertion");
    let then = read(&format!("procedure={way}&known_at={between}")).await;
    let mut ids = found(&then);
    ids.sort_unstable();
    let mut before = [clean_id, sighting];
    before.sort_unstable();
    assert_eq!(ids, before, "{then}");
    let long_ago = read(&format!("procedure={way}&as_of=2026-01-01T00:00:00Z")).await;
    assert_eq!(found(&long_ago), Vec::<&str>::new(), "{long_ago}");

    revision["belief_id"] = json!(clean_id);
    revision["method"] = json!("human-assertion");
    for (tail, body) in [("finding", &clean), ("finding/revise", &revision)] {
        let mut extra = body.clone();
        extra["searched"] = json!("everything");
        let mut unnamed = body.clone();
        unnamed.as_object_mut().expect("an object").remove("method");
        for body in [extra, unnamed] {
            let (status, refused) = post(tail, &body).await;
            assert_eq!(status, 400, "{tail}: {refused}");
            assert_eq!(
                refused["error"]["code"], "INVALID_JSON",
                "{tail}: {refused}"
            );
        }
        let mut uncited = body.clone();
        uncited["evidence"] = json!(["mem/bel/absent"]);
        let (status, refused) = post(tail, &uncited).await;
        assert_ne!(status, 200, "{tail}: {refused}");
        assert!(
            refused.to_string().contains("mem/bel/absent"),
            "{tail}: {refused}"
        );
    }
    let mut blank = revision.clone();
    blank["reason"] = json!(" ");
    let (_, refused) = post("finding/revise", &blank).await;
    assert_eq!(refused["error"]["field"], "reason", "{refused}");
    let mut unsure = clean.clone();
    unsure["outcome"] = json!("inconclusive");
    unsure["inconclusive_because"] = json!("the log was cut");
    let (_, unsure) = post("finding", &unsure).await;
    let said = unsure["text"].as_str().expect("a text");
    assert!(
        said.contains("Nothing can be said: the log was cut."),
        "{said}"
    );
    let (status, refused) = cyber(Method::GET, &db.0, "findings", None).await;
    assert_eq!(status, 400, "{refused}");
    assert_eq!(refused["error"]["field"], "procedure", "{refused}");
}
