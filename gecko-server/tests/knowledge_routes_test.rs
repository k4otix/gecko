//! The bundle, concept and schema routes against live TypeDB (`localhost:1729`) with
//! the sample bundle synced through the runtime into a throwaway database.

mod common;

use std::path::Path;

use axum::http::Method;
use common::{Throwaway, runtime, send, state, throwaway_name};
use gecko_server::config::ServerConfig;
use serde_json::Value;

/// A throwaway database holding the sample bundle.
async fn synced() -> (String, Throwaway) {
    let name = throwaway_name();
    let guard = Throwaway(name.clone());
    let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sample-bundle");
    runtime()
        .database(name.clone())
        .sync_okf(&sample)
        .await
        .expect("sync the sample bundle");
    (name, guard)
}

async fn get(name: &str, tail: &str) -> (u16, Value) {
    send(
        state(ServerConfig::default()),
        Method::GET,
        &format!("/api/v1/db/{name}/{tail}"),
        None,
    )
    .await
}

fn concept_ids(body: &Value) -> Vec<&str> {
    body["concepts"]
        .as_array()
        .unwrap_or_else(|| panic!("no concepts in {body}"))
        .iter()
        .map(|c| c["concept_id"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn bundles_and_schema_answer() {
    let (name, _guard) = synced().await;

    let (status, body) = get(&name, "bundles").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], name.as_str(), "{body}");
    let bundles = body["bundles"].as_array().unwrap();
    assert_eq!(bundles.len(), 1, "{body}");
    assert_eq!(bundles[0]["name"], "gecko-sample", "{body}");
    assert_eq!(bundles[0]["live_concepts"], 6, "{body}");
    assert_eq!(bundles[0]["retired_concepts"], 0, "{body}");

    let (status, body) = get(&name, "schema").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], name.as_str(), "{body}");
    assert!(body["schema"].as_str().unwrap().contains("@doc("), "{body}");
}

#[tokio::test]
async fn concepts_filter_and_page() {
    let (name, _guard) = synced().await;

    let (status, body) = get(&name, "concepts").await;
    assert_eq!(status, 200, "{body}");
    let all = concept_ids(&body);
    assert_eq!(all.len(), 6, "{body}");
    assert!(all.contains(&"playbooks/hello_js"), "{body}");
    assert_eq!(body["has_more"], false, "{body}");
    assert_eq!(body["next_cursor"], Value::Null, "{body}");
    for row in body["concepts"].as_array().unwrap() {
        assert!(row.get("body").is_none(), "{row}");
        assert!(row.get("code_blocks").is_none(), "{row}");
    }

    let (status, first) = get(&name, "concepts?limit=1").await;
    assert_eq!(status, 200, "{first}");
    assert_eq!(concept_ids(&first).len(), 1, "{first}");
    assert_eq!(first["has_more"], true, "{first}");
    let cursor = first["next_cursor"].as_str().unwrap().to_string();
    let (status, next) = get(&name, &format!("concepts?limit=1&cursor={cursor}")).await;
    assert_eq!(status, 200, "{next}");
    assert_eq!(concept_ids(&next), vec![all[1]], "{next}");

    let (status, body) = get(&name, "concepts?has_program=true&retired=false").await;
    assert_eq!(status, 200, "{body}");
    let programs = concept_ids(&body);
    assert!(programs.contains(&"playbooks/hello_js"), "{body}");
    assert!(
        body["concepts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["has_program"] == true),
        "{body}"
    );
    let (status, playbooks) = get(&name, "playbooks").await;
    assert_eq!(status, 200, "{playbooks}");
    let playbook_ids: Vec<&str> = playbooks["playbooks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["concept_id"].as_str().unwrap())
        .collect();
    assert_eq!(programs, playbook_ids, "{body} vs {playbooks}");

    let (status, body) = get(&name, "concepts?trust_tier=unverified&stale=false").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(concept_ids(&body).len(), 6, "{body}");

    let (status, body) = get(&name, "concepts?q=HELLO_js").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(concept_ids(&body), ["playbooks/hello_js"], "{body}");

    let (status, body) = get(&name, "concepts?bundle=no-such-bundle").await;
    assert_eq!(status, 200, "{body}");
    assert!(concept_ids(&body).is_empty(), "{body}");

    let (status, body) = get(&name, "concepts?entity_type=concept").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(concept_ids(&body).len(), 6, "{body}");
    let (status, body) = get(&name, "concepts?entity_type=threat-hunt").await;
    assert_eq!(status, 200, "{body}");
    assert!(concept_ids(&body).is_empty(), "{body}");

    for (tail, field) in [
        ("concepts?trust_tier=bogus", "trust_tier"),
        ("concepts?limit=0", "limit"),
        ("concepts?cursor=", "cursor"),
        ("concepts?type=%20", "type"),
        ("concepts?entity_type=%20", "entity_type"),
        ("concepts?q=%20", "q"),
    ] {
        let (status, body) = get(&name, tail).await;
        assert_eq!(status, 400, "{tail}: {body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{tail}: {body}");
        assert_eq!(body["error"]["field"], field, "{tail}: {body}");
    }
}

#[tokio::test]
async fn concept_id_is_looked_up_verbatim() {
    let (name, _guard) = synced().await;

    let (status, body) = get(&name, "concept?id=playbooks%2Fhello_js").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["concept_id"], "playbooks/hello_js", "{body}");
    assert!(body["body"].is_string(), "{body}");
    assert!(body["program"].is_string(), "{body}");
    assert!(body["linked_beliefs"].is_array(), "{body}");

    for tail in [
        "concept?id=playbooks/hello%20js",
        "concept?id=playbooks%2Fhello_js%25",
        "concept?id=%22playbooks/hello_js%22",
        "concept?id=%20playbooks/hello_js",
    ] {
        let (status, body) = get(&name, tail).await;
        assert_eq!(status, 404, "{tail}: {body}");
        assert_eq!(body["error"]["code"], "NOT_FOUND", "{tail}: {body}");
    }

    for tail in ["concept", "concept?id=", "concept?id=%20%20"] {
        let (status, body) = get(&name, tail).await;
        assert_eq!(status, 400, "{tail}: {body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{tail}: {body}");
        assert_eq!(body["error"]["field"], "id", "{tail}: {body}");
    }
}

#[tokio::test]
async fn concept_reads_as_view_as() {
    let (name, _guard) = synced().await;

    let (status, body) = get(&name, "concept?id=playbooks/hello_js&view_as=bob").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["actor"], "bob", "{body}");

    let (status, body) = get(&name, "concept?id=playbooks/hello_js&view_as=%20").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
    assert_eq!(body["error"]["field"], "view_as", "{body}");

    for tail in [
        "bundles?view_as=bob",
        "concepts?view_as=bob",
        "schema?view_as=bob",
    ] {
        let (status, body) = get(&name, tail).await;
        assert_eq!(status, 400, "{tail}: {body}");
        assert_eq!(body["error"]["field"], "view_as", "{tail}: {body}");
    }
}

#[tokio::test]
async fn unknown_database_is_404() {
    let name = throwaway_name();
    for tail in [
        "bundles",
        "concepts",
        "concept?id=playbooks/hello_js",
        "schema",
    ] {
        let (status, body) = get(&name, tail).await;
        assert_eq!(status, 404, "{tail}: {body}");
        assert_eq!(
            body["error"]["code"], "DATABASE_NOT_FOUND",
            "{tail}: {body}"
        );
    }
}

#[cfg(feature = "cyber")]
#[tokio::test(flavor = "multi_thread")]
async fn a_stix_object_reports_its_entity_type() {
    use common::{BUNDLE, cyber_runtime, file};

    let root = tempfile::tempdir().unwrap();
    let guard = Throwaway(throwaway_name());
    let stix = file(root.path(), "attack.json", BUNDLE);
    cyber_runtime()
        .database(guard.0.clone())
        .sync_stix(&stix, Some("attack"))
        .await
        .expect("sync the STIX bundle");

    let (status, body) = get(&guard.0, "concepts?bundle=attack").await;
    assert_eq!(status, 200, "{body}");
    let rows = body["concepts"].as_array().unwrap();
    assert!(!rows.is_empty(), "{body}");
    assert!(
        rows.iter().any(|r| r["entity_type"] == "attack-pattern"),
        "{body}"
    );
    assert!(rows.iter().all(|r| r["entity_type"] != "concept"), "{body}");
}

#[cfg(feature = "cyber")]
#[tokio::test(flavor = "multi_thread")]
async fn a_cyber_claim_is_a_linked_belief_by_visibility() {
    use common::{BUNDLE, cyber_runtime, file};
    use gecko_runtime::{Audience, ClaimOpts, Method as BeliefMethod, ProvenanceSource, Surface};

    let logic = "detections/encoded_powershell";
    let root = tempfile::tempdir().unwrap();
    let guard = Throwaway(throwaway_name());
    let db = cyber_runtime().database(guard.0.clone());
    db.sync_stix(&file(root.path(), "attack.json", BUNDLE), Some("attack"))
        .await
        .expect("sync the STIX bundle");
    let detections =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../extensions/cyber-gecko/sample-bundle");
    db.sync_okf(&detections)
        .await
        .expect("sync the sample detections");
    let claim = db
        .mem_session(Surface::Http)
        .claim(ClaimOpts {
            logic_id: logic.into(),
            technique_id: "T1059".into(),
            procedure_id: None,
            method: Some(BeliefMethod::ExternalTool),
            confidence: 0.8,
            evidence: vec![],
            visibility: Audience::Private,
            source: ProvenanceSource::Tool {
                name: "cyber_claim".into(),
            },
        })
        .await
        .expect("claim the detection");
    let claim = serde_json::to_value(&claim).unwrap();

    let (status, body) = get(&guard.0, &format!("concept?id={logic}")).await;
    assert_eq!(status, 200, "{body}");
    let linked = body["linked_beliefs"].as_array().unwrap();
    assert_eq!(linked.len(), 1, "{claim} {body}");
    assert!(
        linked[0]["relations"]
            .as_array()
            .unwrap()
            .contains(&Value::from("technique-detection")),
        "{body}"
    );
    assert_eq!(body["linked_beliefs_truncated"], false, "{body}");
    assert_eq!(body["links_in_truncated"], false, "{body}");

    let (status, body) = get(&guard.0, &format!("concept?id={logic}&view_as=bob")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["actor"], "bob", "{body}");
    assert_eq!(body["linked_beliefs"], Value::Array(vec![]), "{body}");
    assert_eq!(body["linked_beliefs_truncated"], false, "{body}");
}
