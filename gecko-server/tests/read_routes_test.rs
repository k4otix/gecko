//! The playbook and admin query routes against live TypeDB (`localhost:1729`) with
//! the sample bundle synced through the runtime into a throwaway database.

mod common;

use std::path::Path;

use axum::http::Method;
use common::{Throwaway, runtime, send, state, throwaway_name};
use gecko_server::config::ServerConfig;
use serde_json::{Value, json};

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

fn query_enabled() -> ServerConfig {
    ServerConfig {
        allow_query: true,
        ..ServerConfig::default()
    }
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

async fn query(cfg: ServerConfig, name: &str, body: Value) -> (u16, Value) {
    send(
        state(cfg),
        Method::POST,
        &format!("/api/v1/db/{name}/query"),
        Some(body),
    )
    .await
}

/// Each playbook filter narrows the list over HTTP, and a bad one is refused.
#[tokio::test]
async fn playbook_filters_narrow_over_http() {
    let (name, _guard) = synced().await;
    let ids = |body: &Value| -> Vec<String> {
        body["playbooks"]
            .as_array()
            .unwrap_or_else(|| panic!("{body}"))
            .iter()
            .map(|p| p["concept_id"].as_str().expect("id").to_string())
            .collect()
    };
    let all = [
        "playbooks/extract_beliefs",
        "playbooks/hello_js",
        "playbooks/mem_recall_demo",
        "playbooks/read_folder",
    ];
    for (tail, want) in [
        ("playbooks?prefix=playbooks/hello", &all[1..2]),
        ("playbooks?q=RECALL", &all[2..3]),
        ("playbooks?okf_status=deprecated", &[][..]),
        ("playbooks?stale=true", &[][..]),
        ("playbooks?okf_status=stable", &all[..]),
    ] {
        let (status, body) = get(&name, tail).await;
        assert_eq!(status, 200, "{tail}: {body}");
        assert_eq!(ids(&body), want, "{tail}");
    }
    let over = "x".repeat(257);
    for tail in [
        "playbooks?prefix=".to_string(),
        "playbooks?q=".to_string(),
        "playbooks?okf_status=".to_string(),
        "playbooks?stale=maybe".to_string(),
        format!("playbooks?prefix={over}"),
        format!("playbooks?q={over}"),
    ] {
        let (status, body) = get(&name, &tail).await;
        assert_eq!(status, 400, "{tail}: {body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{tail}");
    }
}

#[tokio::test]
async fn lists_and_reads_a_playbook() {
    let (name, _guard) = synced().await;

    let (status, body) = get(&name, "playbooks").await;
    assert_eq!(status, 200, "{body}");
    let ids: Vec<&str> = body["playbooks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["concept_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"playbooks/hello_js"), "{body}");

    let (status, body) = get(&name, "playbooks?limit=1").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["playbooks"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["has_more"], true, "{body}");
    let cursor = body["next_cursor"].as_str().unwrap().to_string();
    let (status, next) = get(&name, &format!("playbooks?limit=1&cursor={cursor}")).await;
    assert_eq!(status, 200, "{next}");
    assert_ne!(
        next["playbooks"][0]["concept_id"],
        body["playbooks"][0]["concept_id"]
    );

    let (status, body) = get(&name, "playbooks?bundle=no-such-bundle").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["playbooks"], json!([]));

    let (status, body) = get(&name, "playbook?id=playbooks/hello_js").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["concept_id"], "playbooks/hello_js");
    assert!(body["body"].is_string(), "{body}");
}

#[tokio::test]
async fn a_missing_or_blank_playbook_id_is_invalid_input() {
    let (name, _guard) = synced().await;
    for tail in ["playbook", "playbook?id=", "playbook?id=%20%20"] {
        let (status, body) = get(&name, tail).await;
        assert_eq!(status, 400, "{tail}: {body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{tail}");
        assert_eq!(body["error"]["field"], "id", "{tail}");
    }
}

#[tokio::test]
async fn bad_playbook_list_parameters_are_invalid_input() {
    let (name, _guard) = synced().await;
    for (tail, field) in [
        ("playbooks?limit=0", "limit"),
        ("playbooks?limit=abc", "limit"),
        ("playbooks?cursor=", "cursor"),
    ] {
        let (status, body) = get(&name, tail).await;
        assert_eq!(status, 400, "{tail}: {body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{tail}");
        assert_eq!(body["error"]["field"], field, "{tail}: {body}");
    }
}

#[tokio::test]
async fn a_playbook_id_is_looked_up_untrimmed() {
    let (name, _guard) = synced().await;
    let (status, body) = get(&name, "playbook?id=%20playbooks/hello_js").await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"]["code"], "NOT_FOUND");
}

#[tokio::test]
async fn an_unknown_playbook_is_404() {
    let (name, _guard) = synced().await;
    let (status, body) = get(&name, "playbook?id=playbooks/nope").await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"]["code"], "NOT_FOUND");
}

#[tokio::test]
async fn query_is_disabled_by_default() {
    let (name, _guard) = synced().await;
    let (status, body) = query(
        ServerConfig::default(),
        &name,
        json!({"tql": "match $c isa concept; select $c;"}),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "FEATURE_DISABLED");
}

#[tokio::test]
async fn query_reads_when_enabled_and_honours_limit() {
    let (name, _guard) = synced().await;
    let (status, body) = query(
        query_enabled(),
        &name,
        json!({"tql": "match $c isa concept; select $c;", "limit": 1}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], name.as_str());
    assert_eq!(body["kind"], "rows", "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["truncated"], true, "{body}");
}

#[tokio::test]
async fn query_with_a_zero_limit_returns_no_rows_and_reports_truncation() {
    let (name, _guard) = synced().await;
    let (status, body) = query(
        query_enabled(),
        &name,
        json!({"tql": "match $c isa concept; select $c;", "limit": 0}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["kind"], "rows", "{body}");
    assert_eq!(body["rows"], json!([]), "{body}");
    assert_eq!(body["truncated"], true, "{body}");
}

#[tokio::test]
async fn a_disabled_query_on_an_unknown_database_is_403() {
    let name = throwaway_name();
    let (status, body) = query(
        ServerConfig::default(),
        &name,
        json!({"tql": "match $c isa concept; select $c;"}),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "FEATURE_DISABLED");
}

#[tokio::test]
async fn query_limit_above_1000_is_refused() {
    let (name, _guard) = synced().await;
    let (status, body) = query(
        query_enabled(),
        &name,
        json!({"tql": "match $c isa concept; select $c;", "limit": 1001}),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT");
    assert_eq!(body["error"]["field"], "limit");
}

#[tokio::test]
async fn query_body_refuses_unknown_fields() {
    let (name, _guard) = synced().await;
    let (status, body) = query(
        query_enabled(),
        &name,
        json!({"tql": "match $c isa concept; select $c;", "actor": "x"}),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_JSON");
}

#[tokio::test]
async fn query_cannot_write() {
    let (name, _guard) = synced().await;
    let probe =
        json!({"tql": "match $c isa concept, has concept-id \"playbooks/smuggled\"; select $c;"});
    let rows = |body: &Value| body["rows"].as_array().unwrap().len();

    let (status, before) = query(query_enabled(), &name, probe.clone()).await;
    assert_eq!(status, 200, "{before}");
    assert_eq!(before["kind"], "rows", "{before}");
    assert_eq!(rows(&before), 0);

    let (status, body) = query(
        query_enabled(),
        &name,
        json!({"tql": "insert $c isa concept, has concept-id \"playbooks/smuggled\";"}),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "QUERY_ERROR", "{body}");

    let (status, after) = query(query_enabled(), &name, probe).await;
    assert_eq!(status, 200, "{after}");
    assert_eq!(after["kind"], "rows", "{after}");
    assert_eq!(rows(&after), 0, "{after}");
}
