//! The route registry refuses a query key a route does not document, after the
//! route's feature gates. The refusals need no database; an accepted key reaches the
//! database check, which answers for a database that does not exist.

mod common;

use axum::http::Method;
use serde_json::Value;

use common::{send, state};
use gecko_server::config::ServerConfig;
use gecko_server::state::AppState;

/// A database name nothing creates.
const DB: &str = "query_keys_absent";

fn plain_state() -> AppState {
    state(ServerConfig::default())
}

async fn get(state: AppState, path: &str) -> (u16, Value) {
    send(state, Method::GET, path, None).await
}

fn assert_unknown_key(status: u16, body: &Value, key: &str) {
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
    assert_eq!(body["error"]["field"], key, "{body}");
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("unknown query parameter"), "{message}");
}

fn assert_not_a_key_refusal(status: u16, body: &Value) {
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        !message.contains("unknown query parameter"),
        "{status} {body}"
    );
}

#[tokio::test]
async fn unknown_key_is_400_naming_it() {
    let (status, body) = get(plain_state(), &format!("/api/v0/db/{DB}/bundles?bogus=1")).await;
    assert_unknown_key(status, &body, "bogus");
}

#[tokio::test]
async fn parameterless_routes_refuse_a_key() {
    for path in [
        "/api/v0/health?x=1",
        "/api/v0/databases?x=1",
        "/api/v0/jobs/abc?x=1",
    ] {
        let (status, body) = get(plain_state(), path).await;
        assert_unknown_key(status, &body, "x");
    }
}

#[tokio::test]
async fn renamed_field_uses_its_wire_name() {
    let (status, body) = get(
        plain_state(),
        &format!("/api/v0/db/{DB}/concepts?type=note"),
    )
    .await;
    assert_not_a_key_refusal(status, &body);
    let (status, body) = get(
        plain_state(),
        &format!("/api/v0/db/{DB}/concepts?concept_type=note"),
    )
    .await;
    assert_unknown_key(status, &body, "concept_type");
}

#[tokio::test]
async fn view_as_with_a_query_struct_is_accepted() {
    let (status, body) = get(
        plain_state(),
        &format!("/api/v0/db/{DB}/memory/beliefs?view_as=bob&limit=5"),
    )
    .await;
    assert_not_a_key_refusal(status, &body);
}

#[tokio::test]
async fn percent_encoded_keys_decode() {
    let (status, body) = get(
        plain_state(),
        &format!("/api/v0/db/{DB}/memory/beliefs?vi%65w_as=bob"),
    )
    .await;
    assert_not_a_key_refusal(status, &body);
    let (status, body) = get(plain_state(), &format!("/api/v0/db/{DB}/bundles?bo%67us=1")).await;
    assert_unknown_key(status, &body, "bogus");
}

#[tokio::test]
async fn view_as_refused_where_undocumented() {
    let root = tempfile::tempdir().unwrap();
    let roots =
        gecko_runtime::policy::AllowedRoots::new("allowed_roots", &[root.path().to_path_buf()])
            .unwrap();
    let (status, body) = send(
        plain_state().with_roots(roots),
        Method::POST,
        "/api/v0/sync/okf?view_as=bob",
        Some(serde_json::json!({"path": root.path()})),
    )
    .await;
    assert_unknown_key(status, &body, "view_as");
    for path in [
        format!("/api/v0/db/{DB}/bundles?view_as=bob"),
        format!("/api/v0/db/{DB}/schema?view_as=bob"),
    ] {
        let (status, body) = get(plain_state(), &path).await;
        assert_unknown_key(status, &body, "view_as");
    }
}

#[tokio::test]
async fn view_as_refused_by_plain_write_and_target() {
    for (method, path) in [
        (Method::GET, format!("/api/v0/db/{DB}/bundles?view_as=bob")),
        (
            Method::POST,
            format!("/api/v0/db/{DB}/memory/episodes?view_as=bob"),
        ),
        (
            Method::POST,
            format!("/api/v0/databases/{DB}/schema-init?view_as=bob"),
        ),
    ] {
        let body = (method == Method::POST).then(|| serde_json::json!({}));
        let (status, body) = send(plain_state(), method.clone(), &path, body).await;
        assert_unknown_key(status, &body, "view_as");
    }
}

#[tokio::test]
async fn empty_key_has_no_field() {
    let (status, body) = get(plain_state(), &format!("/api/v0/db/{DB}/bundles?=1")).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
    assert!(body["error"].get("field").is_none(), "{body}");
}

#[tokio::test]
async fn post_with_an_id_query_refuses_a_stray_key() {
    for path in [
        format!("/api/v0/db/{DB}/memory/retract?id=x&bogus=1"),
        format!("/api/v0/db/{DB}/memory/supersede?id=x&bogus=1"),
        format!("/api/v0/db/{DB}/playbooks/run?id=x&bogus=1"),
    ] {
        let (status, body) = send(
            plain_state(),
            Method::POST,
            &path,
            Some(serde_json::json!({})),
        )
        .await;
        assert_unknown_key(status, &body, "bogus");
    }
}

#[tokio::test]
async fn a_disabled_feature_with_a_stray_key_is_403() {
    let (status, body) = send(
        plain_state(),
        Method::POST,
        &format!("/api/v0/db/{DB}/query?bogus=1"),
        Some(serde_json::json!({"query": "match $x isa thing;"})),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "FEATURE_DISABLED", "{body}");
}

#[cfg(feature = "cyber")]
#[tokio::test]
async fn sync_stix_runs_both_gates_in_order() {
    let (status, body) = send(
        plain_state(),
        Method::POST,
        &format!("/api/v0/db/{DB}/cyber/sync-stix?bogus=1"),
        Some(serde_json::json!({"path": "/x"})),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "FEATURE_DISABLED", "{body}");
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("cyber"),
        "the cyber gate answers first: {message}"
    );
}

// A regression guard: the check wraps the handler, inside the method filter.
#[tokio::test]
async fn method_not_allowed_answers_before_the_key_check() {
    let (status, body) = send(
        plain_state(),
        Method::DELETE,
        "/api/v0/health?bogus=1",
        None,
    )
    .await;
    assert_eq!(status, 405, "{body}");
}
