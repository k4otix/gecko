//! The system and database routes of the real `app()` against live TypeDB
//! (`localhost:1729`). Every database is a throwaway; the `gecko` database is only
//! ever sent a DELETE the engine refuses.

mod common;

use axum::http::Method;
use common::{Throwaway, exists, state, throwaway_name};
use gecko_server::config::ServerConfig;
use serde_json::Value;

async fn send(method: Method, path: &str) -> (u16, Value) {
    common::send(state(ServerConfig::default()), method, path, None).await
}

#[tokio::test]
async fn schema_init_then_status_then_watermark_then_drop() {
    let name = throwaway_name();
    let _guard = Throwaway(name.clone());

    let (status, body) = send(
        Method::POST,
        &format!("/api/v0/databases/{name}/schema-init"),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], name.as_str());

    let (status, body) = send(Method::GET, "/api/v0/databases").await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body["databases"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d == name.as_str()),
        "{body}"
    );

    let (status, body) = send(Method::GET, &format!("/api/v0/db/{name}/status")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], name.as_str());
    assert_eq!(body["bundles"], serde_json::json!([]));

    let (status, body) = send(Method::GET, &format!("/api/v0/db/{name}/watermark")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], name.as_str());
    assert!(!body["token"].as_str().unwrap().is_empty(), "{body}");

    let (status, body) = send(Method::DELETE, &format!("/api/v0/databases/{name}")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], name.as_str());
    assert!(!exists(&name).await);

    let (status, body) = send(Method::GET, &format!("/api/v0/db/{name}/status")).await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"]["code"], "DATABASE_NOT_FOUND");
}

#[tokio::test]
async fn deleting_gecko_is_reserved() {
    let before = exists("gecko").await;
    let (status, body) = send(Method::DELETE, "/api/v0/databases/gecko").await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "RESERVED_DATABASE");
    assert_eq!(exists("gecko").await, before);
}

#[tokio::test]
async fn deleting_an_absent_database_is_ok() {
    let name = throwaway_name();
    let _guard = Throwaway(name.clone());
    assert!(!exists(&name).await);
    let (status, body) = send(Method::DELETE, &format!("/api/v0/databases/{name}")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], name.as_str());
    assert!(!exists(&name).await);
}
