//! The system and database routes of the real `app()` against live TypeDB
//! (`localhost:1729`). Every database is a throwaway; the `gecko` database is only
//! ever sent a DELETE the engine refuses.

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Method, Request, header};
use gecko_runtime::doctor::DoctorOpts;
use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, TlsMode};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use gecko_server::config::ServerConfig;
use gecko_server::state::AppState;
use gecko_server::token::resolve_token;

const LIVE: &str = "127.0.0.1:1729";
const PORT: u16 = 7434;
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn conn() -> ConnectionOpts {
    ConnectionOpts {
        address: Some(LIVE.into()),
        username: "admin".into(),
        password: "password".into(),
        tls: TlsMode::Disabled,
    }
}

fn runtime() -> GeckoRuntime {
    GeckoRuntime::new(GeckoConfig::default(), conn())
}

fn state() -> AppState {
    let cfg = ServerConfig::default();
    let (token, _) = resolve_token(Some(TOKEN), &cfg, None, 0).unwrap();
    let doctor = DoctorOpts {
        config_path: PathBuf::from("/nonexistent/gecko.toml"),
        conn: conn(),
        only: None,
    };
    AppState::new(runtime(), cfg, token, PORT, doctor)
}

async fn send(method: Method, path: &str) -> (u16, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, format!("127.0.0.1:{PORT}"))
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let res = gecko_server::app(state()).oneshot(request).await.unwrap();
    let status = res.status().as_u16();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn exists(name: &str) -> bool {
    runtime()
        .databases()
        .await
        .expect("list databases")
        .databases
        .iter()
        .any(|d| d == name)
}

fn throwaway_name() -> String {
    format!("gecko_server_test_{}", uuid::Uuid::new_v4().simple())
}

/// Deletes the named throwaway database when dropped.
struct Throwaway(String);

impl Drop for Throwaway {
    fn drop(&mut self) {
        let name = self.0.clone();
        let _ = std::thread::spawn(move || {
            tokio::runtime::Runtime::new()
                .expect("runtime")
                .block_on(async {
                    let _ = runtime().drop_database(&name).await;
                });
        })
        .join();
    }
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
