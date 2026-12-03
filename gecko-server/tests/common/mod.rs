//! Helpers shared by the live-TypeDB route tests: the real `app()` over
//! `localhost:1729` and throwaway databases that delete themselves.

use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{Method, Request, header};
use gecko_runtime::config::SemanticIndexConfig;
use gecko_runtime::doctor::DoctorOpts;
use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, TlsMode};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use gecko_server::config::ServerConfig;
use gecko_server::state::AppState;
use gecko_server::token::resolve_token;

#[allow(dead_code)]
pub const PORT: u16 = 7435;
#[allow(dead_code)]
pub const TOKEN: &str = "0123456789abcdef0123456789abcdef";

pub fn conn() -> ConnectionOpts {
    ConnectionOpts {
        address: Some("127.0.0.1:1729".into()),
        username: "admin".into(),
        password: "password".into(),
        tls: TlsMode::Disabled,
    }
}

pub fn runtime() -> GeckoRuntime {
    GeckoRuntime::new(GeckoConfig::default(), conn())
}

/// State on the shared test port.
#[allow(dead_code)]
pub fn state(cfg: ServerConfig) -> AppState {
    state_on(PORT, cfg)
}

/// State whose Host check accepts `port`.
pub fn state_on(port: u16, cfg: ServerConfig) -> AppState {
    state_over(runtime(), port, cfg)
}

/// State over `rt` on the shared test port.
#[allow(dead_code)]
pub fn state_with(rt: GeckoRuntime, cfg: ServerConfig) -> AppState {
    state_over(rt, PORT, cfg)
}

fn state_over(rt: GeckoRuntime, port: u16, cfg: ServerConfig) -> AppState {
    let (token, _) = resolve_token(Some(TOKEN), &cfg, None, 0).unwrap();
    let doctor = DoctorOpts {
        config_path: PathBuf::from("/nonexistent/gecko.toml"),
        conn: conn(),
        only: None,
    };
    AppState::new(rt, cfg, token, port, doctor)
}

/// A runtime whose semantic index is enabled with the stub embedder and keeps its
/// files in `dir`.
#[allow(dead_code)]
pub fn indexed_runtime(dir: &Path) -> GeckoRuntime {
    let cfg = GeckoConfig {
        semantic_index: SemanticIndexConfig {
            enabled: true,
            dir: Some(dir.display().to_string()),
            embedder: "stub".to_string(),
            ..SemanticIndexConfig::default()
        },
        ..GeckoConfig::default()
    };
    GeckoRuntime::new(cfg, conn())
}

/// Sends `body` (JSON when present) to the real app and returns status and JSON.
#[allow(dead_code)]
pub async fn send(
    state: AppState,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, format!("127.0.0.1:{PORT}"))
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    let body = match body {
        Some(json) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    let res = gecko_server::app(state)
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = res.status().as_u16();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[allow(dead_code)]
pub fn throwaway_name() -> String {
    format!("gecko_server_test_{}", uuid::Uuid::new_v4().simple())
}

/// Deletes the named throwaway database when dropped.
pub struct Throwaway(pub String);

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

/// Whether the server lists a database called `name`.
#[allow(dead_code)]
pub async fn exists(name: &str) -> bool {
    runtime()
        .databases()
        .await
        .expect("list databases")
        .databases
        .iter()
        .any(|d| d == name)
}

/// A throwaway database with the schema applied.
#[allow(dead_code)]
pub async fn created() -> Throwaway {
    let guard = Throwaway(throwaway_name());
    runtime()
        .database(guard.0.clone())
        .schema_init(None)
        .await
        .expect("schema init");
    guard
}
