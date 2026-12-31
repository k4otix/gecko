//! A localhost HTTP API over `gecko-runtime`.

#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod config;
pub mod db;
pub mod error;
pub mod extract;
pub mod jobs;
pub mod locks;
pub mod openapi;
#[cfg(test)]
pub(crate) mod prop;
pub mod routes;
pub mod security;
pub mod startup;
pub mod state;
pub mod token;

use std::time::Instant;

use axum::Router;
use axum::extract::Request;
use axum::http::Method;
use axum::middleware::{self, Next};
use axum::response::Response;
use tracing::{Instrument, debug, info, info_span, warn};

use crate::error::LoggedErrorCode;
use crate::openapi::OpenApi;
use crate::state::AppState;

/// Extracts the `view_as` query parameter, if present, without logging any other
/// query values.
fn query_view_as(query: Option<&str>) -> Option<String> {
    let query = query?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "view_as"
        {
            return serde_urlencoded::from_str::<Vec<(String, String)>>(pair)
                .ok()
                .and_then(|mut pairs| pairs.pop().map(|(_, val)| val))
                .or_else(|| Some(v.to_string()));
        }
    }
    None
}

/// High-frequency Studio poll routes whose successful responses log at `debug`
/// rather than `info`.
fn is_poll_request(method: &str, path: &str) -> bool {
    method == "GET" && (path == "/api/v1/jobs" || path.ends_with("/watermark"))
}

/// Logs every HTTP request as a structured `http.request` event inside an `http`
/// span, without touching headers or buffering response bodies (preserving SSE).
async fn log_requests(req: Request, next: Next) -> Response {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let view_as = query_view_as(req.uri().query());
    let span = info_span!("http", method = %method, path = %path);
    let started = Instant::now();
    let res = next.run(req).instrument(span.clone()).await;
    let status = res.status().as_u16();
    let duration_ms = started.elapsed().as_millis() as u64;
    let error_code = res
        .extensions()
        .get::<LoggedErrorCode>()
        .map(|c| c.0.as_str());
    let _entered = span.enter();
    if status >= 400 {
        warn!(
            method = %method,
            path = %path,
            status = status,
            duration_ms = duration_ms,
            view_as = view_as.as_deref(),
            error_code = error_code,
            "http.request"
        );
    } else if is_poll_request(&method, &path) {
        debug!(
            method = %method,
            path = %path,
            status = status,
            duration_ms = duration_ms,
            view_as = view_as.as_deref(),
            "http.request"
        );
    } else {
        info!(
            method = %method,
            path = %path,
            status = status,
            duration_ms = duration_ms,
            view_as = view_as.as_deref(),
            "http.request"
        );
    }
    res
}

/// The whole server: every route with its fallbacks, behind the security layers.
pub fn app(state: AppState) -> Router {
    let router = routes::api()
        .finish()
        .router
        .fallback(extract::fallback)
        .method_not_allowed_fallback(extract::method_not_allowed)
        .with_state(state.clone());
    security::secure(router, &state).layer(middleware::from_fn(log_requests))
}

/// The OpenAPI document of every route [`app`] serves.
pub fn openapi() -> OpenApi {
    routes::api().finish().doc
}

/// Every method and path [`app`] serves, in registration order.
pub fn registered_routes() -> Vec<(Method, &'static str)> {
    routes::api().finish().routes
}

#[cfg(test)]
mod logging_tests {
    use std::io;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::http::{Request, header};
    use gecko_runtime::doctor::DoctorOpts;
    use gecko_runtime::logging::JsonlLayer;
    use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, TlsMode};
    use serde_json::Value;
    use tower::ServiceExt;
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;
    use crate::config::ServerConfig;
    use crate::token::resolve_token;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl io::Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
            inner.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_state() -> AppState {
        let cfg = ServerConfig::default();
        let token_str = "0123456789abcdef0123456789abcdef";
        let (token, _) = resolve_token(Some(token_str), &cfg, None, 0).unwrap();
        let conn = ConnectionOpts {
            address: Some("127.0.0.1:1".into()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        };
        let rt = GeckoRuntime::new(GeckoConfig::default(), conn.clone());
        let doctor = DoctorOpts {
            config_path: PathBuf::from("/nonexistent/gecko.toml"),
            conn,
            only: None,
        };
        AppState::new(rt, cfg, token, 7429, doctor)
    }

    #[tokio::test]
    async fn http_request_middleware_logs_status_error_code_and_view_as_without_token() {
        use tracing::instrument::WithSubscriber;

        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::registry().with(JsonlLayer::new(buf.clone()));
        let token = "0123456789abcdef0123456789abcdef";
        let app = app(test_state());

        let ok_req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/health")
            .header(header::HOST, "127.0.0.1:7429")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let bad_query_req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/health?view_as=agent%3Aclaude")
            .header(header::HOST, "127.0.0.1:7429")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let unauth_req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/health")
            .header(header::HOST, "127.0.0.1:7429")
            .body(Body::empty())
            .unwrap();

        async {
            let ok_res = app.clone().oneshot(ok_req).await.unwrap();
            assert_eq!(ok_res.status(), 200);
            let bad_res = app.clone().oneshot(bad_query_req).await.unwrap();
            assert_eq!(bad_res.status(), 400);
            let unauth_res = app.oneshot(unauth_req).await.unwrap();
            assert_eq!(unauth_res.status(), 401);
        }
        .with_subscriber(subscriber)
        .await;

        let raw = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(
            !raw.contains(token),
            "bearer token must never appear in logs: {raw}"
        );
        let records: Vec<Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ok_log = records
            .iter()
            .find(|r| r["message"] == "http.request" && r["fields"]["status"] == 200)
            .expect("200 http.request log");
        assert_eq!(ok_log["fields"]["method"], "GET");
        assert_eq!(ok_log["fields"]["path"], "/api/v1/health");
        assert!(ok_log["fields"].get("error_code").is_none());

        let bad_log = records
            .iter()
            .find(|r| r["message"] == "http.request" && r["fields"]["status"] == 400)
            .expect("400 http.request log");
        assert_eq!(bad_log["fields"]["error_code"], "INVALID_INPUT");
        assert_eq!(bad_log["fields"]["view_as"], "agent:claude");

        let unauth_log = records
            .iter()
            .find(|r| r["message"] == "http.request" && r["fields"]["status"] == 401)
            .expect("401 http.request log");
        assert_eq!(unauth_log["fields"]["error_code"], "UNAUTHORIZED");
    }

    #[tokio::test]
    async fn poll_requests_log_at_debug_on_success_and_warn_on_error() {
        use tracing::instrument::WithSubscriber;

        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::registry().with(JsonlLayer::new(buf.clone()));
        let token = "0123456789abcdef0123456789abcdef";
        let app = app(test_state());

        let ok_jobs = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/jobs")
            .header(header::HOST, "127.0.0.1:7429")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let unauth_jobs = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/jobs")
            .header(header::HOST, "127.0.0.1:7429")
            .body(Body::empty())
            .unwrap();

        async {
            assert_eq!(app.clone().oneshot(ok_jobs).await.unwrap().status(), 200);
            assert_eq!(app.oneshot(unauth_jobs).await.unwrap().status(), 401);
        }
        .with_subscriber(subscriber)
        .await;

        let raw = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let records: Vec<Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ok_log = records
            .iter()
            .find(|r| r["message"] == "http.request" && r["fields"]["status"] == 200)
            .expect("200 jobs log");
        assert_eq!(ok_log["level"], "DEBUG");
        let err_log = records
            .iter()
            .find(|r| r["message"] == "http.request" && r["fields"]["status"] == 401)
            .expect("401 jobs log");
        assert_eq!(err_log["level"], "WARN");
    }

    #[tokio::test]
    async fn run_held_preserves_enclosing_span_across_spawn() {
        use tracing::instrument::WithSubscriber;

        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::registry().with(JsonlLayer::new(buf.clone()));
        let locks = crate::locks::DbLocks::default();
        let guard = locks
            .try_shared(
                "db",
                crate::locks::Holder::request(crate::locks::HoldKind::MemoryWrite),
            )
            .unwrap();

        async {
            let span = info_span!(
                "http",
                method = "POST",
                path = "/api/v1/db/db/memory/beliefs"
            );
            let res = crate::routes::run_held(guard, async {
                info!(op = "assert", "mem.write");
                Ok::<_, gecko_runtime::RuntimeError>(serde_json::json!({"ok": true}))
            })
            .instrument(span)
            .await;
            assert!(res.is_ok());
        }
        .with_subscriber(subscriber)
        .await;

        let raw = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let record: Value = serde_json::from_str(raw.lines().next().expect("event")).unwrap();
        assert_eq!(record["message"], "mem.write");
        assert_eq!(record["span"]["method"], "POST");
        assert_eq!(record["span"]["path"], "/api/v1/db/db/memory/beliefs");
    }
}
