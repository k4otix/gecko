//! The Host, Origin/CORS and bearer checks every request passes through.

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderName, HeaderValue, Method, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::error::{ApiError, ServerErrorCode};
use crate::state::AppState;

/// The largest request body accepted, in bytes.
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// The `Host` values a request may carry: the loopback names with the bound port.
#[derive(Clone, Copy, Debug)]
pub struct HostAllow {
    port: u16,
}

impl HostAllow {
    /// Accepts `127.0.0.1:<bound_port>`, `localhost:<bound_port>` and
    /// `[::1]:<bound_port>`.
    pub fn new(bound_port: u16) -> Self {
        HostAllow { port: bound_port }
    }

    /// Whether `host` is one of the accepted values, its host part compared ASCII
    /// case-insensitively and its port exactly.
    pub fn allows(&self, host: &str) -> bool {
        let Some((name, port)) = host.rsplit_once(':') else {
            return false;
        };
        // Digits only, and no leading zero, so `07429` is refused.
        let port_ok = port.bytes().all(|b| b.is_ascii_digit())
            && (port == "0" || !port.starts_with('0'))
            && port.parse::<u16>() == Ok(self.port);
        let name_ok = ["127.0.0.1", "localhost", "[::1]"]
            .iter()
            .any(|allowed| name.eq_ignore_ascii_case(allowed));
        port_ok && name_ok
    }
}

/// Wraps `router` in the security layers. Add every route and fallback before
/// calling: anything added to the returned router is not wrapped, so it is served
/// unauthenticated. Outermost first: a `Content-Length` over [`MAX_BODY_BYTES`] is
/// `413 PAYLOAD_TOO_LARGE`; a `Host` outside [`HostAllow`] is `403 FORBIDDEN_HOST`;
/// an `Origin` outside `allowed_origins`, or more than one `Origin`, is
/// `403 FORBIDDEN_ORIGIN` and an `OPTIONS` request that is not a CORS preflight is
/// `405 METHOD_NOT_ALLOWED`; CORS answers preflights from an allowed origin and
/// labels responses for it; every other request without the bearer token is `401
/// UNAUTHORIZED`, whatever its path. The `413`, `FORBIDDEN_HOST` and
/// `FORBIDDEN_ORIGIN` answers and the non-preflight `OPTIONS` `405` come from layers
/// outside CORS, so they carry no CORS headers.
pub fn secure(router: Router, state: &AppState) -> Router {
    router
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer,
        ))
        .layer(cors(&state.cfg.allowed_origins))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_origin,
        ))
        .layer(middleware::from_fn_with_state(state.clone(), require_host))
        .layer(middleware::from_fn(refuse_oversized))
}

fn cors(allowed_origins: &[String]) -> CorsLayer {
    // `ServerConfig::parse` admits only origins that are valid header values; an
    // entry that is not one is left out, so it never gets CORS headers.
    let origins: Vec<HeaderValue> = allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            HeaderName::from_static("last-event-id"),
        ])
}

async fn refuse_oversized(req: Request, next: Next) -> Response {
    let oversized = req
        .headers()
        .get_all(header::CONTENT_LENGTH)
        .iter()
        .filter_map(|v| v.to_str().ok()?.trim().parse::<u64>().ok())
        .any(|len| len > MAX_BODY_BYTES as u64);
    if oversized {
        return ApiError::server(
            ServerErrorCode::PayloadTooLarge,
            format!("the request body exceeds {MAX_BODY_BYTES} bytes"),
        )
        .into_response();
    }
    next.run(req).await
}

async fn require_host(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if host_allowed(&state.host, &req) {
        next.run(req).await
    } else {
        ApiError::server(
            ServerErrorCode::ForbiddenHost,
            "the Host header is not this server's loopback address",
        )
        .into_response()
    }
}

/// Whether the request names this server: exactly one `Host` header (or, without
/// one, a URI authority, as HTTP/2 sends), and every name it carries allowed.
fn host_allowed(allow: &HostAllow, req: &Request) -> bool {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let header_host = match (hosts.next(), hosts.next()) {
        (Some(value), None) => match value.to_str() {
            Ok(text) => Some(text),
            Err(_) => return false,
        },
        (None, _) => None,
        (Some(_), Some(_)) => return false,
    };
    let authority = req.uri().authority().map(|a| a.as_str());
    match (header_host, authority) {
        (None, None) => false,
        (h, a) => h.is_none_or(|h| allow.allows(h)) && a.is_none_or(|a| allow.allows(a)),
    }
}

async fn require_origin(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let mut origins = req.headers().get_all(header::ORIGIN).iter();
    let origin = origins.next();
    if origins.next().is_some() {
        return ApiError::server(
            ServerErrorCode::ForbiddenOrigin,
            "a request may carry at most one Origin header",
        )
        .into_response();
    }
    if let Some(origin) = origin {
        let listed = state
            .cfg
            .allowed_origins
            .iter()
            .any(|allowed| allowed.as_bytes() == origin.as_bytes());
        if !listed {
            return ApiError::server(
                ServerErrorCode::ForbiddenOrigin,
                "this Origin is not in [server] allowed_origins",
            )
            .into_response();
        }
    }
    let preflight = origin.is_some()
        && req
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    if req.method() == Method::OPTIONS && !preflight {
        return ApiError::server(
            ServerErrorCode::MethodNotAllowed,
            "OPTIONS is answered only as a CORS preflight",
        )
        .into_response();
    }
    next.run(req).await
}

async fn require_bearer(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let mut values = req.headers().get_all(header::AUTHORIZATION).iter();
    let authorized = match (values.next(), values.next()) {
        (Some(value), None) => {
            bearer_credential(value.as_bytes()).is_some_and(|t| state.token.matches(t))
        }
        _ => false,
    };
    if authorized {
        next.run(req).await
    } else {
        ApiError::server(
            ServerErrorCode::Unauthorized,
            "a valid `Authorization: Bearer <token>` header is required",
        )
        .into_response()
    }
}

/// The credential of a `Bearer <credential>` header value, the scheme matched ASCII
/// case-insensitively.
fn bearer_credential(value: &[u8]) -> Option<&[u8]> {
    let (scheme, rest) = value.split_at_checked(7)?;
    scheme
        .eq_ignore_ascii_case(b"bearer ")
        .then_some(rest)
        .filter(|t| !t.is_empty())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Method, Request, header};
    use axum::routing::{get, post};
    use gecko_runtime::doctor::DoctorOpts;
    use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, TlsMode};
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;
    use crate::config::ServerConfig;
    use crate::extract::{fallback, method_not_allowed};
    use crate::state::AppState;
    use crate::token::resolve_token;

    const PORT: u16 = 7431;
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const STUDIO: &str = "http://localhost:5173";

    fn state() -> AppState {
        let conn = ConnectionOpts {
            address: Some("127.0.0.1:1".into()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        };
        let rt = GeckoRuntime::new(GeckoConfig::default(), conn.clone());
        let cfg = ServerConfig {
            allowed_origins: vec![STUDIO.to_string()],
            ..ServerConfig::default()
        };
        let (token, _) = resolve_token(Some(TOKEN), &cfg, None, 0).unwrap();
        let doctor = DoctorOpts {
            config_path: PathBuf::from("/nonexistent/gecko.toml"),
            conn,
            only: None,
        };
        AppState::new(rt, cfg, token, PORT, doctor)
    }

    fn app() -> Router {
        let router = Router::new()
            .route("/api/v0/thing", get(|| async { "thing" }))
            .route("/api/v0/echo", post(|body: String| async move { body }))
            .fallback(fallback)
            .method_not_allowed_fallback(method_not_allowed);
        secure(router, &state())
    }

    fn req(method: Method, path: &str) -> axum::http::request::Builder {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, format!("127.0.0.1:{PORT}"))
    }

    fn authed(method: Method, path: &str) -> axum::http::request::Builder {
        req(method, path).header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
    }

    struct Answer {
        status: u16,
        headers: axum::http::HeaderMap,
        body: Value,
    }

    async fn send(request: Request<Body>) -> Answer {
        let res = app().oneshot(request).await.unwrap();
        let status = res.status().as_u16();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        Answer {
            status,
            headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    fn code(a: &Answer) -> &str {
        a.body["error"]["code"].as_str().unwrap_or("")
    }

    #[tokio::test]
    async fn no_token_is_401() {
        let a = send(
            req(Method::GET, "/api/v0/thing")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!((a.status, code(&a)), (401, "UNAUTHORIZED"));
    }

    #[tokio::test]
    async fn wrong_token_is_401() {
        for value in [
            "Bearer nope".to_string(),
            format!("Bearer {TOKEN}x"),
            format!("Basic {TOKEN}"),
            TOKEN.to_string(),
            "Bearer ".to_string(),
        ] {
            let a = send(
                req(Method::GET, "/api/v0/thing")
                    .header(header::AUTHORIZATION, value.as_str())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!((a.status, code(&a)), (401, "UNAUTHORIZED"), "{value}");
        }
    }

    #[tokio::test]
    async fn token_in_query_is_401() {
        let a = send(
            req(Method::GET, &format!("/api/v0/thing?token={TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!((a.status, code(&a)), (401, "UNAUTHORIZED"));
    }

    #[tokio::test]
    async fn right_token_passes() {
        let res = app()
            .oneshot(
                authed(Method::GET, "/api/v0/thing")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"thing");
    }

    #[tokio::test]
    async fn foreign_host_is_403() {
        for host in [
            "evil.example".to_string(),
            format!("evil.example:{PORT}"),
            format!("127.0.0.2:{PORT}"),
            format!("0.0.0.0:{PORT}"),
            "127.0.0.1".to_string(),
        ] {
            let a = send(
                authed(Method::GET, "/api/v0/thing")
                    .header(header::HOST, host.as_str())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!((a.status, code(&a)), (403, "FORBIDDEN_HOST"), "{host}");
        }
        let mut request = authed(Method::GET, "/api/v0/thing")
            .body(Body::empty())
            .unwrap();
        request.headers_mut().remove(header::HOST);
        let a = send(request).await;
        assert_eq!((a.status, code(&a)), (403, "FORBIDDEN_HOST"), "no Host");
    }

    #[tokio::test]
    async fn bound_port_host_passes_and_other_port_is_403() {
        for host in [
            format!("127.0.0.1:{PORT}"),
            format!("localhost:{PORT}"),
            format!("LocalHost:{PORT}"),
            format!("[::1]:{PORT}"),
        ] {
            let mut request = authed(Method::GET, "/api/v0/thing")
                .body(Body::empty())
                .unwrap();
            request
                .headers_mut()
                .insert(header::HOST, host.parse().unwrap());
            let a = send(request).await;
            assert_eq!(a.status, 200, "{host}");
        }
        for host in [
            format!("127.0.0.1:{}", PORT + 1),
            format!("localhost:0{PORT}"),
            "localhost:7429".to_string(),
        ] {
            let mut request = authed(Method::GET, "/api/v0/thing")
                .body(Body::empty())
                .unwrap();
            request
                .headers_mut()
                .insert(header::HOST, host.parse().unwrap());
            let a = send(request).await;
            assert_eq!((a.status, code(&a)), (403, "FORBIDDEN_HOST"), "{host}");
        }
    }

    #[test]
    fn host_allow_is_exact() {
        let allow = HostAllow::new(8000);
        assert!(allow.allows("127.0.0.1:8000"));
        assert!(allow.allows("LOCALHOST:8000"));
        assert!(allow.allows("[::1]:8000"));
        assert!(!allow.allows("[::1]:80000"));
        assert!(!allow.allows("localhost"));
        assert!(!allow.allows("localhost.:8000"));
        assert!(!allow.allows(" localhost:8000"));
        assert!(!allow.allows("[0:0:0:0:0:0:0:1]:8000"));
        assert!(!allow.allows("localhost:08000"));
        assert!(!allow.allows("localhost:+8000"));
        assert!(!allow.allows("localhost:"));
    }

    #[tokio::test]
    async fn no_origin_passes() {
        let a = send(
            authed(Method::GET, "/api/v0/thing")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(a.status, 200);
        assert!(a.headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    }

    #[tokio::test]
    async fn allowed_origin_gets_cors_headers() {
        let a = send(
            authed(Method::GET, "/api/v0/thing")
                .header(header::ORIGIN, STUDIO)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(a.status, 200);
        assert_eq!(
            a.headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            STUDIO
        );
        assert!(
            a.headers
                .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .is_none()
        );
        let unauth = send(
            req(Method::GET, "/api/v0/thing")
                .header(header::ORIGIN, STUDIO)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(unauth.status, 401);
        assert_eq!(
            unauth
                .headers
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            STUDIO
        );
    }

    #[tokio::test]
    async fn disallowed_origin_is_403() {
        for origin in ["http://evil.example", "http://localhost:5174", "null"] {
            let a = send(
                authed(Method::GET, "/api/v0/thing")
                    .header(header::ORIGIN, origin)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!((a.status, code(&a)), (403, "FORBIDDEN_ORIGIN"), "{origin}");
            assert!(a.headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
        }
    }

    #[tokio::test]
    async fn two_origin_headers_are_403() {
        for second in [STUDIO, "http://evil.example"] {
            let a = send(
                authed(Method::GET, "/api/v0/thing")
                    .header(header::ORIGIN, STUDIO)
                    .header(header::ORIGIN, second)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!((a.status, code(&a)), (403, "FORBIDDEN_ORIGIN"), "{second}");
            assert!(a.headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
        }
    }

    #[tokio::test]
    async fn absolute_form_uri_with_foreign_authority_is_403() {
        let a = send(
            authed(Method::GET, "http://evil.example/api/v0/thing")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!((a.status, code(&a)), (403, "FORBIDDEN_HOST"));
    }

    #[tokio::test]
    async fn two_host_headers_are_403() {
        let a = send(
            authed(Method::GET, "/api/v0/thing")
                .header(header::HOST, format!("127.0.0.1:{PORT}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!((a.status, code(&a)), (403, "FORBIDDEN_HOST"));
    }

    #[tokio::test]
    async fn lowercase_bearer_scheme_passes() {
        let a = send(
            req(Method::GET, "/api/v0/thing")
                .header(header::AUTHORIZATION, format!("bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(a.status, 200);
    }

    #[tokio::test]
    async fn two_authorization_headers_are_401() {
        let a = send(
            authed(Method::GET, "/api/v0/thing")
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!((a.status, code(&a)), (401, "UNAUTHORIZED"));
    }

    fn preflight(path: &str, origin: &str) -> Request<Body> {
        req(Method::OPTIONS, path)
            .header(header::ORIGIN, origin)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(
                header::ACCESS_CONTROL_REQUEST_HEADERS,
                "authorization, content-type",
            )
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn preflight_from_allowed_origin_to_any_path_is_200() {
        for path in ["/api/v0/thing", "/api/v0/echo", "/api/v0/nowhere", "/x"] {
            let a = send(preflight(path, STUDIO)).await;
            assert_eq!(a.status, 200, "{path}");
            assert_eq!(
                a.headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
                STUDIO,
                "{path}"
            );
            let methods = a
                .headers
                .get(header::ACCESS_CONTROL_ALLOW_METHODS)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            for m in ["GET", "POST", "DELETE", "OPTIONS"] {
                assert!(methods.contains(m), "{methods}");
            }
            let allowed = a
                .headers
                .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
                .unwrap()
                .to_str()
                .unwrap()
                .to_ascii_lowercase();
            for h in ["authorization", "content-type", "last-event-id"] {
                assert!(allowed.contains(h), "{allowed}");
            }
        }
    }

    #[tokio::test]
    async fn preflight_from_disallowed_origin_is_403() {
        let a = send(preflight("/api/v0/thing", "http://evil.example")).await;
        assert_eq!((a.status, code(&a)), (403, "FORBIDDEN_ORIGIN"));
        assert!(a.headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    }

    #[tokio::test]
    async fn unauthenticated_unknown_route_is_401_not_404() {
        for method in [Method::GET, Method::POST, Method::DELETE] {
            let a = send(
                req(method.clone(), "/api/v0/nowhere")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!((a.status, code(&a)), (401, "UNAUTHORIZED"), "{method}");
        }
        let a = send(
            req(Method::DELETE, "/api/v0/thing")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!((a.status, code(&a)), (401, "UNAUTHORIZED"), "wrong method");
        let a = send(
            authed(Method::GET, "/api/v0/nowhere")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!((a.status, code(&a)), (404, "ROUTE_NOT_FOUND"));
    }

    #[tokio::test]
    async fn oversized_content_length_is_413_before_auth() {
        let a = send(
            req(Method::POST, "/api/v0/echo")
                .header(header::CONTENT_LENGTH, (MAX_BODY_BYTES + 1).to_string())
                .header(header::HOST, "evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!((a.status, code(&a)), (413, "PAYLOAD_TOO_LARGE"));
    }

    #[tokio::test]
    async fn body_at_the_limit_passes_and_chunked_over_it_is_413() {
        let body = "x".repeat(MAX_BODY_BYTES);
        let res = app()
            .oneshot(
                authed(Method::POST, "/api/v0/echo")
                    .header(header::CONTENT_LENGTH, MAX_BODY_BYTES.to_string())
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        let chunks: Vec<Result<Vec<u8>, std::io::Error>> =
            vec![Ok(vec![b'x'; MAX_BODY_BYTES]), Ok(vec![b'x'])];
        let res = app()
            .oneshot(
                authed(Method::POST, "/api/v0/echo")
                    .body(Body::from_stream(futures_util::stream::iter(chunks)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), 413);
    }

    #[tokio::test]
    async fn options_without_preflight_headers_is_405() {
        let a = send(
            authed(Method::OPTIONS, "/api/v0/thing")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            (a.status, code(&a)),
            (405, "METHOD_NOT_ALLOWED"),
            "no Origin"
        );
        let a = send(
            authed(Method::OPTIONS, "/api/v0/thing")
                .header(header::ORIGIN, STUDIO)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            (a.status, code(&a)),
            (405, "METHOD_NOT_ALLOWED"),
            "no Access-Control-Request-Method"
        );
    }
}

#[cfg(test)]
mod prop_tests {
    use proptest::prelude::*;

    use super::*;

    /// Port 0, which a bound listener never reports but `allows` special-cases: only
    /// a bare `0` matches it.
    #[test]
    fn host_allow_on_port_zero_takes_only_a_bare_zero() {
        for name in ["127.0.0.1", "LOCALHOST", "[::1]", "example.com"] {
            for port in ["0", "00", "+0", "", "1"] {
                let want = port == "0" && name != "example.com";
                let host = format!("{name}:{port}");
                assert_eq!(HostAllow::new(0).allows(&host), want, "{host:?}");
            }
        }
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(256))]

        #[test]
        fn host_allow_accepts_exactly_loopback_on_the_bound_port(
            bound in prop_oneof![1 => Just(0u16), 15 => 0u16..=65535],
            name in proptest::sample::select(vec![
                "127.0.0.1", "localhost", "[::1]", "LOCALHOST", "LocalHost",
                "localhost.", "[::1%lo0]", "127.0.0.2", "[::2]", "", "example.com",
            ]),
            port in 0usize..8,
            other in 1u16..=65535,
            space in proptest::sample::select(vec!["", " ", "\t"]),
            trailing in proptest::sample::select(vec!["", "", " ", "\t"]),
            before_colon in proptest::sample::select(vec!["", "", "", " "]),
        ) {
            let port = match port {
                0 | 1 => Some(bound.to_string()),
                2 => Some(other.to_string()),
                3 => Some(format!("0{bound}")),
                4 => Some(format!("+{bound}")),
                5 => Some(String::new()),
                6 => Some(format!("-{bound}")),
                _ => None,
            };
            let host = match &port {
                Some(p) => format!("{space}{name}{before_colon}:{p}{trailing}"),
                None => format!("{space}{name}{trailing}"),
            };
            let loopback = ["127.0.0.1", "localhost", "[::1]"]
                .iter()
                .any(|l| l.eq_ignore_ascii_case(name));
            let want = space.is_empty()
                && trailing.is_empty()
                && before_colon.is_empty()
                && loopback
                && port.as_deref() == Some(&bound.to_string());
            prop_assert_eq!(HostAllow::new(bound).allows(&host), want, "{:?}", host);
        }

        #[test]
        fn bearer_credential_takes_the_rest_after_the_scheme(
            scheme in proptest::sample::select(vec![
                "bearer ", "Bearer ", "BEARER ", "bEaReR ", "Bearer  ", "Bearer", "Bearer\t",
                "Basic  ", "bearer_", "", "Bearerx",
            ]),
            rest in proptest::collection::vec(any::<u8>(), 0..8),
        ) {
            let mut v = scheme.as_bytes().to_vec();
            v.extend_from_slice(&rest);
            let want = (v.len() > 7 && v[..7].eq_ignore_ascii_case(b"bearer ")).then(|| &v[7..]);
            prop_assert_eq!(bearer_credential(&v), want, "{:?}", String::from_utf8_lossy(&v));
        }
    }
}
