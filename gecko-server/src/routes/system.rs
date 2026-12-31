//! Server health, doctor, and the database lifecycle routes.

use axum::extract::State;
use gecko_runtime::doctor::{self, DoctorReport};
use gecko_runtime::{
    DatabasesOutcome, DropOutcome, PendingConfig, SchemaInitOutcome, StatusOutcome, Watermark,
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::db::{PlainDb, TargetDb};
use crate::error::ApiError;
use crate::extract::{ApiJson, ApiResult};
use crate::locks::{HoldGuard, HoldKind, Holder};
use crate::openapi::{ApiRouter, Op};
use crate::routes::run_held;
use crate::state::AppState;

const TAG: &str = "system";

/// Errors any route that reaches TypeDB can answer with.
const TYPEDB_ERRORS: [&str; 3] = [
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// `route`'s own errors followed by [`TYPEDB_ERRORS`]; `M` must be their total.
const fn with_typedb_errors<const N: usize, const M: usize>(
    route: [&'static str; N],
) -> [&'static str; M] {
    assert!(M == N + TYPEDB_ERRORS.len());
    let mut out = [""; M];
    let mut i = 0;
    while i < N {
        out[i] = route[i];
        i += 1;
    }
    let mut j = 0;
    while j < TYPEDB_ERRORS.len() {
        out[N + j] = TYPEDB_ERRORS[j];
        j += 1;
    }
    out
}

const SCHEMA_INIT_ERRORS: [&str; 8] = with_typedb_errors([
    "INVALID_INPUT",
    "CONFLICT",
    "CONFIG_ERROR",
    "SCHEMA_ERROR",
    "SCHEMA_MISSING",
]);

const DROP_ERRORS: [&str; 6] =
    with_typedb_errors(["INVALID_INPUT", "CONFLICT", "RESERVED_DATABASE"]);

const STATUS_ERRORS: [&str; 6] =
    with_typedb_errors(["INVALID_INPUT", "DATABASE_NOT_FOUND", "QUERY_ERROR"]);

const WATERMARK_ERRORS: [&str; 6] =
    with_typedb_errors(["INVALID_INPUT", "DATABASE_NOT_FOUND", "SCHEMA_MISSING"]);

/// What the server is and how it is configured, read without reaching TypeDB.
#[derive(Serialize, JsonSchema)]
pub struct Health {
    /// The server's version.
    pub version: String,
    /// The extensions `[extensions] enabled` activates; the `mem` substrate is
    /// always on and not listed.
    pub extensions: Vec<String>,
    /// Whether this build includes the cyber extension.
    pub cyber_compiled: bool,
    /// Whether the semantic index is enabled.
    pub semantic_index_enabled: bool,
    /// The configured embedder: `stub` or `candle`.
    pub embedder: String,
    /// The `[identity] actor` writes are stamped with.
    pub actor: String,
    /// Whether the admin TypeQL route is served.
    pub allow_query: bool,
    /// The directories sync routes may read from, canonicalized; empty when every
    /// sync route is refused.
    pub allowed_roots: Vec<String>,
    /// The directories, each inside an allowed one, in which a playbook's file may be written,
    /// canonicalized; empty when every such route is refused.
    pub editable_roots: Vec<String>,
}

/// Each of `roots` as text.
fn shown(roots: &[std::path::PathBuf]) -> Vec<String> {
    roots
        .iter()
        .map(|root| root.to_string_lossy().into_owned())
        .collect()
}

/// Adds the system and database routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.get(
        "/api/v1/health",
        Op {
            id: "health",
            summary: "The server's version and configuration; needs no TypeDB",
            tag: TAG,
            errors: &[],
        },
        health,
    )
    .get(
        "/api/v1/config/pending",
        Op {
            id: "pendingConfig",
            summary: "The settings of gecko.toml that wait for a restart; needs no TypeDB",
            tag: TAG,
            errors: &[],
        },
        pending_config,
    )
    .get(
        "/api/v1/doctor",
        Op {
            id: "doctor",
            summary: "Run the environment checks",
            tag: TAG,
            errors: &[],
        },
        doctor,
    )
    .get(
        "/api/v1/databases",
        Op {
            id: "listDatabases",
            summary: "List the databases on the TypeDB server",
            tag: TAG,
            errors: &TYPEDB_ERRORS,
        },
        databases,
    )
    .post(
        "/api/v1/databases/{db}/schema-init",
        Op {
            id: "schemaInit",
            summary: "Create the database if absent and apply the core and extension schemas",
            tag: TAG,
            errors: &SCHEMA_INIT_ERRORS,
        },
        schema_init,
    )
    .delete(
        "/api/v1/databases/{db}",
        Op {
            id: "dropDatabase",
            summary: "Delete the database; deleting an absent one is a no-op",
            tag: TAG,
            errors: &DROP_ERRORS,
        },
        drop_database,
    )
    .get(
        "/api/v1/db/{db}/status",
        Op {
            id: "status",
            summary: "The bundles synced into the database",
            tag: TAG,
            errors: &STATUS_ERRORS,
        },
        status,
    )
    .get(
        "/api/v1/db/{db}/watermark",
        Op {
            id: "watermark",
            summary: "An opaque token that changes exactly when the database's knowledge changes",
            tag: TAG,
            errors: &WATERMARK_ERRORS,
        },
        watermark,
    )
}

async fn health(State(state): State<AppState>) -> ApiResult<Health> {
    let cfg = state.rt.config();
    Ok(ApiJson(Health {
        version: env!("CARGO_PKG_VERSION").to_string(),
        extensions: cfg.extensions.enabled.clone(),
        cyber_compiled: cfg!(feature = "cyber"),
        semantic_index_enabled: cfg.semantic_index.enabled,
        embedder: cfg.semantic_index.embedder.clone(),
        actor: cfg.identity.actor.to_string(),
        allow_query: state.cfg.allow_query,
        allowed_roots: shown(state.roots.roots()),
        editable_roots: shown(state.editable.roots()),
    }))
}

async fn pending_config(State(state): State<AppState>) -> ApiResult<PendingConfig> {
    Ok(ApiJson(match &state.started {
        Some(started) => started.pending().await,
        None => PendingConfig::Unknown,
    }))
}

async fn doctor(State(state): State<AppState>) -> ApiResult<DoctorReport> {
    Ok(ApiJson(doctor::run(&state.doctor).await))
}

async fn databases(State(state): State<AppState>) -> ApiResult<DatabasesOutcome> {
    Ok(ApiJson(state.rt.databases().await?))
}

async fn schema_init(
    State(state): State<AppState>,
    TargetDb(name): TargetDb,
) -> ApiResult<SchemaInitOutcome> {
    let guard = hold(&state, &name, HoldKind::SchemaInit)?;
    let db = state.rt.database(name);
    run_held(guard, async move { db.schema_init(None).await }).await
}

async fn drop_database(
    State(state): State<AppState>,
    TargetDb(name): TargetDb,
) -> ApiResult<DropOutcome> {
    let guard = hold(&state, &name, HoldKind::DropDatabase)?;
    let rt = state.rt.clone();
    run_held(guard, async move { rt.drop_database(&name).await }).await
}

async fn status(PlainDb(db): PlainDb) -> ApiResult<StatusOutcome> {
    Ok(ApiJson(db.status().await?))
}

async fn watermark(PlainDb(db): PlainDb) -> ApiResult<Watermark> {
    Ok(ApiJson(db.watermark().await?))
}

/// The exclusive hold on `db` for a request of `kind`, or `409 CONFLICT`.
fn hold(state: &AppState, db: &str, kind: HoldKind) -> Result<HoldGuard, ApiError> {
    Ok(state.locks.try_exclusive(db, Holder::request(kind))?)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use axum::body::Body;
    use axum::http::{Method, Request, header};
    use gecko_runtime::config::ExtSel;
    use gecko_runtime::doctor::{DoctorCheck, DoctorOpts};
    use gecko_runtime::policy::AllowedRoots;
    use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, TlsMode};
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    use crate::config::ServerConfig;
    use crate::locks::{HoldKind, Holder};
    use crate::state::AppState;
    use crate::token::resolve_token;

    const PORT: u16 = 7433;
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const STUDIO: &str = "http://localhost:5173";

    /// State over a runtime whose TypeDB address nothing listens on.
    fn state() -> AppState {
        state_over(GeckoConfig::default())
    }

    /// State over a runtime built from `gecko_cfg` whose TypeDB address nothing
    /// listens on.
    fn state_over(gecko_cfg: GeckoConfig) -> AppState {
        let conn = ConnectionOpts {
            address: Some("127.0.0.1:1".into()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        };
        let rt = GeckoRuntime::new(gecko_cfg, conn.clone());
        let cfg = ServerConfig {
            allowed_origins: vec![STUDIO.to_string()],
            ..ServerConfig::default()
        };
        let (token, _) = resolve_token(Some(TOKEN), &cfg, None, 0).unwrap();
        let doctor = DoctorOpts {
            config_path: PathBuf::from("/nonexistent/gecko.toml"),
            conn,
            only: Some(DoctorCheck::Config),
        };
        AppState::new(rt, cfg, token, PORT, doctor)
    }

    fn req(method: Method, path: &str) -> axum::http::request::Builder {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, format!("127.0.0.1:{PORT}"))
    }

    fn authed(method: Method, path: &str) -> Request<Body> {
        req(method, path)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap()
    }

    struct Answer {
        status: u16,
        headers: axum::http::HeaderMap,
        body: Value,
    }

    async fn send(state: AppState, request: Request<Body>) -> Answer {
        let res = crate::app(state).oneshot(request).await.unwrap();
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
    async fn health_answers_without_typedb() {
        let a = send(state(), authed(Method::GET, "/api/v1/health")).await;
        assert_eq!(a.status, 200, "{}", a.body);
        assert_eq!(a.body["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(a.body["extensions"], serde_json::json!([]));
        assert_eq!(a.body["cyber_compiled"], cfg!(feature = "cyber"));
        assert_eq!(a.body["semantic_index_enabled"], false);
        assert_eq!(a.body["embedder"], "stub");
        assert_eq!(a.body["actor"], "system");
        assert_eq!(a.body["allow_query"], false);
        assert_eq!(a.body["allowed_roots"], serde_json::json!([]));
    }

    /// catches: a server that does not know its file saying that nothing waits.
    #[tokio::test]
    async fn a_server_that_was_not_told_answers_unknown() {
        let a = send(state(), authed(Method::GET, "/api/v1/config/pending")).await;
        assert_eq!(a.status, 200, "{}", a.body);
        assert_eq!(a.body, serde_json::json!({"state": "unknown"}));
    }

    #[tokio::test]
    async fn health_lists_the_merged_canonical_roots() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let roots = AllowedRoots::new("server.allowed_roots", &[first.path().to_path_buf()])
            .unwrap()
            .merge(
                AllowedRoots::new(
                    "--allow-root",
                    &[second.path().to_path_buf(), first.path().to_path_buf()],
                )
                .unwrap(),
            );
        let a = send(
            state().with_roots(roots),
            authed(Method::GET, "/api/v1/health"),
        )
        .await;
        assert_eq!(a.status, 200, "{}", a.body);
        let canonical = |p: &std::path::Path| {
            std::fs::canonicalize(p)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        };
        assert_eq!(
            a.body["allowed_roots"],
            serde_json::json!([canonical(first.path()), canonical(second.path())])
        );
    }

    #[tokio::test]
    async fn health_answers_with_an_unknown_extension_enabled() {
        let gecko_cfg = GeckoConfig {
            extensions: ExtSel {
                enabled: vec!["no-such-extension".to_string()],
            },
            ..GeckoConfig::default()
        };
        let a = send(state_over(gecko_cfg), authed(Method::GET, "/api/v1/health")).await;
        assert_eq!(a.status, 200, "{}", a.body);
        assert_eq!(
            a.body["extensions"],
            serde_json::json!(["no-such-extension"])
        );
    }

    #[tokio::test]
    async fn databases_without_typedb_is_503() {
        let a = send(state(), authed(Method::GET, "/api/v1/databases")).await;
        assert_eq!(
            (a.status, code(&a)),
            (503, "TYPEDB_UNREACHABLE"),
            "{}",
            a.body
        );
    }

    #[tokio::test]
    async fn doctor_answers_a_report() {
        let a = send(state(), authed(Method::GET, "/api/v1/doctor")).await;
        assert_eq!(a.status, 200, "{}", a.body);
        assert_eq!(a.body["checks"][0]["name"], "config");
        assert!(a.body["ok"].is_boolean());
    }

    #[tokio::test]
    async fn schema_init_is_refused_while_the_db_is_held() {
        let state = state();
        let _held = state
            .locks
            .try_shared("held_db", Holder::request(HoldKind::MemoryWrite))
            .unwrap();
        let a = send(
            state.clone(),
            authed(Method::POST, "/api/v1/databases/held_db/schema-init"),
        )
        .await;
        assert_eq!((a.status, code(&a)), (409, "CONFLICT"), "{}", a.body);
        assert_eq!(
            a.body["error"]["details"]["holders"],
            serde_json::json!([{"kind": "memory_write"}])
        );
    }

    #[tokio::test]
    async fn delete_is_refused_while_the_db_is_held() {
        let state = state();
        let _held = state
            .locks
            .try_shared("held_db", Holder::request(HoldKind::MemoryWrite))
            .unwrap();
        let a = send(
            state.clone(),
            authed(Method::DELETE, "/api/v1/databases/held_db"),
        )
        .await;
        assert_eq!((a.status, code(&a)), (409, "CONFLICT"), "{}", a.body);
    }

    #[tokio::test]
    async fn a_finished_mutation_releases_its_hold() {
        let state = state();
        let a = send(
            state.clone(),
            authed(Method::POST, "/api/v1/databases/free_db/schema-init"),
        )
        .await;
        assert_eq!(
            (a.status, code(&a)),
            (503, "TYPEDB_UNREACHABLE"),
            "{}",
            a.body
        );
        assert!(state.locks.holders(Some("free_db")).is_empty());
    }

    #[tokio::test]
    async fn deleting_gecko_is_reserved_before_any_connection() {
        let a = send(state(), authed(Method::DELETE, "/api/v1/databases/gecko")).await;
        assert_eq!(
            (a.status, code(&a)),
            (403, "RESERVED_DATABASE"),
            "{}",
            a.body
        );
    }

    #[tokio::test]
    async fn database_routes_refuse_view_as() {
        for (method, path) in [
            (Method::POST, "/api/v1/databases/d/schema-init?view_as=x"),
            (Method::DELETE, "/api/v1/databases/d?view_as=x"),
            (Method::GET, "/api/v1/db/d/status?view_as=x"),
            (Method::GET, "/api/v1/db/d/watermark?view_as=x"),
        ] {
            let a = send(state(), authed(method.clone(), path)).await;
            assert_eq!(
                (a.status, code(&a)),
                (400, "INVALID_INPUT"),
                "{method} {path}"
            );
            assert_eq!(a.body["error"]["field"], "view_as", "{method} {path}");
        }
    }

    #[tokio::test]
    async fn the_app_answers_an_unauthenticated_unknown_path_with_401() {
        for method in [Method::GET, Method::POST, Method::DELETE] {
            let a = send(
                state(),
                req(method.clone(), "/api/v1/nowhere")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!((a.status, code(&a)), (401, "UNAUTHORIZED"), "{method}");
        }
    }

    #[tokio::test]
    async fn the_app_answers_a_preflight_to_an_unknown_path_with_200() {
        let request = req(Method::OPTIONS, "/api/v1/nowhere")
            .header(header::ORIGIN, STUDIO)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
            .body(Body::empty())
            .unwrap();
        let a = send(state(), request).await;
        assert_eq!(a.status, 200);
        assert_eq!(
            a.headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            STUDIO
        );
    }

    #[tokio::test]
    async fn the_app_answers_unknown_routes_and_methods_with_envelopes() {
        let a = send(state(), authed(Method::GET, "/api/v1/nowhere")).await;
        assert_eq!((a.status, code(&a)), (404, "ROUTE_NOT_FOUND"));
        let a = send(state(), authed(Method::DELETE, "/api/v1/health")).await;
        assert_eq!((a.status, code(&a)), (405, "METHOD_NOT_ALLOWED"));
    }

    #[test]
    fn the_registered_routes_are_the_system_routes() {
        let routes = crate::registered_routes();
        let doc = crate::openapi();
        for (method, path) in [
            (Method::GET, "/api/v1/health"),
            (Method::GET, "/api/v1/doctor"),
            (Method::GET, "/api/v1/databases"),
            (Method::POST, "/api/v1/databases/{db}/schema-init"),
            (Method::DELETE, "/api/v1/databases/{db}"),
            (Method::GET, "/api/v1/db/{db}/status"),
            (Method::GET, "/api/v1/db/{db}/watermark"),
        ] {
            assert!(
                routes.iter().any(|(m, p)| *m == method && *p == path),
                "{method} {path}"
            );
            let op = &doc.as_json()["paths"][path][method.as_str().to_ascii_lowercase()];
            assert!(op["operationId"].is_string(), "{method} {path}");
        }
    }
}
