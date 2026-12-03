//! The database extractors against live TypeDB (`localhost:1729`) through dummy
//! routes. Every database is a throwaway; the real `gecko` database is never reached.

mod common;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, header};
use axum::routing::get;
use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use common::{conn, created, throwaway_name};
use gecko_server::config::ServerConfig;
use gecko_server::db::{PlainDb, ReadDb, TargetDb, WriteDb};
use gecko_server::error::ApiError;
use gecko_server::extract::{ApiJson, ApiQuery, ApiResult, fallback, method_not_allowed};
use gecko_server::routes::{IdQuery, required_id};
use gecko_server::state::AppState;

const PORT: u16 = 7432;

fn state() -> AppState {
    common::state_on(PORT, ServerConfig::default())
}

async fn read(db: ReadDb) -> ApiResult<Value> {
    Ok(ApiJson(json!({
        "database": db.db.name(),
        "actor": db.db.actor().as_str(),
        "viewAs": db.view_as.map(|a| a.to_string()),
    })))
}

async fn plain(PlainDb(db): PlainDb) -> ApiResult<Value> {
    Ok(ApiJson(json!({ "database": db.name() })))
}

async fn write(WriteDb(db): WriteDb) -> ApiResult<Value> {
    Ok(ApiJson(json!({
        "database": db.name(),
        "policy": format!("{:?}", db.write_policy()),
    })))
}

async fn target(TargetDb(name): TargetDb) -> ApiResult<Value> {
    Ok(ApiJson(json!({ "database": name })))
}

async fn with_id(db: ReadDb, ApiQuery(q): ApiQuery<IdQuery>) -> Result<ApiJson<Value>, ApiError> {
    let id = required_id(&q.id)?;
    Ok(ApiJson(
        json!({ "database": db.db.name(), "id": id, "viewAs": db.view_as.map(|a| a.to_string()) }),
    ))
}

fn app() -> Router {
    Router::new()
        .route("/read/{db}", get(read))
        .route("/plain/{db}", get(plain))
        .route("/write/{db}", get(write))
        .route("/target/{db}", get(target))
        .route("/id/{db}", get(with_id))
        .fallback(fallback)
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(state())
}

async fn get_json(uri: &str) -> (u16, Value) {
    let req = Request::get(uri)
        .header(header::HOST, format!("127.0.0.1:{PORT}"))
        .body(Body::empty())
        .unwrap();
    let res = app().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn code(body: &Value) -> &str {
    body["error"]["code"].as_str().unwrap_or("")
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_database_is_404_for_read_plain_and_write() {
    let name = throwaway_name();
    for route in ["read", "plain", "write"] {
        let (status, body) = get_json(&format!("/{route}/{name}")).await;
        assert_eq!(status, 404, "{route}");
        assert_eq!(code(&body), "DATABASE_NOT_FOUND", "{route}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn blank_database_is_400() {
    for route in ["read", "plain", "write", "target"] {
        let (status, body) = get_json(&format!("/{route}/%20")).await;
        assert_eq!(status, 400, "{route}");
        assert_eq!(code(&body), "INVALID_INPUT", "{route}");
        assert_eq!(body["error"]["field"], "database", "{route}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn existing_database_is_served() {
    let db = created().await;
    let (status, body) = get_json(&format!("/plain/{}", db.0)).await;
    assert_eq!(
        (status, body["database"].as_str()),
        (200, Some(db.0.as_str()))
    );
    let (status, body) = get_json(&format!("/write/{}", db.0)).await;
    assert_eq!(
        (status, body["policy"].as_str()),
        (200, Some("Unrestricted"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn view_as_is_applied() {
    let db = created().await;
    let (status, body) = get_json(&format!("/read/{}?view_as=bob", db.0)).await;
    assert_eq!(status, 200);
    assert_eq!(body["actor"], "bob");
    assert_eq!(body["viewAs"], "bob");
    let (_, body) = get_json(&format!("/read/{}", db.0)).await;
    assert_eq!(body["actor"], "system");
    assert_eq!(body["viewAs"], Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn view_as_must_be_a_valid_actor() {
    let db = created().await;
    for bad in ["", "%20", "a%00b"] {
        let (status, body) = get_json(&format!("/read/{}?view_as={bad}", db.0)).await;
        assert_eq!(status, 400, "{bad:?}");
        assert_eq!(code(&body), "INVALID_INPUT", "{bad:?}");
        assert_eq!(body["error"]["field"], "view_as", "{bad:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn view_as_is_refused_by_plain_write_and_target() {
    let db = created().await;
    for route in ["plain", "write", "target"] {
        let (status, body) = get_json(&format!("/{route}/{}?view_as=bob", db.0)).await;
        assert_eq!(status, 400, "{route}");
        assert_eq!(code(&body), "INVALID_INPUT", "{route}");
        assert_eq!(body["error"]["field"], "view_as", "{route}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn id_and_view_as_share_the_query_string() {
    let db = created().await;
    let (status, body) = get_json(&format!("/id/{}?id=x&view_as=bob", db.0)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        (body["id"].as_str(), body["viewAs"].as_str()),
        (Some("x"), Some("bob"))
    );
    let (status, body) = get_json(&format!("/id/{}?id=%20abc", db.0)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["id"], " abc", "an id is passed on untrimmed");
    for uri in [format!("/id/{}", db.0), format!("/id/{}?id=%20", db.0)] {
        let (status, body) = get_json(&uri).await;
        assert_eq!(status, 400, "{uri}");
        assert_eq!(body["error"]["field"], "id", "{uri}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn target_db_accepts_an_absent_database() {
    let name = throwaway_name();
    let (status, body) = get_json(&format!("/target/{name}")).await;
    assert_eq!(
        (status, body["database"].as_str()),
        (200, Some(name.as_str()))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_is_trimmed_before_it_is_used() {
    let db = created().await;
    let (status, body) = get_json(&format!("/plain/%20{}%20", db.0)).await;
    assert_eq!(
        (status, body["database"].as_str()),
        (200, Some(db.0.as_str()))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn unreachable_typedb_is_503() {
    let mut st = state();
    st.rt = GeckoRuntime::new(
        GeckoConfig::default(),
        ConnectionOpts {
            address: Some("127.0.0.1:1".into()),
            ..conn()
        },
    );
    let app = Router::new()
        .route("/plain/{db}", get(plain))
        .with_state(st);
    let req = Request::get("/plain/x").body(Body::empty()).unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status().as_u16(), 503);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_view_as_is_refused() {
    let db = created().await;
    let (status, body) = get_json(&format!("/read/{}?view_as=alice&view_as=bob", db.0)).await;
    assert_eq!(status, 400);
    assert_eq!(code(&body), "INVALID_INPUT");
    assert_eq!(body["error"]["field"], "view_as");
}
