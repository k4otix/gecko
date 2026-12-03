//! Body and query-string extractors whose rejections are [`ApiError`] envelopes,
//! and the fallbacks for unknown routes and wrong methods.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::{ApiError, ServerErrorCode};

/// A handler's outcome: a JSON body or an error envelope.
pub type ApiResult<T> = Result<ApiJson<T>, ApiError>;

/// A JSON request body or `200` response body. It is the last handler argument.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(ApiJson(value)),
            Err(rejection) => Err(json_rejection(&rejection)),
        }
    }
}

fn json_rejection(rejection: &JsonRejection) -> ApiError {
    let code = if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ServerErrorCode::PayloadTooLarge
    } else {
        ServerErrorCode::InvalidJson
    };
    ApiError::server(code, rejection.body_text())
}

impl<T: Serialize> IntoResponse for ApiJson<T> {
    fn into_response(self) -> Response {
        Json(self.0).into_response()
    }
}

/// A deserialized query string. A malformed one is `400 INVALID_INPUT`.
pub struct ApiQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let query = parts.uri.query().unwrap_or("");
        let de = serde_urlencoded::Deserializer::new(form_urlencoded::parse(query.as_bytes()));
        match serde_path_to_error::deserialize(de) {
            Ok(value) => Ok(ApiQuery(value)),
            Err(err) => Err(query_error(&err)),
        }
    }
}

fn query_error(err: &serde_path_to_error::Error<serde_urlencoded::de::Error>) -> ApiError {
    let message = err.inner().to_string();
    let path = err.path();
    let field = if path.iter().next().is_some() {
        Some(path.to_string())
    } else {
        missing_field_name(&message)
    };
    ApiError {
        code: crate::error::ApiErrorCode::Runtime(gecko_runtime::ErrorCode::InvalidInput),
        field,
        message,
        details: None,
    }
}

/// The name in serde's "missing field `x`" message, and nothing else.
fn missing_field_name(message: &str) -> Option<String> {
    let rest = message.strip_prefix("missing field `")?;
    let (name, tail) = rest.split_once('`')?;
    (tail.is_empty() && !name.is_empty()).then(|| name.to_string())
}

/// The answer for a path no route matches.
pub async fn fallback() -> ApiError {
    ApiError::server(ServerErrorCode::RouteNotFound, "no such route")
}

/// The answer for a known path requested with an unsupported method.
pub async fn method_not_allowed() -> ApiError {
    ApiError::server(
        ServerErrorCode::MethodNotAllowed,
        "method not allowed for this route",
    )
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::extract::DefaultBodyLimit;
    use axum::http::{Request, header};
    use axum::routing::{get, post};
    use http_body_util::BodyExt;
    use serde::Deserialize;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Item {
        name: String,
    }

    #[derive(Deserialize)]
    struct Q {
        #[allow(dead_code)]
        id: String,
        #[allow(dead_code)]
        n: Option<u32>,
    }

    fn app() -> Router {
        Router::new()
            .route(
                "/item",
                post(|ApiJson(i): ApiJson<Item>| async move { ApiJson(i) }),
            )
            .route("/q", get(|ApiQuery(_q): ApiQuery<Q>| async { "ok" }))
            .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
            .fallback(fallback)
            .method_not_allowed_fallback(method_not_allowed)
    }

    async fn send(req: Request<Body>) -> (u16, Value) {
        let res = app().oneshot(req).await.unwrap();
        let status = res.status().as_u16();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn post_json(body: Body, content_type: &str) -> Request<Body> {
        Request::post("/item")
            .header(header::CONTENT_TYPE, content_type)
            .body(body)
            .unwrap()
    }

    #[tokio::test]
    async fn good_json_round_trips() {
        let (status, body) =
            send(post_json(Body::from(r#"{"name":"a"}"#), "application/json")).await;
        assert_eq!((status, body), (200, json!({"name": "a"})));
    }

    #[tokio::test]
    async fn bad_json_is_invalid_json() {
        for raw in [r#"{"name":"#, r#"{"name":"a","actor":"x"}"#] {
            let (status, body) = send(post_json(Body::from(raw), "application/json")).await;
            assert_eq!(status, 400, "{raw}");
            assert_eq!(body["error"]["code"], "INVALID_JSON", "{raw}");
        }
    }

    #[tokio::test]
    async fn wrong_content_type_is_invalid_json() {
        let (status, body) = send(post_json(Body::from(r#"{"name":"a"}"#), "text/plain")).await;
        assert_eq!(status, 400);
        assert_eq!(body["error"]["code"], "INVALID_JSON");
    }

    #[tokio::test]
    async fn oversized_chunked_body_is_payload_too_large() {
        let chunk = vec![b'x'; 1024 * 1024];
        let chunks: Vec<Result<Vec<u8>, std::io::Error>> =
            vec![Ok(chunk.clone()), Ok(chunk), Ok(vec![b'x'])];
        let body = Body::from_stream(futures_util::stream::iter(chunks));
        let (status, body) = send(post_json(body, "application/json")).await;
        assert_eq!(status, 413);
        assert_eq!(body["error"]["code"], "PAYLOAD_TOO_LARGE");
    }

    #[tokio::test]
    async fn missing_query_field_names_it() {
        let (status, body) = send(Request::get("/q").body(Body::empty()).unwrap()).await;
        assert_eq!(status, 400);
        assert_eq!(body["error"]["code"], "INVALID_INPUT");
        assert_eq!(body["error"]["field"], "id");
    }

    #[tokio::test]
    async fn bad_query_value_names_its_field() {
        let (status, body) = send(Request::get("/q?id=a&n=zz").body(Body::empty()).unwrap()).await;
        assert_eq!(status, 400);
        assert_eq!(body["error"]["code"], "INVALID_INPUT");
        assert_eq!(body["error"]["field"], "n");
    }

    #[test]
    fn missing_field_parse_is_narrow() {
        assert_eq!(missing_field_name("missing field `id`"), Some("id".into()));
        assert_eq!(missing_field_name("missing field ``"), None);
        assert_eq!(missing_field_name("missing field `a` and more"), None);
        assert_eq!(missing_field_name("invalid digit found in string"), None);
    }

    #[tokio::test]
    async fn unknown_route_is_an_envelope() {
        let (status, body) = send(Request::get("/nope").body(Body::empty()).unwrap()).await;
        assert_eq!(status, 404);
        assert_eq!(body["error"]["code"], "ROUTE_NOT_FOUND");
    }

    #[tokio::test]
    async fn wrong_method_is_an_envelope() {
        let (status, body) = send(Request::delete("/q").body(Body::empty()).unwrap()).await;
        assert_eq!(status, 405);
        assert_eq!(body["error"]["code"], "METHOD_NOT_ALLOWED");
    }
}
