//! The one error envelope every refusal is answered with.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use gecko_runtime::{ErrorCode, RuntimeError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Error classes only the HTTP layer produces.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ServerErrorCode {
    Unauthorized,
    ForbiddenHost,
    ForbiddenOrigin,
    FeatureDisabled,
    InvalidJson,
    PayloadTooLarge,
    Conflict,
    TooManyJobs,
    ShuttingDown,
    MethodNotAllowed,
    RouteNotFound,
    NotCancellable,
}

impl ServerErrorCode {
    /// Every class, in declaration order.
    pub const ALL: [ServerErrorCode; 12] = [
        ServerErrorCode::Unauthorized,
        ServerErrorCode::ForbiddenHost,
        ServerErrorCode::ForbiddenOrigin,
        ServerErrorCode::FeatureDisabled,
        ServerErrorCode::InvalidJson,
        ServerErrorCode::PayloadTooLarge,
        ServerErrorCode::Conflict,
        ServerErrorCode::TooManyJobs,
        ServerErrorCode::ShuttingDown,
        ServerErrorCode::MethodNotAllowed,
        ServerErrorCode::RouteNotFound,
        ServerErrorCode::NotCancellable,
    ];

    /// The HTTP status this class is answered with.
    pub fn http_status(self) -> u16 {
        match self {
            ServerErrorCode::Unauthorized => 401,
            ServerErrorCode::ForbiddenHost => 403,
            ServerErrorCode::ForbiddenOrigin => 403,
            ServerErrorCode::FeatureDisabled => 403,
            ServerErrorCode::InvalidJson => 400,
            ServerErrorCode::PayloadTooLarge => 413,
            ServerErrorCode::Conflict => 409,
            ServerErrorCode::TooManyJobs => 429,
            ServerErrorCode::ShuttingDown => 503,
            ServerErrorCode::MethodNotAllowed => 405,
            ServerErrorCode::RouteNotFound => 404,
            ServerErrorCode::NotCancellable => 409,
        }
    }
}

/// A runtime or server error class; both serialize as their bare string.
#[derive(Serialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(untagged)]
pub enum ApiErrorCode {
    Runtime(ErrorCode),
    Server(ServerErrorCode),
}

impl ApiErrorCode {
    fn http_status(self) -> u16 {
        match self {
            ApiErrorCode::Runtime(code) => code.http_status(),
            ApiErrorCode::Server(code) => code.http_status(),
        }
    }
}

/// A failed request, answered as an [`ApiErrorBody`].
#[derive(Debug, Clone, PartialEq)]
pub struct ApiError {
    pub code: ApiErrorCode,
    pub field: Option<String>,
    pub message: String,
    pub details: Option<Value>,
}

/// The envelope's inner object.
#[derive(Serialize, JsonSchema)]
pub struct ApiErrorDetail {
    pub code: ApiErrorCode,
    /// The input or config field the error is about, when there is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub message: String,
    /// Structured data the message alone would lose.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

/// The wire form of every error response: `{"error": {...}}`.
#[derive(Serialize, JsonSchema)]
pub struct ApiErrorBody {
    pub error: ApiErrorDetail,
}

impl ApiError {
    /// A server-layer error with no field or details.
    pub fn server(code: ServerErrorCode, message: impl Into<String>) -> Self {
        ApiError {
            code: ApiErrorCode::Server(code),
            field: None,
            message: message.into(),
            details: None,
        }
    }

    /// A `400 INVALID_INPUT` naming the offending `field`.
    pub fn invalid_input(field: impl Into<String>, message: impl Into<String>) -> Self {
        ApiError::invalid_input_at(Some(field.into()), message)
    }

    /// A `400 INVALID_INPUT` naming the offending field when one is known.
    pub fn invalid_input_at(field: Option<String>, message: impl Into<String>) -> Self {
        ApiError {
            code: ApiErrorCode::Runtime(ErrorCode::InvalidInput),
            field,
            message: message.into(),
            details: None,
        }
    }
}

impl From<RuntimeError> for ApiError {
    fn from(err: RuntimeError) -> Self {
        let envelope = err.to_envelope();
        ApiError {
            code: ApiErrorCode::Runtime(envelope.code),
            field: envelope.field,
            message: envelope.message,
            details: envelope.details,
        }
    }
}

/// Attached to error responses so the request-logging middleware can record the
/// error code without buffering the response body.
#[derive(Clone, Debug)]
pub(crate) struct LoggedErrorCode(pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.code.http_status())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let code_str = serde_json::to_value(self.code)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned));
        let body = ApiErrorBody {
            error: ApiErrorDetail {
                code: self.code,
                field: self.field,
                message: self.message,
                details: self.details,
            },
        };
        let mut res = (status, Json(body)).into_response();
        if let Some(code) = code_str {
            res.extensions_mut().insert(LoggedErrorCode(code));
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;
    use serde_json::json;

    use super::*;

    async fn render(err: ApiError) -> (u16, Value) {
        let res = err.into_response();
        let status = res.status().as_u16();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn runtime_error_keeps_code_field_and_status() {
        let err = RuntimeError::database_not_found("nope", "no such database");
        let (status, body) = render(err.into()).await;
        assert_eq!(status, 404);
        assert_eq!(
            body,
            json!({"error": {
                "code": "DATABASE_NOT_FOUND",
                "field": "database",
                "message": "no such database",
                "details": {"database": "nope"},
            }})
        );
    }

    /// catches: a write that lost every race for the ledger answered as a server fault,
    /// which a client would not send again.
    #[tokio::test]
    async fn a_contended_write_is_a_conflict() {
        let message = "another write came first".to_string();
        let (status, body) = render(RuntimeError::LedgerContended { message }.into()).await;
        assert_eq!(status, 409);
        assert_eq!(body["error"]["code"], "LEDGER_CONTENDED", "{body}");
    }

    #[tokio::test]
    async fn absent_optionals_are_omitted() {
        let (_, body) = render(ApiError::server(ServerErrorCode::Unauthorized, "no")).await;
        assert_eq!(
            body,
            json!({"error": {"code": "UNAUTHORIZED", "message": "no"}})
        );
    }

    /// The status and wire name each class must have; the match fails to compile
    /// when a variant is added, so a new class is never left unchecked.
    fn expected(code: ServerErrorCode) -> (u16, &'static str) {
        use ServerErrorCode::*;
        match code {
            Unauthorized => (401, "UNAUTHORIZED"),
            ForbiddenHost => (403, "FORBIDDEN_HOST"),
            ForbiddenOrigin => (403, "FORBIDDEN_ORIGIN"),
            FeatureDisabled => (403, "FEATURE_DISABLED"),
            InvalidJson => (400, "INVALID_JSON"),
            PayloadTooLarge => (413, "PAYLOAD_TOO_LARGE"),
            Conflict => (409, "CONFLICT"),
            TooManyJobs => (429, "TOO_MANY_JOBS"),
            ShuttingDown => (503, "SHUTTING_DOWN"),
            NotCancellable => (409, "NOT_CANCELLABLE"),
            MethodNotAllowed => (405, "METHOD_NOT_ALLOWED"),
            RouteNotFound => (404, "ROUTE_NOT_FOUND"),
        }
    }

    #[tokio::test]
    async fn server_codes_have_their_status() {
        for code in ServerErrorCode::ALL {
            let (got, body) = render(ApiError::server(code, "m")).await;
            let (status, name) = expected(code);
            assert_eq!((got, body["error"]["code"].as_str()), (status, Some(name)));
        }
    }

    #[test]
    fn all_lists_every_class_once() {
        let schema = serde_json::to_value(schemars::schema_for!(ServerErrorCode)).unwrap();
        let declared: Vec<&str> = schema["enum"]
            .as_array()
            .unwrap_or_else(|| panic!("no enum in {schema}"))
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let listed: Vec<&str> = ServerErrorCode::ALL
            .iter()
            .map(|&c| expected(c).1)
            .collect();
        assert_eq!(listed, declared);
    }

    #[tokio::test]
    async fn invalid_input_names_its_field() {
        let (status, body) = render(ApiError::invalid_input("limit", "too big")).await;
        assert_eq!(status, 400);
        assert_eq!(body["error"]["field"], "limit");
    }
}
