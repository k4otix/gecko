//! The typed route registry: one call adds an axum route and its OpenAPI operation,
//! with the request and response types read from the handler's signature.

mod checked;
#[cfg(all(test, feature = "cyber"))]
mod contract_tests;
mod describe;
mod document;

use axum::Router;
use axum::handler::Handler;
use axum::http::Method;
use axum::routing::{MethodFilter, on};

pub use checked::Gate;
pub use describe::{DescribeHandler, DescribeInput, DescribeOutput};
pub use document::{DocBuilder, Op, OpenApi, Operation, ParamIn, Schemas, error_status};

use crate::state::AppState;

/// Routes and their OpenAPI operations, built by the same registration calls.
pub struct ApiRouter {
    router: Router<AppState>,
    doc: DocBuilder,
    routes: Vec<(Method, &'static str)>,
}

/// A finished registry: the router, its document and every registered route.
pub struct Finished {
    pub router: Router<AppState>,
    pub doc: OpenApi,
    /// Every method and path registered, in registration order.
    pub routes: Vec<(Method, &'static str)>,
}

impl Default for ApiRouter {
    fn default() -> Self {
        ApiRouter::new()
    }
}

impl ApiRouter {
    /// An empty registry.
    pub fn new() -> ApiRouter {
        ApiRouter {
            router: Router::new(),
            doc: DocBuilder::default(),
            routes: Vec::new(),
        }
    }

    /// Registers `handler` for `GET path`.
    pub fn get<H, T, D>(self, path: &'static str, op: Op, handler: H) -> Self
    where
        H: Handler<T, AppState> + DescribeHandler<D>,
        T: 'static,
    {
        self.register(Method::GET, MethodFilter::GET, path, op, handler)
    }

    /// Registers `handler` for `POST path`.
    pub fn post<H, T, D>(self, path: &'static str, op: Op, handler: H) -> Self
    where
        H: Handler<T, AppState> + DescribeHandler<D>,
        T: 'static,
    {
        self.register(Method::POST, MethodFilter::POST, path, op, handler)
    }

    /// Registers `handler` for `DELETE path`.
    pub fn delete<H, T, D>(self, path: &'static str, op: Op, handler: H) -> Self
    where
        H: Handler<T, AppState> + DescribeHandler<D>,
        T: 'static,
    {
        self.register(Method::DELETE, MethodFilter::DELETE, path, op, handler)
    }

    fn register<H, T, D>(
        mut self,
        method: Method,
        filter: MethodFilter,
        path: &'static str,
        op: Op,
        handler: H,
    ) -> Self
    where
        H: Handler<T, AppState> + DescribeHandler<D>,
        T: 'static,
    {
        let mut operation = Operation::default();
        <H as DescribeHandler<D>>::describe(&mut operation, self.doc.schemas());
        let checked = checked::Checked {
            inner: handler,
            allowed: operation.query_names().into(),
            gates: operation.gates().into(),
        };
        self.doc.add(&method, path, op, operation);
        self.router = self.router.route(path, on(filter, checked));
        self.routes.push((method, path));
        self
    }

    /// The router, the document and the route list.
    pub fn finish(self) -> Finished {
        Finished {
            router: self.router,
            doc: self.doc.finish(),
            routes: self.routes,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use axum::body::Body;
    use axum::extract::{FromRequestParts, Path, State};
    use axum::http::request::Parts;
    use axum::http::{Method, Request};
    use gecko_runtime::doctor::DoctorOpts;
    use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, TlsMode};
    use schemars::JsonSchema;
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;
    use crate::config::ServerConfig;
    use crate::error::ApiError;
    use crate::extract::{ApiJson, ApiQuery, ApiResult};
    use crate::state::AppState;
    use crate::token::resolve_token;

    /// A path parameter `{id}`, documented the way the database extractors are.
    struct ThingId(String);

    impl<S: Send + Sync> FromRequestParts<S> for ThingId {
        type Rejection = ApiError;

        async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
            Path::<String>::from_request_parts(parts, state)
                .await
                .map(|Path(id)| ThingId(id))
                .map_err(|_| ApiError::invalid_input("id", "bad id"))
        }
    }

    impl DescribeInput for ThingId {
        fn describe(op: &mut Operation, _schemas: &mut Schemas) {
            op.add_parameter("id", ParamIn::Path, true, json!({"type": "string"}));
        }
    }

    #[derive(Deserialize, JsonSchema)]
    #[allow(dead_code)]
    struct ListQuery {
        kind: String,
        limit: Option<u32>,
    }

    #[derive(Serialize, Deserialize, JsonSchema)]
    #[serde(rename_all = "kebab-case")]
    enum Color {
        DeepRed,
        Blue,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct NewThing {
        name: String,
        color: Color,
    }

    #[derive(Serialize, JsonSchema)]
    struct Thing {
        id: String,
        color: Color,
    }

    fn thing(id: &str) -> Thing {
        Thing {
            id: id.to_string(),
            color: Color::DeepRed,
        }
    }

    async fn list_things(
        State(_): State<AppState>,
        ApiQuery(q): ApiQuery<ListQuery>,
    ) -> ApiResult<Vec<Thing>> {
        Ok(ApiJson(vec![thing(&q.kind)]))
    }

    async fn create_thing(
        State(_): State<AppState>,
        ApiJson(body): ApiJson<NewThing>,
    ) -> ApiResult<Thing> {
        Ok(ApiJson(thing(&body.name)))
    }

    async fn get_thing(ThingId(id): ThingId) -> ApiResult<Thing> {
        Ok(ApiJson(thing(&id)))
    }

    async fn delete_thing(ThingId(id): ThingId) -> ApiResult<Thing> {
        Ok(ApiJson(thing(&id)))
    }

    async fn ping() -> ApiResult<Thing> {
        Ok(ApiJson(thing("ping")))
    }

    const LIST: Op = Op {
        id: "list_things",
        summary: "List things",
        tag: "things",
        errors: &["INVALID_INPUT"],
    };
    const CREATE: Op = Op {
        id: "create_thing",
        summary: "Create a thing",
        tag: "things",
        errors: &["INVALID_JSON", "CONFLICT"],
    };
    const GET: Op = Op {
        id: "get_thing",
        summary: "Read a thing",
        tag: "things",
        errors: &["NOT_FOUND", "INVALID_INPUT"],
    };
    const DELETE: Op = Op {
        id: "delete_thing",
        summary: "Delete a thing",
        tag: "things",
        errors: &[],
    };
    const PING: Op = Op {
        id: "ping",
        summary: "Ping",
        tag: "system",
        errors: &[],
    };

    fn api() -> ApiRouter {
        ApiRouter::new()
            .get("/api/v0/things", LIST, list_things)
            .post("/api/v0/things", CREATE, create_thing)
            .get("/api/v0/things/{id}", GET, get_thing)
            .delete("/api/v0/things/{id}", DELETE, delete_thing)
            .get("/api/v0/ping", PING, ping)
    }

    fn doc() -> Value {
        api().finish().doc.as_json().clone()
    }

    fn state() -> AppState {
        let conn = ConnectionOpts {
            address: Some("127.0.0.1:1".into()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        };
        let rt = GeckoRuntime::new(GeckoConfig::default(), conn.clone());
        let cfg = ServerConfig::default();
        let (token, _) =
            resolve_token(Some("0123456789abcdef0123456789abcdef"), &cfg, None, 0).unwrap();
        let doctor = DoctorOpts {
            config_path: PathBuf::from("/nonexistent/gecko.toml"),
            conn,
            only: None,
        };
        AppState::new(rt, cfg, token, 7429, doctor)
    }

    #[test]
    fn document_lists_paths_with_operation_ids() {
        let doc = doc();
        assert_eq!(doc["openapi"], "3.1.0");
        assert_eq!(
            doc["info"],
            json!({"title": "gecko-server", "version": "v0"})
        );
        assert_eq!(doc["servers"], json!([{"url": "http://127.0.0.1:7429"}]));
        assert_eq!(
            doc["components"]["securitySchemes"]["bearer"],
            json!({"type": "http", "scheme": "bearer"})
        );
        assert_eq!(doc["security"], json!([{"bearer": []}]));
        let paths = &doc["paths"];
        let ids = [
            ("/api/v0/things", "get", "list_things"),
            ("/api/v0/things", "post", "create_thing"),
            ("/api/v0/things/{id}", "get", "get_thing"),
            ("/api/v0/things/{id}", "delete", "delete_thing"),
            ("/api/v0/ping", "get", "ping"),
        ];
        for (path, method, id) in ids {
            let op = &paths[path][method];
            assert_eq!(op["operationId"], id, "{method} {path}");
            assert!(op["summary"].is_string(), "{method} {path}");
            assert!(op["tags"].is_array(), "{method} {path}");
        }
        assert_eq!(paths.as_object().unwrap().len(), 3);
        assert_eq!(paths["/api/v0/ping"]["get"]["tags"], json!(["system"]));
    }

    #[test]
    fn query_struct_becomes_parameters() {
        let doc = doc();
        let params = doc["paths"]["/api/v0/things"]["get"]["parameters"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(params.len(), 2, "{params:?}");
        let by_name = |name: &str| params.iter().find(|p| p["name"] == name).unwrap().clone();
        let kind = by_name("kind");
        assert_eq!(
            (&kind["in"], &kind["required"]),
            (&json!("query"), &json!(true))
        );
        assert_eq!(kind["schema"]["type"], "string");
        let limit = by_name("limit");
        assert_eq!(
            (&limit["in"], &limit["required"]),
            (&json!("query"), &json!(false))
        );
        assert!(
            doc["components"]["schemas"].get("ListQuery").is_none(),
            "a query struct is reflected inline, not as a component"
        );

        let path_params = &doc["paths"]["/api/v0/things/{id}"]["get"]["parameters"];
        assert_eq!(
            path_params,
            &json!([{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}])
        );
    }

    #[test]
    fn body_becomes_request_body_ref() {
        let doc = doc();
        assert_eq!(
            doc["paths"]["/api/v0/things"]["post"]["requestBody"],
            json!({
                "required": true,
                "content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/NewThing"}
                }}
            })
        );
        let new_thing = &doc["components"]["schemas"]["NewThing"];
        assert_eq!(new_thing["additionalProperties"], false);
        assert!(
            doc["paths"]["/api/v0/things"]["get"]
                .get("requestBody")
                .is_none()
        );
    }

    #[test]
    fn response_refs_component_schema() {
        let doc = doc();
        let ok = &doc["paths"]["/api/v0/things/{id}"]["get"]["responses"]["200"];
        assert_eq!(
            ok["content"]["application/json"]["schema"],
            json!({"$ref": "#/components/schemas/Thing"})
        );
        assert!(ok["description"].is_string());
        let schemas = &doc["components"]["schemas"];
        assert_eq!(schemas["Thing"]["type"], "object");
        assert_eq!(schemas["Color"]["enum"], json!(["deep-red", "blue"]));
        let list = &doc["paths"]["/api/v0/things"]["get"]["responses"]["200"];
        assert_eq!(
            list["content"]["application/json"]["schema"]["items"],
            json!({"$ref": "#/components/schemas/Thing"})
        );
    }

    #[test]
    fn errors_become_responses() {
        let doc = doc();
        let responses = &doc["paths"]["/api/v0/things/{id}"]["get"]["responses"];
        let expected = [
            ("400", "INVALID_INPUT"),
            ("401", "UNAUTHORIZED"),
            ("403", "FORBIDDEN_HOST, FORBIDDEN_ORIGIN"),
            ("404", "NOT_FOUND"),
            ("413", "PAYLOAD_TOO_LARGE"),
            ("500", "INTERNAL"),
            ("503", "TYPEDB_UNREACHABLE"),
        ];
        for (status, codes) in expected {
            let r = &responses[status];
            assert_eq!(r["description"], codes, "{status}");
            assert_eq!(
                r["content"]["application/json"]["schema"],
                json!({"$ref": "#/components/schemas/ApiErrorBody"}),
                "{status}"
            );
        }
        assert_eq!(responses.as_object().unwrap().len(), expected.len() + 1);

        let create = &doc["paths"]["/api/v0/things"]["post"]["responses"];
        assert_eq!(create["400"]["description"], "INVALID_INPUT, INVALID_JSON");
        assert_eq!(create["409"]["description"], "CONFLICT");
        assert!(doc["components"]["schemas"]["ApiErrorBody"].is_object());
    }

    #[test]
    fn error_names_are_real_codes() {
        assert_eq!(error_status("INVALID_INPUT"), Some(400));
        assert_eq!(error_status("TYPEDB_UNREACHABLE"), Some(503));
        assert_eq!(error_status("CONFLICT"), Some(409));
        assert_eq!(error_status("SCHEMA_MISSING"), Some(409));
        assert_eq!(error_status("UNAUTHORIZED"), Some(401));
        assert_eq!(error_status("INVALID_INPT"), None);
        assert_eq!(error_status("invalid_input"), None);
        assert_eq!(error_status("InvalidInput"), None);

        for op in [LIST, CREATE, GET, DELETE, PING] {
            for name in op.errors {
                assert!(error_status(name).is_some(), "{name}");
            }
        }

        const TYPO: Op = Op {
            id: "typo",
            summary: "Typo",
            tag: "things",
            errors: &["NOT_FOUN"],
        };
        let refused = std::panic::catch_unwind(|| {
            ApiRouter::new().get("/api/v0/typo", TYPO, ping).finish();
        });
        let message = refused.expect_err("an unknown error name must be refused");
        let message = message
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(message.contains("NOT_FOUN"), "{message}");
    }

    #[test]
    fn document_is_byte_stable() {
        let a = api().finish().doc.to_pretty_json();
        let b = api().finish().doc.to_pretty_json();
        assert_eq!(a, b);
        assert!(a.ends_with("}\n"));
        assert!(a.starts_with("{\n  \""));
        let reparsed: Value = serde_json::from_str(&a).unwrap();
        assert_eq!(reparsed, doc());
    }

    fn walk<'a>(value: &'a Value, path: &str, out: &mut Vec<(String, &'a Value)>) {
        match value {
            Value::Object(map) => {
                for (k, v) in map {
                    out.push((format!("{path}/{k}"), v));
                    walk(v, &format!("{path}/{k}"), out);
                }
            }
            Value::Array(items) => {
                for (i, v) in items.iter().enumerate() {
                    walk(v, &format!("{path}/{i}"), out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn no_defs_remain() {
        let doc = doc();
        let mut all = Vec::new();
        walk(&doc, "", &mut all);
        let schemas = doc["components"]["schemas"].as_object().unwrap();
        let mut refs = 0;
        for (path, value) in all {
            assert!(!path.ends_with("/$defs"), "{path}");
            if path.ends_with("/$ref") {
                let target = value.as_str().unwrap();
                let name = target
                    .strip_prefix("#/components/schemas/")
                    .unwrap_or_else(|| panic!("{path} -> {target}"));
                assert!(schemas.contains_key(name), "{path} -> {target}");
                refs += 1;
            }
        }
        assert!(refs > 0);
    }

    mod response_side {
        #[derive(serde::Serialize, schemars::JsonSchema)]
        pub struct Same {
            pub x: String,
        }
    }

    mod other_response_side {
        #[derive(serde::Serialize, schemars::JsonSchema)]
        pub struct Same {
            pub z: bool,
        }
    }

    async fn other_same_out() -> ApiResult<other_response_side::Same> {
        Ok(ApiJson(other_response_side::Same { z: true }))
    }

    #[test]
    #[should_panic(expected = "schemas `Same` and `Same2`")]
    fn same_named_types_on_one_side_panic() {
        const A: Op = Op {
            id: "same_a",
            summary: "A",
            tag: "t",
            errors: &[],
        };
        const B: Op = Op {
            id: "same_b",
            summary: "B",
            tag: "t",
            errors: &[],
        };
        ApiRouter::new()
            .get("/a", A, same_out)
            .get("/b", B, other_same_out)
            .finish();
    }

    mod request_side {
        #[derive(serde::Deserialize, schemars::JsonSchema)]
        #[allow(dead_code)]
        pub struct Same {
            pub y: u32,
        }
    }

    async fn same_out() -> ApiResult<response_side::Same> {
        Ok(ApiJson(response_side::Same { x: String::new() }))
    }

    async fn same_in(ApiJson(_): ApiJson<request_side::Same>) -> ApiResult<Thing> {
        Ok(ApiJson(thing("x")))
    }

    #[test]
    #[should_panic(expected = "Same")]
    fn conflicting_schema_names_panic() {
        const OUT: Op = Op {
            id: "same_out",
            summary: "Out",
            tag: "t",
            errors: &[],
        };
        const IN: Op = Op {
            id: "same_in",
            summary: "In",
            tag: "t",
            errors: &[],
        };
        ApiRouter::new()
            .get("/out", OUT, same_out)
            .post("/in", IN, same_in)
            .finish();
    }

    #[tokio::test]
    async fn router_serves_what_document_lists() {
        let finished = api().finish();
        let router = finished.router.with_state(state());
        let doc = finished.doc.as_json();
        let mut served = 0;
        for (path, item) in doc["paths"].as_object().unwrap() {
            for method in item.as_object().unwrap().keys() {
                let documents_kind = item[method]["parameters"]
                    .as_array()
                    .is_some_and(|ps| ps.iter().any(|p| p["name"] == "kind"));
                let query = if documents_kind { "?kind=k" } else { "" };
                let uri = format!("{}{query}", path.replace("{id}", "x"));
                let mut req = Request::builder()
                    .method(Method::from_bytes(method.to_uppercase().as_bytes()).unwrap())
                    .uri(uri);
                let body = if method == "post" {
                    req = req.header("content-type", "application/json");
                    Body::from(r#"{"name":"n","color":"blue"}"#)
                } else {
                    Body::empty()
                };
                let res = router
                    .clone()
                    .oneshot(req.body(body).unwrap())
                    .await
                    .unwrap();
                assert_eq!(res.status().as_u16(), 200, "{method} {path}");
                served += 1;
            }
        }
        assert_eq!(served, 5);
    }

    #[test]
    fn finished_routes_list_every_registration() {
        let routes = api().finish().routes;
        assert_eq!(
            routes,
            vec![
                (Method::GET, "/api/v0/things"),
                (Method::POST, "/api/v0/things"),
                (Method::GET, "/api/v0/things/{id}"),
                (Method::DELETE, "/api/v0/things/{id}"),
                (Method::GET, "/api/v0/ping"),
            ]
        );
    }
}
