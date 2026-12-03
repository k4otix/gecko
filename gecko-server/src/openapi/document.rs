//! The OpenAPI 3.1 document: operations, the schema generators, and the assembly
//! of paths and components into byte-stable JSON.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::Method;
use gecko_runtime::ErrorCode;
use schemars::JsonSchema;
use schemars::generate::{SchemaGenerator, SchemaSettings};
use serde_json::{Value, json};

use crate::error::{ApiErrorBody, ServerErrorCode};

/// Where the JSON Schema references of every generated type point.
const COMPONENTS_PATH: &str = "#/components/schemas/";

/// Error codes every operation can answer with, whatever its handler does.
const EVERY_OPERATION_ERRORS: &[&str] = &[
    "UNAUTHORIZED",
    "FORBIDDEN_HOST",
    "FORBIDDEN_ORIGIN",
    "PAYLOAD_TOO_LARGE",
    "INTERNAL",
    "TYPEDB_UNREACHABLE",
];

/// The HTTP status of the runtime or server error code spelled `name` on the wire,
/// or `None` when no code is spelled that way.
pub fn error_status(name: &str) -> Option<u16> {
    let wire = Value::String(name.to_string());
    if let Ok(code) = serde_json::from_value::<ErrorCode>(wire.clone()) {
        return Some(code.http_status());
    }
    serde_json::from_value::<ServerErrorCode>(wire)
        .ok()
        .map(ServerErrorCode::http_status)
}

/// Where a parameter is read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamIn {
    Path,
    Query,
    Header,
}

impl ParamIn {
    fn as_str(self) -> &'static str {
        match self {
            ParamIn::Path => "path",
            ParamIn::Query => "query",
            ParamIn::Header => "header",
        }
    }
}

/// One operation as its handler's extractors and output describe it.
#[derive(Default)]
pub struct Operation {
    parameters: Vec<Value>,
    request_body: Option<Value>,
    responses: BTreeMap<String, Value>,
}

impl Operation {
    /// Documents a parameter named `name` read from `location`.
    pub fn add_parameter(&mut self, name: &str, location: ParamIn, required: bool, schema: Value) {
        self.parameters.push(json!({
            "name": name,
            "in": location.as_str(),
            "required": required,
            "schema": schema,
        }));
    }

    /// Documents the required request body. An operation has at most one.
    pub fn set_request_body(&mut self, content_type: &str, schema: Value) {
        assert!(
            self.request_body.is_none(),
            "an operation takes at most one request body"
        );
        self.request_body = Some(json!({
            "required": true,
            "content": { content_type: { "schema": schema } },
        }));
    }

    /// Documents the response answered with `status`.
    pub fn set_response(
        &mut self,
        status: u16,
        description: &str,
        content_type: &str,
        schema: Value,
    ) {
        let previous = self.responses.insert(
            status.to_string(),
            json!({
                "description": description,
                "content": { content_type: { "schema": schema } },
            }),
        );
        assert!(previous.is_none(), "response {status} is documented twice");
    }
}

/// The two schema generators: responses use the serialize contract, request bodies
/// and query parameters the deserialize contract.
pub struct Schemas {
    ser: SchemaGenerator,
    de: SchemaGenerator,
}

impl Default for Schemas {
    fn default() -> Self {
        let settings = SchemaSettings::draft2020_12().with(|s| {
            s.definitions_path = COMPONENTS_PATH.into();
        });
        Schemas {
            ser: settings.clone().for_serialize().into_generator(),
            de: settings.for_deserialize().into_generator(),
        }
    }
}

impl Schemas {
    /// A reference to (or inline schema of) `T` as a response body.
    pub fn response<T: JsonSchema + ?Sized>(&mut self) -> Value {
        self.ser.subschema_for::<T>().to_value()
    }

    /// A reference to (or inline schema of) `T` as a request body.
    pub fn request<T: JsonSchema + ?Sized>(&mut self) -> Value {
        self.de.subschema_for::<T>().to_value()
    }

    /// `T`'s own schema under the deserialize contract, never a reference, so its
    /// properties can be read one by one.
    pub fn request_inline<T: JsonSchema + ?Sized>(&mut self) -> Value {
        T::json_schema(&mut self.de).to_value()
    }

    /// Every generated type, keyed by name. A name both generators produced must have
    /// the same schema in each, else this panics naming it.
    fn into_components(mut self) -> BTreeMap<String, Value> {
        let mut components: BTreeMap<String, Value> =
            self.ser.take_definitions(true).into_iter().collect();
        let requests: BTreeMap<String, Value> =
            self.de.take_definitions(true).into_iter().collect();
        refuse_renamed(&components);
        refuse_renamed(&requests);
        for (name, schema) in requests {
            match components.get(&name) {
                Some(existing) if *existing != schema => panic!(
                    "schema `{name}` differs between requests and responses: \
                     {existing} vs {schema}"
                ),
                Some(_) => {}
                None => {
                    components.insert(name, schema);
                }
            }
        }
        refuse_renamed(&components);
        components
    }
}

/// Panics when a generator renamed a type to dodge a name collision (`Name2` beside
/// `Name`), because which type keeps the plain name would depend on registration
/// order, and a client generated from the document would silently change meaning.
fn refuse_renamed(definitions: &BTreeMap<String, Value>) {
    for name in definitions.keys() {
        let base = name.trim_end_matches(|c: char| c.is_ascii_digit());
        if base.len() < name.len() && !base.is_empty() && definitions.contains_key(base) {
            panic!(
                "schemas `{base}` and `{name}` are two types named `{base}`; \
                 give one of them a distinct schema name"
            );
        }
    }
}

/// Operation metadata a route registers alongside its handler.
#[derive(Clone, Copy, Debug)]
pub struct Op {
    /// The `operationId`.
    pub id: &'static str,
    pub summary: &'static str,
    pub tag: &'static str,
    /// Wire names of the error codes the handler can return.
    pub errors: &'static [&'static str],
}

/// The paths and schemas collected so far.
#[derive(Default)]
pub struct DocBuilder {
    paths: BTreeMap<&'static str, BTreeMap<String, Value>>,
    schemas: Schemas,
}

impl DocBuilder {
    /// The schema generators extractors and outputs describe themselves into.
    pub fn schemas(&mut self) -> &mut Schemas {
        &mut self.schemas
    }

    /// Adds `operation` at `method` `path`, with its error responses. An unknown
    /// error name, a status documented twice or a repeated method and path panics.
    pub fn add(&mut self, method: &Method, path: &'static str, op: Op, mut operation: Operation) {
        let mut by_status: BTreeMap<u16, BTreeSet<&str>> = BTreeMap::new();
        for name in op.errors.iter().chain(EVERY_OPERATION_ERRORS) {
            let status = error_status(name).unwrap_or_else(|| {
                panic!("operation `{}` names unknown error code `{name}`", op.id)
            });
            by_status.entry(status).or_default().insert(name);
        }
        let envelope = self.schemas.response::<ApiErrorBody>();
        for (status, names) in by_status {
            let description = names.into_iter().collect::<Vec<_>>().join(", ");
            operation.set_response(status, &description, "application/json", envelope.clone());
        }

        let mut object = serde_json::Map::new();
        object.insert("operationId".into(), json!(op.id));
        object.insert("summary".into(), json!(op.summary));
        object.insert("tags".into(), json!([op.tag]));
        if !operation.parameters.is_empty() {
            object.insert("parameters".into(), Value::Array(operation.parameters));
        }
        if let Some(body) = operation.request_body {
            object.insert("requestBody".into(), body);
        }
        let responses: serde_json::Map<String, Value> = operation.responses.into_iter().collect();
        object.insert("responses".into(), Value::Object(responses));

        let method_key = method.as_str().to_ascii_lowercase();
        let previous = self
            .paths
            .entry(path)
            .or_default()
            .insert(method_key, Value::Object(object));
        assert!(previous.is_none(), "{method} {path} is registered twice");
    }

    /// The finished document.
    pub fn finish(self) -> OpenApi {
        let components = self.schemas.into_components();
        OpenApi(json!({
            "openapi": "3.1.0",
            "info": { "title": "gecko-server", "version": "v0" },
            "servers": [{ "url": "http://127.0.0.1:7429" }],
            "security": [{ "bearer": [] }],
            "paths": self.paths,
            "components": {
                "schemas": components,
                "securitySchemes": {
                    "bearer": { "type": "http", "scheme": "bearer" },
                },
            },
        }))
    }
}

/// An OpenAPI 3.1 document.
#[derive(Clone, Debug, PartialEq)]
pub struct OpenApi(Value);

impl OpenApi {
    /// The document as JSON.
    pub fn as_json(&self) -> &Value {
        &self.0
    }

    /// The document pretty-printed with a two-space indent and a trailing newline.
    pub fn to_pretty_json(&self) -> String {
        let mut text =
            serde_json::to_string_pretty(&self.0).expect("a JSON value always serializes");
        text.push('\n');
        text
    }
}
