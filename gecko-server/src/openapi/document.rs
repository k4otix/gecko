//! The OpenAPI 3.1 document: operations, the schema generators, and the assembly
//! of paths and components into byte-stable JSON.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::Method;
use gecko_runtime::ErrorCode;
use schemars::JsonSchema;
use schemars::generate::{SchemaGenerator, SchemaSettings};
use serde_json::{Value, json};

use super::describe::without_null;
use crate::error::{ApiErrorBody, ServerErrorCode};

/// Where the JSON Schema references of every generated type point.
const COMPONENTS_PATH: &str = "#/components/schemas/";

/// Error codes every operation can answer with, whatever its handler does.
const EVERY_OPERATION_ERRORS: &[&str] = &[
    "UNAUTHORIZED",
    "FORBIDDEN_HOST",
    "FORBIDDEN_ORIGIN",
    "PAYLOAD_TOO_LARGE",
    "INVALID_INPUT",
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
    /// The route's feature gates, in handler-argument order; not part of the document.
    gates: Vec<super::checked::Gate>,
}

impl Operation {
    /// Records a feature gate the registry runs before the route's query-key check.
    pub fn add_gate(&mut self, gate: super::checked::Gate) {
        self.gates.push(gate);
    }

    /// The route's feature gates, in the order they were recorded.
    pub(crate) fn gates(&self) -> Vec<super::checked::Gate> {
        self.gates.clone()
    }

    /// The names of the query parameters this operation documents.
    pub fn query_names(&self) -> Vec<String> {
        self.parameters
            .iter()
            .filter(|p| p["in"] == "query")
            .filter_map(|p| p["name"].as_str().map(str::to_string))
            .collect()
    }

    /// Documents a parameter named `name` read from `location`. The schema's `title`
    /// and `description` move to the parameter's own `description`, where clients
    /// and documentation tools read it.
    pub fn add_parameter(
        &mut self,
        name: &str,
        location: ParamIn,
        required: bool,
        mut schema: Value,
    ) {
        let mut parameter = json!({
            "name": name,
            "in": location.as_str(),
            "required": required,
        });
        if let Some(obj) = schema.as_object_mut() {
            let text: Vec<String> = ["title", "description"]
                .into_iter()
                .filter_map(|key| obj.remove(key))
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            if !text.is_empty() {
                parameter["description"] = json!(text.join("\n\n"));
            }
        }
        parameter["schema"] = schema;
        self.parameters.push(parameter);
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

    /// Documents the response answered with `status` and no body.
    pub fn set_empty_response(&mut self, status: u16, description: &str) {
        let previous = self
            .responses
            .insert(status.to_string(), json!({ "description": description }));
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
        let mut components: BTreeMap<String, Value> = self
            .ser
            .take_definitions(true)
            .into_iter()
            .map(|(name, mut schema)| {
                absent_not_null(&mut schema);
                (name, schema)
            })
            .collect();
        let requests: BTreeMap<String, Value> = self
            .de
            .take_definitions(true)
            .into_iter()
            .map(|(name, mut schema)| {
                without_optional_defaults(&mut schema);
                (name, schema)
            })
            .collect();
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

/// Strips the null arm from every optional property of every object in a response
/// `schema`, nested ones included. The serialize contract leaves a property out of
/// `required` only when it is skipped when empty, so on the wire it is absent, never
/// null; a required property keeps its null arm.
fn absent_not_null(schema: &mut Value) {
    match schema {
        Value::Object(obj) => {
            let required: BTreeSet<String> = obj
                .get("required")
                .and_then(Value::as_array)
                .map(|names| {
                    names
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(Value::Object(properties)) = obj.get_mut("properties") {
                for (name, property) in properties.iter_mut() {
                    if !required.contains(name) {
                        *property = without_null(std::mem::take(property));
                    }
                }
            }
            for value in obj.values_mut() {
                absent_not_null(value);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(absent_not_null),
        _ => {}
    }
}

/// Strips `default` from every optional property of every object in a request
/// `schema`, nested ones included: a property's optionality is its absence from
/// `required`, and its description states what an absent value means.
fn without_optional_defaults(schema: &mut Value) {
    match schema {
        Value::Object(obj) => {
            let required: BTreeSet<String> = obj
                .get("required")
                .and_then(Value::as_array)
                .map(|names| {
                    names
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(Value::Object(properties)) = obj.get_mut("properties") {
                for (name, property) in properties.iter_mut() {
                    if !required.contains(name)
                        && let Some(property) = property.as_object_mut()
                    {
                        property.remove("default");
                    }
                }
            }
            for value in obj.values_mut() {
                without_optional_defaults(value);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(without_optional_defaults),
        _ => {}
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
    /// A `{param}` placeholder in `path` without an `in: path` parameter, or the
    /// reverse, panics too.
    pub fn add(&mut self, method: &Method, path: &'static str, op: Op, mut operation: Operation) {
        let placeholders: BTreeSet<&str> = path
            .split('/')
            .filter_map(|segment| segment.strip_prefix('{')?.strip_suffix('}'))
            .collect();
        let documented: BTreeSet<&str> = operation
            .parameters
            .iter()
            .filter(|p| p["in"] == "path")
            .filter_map(|p| p["name"].as_str())
            .collect();
        assert!(
            placeholders == documented,
            "{method} {path}: path placeholders {placeholders:?} differ from its documented \
             path parameters {documented:?}"
        );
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
            "info": { "title": "gecko-server", "version": "v1" },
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

#[cfg(test)]
mod tests {
    use schemars::JsonSchema;
    use serde::{Deserialize, Serialize};
    use serde_json::json;

    use super::*;

    #[derive(Serialize, JsonSchema)]
    struct Reply {
        #[serde(skip_serializing_if = "Option::is_none")]
        absent: Option<String>,
        nullable: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nested: Option<Inner>,
    }

    #[derive(Serialize, JsonSchema)]
    struct Inner {
        #[serde(skip_serializing_if = "Option::is_none")]
        count: Option<u32>,
    }

    #[derive(Deserialize, JsonSchema)]
    #[allow(dead_code)]
    struct Ask {
        #[serde(default)]
        maybe: Option<String>,
    }

    fn components_of(builder: impl FnOnce(&mut DocBuilder)) -> Value {
        let mut doc = DocBuilder::default();
        builder(&mut doc);
        doc.finish().as_json()["components"]["schemas"].clone()
    }

    #[test]
    fn optional_response_properties_are_not_nullable() {
        let components = components_of(|doc| {
            doc.schemas().response::<Reply>();
        });
        let reply = &components["Reply"]["properties"];
        assert_eq!(reply["absent"], json!({"type": "string"}), "{reply}");
        assert_eq!(reply["nullable"], json!({"type": ["string", "null"]}));
        assert_eq!(
            reply["nested"],
            json!({"$ref": "#/components/schemas/Inner"})
        );
        assert_eq!(
            components["Inner"]["properties"]["count"]["type"],
            json!("integer")
        );
    }

    #[test]
    fn optional_request_properties_stay_nullable() {
        let components = components_of(|doc| {
            doc.schemas().request::<Ask>();
        });
        let maybe = &components["Ask"]["properties"]["maybe"];
        assert_eq!(maybe["type"], json!(["string", "null"]), "{maybe}");
    }

    fn add_with_path_params(path: &'static str, params: &[&str]) {
        let mut op = Operation::default();
        for name in params {
            op.add_parameter(name, ParamIn::Path, true, json!({"type": "string"}));
        }
        DocBuilder::default().add(
            &Method::GET,
            path,
            Op {
                id: "t",
                summary: "t",
                tag: "t",
                errors: &[],
            },
            op,
        );
    }

    #[test]
    fn path_placeholders_match_path_parameters() {
        add_with_path_params("/dbs/{db}/things/{id}", &["db", "id"]);
    }

    #[test]
    #[should_panic(expected = "/dbs/{db}/things/{id}")]
    fn a_placeholder_without_a_parameter_panics() {
        add_with_path_params("/dbs/{db}/things/{id}", &["db"]);
    }

    #[test]
    #[should_panic(expected = "/dbs/{db}")]
    fn a_path_parameter_without_a_placeholder_panics() {
        add_with_path_params("/dbs/{db}", &["db", "id"]);
    }

    #[test]
    fn a_parameter_description_moves_out_of_its_schema() {
        let mut op = Operation::default();
        op.add_parameter(
            "q",
            ParamIn::Query,
            false,
            json!({"title": "Q.", "description": "More.", "type": "string"}),
        );
        assert_eq!(
            op.parameters[0],
            json!({
                "name": "q",
                "in": "query",
                "required": false,
                "description": "Q.\n\nMore.",
                "schema": {"type": "string"},
            })
        );
    }
}
