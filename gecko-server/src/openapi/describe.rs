//! How handler arguments and outputs document themselves, and the trait that reads
//! them off a handler's signature.

use std::future::Future;

use axum::extract::State;
use schemars::JsonSchema;
use serde_json::Value;

use super::document::{Operation, ParamIn, Schemas};
use crate::error::ApiError;
use crate::extract::{ApiJson, ApiQuery};
use crate::jobs::{Accepted, JobEvent};
use crate::routes::jobs::JobEventStream;
use crate::state::AppState;

/// A handler argument that documents what it reads from the request.
pub trait DescribeInput {
    fn describe(op: &mut Operation, schemas: &mut Schemas);
}

/// A handler output that documents its success response.
pub trait DescribeOutput {
    fn describe(op: &mut Operation, schemas: &mut Schemas);
}

/// A handler whose arguments `D` and output document its operation.
pub trait DescribeHandler<D> {
    fn describe(op: &mut Operation, schemas: &mut Schemas);
}

impl DescribeInput for State<AppState> {
    fn describe(_op: &mut Operation, _schemas: &mut Schemas) {}
}

impl<T: JsonSchema> DescribeInput for ApiJson<T> {
    fn describe(op: &mut Operation, schemas: &mut Schemas) {
        let schema = schemas.request::<T>();
        op.set_request_body("application/json", schema);
    }
}

impl<T: JsonSchema> DescribeInput for ApiQuery<T> {
    fn describe(op: &mut Operation, schemas: &mut Schemas) {
        let schema = schemas.request_inline::<T>();
        for key in ["anyOf", "oneOf", "allOf"] {
            assert!(
                schema.get(key).is_none(),
                "query type `{}` has a top-level `{key}`, so its parameters cannot be \
                 listed one by one; make it a plain struct with named fields",
                T::schema_name()
            );
        }
        let required: Vec<&str> = schema
            .get("required")
            .and_then(Value::as_array)
            .map(|names| names.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let properties = schema
            .get("properties")
            .and_then(Value::as_object)
            .unwrap_or_else(|| {
                panic!(
                    "query type `{}` must be a struct with named fields",
                    T::schema_name()
                )
            });
        for (name, property) in properties {
            let is_required = required.contains(&name.as_str());
            op.add_parameter(
                name,
                ParamIn::Query,
                is_required,
                without_null(property.clone()),
            );
        }
    }
}

/// `schema` without its null arm, since a query string cannot carry null; an
/// optional parameter's optionality is its `required: false`.
pub(super) fn without_null(mut schema: Value) -> Value {
    let Some(obj) = schema.as_object_mut() else {
        return schema;
    };
    if obj.get("default") == Some(&Value::Null) {
        obj.remove("default");
    }
    if let Some(Value::Array(types)) = obj.get_mut("type") {
        types.retain(|t| t != "null");
        if let [only] = types.as_slice() {
            let only = only.clone();
            obj.insert("type".into(), only);
        }
    }
    if let Some(Value::Array(values)) = obj.get_mut("enum") {
        values.retain(|v| !v.is_null());
    }
    for key in ["anyOf", "oneOf"] {
        let Some(Value::Array(arms)) = obj.get_mut(key) else {
            continue;
        };
        arms.retain(|arm| arm != &serde_json::json!({"type": "null"}));
        if let [Value::Object(only)] = arms.as_slice() {
            let only = only.clone();
            obj.remove(key);
            for (k, v) in only {
                obj.entry(k).or_insert(v);
            }
        }
    }
    schema
}

impl<T: JsonSchema> DescribeOutput for Result<ApiJson<T>, ApiError> {
    fn describe(op: &mut Operation, schemas: &mut Schemas) {
        let schema = schemas.response::<T>();
        op.set_response(200, "OK", "application/json", schema);
    }
}

impl<T: JsonSchema> DescribeOutput for Result<Accepted<T>, ApiError> {
    fn describe(op: &mut Operation, schemas: &mut Schemas) {
        let schema = schemas.response::<T>();
        op.set_response(202, "Accepted", "application/json", schema);
    }
}

impl DescribeOutput for Result<JobEventStream, ApiError> {
    fn describe(op: &mut Operation, schemas: &mut Schemas) {
        let schema = schemas.response::<JobEvent>();
        op.set_response(200, "OK", "text/event-stream", schema);
    }
}

macro_rules! impl_describe_handler {
    ($($arg:ident),*) => {
        impl<F, Fut, $($arg,)*> DescribeHandler<($($arg,)*)> for F
        where
            F: Fn($($arg),*) -> Fut,
            Fut: Future,
            Fut::Output: DescribeOutput,
            $($arg: DescribeInput,)*
        {
            fn describe(op: &mut Operation, schemas: &mut Schemas) {
                $(<$arg as DescribeInput>::describe(op, schemas);)*
                <Fut::Output as DescribeOutput>::describe(op, schemas);
            }
        }
    };
}

impl_describe_handler!();
impl_describe_handler!(A1);
impl_describe_handler!(A1, A2);
impl_describe_handler!(A1, A2, A3);
impl_describe_handler!(A1, A2, A3, A4);

#[cfg(test)]
mod tests {
    use axum::http::Method;
    use gecko_runtime::KebabEntrenchment;
    use schemars::JsonSchema;
    use serde_json::{Value, json};

    use super::*;
    use crate::openapi::document::{DocBuilder, Op};

    #[derive(JsonSchema)]
    #[allow(dead_code)]
    struct OptionalQuery {
        /// A tier.
        tier: Option<KebabEntrenchment>,
        /// A name.
        name: Option<String>,
    }

    fn query_parameters() -> Vec<Value> {
        let mut builder = DocBuilder::default();
        let mut op = Operation::default();
        <ApiQuery<OptionalQuery> as DescribeInput>::describe(&mut op, builder.schemas());
        builder.add(
            &Method::GET,
            "/t",
            Op {
                id: "t",
                summary: "t",
                tag: "t",
                errors: &[],
            },
            op,
        );
        builder.finish().as_json()["paths"]["/t"]["get"]["parameters"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn parameter(params: &[Value], name: &str) -> Value {
        params
            .iter()
            .find(|p| p["name"] == name)
            .unwrap_or_else(|| panic!("no parameter {name}"))
            .clone()
    }

    #[test]
    fn optional_query_parameters_are_not_nullable() {
        let params = query_parameters();
        let tier = parameter(&params, "tier");
        assert_eq!(tier["required"], false);
        assert_eq!(tier["description"], "A tier.");
        assert_eq!(
            tier["schema"],
            json!({
                "type": "string",
                "enum": ["axiom", "user-stated", "tool-derived", "inferred", "llm"],
            }),
            "{tier}"
        );
        let name = parameter(&params, "name");
        assert_eq!(name["required"], false);
        assert_eq!(name["description"], "A name.");
        assert_eq!(name["schema"], json!({"type": "string"}), "{name}");
    }

    #[derive(JsonSchema)]
    #[allow(dead_code)]
    struct Base {
        a: Option<String>,
    }

    #[derive(JsonSchema)]
    #[allow(dead_code)]
    #[serde(untagged)]
    enum EitherQuery {
        One(Base),
        Two { b: Option<String> },
    }

    #[test]
    #[should_panic(expected = "query type `EitherQuery` has a top-level `anyOf`")]
    fn a_query_type_with_alternatives_panics() {
        let mut builder = DocBuilder::default();
        let mut op = Operation::default();
        <ApiQuery<EitherQuery> as DescribeInput>::describe(&mut op, builder.schemas());
    }

    #[test]
    fn an_accepted_job_documents_202_with_its_record() {
        let mut builder = DocBuilder::default();
        let mut op = Operation::default();
        <Result<Accepted<crate::jobs::JobRecord>, ApiError> as DescribeOutput>::describe(
            &mut op,
            builder.schemas(),
        );
        builder.add(
            &Method::POST,
            "/t",
            Op {
                id: "t",
                summary: "t",
                tag: "t",
                errors: &[],
            },
            op,
        );
        let doc = builder.finish();
        let responses = &doc.as_json()["paths"]["/t"]["post"]["responses"];
        assert_eq!(
            responses["202"]["content"]["application/json"]["schema"],
            json!({"$ref": "#/components/schemas/JobRecord"}),
            "{responses}"
        );
        assert!(responses.get("200").is_none(), "{responses}");
        assert!(doc.as_json()["components"]["schemas"]["JobRecord"].is_object());
    }

    #[test]
    fn without_null_collapses_a_nullable_reference() {
        let schema = json!({
            "description": "d",
            "anyOf": [{"$ref": "#/components/schemas/X"}, {"type": "null"}],
        });
        assert_eq!(
            without_null(schema),
            json!({"description": "d", "$ref": "#/components/schemas/X"})
        );
    }
}
