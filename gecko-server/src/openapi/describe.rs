//! How handler arguments and outputs document themselves, and the trait that reads
//! them off a handler's signature.

use std::future::Future;

use axum::extract::State;
use schemars::JsonSchema;
use serde_json::Value;

use super::document::{Operation, ParamIn, Schemas};
use crate::error::ApiError;
use crate::extract::{ApiJson, ApiQuery};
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
            op.add_parameter(name, ParamIn::Query, is_required, property.clone());
        }
    }
}

impl<T: JsonSchema> DescribeOutput for Result<ApiJson<T>, ApiError> {
    fn describe(op: &mut Operation, schemas: &mut Schemas) {
        let schema = schemas.response::<T>();
        op.set_response(200, "OK", "application/json", schema);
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
