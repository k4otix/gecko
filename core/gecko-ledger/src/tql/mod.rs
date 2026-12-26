//! The ledger's TypeQL, one file per area. Every value travels as a typed parameter; the
//! only text a builder puts together is structure, such as how many sources a derivation
//! has.

use gecko_extension_api::{DateTime, GraphReader, GraphValue, GraphWrite};
use serde_json::Value;

use crate::Result;

pub(crate) mod edges;
pub(crate) mod end;
pub(crate) mod head;
pub(crate) mod index;
pub(crate) mod items;
pub(crate) mod links;
pub(crate) mod reads;
pub(crate) mod recall;
pub(crate) mod run;
pub(crate) mod undermined;

/// The match clause requiring item `var` to be visible to the actor in parameter `$aid`.
/// Each use in one query needs its own `tag`.
pub(crate) fn visible_to_actor(var: &str, tag: &str) -> String {
    gecko_extension_api::visibility::visible_to_actor(var, tag, "aid")
}

/// Collects a query's parameters, keeping their declarations, names and values in step.
#[derive(Default)]
pub(crate) struct Params {
    names: Vec<String>,
    decls: Vec<String>,
    row: Vec<GraphValue>,
}

impl Params {
    fn add(mut self, name: &str, ty: &str, value: GraphValue) -> Self {
        self.names.push(name.to_string());
        self.decls.push(format!("${name}: {ty}"));
        self.row.push(value);
        self
    }

    pub(crate) fn string(self, name: &str, value: impl Into<String>) -> Self {
        self.add(name, "string", GraphValue::String(value.into()))
    }

    pub(crate) fn datetime(self, name: &str, value: DateTime) -> Self {
        self.add(name, "datetime", GraphValue::Datetime(value))
    }

    /// The write stamp of the batch.
    pub(crate) fn stamp(self, name: &str) -> Self {
        self.add(name, "datetime", GraphValue::WriteStamp)
    }

    pub(crate) fn double(self, name: &str, value: f64) -> Self {
        self.add(name, "double", GraphValue::Double(value))
    }

    pub(crate) fn integer(self, name: &str, value: i64) -> Self {
        self.add(name, "integer", GraphValue::Long(value))
    }

    /// A value whose type only its variant tells.
    pub(crate) fn value(self, name: &str, value: GraphValue) -> Self {
        let ty = match &value {
            GraphValue::String(_) => "string",
            GraphValue::Datetime(_) | GraphValue::WriteStamp => "datetime",
            GraphValue::Double(_) => "double",
            GraphValue::Long(_) => "integer",
            GraphValue::Boolean(_) => "boolean",
            GraphValue::Vector(vector) => return self.vector(name, vector.clone()),
        };
        self.add(name, ty, value)
    }

    pub(crate) fn vector(self, name: &str, value: Vec<f32>) -> Self {
        let ty = format!("vector({}, \"float32\")", value.len());
        self.add(name, &ty, GraphValue::Vector(value))
    }

    /// The query of `body` behind the declarations of every parameter.
    fn query(&self, body: &str) -> String {
        if self.decls.is_empty() {
            body.to_string()
        } else {
            format!("given {};\n{body}", self.decls.join(", "))
        }
    }

    pub(crate) fn write(self, body: &str) -> GraphWrite {
        GraphWrite::single(self.query(body), self.names, self.row)
    }

    pub(crate) fn read(self, body: &str) -> Read {
        Read {
            query: self.query(body),
            rows: vec![self.row],
            vars: self.names,
        }
    }

    /// A read whose `body` calls `functions`, which the query itself declares.
    pub(crate) fn read_with(self, functions: &str, body: &str) -> Read {
        let read = self.read(body);
        Read {
            query: format!("{functions}{}", read.query),
            ..read
        }
    }

    /// A read that runs `body` once for each of `values`, bound to the string parameter
    /// `name`. Its documents come in no order.
    pub(crate) fn read_each(
        self,
        name: &str,
        values: impl IntoIterator<Item = String>,
        body: &str,
    ) -> Read {
        let shared = self.row.clone();
        let read = self.string(name, "").read(body);
        let rows = values
            .into_iter()
            .map(|value| {
                let mut row = shared.clone();
                row.push(GraphValue::String(value));
                row
            })
            .collect();
        Read { rows, ..read }
    }
}

/// A read query with its parameters.
pub(crate) struct Read {
    query: String,
    vars: Vec<String>,
    rows: Vec<Vec<GraphValue>>,
}

impl Read {
    pub(crate) async fn run(&self, reader: &(impl GraphReader + ?Sized)) -> Result<Vec<Value>> {
        match self.rows.as_slice() {
            [row] => reader.read(&self.query, &self.vars, row).await,
            rows => reader.read_rows(&self.query, &self.vars, rows).await,
        }
    }
}
