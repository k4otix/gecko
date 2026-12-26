//! The tool's TypeQL. Every value travels as a typed parameter; labels are part of a query's
//! text, and one that comes from a database or a file has passed
//! [`is_schema_label`](gecko_extension_api::is_schema_label).

use gecko_extension_api::{DateTime, EpistemicError, GraphReader, GraphValue, GraphWrite};
use serde_json::Value;

pub(crate) mod new;
pub(crate) mod old;

/// Collects a query's parameters, keeping their declarations, names and values in step.
#[derive(Default)]
struct Params {
    names: Vec<String>,
    decls: Vec<String>,
    row: Vec<GraphValue>,
}

impl Params {
    fn value(mut self, name: &str, value: GraphValue) -> Self {
        let ty = match &value {
            GraphValue::String(_) => "string".to_owned(),
            GraphValue::Datetime(_) | GraphValue::WriteStamp => "datetime".to_owned(),
            GraphValue::Double(_) => "double".to_owned(),
            GraphValue::Long(_) => "integer".to_owned(),
            GraphValue::Boolean(_) => "boolean".to_owned(),
            GraphValue::Vector(v) => format!("vector({}, \"float32\")", v.len()),
        };
        self.names.push(name.to_owned());
        self.decls.push(format!("${name}: {ty}"));
        self.row.push(value);
        self
    }

    fn string(self, name: &str, value: &str) -> Self {
        self.value(name, GraphValue::String(value.to_owned()))
    }

    fn datetime(self, name: &str, value: DateTime) -> Self {
        self.value(name, GraphValue::Datetime(value))
    }

    fn query(&self, body: &str) -> String {
        if self.decls.is_empty() {
            body.to_owned()
        } else {
            format!("given {};\n{body}", self.decls.join(", "))
        }
    }

    /// A write that must match exactly one row.
    fn write(self, body: &str) -> GraphWrite {
        GraphWrite::single(self.query(body), self.names, self.row).expecting(1)
    }

    fn read(self, body: &str) -> Read {
        Read {
            query: self.query(body),
            vars: self.names,
            rows: vec![self.row],
        }
    }
}

/// A read query with its parameters.
pub(crate) struct Read {
    query: String,
    vars: Vec<String>,
    rows: Vec<Vec<GraphValue>>,
}

impl Read {
    pub(crate) async fn run(&self, reader: &dyn GraphReader) -> Result<Vec<Value>, EpistemicError> {
        match self.rows.as_slice() {
            [row] => reader.read(&self.query, &self.vars, row).await,
            rows => reader.read_rows(&self.query, &self.vars, rows).await,
        }
    }
}
