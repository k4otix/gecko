//! Ad-hoc read queries: bounded answers, streamed answers, and their encoding.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use futures_util::{Stream, StreamExt};
use gecko_engine::db::router::{DbError, TypeDbRouter};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};
use typedb_driver::Transaction;
use typedb_driver::answer::concept_document::{ConceptDocumentHeader, Leaf, Node};
use typedb_driver::answer::{ConceptDocument, ConceptRow, QueryAnswer};
use typedb_driver::concept::{Attribute, Concept, Value};
use typedb_driver::given::GivenRows;

use crate::Database;
use crate::error::RuntimeError;

/// How many rows or documents a bounded [`Database::query`] returns by default.
pub const DEFAULT_QUERY_LIMIT: usize = 1_000;

/// Options for a bounded [`Database::query`].
///
/// `Some(n)` is honoured as given, with no upper bound: a caller that takes the
/// limit from the network must clamp it before passing it here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryOpts {
    /// The most rows or documents to return; `None` is [`DEFAULT_QUERY_LIMIT`].
    pub limit: Option<usize>,
}

impl QueryOpts {
    /// The most rows or documents a buffered query returns under these options.
    pub fn cap(&self) -> usize {
        self.limit.unwrap_or(DEFAULT_QUERY_LIMIT)
    }
}

impl Default for QueryOpts {
    fn default() -> Self {
        QueryOpts {
            limit: Some(DEFAULT_QUERY_LIMIT),
        }
    }
}

/// The category of a type concept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TypeCategory {
    Entity,
    Relation,
    Attribute,
    Role,
}

/// A concept bound in a query row, encoded structurally.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConceptValue {
    Entity {
        #[serde(rename = "type")]
        type_label: String,
        iid: String,
    },
    Relation {
        #[serde(rename = "type")]
        type_label: String,
        iid: String,
    },
    Attribute {
        #[serde(rename = "type")]
        type_label: String,
        value: Json,
    },
    Value {
        value: Json,
    },
    Type {
        category: TypeCategory,
        label: String,
    },
}

/// The label of an instance's type, `unknown` when the server did not send it.
fn type_label(label: Option<&str>) -> String {
    label.unwrap_or("unknown").to_string()
}

impl ConceptValue {
    /// Encodes a concept a query row binds.
    pub(crate) fn from_concept(concept: &Concept) -> Self {
        let ty = |category, label: &str| ConceptValue::Type {
            category,
            label: label.to_string(),
        };
        match concept {
            Concept::Entity(e) => ConceptValue::Entity {
                type_label: type_label(e.type_.as_ref().map(|t| t.label.as_str())),
                iid: e.iid.to_string(),
            },
            Concept::Relation(r) => ConceptValue::Relation {
                type_label: type_label(r.type_.as_ref().map(|t| t.label.as_str())),
                iid: r.iid.to_string(),
            },
            Concept::Attribute(a) => ConceptValue::Attribute {
                type_label: type_label(a.type_.as_ref().map(|t| t.label.as_str())),
                value: encode_value(&a.value),
            },
            Concept::Value(v) => ConceptValue::Value {
                value: encode_value(v),
            },
            Concept::EntityType(t) => ty(TypeCategory::Entity, &t.label),
            Concept::RelationType(t) => ty(TypeCategory::Relation, &t.label),
            Concept::AttributeType(t) => ty(TypeCategory::Attribute, &t.label),
            Concept::RoleType(t) => ty(TypeCategory::Role, &t.label),
        }
    }
}

/// Encodes a TypeDB value as JSON without losing precision: booleans and integers
/// natively, a finite double as a number and a non-finite one as `"NaN"`,
/// `"Infinity"` or `"-Infinity"`, decimals and temporal values as their exact text,
/// a struct as an object of its fields, and a vector as an array of its components
/// under the double rule.
pub(crate) fn encode_value(value: &Value) -> Json {
    match value {
        Value::Boolean(b) => Json::Bool(*b),
        Value::Integer(i) => Json::from(*i),
        Value::Double(d) => encode_double(*d),
        Value::String(s) => Json::from(s.as_str()),
        // The driver writes a fractional decimal with TypeQL's `dec` suffix.
        Value::Decimal(d) => {
            let text = d.to_string();
            Json::from(text.strip_suffix("dec").unwrap_or(&text))
        }
        Value::Date(_) | Value::Datetime(_) | Value::DatetimeTZ(_) | Value::Duration(_) => {
            Json::from(value.to_string())
        }
        Value::Struct(s, _) => encode_struct_fields(s.fields()),
        Value::Vector(v) => Json::Array(v.iter().map(|&c| encode_double(f64::from(c))).collect()),
    }
}

/// A double as a JSON number when finite, else `"NaN"`, `"Infinity"` or `"-Infinity"`.
fn encode_double(d: f64) -> Json {
    match serde_json::Number::from_f64(d) {
        Some(n) => Json::Number(n),
        None if d.is_nan() => Json::from("NaN"),
        None if d > 0.0 => Json::from("Infinity"),
        None => Json::from("-Infinity"),
    }
}

/// Encodes a struct's fields as a JSON object, an absent field as `null`.
fn encode_struct_fields(fields: &HashMap<String, Option<Value>>) -> Json {
    Json::Object(
        fields
            .iter()
            .map(|(name, v)| (name.clone(), v.as_ref().map_or(Json::Null, encode_value)))
            .collect(),
    )
}

/// What a query answered.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QueryPayload {
    /// The documents a `fetch` query returned.
    Documents { documents: Vec<Json> },
    /// The rows a `match` query returned; a column a row leaves unbound is omitted.
    Rows {
        rows: Vec<BTreeMap<String, ConceptValue>>,
    },
    /// The query returned no rows or documents, only success.
    Ok,
}

/// The result of a bounded [`Database::query`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct QueryOutcome {
    pub database: String,
    /// Whether the answer held more items than the limit let through.
    pub truncated: bool,
    #[serde(flatten)]
    pub payload: QueryPayload,
}

/// One item of a streamed query, in the text the CLI shows.
#[derive(Debug, Clone, PartialEq)]
pub enum QueryStreamItem {
    /// A row: each bound column with its concept's display text.
    Row(Vec<(String, String)>),
    /// A document.
    Document(Json),
    /// The answer of a query that returns no rows or documents.
    Ok(String),
}

/// What a streamed query delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryStreamSummary {
    /// The items passed to the callback.
    pub count: usize,
    /// Whether the answer held more items than the limit let through.
    pub truncated: bool,
}

/// Passes each item of `stream` to `on_item`, at most `limit` of them (`None`: all).
/// One item past the limit is read to tell whether the answer was truncated. A
/// stream error ends the read as that error, never as a short answer.
pub(crate) async fn drain_limited<S, T, E, F>(
    mut stream: S,
    limit: Option<usize>,
    on_error: impl Fn(E) -> RuntimeError,
    mut on_item: F,
) -> Result<QueryStreamSummary, RuntimeError>
where
    S: Stream<Item = Result<T, E>> + Unpin,
    F: FnMut(T) -> Result<(), RuntimeError>,
{
    let mut count = 0;
    while let Some(item) = stream.next().await {
        let item = item.map_err(&on_error)?;
        if limit.is_some_and(|max| count >= max) {
            return Ok(QueryStreamSummary {
                count,
                truncated: true,
            });
        }
        on_item(item)?;
        count += 1;
    }
    Ok(QueryStreamSummary {
        count,
        truncated: false,
    })
}

/// Passes the answer of a query that returns no rows or documents, which counts as
/// one item: a limit of zero lets it through to no one and reports it truncated.
fn pass_ok_answer(
    limit: Option<usize>,
    mut on_item: impl FnMut(QueryStreamItem) -> Result<(), RuntimeError>,
) -> Result<QueryStreamSummary, RuntimeError> {
    if limit == Some(0) {
        return Ok(QueryStreamSummary {
            count: 0,
            truncated: true,
        });
    }
    on_item(QueryStreamItem::Ok("ok".to_string()))?;
    Ok(QueryStreamSummary {
        count: 1,
        truncated: false,
    })
}

/// A query error whose message is `context: cause`.
pub(crate) fn stream_error(context: &str, err: typedb_driver::Error) -> RuntimeError {
    RuntimeError::Query {
        message: format!("{context}: {err}"),
        source: Some(Box::new(err)),
    }
}

/// A driver error from running a query, worded as a [`DbError::Query`] and kept as
/// the source.
fn query_error(err: typedb_driver::Error) -> RuntimeError {
    RuntimeError::Query {
        message: DbError::Query(err.to_string()).to_string(),
        source: Some(Box::new(err)),
    }
}

/// A fetched document as JSON. A double or vector leaf encodes through
/// [`encode_value`], so a non-finite double or vector component is the same text a
/// row gives; every other leaf keeps the driver's encoding.
pub(crate) fn document_json(doc: ConceptDocument) -> Result<Json, RuntimeError> {
    let header = Arc::new(ConceptDocumentHeader {
        query_type: doc.get_query_type(),
    });
    match doc.root {
        None => Ok(Json::Null),
        Some(root) => node_json(root, &header),
    }
}

/// One node of a fetched document as JSON.
fn node_json(node: Node, header: &Arc<ConceptDocumentHeader>) -> Result<Json, RuntimeError> {
    match node {
        Node::Map(entries) => entries
            .into_iter()
            .map(|(key, child)| Ok((key, node_json(child, header)?)))
            .collect::<Result<Map<String, Json>, RuntimeError>>()
            .map(Json::Object),
        Node::List(items) => items
            .into_iter()
            .map(|child| node_json(child, header))
            .collect::<Result<Vec<Json>, RuntimeError>>()
            .map(Json::Array),
        // The driver encodes an attribute leaf as its value alone.
        Node::Leaf(Some(Leaf::Concept(
            Concept::Value(value) | Concept::Attribute(Attribute { value, .. }),
        ))) => value_json(value, header),
        leaf @ Node::Leaf(_) => driver_leaf_json(leaf, header),
    }
}

/// A value in a fetched document as JSON: a double or a vector through
/// [`encode_value`], a struct field by field, and any other value as the driver
/// encodes it.
fn value_json(value: Value, header: &Arc<ConceptDocumentHeader>) -> Result<Json, RuntimeError> {
    match value {
        Value::Double(_) | Value::Vector(_) => Ok(encode_value(&value)),
        Value::Struct(fields, name) => struct_json(&name, fields.fields(), header),
        other => driver_leaf_json(
            Node::Leaf(Some(Leaf::Concept(Concept::Value(other)))),
            header,
        ),
    }
}

/// A struct value in the driver's shape, `{name: {field: value}}`, an absent
/// field as `null` and each present one through [`value_json`].
fn struct_json(
    name: &str,
    fields: &HashMap<String, Option<Value>>,
    header: &Arc<ConceptDocumentHeader>,
) -> Result<Json, RuntimeError> {
    let body = fields
        .iter()
        .map(|(field, value)| {
            let json = match value {
                None => Json::Null,
                Some(value) => value_json(value.clone(), header)?,
            };
            Ok((field.clone(), json))
        })
        .collect::<Result<Map<String, Json>, RuntimeError>>()?;
    Ok(Json::Object(Map::from_iter([(
        name.to_string(),
        Json::Object(body),
    )])))
}

/// A leaf as the driver encodes it, which it does only for the root of a document.
fn driver_leaf_json(leaf: Node, header: &Arc<ConceptDocumentHeader>) -> Result<Json, RuntimeError> {
    serde_json::to_value(ConceptDocument::new(Arc::clone(header), Some(leaf)).into_json())
        .map_err(|e| RuntimeError::internal("failed to serialize a query document", e))
}

/// Calls `visit` with each column a row binds, skipping unbound optional columns.
fn bound_columns<'r>(
    row: &'r ConceptRow,
    mut visit: impl FnMut(&'r str, &'r Concept),
) -> Result<(), RuntimeError> {
    for col in row.get_column_names() {
        match row.get(col) {
            Ok(Some(concept)) => visit(col, concept),
            Ok(None) => {}
            Err(e) => return Err(stream_error(&format!("error reading column '{col}'"), e)),
        }
    }
    Ok(())
}

/// A query's answer, with the connection and transaction it streams from.
///
/// The fields drop in declaration order, so the answer goes before the
/// transaction it streams from, and the transaction before the connection. That
/// holds for a value kept whole or with `answer` moved out of it; a destructuring
/// `let` would drop its bindings in the reverse order.
pub(crate) struct OpenQuery {
    pub(crate) answer: QueryAnswer,
    _tx: Transaction,
    pub(crate) db: TypeDbRouter,
}

impl Database {
    /// Opens a read transaction and runs `tql` in it.
    pub(crate) async fn open_query(&self, tql: &str) -> Result<OpenQuery, RuntimeError> {
        self.open_query_on(self.inner.router(&self.name), tql, None, query_error)
            .await
    }

    /// Opens a read transaction over `db` and runs `tql` in it, with `given` bound
    /// to its `given` preamble when there is one. A refusal that is not a lost
    /// connection is `refused`'s error.
    pub(crate) async fn open_query_on(
        &self,
        mut db: TypeDbRouter,
        tql: &str,
        given: Option<GivenRows>,
        refused: fn(typedb_driver::Error) -> RuntimeError,
    ) -> Result<OpenQuery, RuntimeError> {
        let tx = db.begin_read().await.map_err(|e| {
            self.inner
                .db_error(e, Some("Failed to begin read transaction"))
        })?;
        let answer = match given {
            None => tx.query(tql).await,
            Some(given) => tx.query_with_rows(tql, given).await,
        }
        .map_err(|e| self.inner.request_error(&db, None, e, refused))?;
        Ok(OpenQuery {
            answer,
            _tx: tx,
            db,
        })
    }

    /// Runs the read query `tql` and returns its answer, at most `opts.cap()` rows
    /// or documents of it.
    pub async fn query(&self, tql: &str, opts: QueryOpts) -> Result<QueryOutcome, RuntimeError> {
        let open = self.open_query(tql).await?;
        let stream_error = |context, e| self.inner.stream_error(&open.db, context, e);
        let answer = open.answer;
        let (payload, truncated) = if answer.is_row_stream() {
            let mut rows = Vec::new();
            let summary = drain_limited(
                answer.into_rows(),
                Some(opts.cap()),
                |e| stream_error("error reading query row stream", e),
                |row| {
                    let mut values = BTreeMap::new();
                    bound_columns(&row, |col, concept| {
                        values.insert(col.to_string(), ConceptValue::from_concept(concept));
                    })?;
                    rows.push(values);
                    Ok(())
                },
            )
            .await?;
            (QueryPayload::Rows { rows }, summary.truncated)
        } else if answer.is_document_stream() {
            let mut documents = Vec::new();
            let summary = drain_limited(
                answer.into_documents(),
                Some(opts.cap()),
                |e| stream_error("error reading query document stream", e),
                |doc| {
                    documents.push(document_json(doc)?);
                    Ok(())
                },
            )
            .await?;
            (QueryPayload::Documents { documents }, summary.truncated)
        } else {
            (QueryPayload::Ok, false)
        };
        Ok(QueryOutcome {
            database: self.name.clone(),
            truncated,
            payload,
        })
    }

    /// Runs the read query `tql`, passing each row or document to `on_item` as it
    /// arrives, at most `limit` of them (`None`: all). A query that returns no rows
    /// or documents passes its answer once, as the text `ok`, unless `limit` is
    /// `Some(0)`, which passes nothing and reports the answer truncated.
    pub async fn query_stream<F>(
        &self,
        tql: &str,
        limit: Option<usize>,
        mut on_item: F,
    ) -> Result<QueryStreamSummary, RuntimeError>
    where
        F: FnMut(QueryStreamItem) -> Result<(), RuntimeError>,
    {
        let open = self.open_query(tql).await?;
        let stream_error = |context, e| self.inner.stream_error(&open.db, context, e);
        let answer = open.answer;
        if answer.is_row_stream() {
            drain_limited(
                answer.into_rows(),
                limit,
                |e| stream_error("error reading query row stream", e),
                |row| {
                    let mut columns = Vec::new();
                    bound_columns(&row, |col, concept| {
                        columns.push((col.to_string(), concept.to_string()));
                    })?;
                    on_item(QueryStreamItem::Row(columns))
                },
            )
            .await
        } else if answer.is_document_stream() {
            drain_limited(
                answer.into_documents(),
                limit,
                |e| stream_error("error reading query document stream", e),
                |doc| on_item(QueryStreamItem::Document(document_json(doc)?)),
            )
            .await
        } else {
            pass_ok_answer(limit, on_item)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GeckoConfig;
    use crate::ops::lifecycle::tests::assert_shape;
    use chrono::TimeZone as _;
    use serde_json::json;
    use std::collections::HashMap;
    use typedb_driver::answer::QueryType;
    use typedb_driver::concept::value::{Decimal, Duration, TimeZone};
    use typedb_driver::concept::{AttributeType, EntityType, Value};

    /// A query the driver refuses keeps the driver error as its typed source, with
    /// the message a context-free [`DbError::Query`] classification gives.
    #[test]
    fn an_ok_answer_is_passed_once_as_stable_text() {
        let mut items = Vec::new();
        let summary = pass_ok_answer(None, |item| {
            items.push(item);
            Ok(())
        })
        .unwrap();
        assert_eq!(items, vec![QueryStreamItem::Ok("ok".to_string())]);
        assert_eq!((summary.count, summary.truncated), (1, false));
    }

    #[test]
    fn an_ok_answer_under_a_zero_limit_is_withheld_and_reported_truncated() {
        let summary = pass_ok_answer(Some(0), |_| panic!("no item passes a zero limit")).unwrap();
        assert_eq!((summary.count, summary.truncated), (0, true));
    }

    #[test]
    fn query_error_keeps_the_driver_error_as_its_source() {
        let err = query_error(typedb_driver::Error::Other("boom".into()));
        assert!(matches!(err, RuntimeError::Query { .. }), "{err}");
        assert_eq!(
            err.to_string(),
            RuntimeError::from_db(DbError::Query("boom".into()), "x", None).to_string()
        );
        assert_eq!(err.to_string(), "TypeDB query error: boom");
        let source = std::error::Error::source(&err).expect("a typed source");
        assert!(source.is::<typedb_driver::Error>(), "{source}");
    }

    #[test]
    fn concept_value_encodes_all_value_variants_including_non_finite_double_and_struct() {
        let date = chrono::NaiveDate::from_ymd_opt(2026, 11, 29).unwrap();
        let datetime = date.and_hms_nano_opt(12, 30, 5, 250).unwrap();
        let tz = TimeZone::Fixed(chrono::FixedOffset::east_opt(3600).unwrap());
        let datetime_tz = tz.from_utc_datetime(&datetime);

        let cases = [
            (Value::Boolean(true), json!(true)),
            (Value::Integer(-42), json!(-42)),
            (Value::Double(1.5), json!(1.5)),
            (Value::Double(f64::NAN), json!("NaN")),
            (Value::Double(f64::INFINITY), json!("Infinity")),
            (Value::Double(f64::NEG_INFINITY), json!("-Infinity")),
            (Value::String("a \"b\"".into()), json!("a \"b\"")),
            (
                Value::Decimal(Decimal::from_parts(
                    12,
                    Decimal::FRACTIONAL_PART_DENOMINATOR / 2,
                )),
                json!("12.5"),
            ),
            (Value::Decimal(Decimal::from_parts(3, 0)), json!("3.0")),
            (Value::Date(date), json!("2026-11-29")),
            (
                Value::Datetime(datetime),
                json!("2026-11-29T12:30:05.000000250"),
            ),
            (
                Value::DatetimeTZ(datetime_tz),
                json!("2026-11-29T13:30:05.000000250+01:00"),
            ),
            (Value::Duration(Duration::new(14, 3, 0)), json!("P1Y2M3D")),
            (Value::Vector(vec![1.0, -0.25]), json!([1.0, -0.25])),
            (
                Value::Vector(vec![0.5, f32::NAN, f32::INFINITY, f32::NEG_INFINITY]),
                json!([0.5, "NaN", "Infinity", "-Infinity"]),
            ),
        ];
        for (value, expected) in cases {
            assert_eq!(encode_value(&value), expected, "{value}");
        }

        // The 3.16.0-rc0 driver neither builds nor decodes a struct value, so a `Struct`
        // cannot be constructed here; its fields encode through this helper, a
        // missing field as `null` and every present one through `encode_value`.
        let fields = HashMap::from([
            ("flag".to_string(), Some(Value::Boolean(false))),
            ("ratio".to_string(), Some(Value::Double(f64::NAN))),
            ("missing".to_string(), None),
        ]);
        assert_eq!(
            encode_struct_fields(&fields),
            json!({ "flag": false, "ratio": "NaN", "missing": null })
        );
    }

    #[test]
    fn concept_values_serialize_as_tagged_objects() {
        let cases = [
            (
                ConceptValue::Entity {
                    type_label: "person".into(),
                    iid: "0x1e".into(),
                },
                json!({ "kind": "entity", "type": "person", "iid": "0x1e" }),
            ),
            (
                ConceptValue::Relation {
                    type_label: "link".into(),
                    iid: "0x2f".into(),
                },
                json!({ "kind": "relation", "type": "link", "iid": "0x2f" }),
            ),
            (
                ConceptValue::Attribute {
                    type_label: "name".into(),
                    value: json!("x"),
                },
                json!({ "kind": "attribute", "type": "name", "value": "x" }),
            ),
            (
                ConceptValue::Value { value: json!(3) },
                json!({ "kind": "value", "value": 3 }),
            ),
            (
                ConceptValue::Type {
                    category: TypeCategory::Role,
                    label: "link:from".into(),
                },
                json!({ "kind": "type", "category": "role", "label": "link:from" }),
            ),
        ];
        for (concept, shape) in cases {
            assert_shape(&concept, shape);
        }
    }

    fn document(root: Node) -> ConceptDocument {
        ConceptDocument::new(
            Arc::new(ConceptDocumentHeader {
                query_type: QueryType::ReadQuery,
            }),
            Some(root),
        )
    }

    fn value_leaf(value: Value) -> Node {
        Node::Leaf(Some(Leaf::Concept(Concept::Value(value))))
    }

    fn attribute_leaf(label: &str, value: Value) -> Node {
        Node::Leaf(Some(Leaf::Concept(Concept::Attribute(Attribute {
            iid: vec![0x1e].into(),
            value,
            type_: Some(AttributeType {
                label: label.to_string(),
                value_type: None,
            }),
        }))))
    }

    /// A non-finite double in a document encodes as it does in a row, whether it is
    /// a value or an attribute's, nested in a list or in an object.
    #[test]
    fn document_json_encodes_non_finite_doubles_like_rows() {
        let doc = document(Node::Map(HashMap::from([
            (
                "list".to_string(),
                Node::List(vec![
                    value_leaf(Value::Double(f64::NAN)),
                    value_leaf(Value::Double(f64::INFINITY)),
                    attribute_leaf("score", Value::Double(f64::NEG_INFINITY)),
                ]),
            ),
            (
                "object".to_string(),
                Node::Map(HashMap::from([
                    (
                        "nan".to_string(),
                        attribute_leaf("score", Value::Double(f64::NAN)),
                    ),
                    ("inf".to_string(), value_leaf(Value::Double(f64::INFINITY))),
                    (
                        "neg".to_string(),
                        Node::List(vec![value_leaf(Value::Double(f64::NEG_INFINITY))]),
                    ),
                ])),
            ),
        ])));
        let json = document_json(doc).unwrap();
        assert_eq!(
            json,
            json!({
                "list": ["NaN", "Infinity", "-Infinity"],
                "object": { "inf": "Infinity", "nan": "NaN", "neg": ["-Infinity"] },
            })
        );
        for (value, row) in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY]
            .map(|d| (Value::Double(d), encode_value(&Value::Double(d))))
        {
            assert_eq!(document_json(document(value_leaf(value))).unwrap(), row);
        }
    }

    /// A vector in a fetched document encodes as in a row: finite components as
    /// numbers and non-finite ones as `"NaN"`, `"Infinity"` or `"-Infinity"`.
    #[test]
    fn document_json_encodes_vectors_like_rows() {
        let non_finite = Value::Vector(vec![0.5, f32::NAN, f32::INFINITY, f32::NEG_INFINITY]);
        let finite = Value::Vector(vec![1.0, -0.25]);
        assert_eq!(
            encode_value(&non_finite),
            json!([0.5, "NaN", "Infinity", "-Infinity"])
        );
        assert_eq!(encode_value(&finite), json!([1.0, -0.25]));
        for v in [non_finite, finite] {
            let row = encode_value(&v);
            assert_eq!(document_json(document(value_leaf(v.clone()))).unwrap(), row);
            assert_eq!(
                document_json(document(attribute_leaf("emb", v))).unwrap(),
                row
            );
        }
    }

    /// A struct keeps the driver's `{name: {field: value}}` shape, its non-finite
    /// doubles encode as in a row, and every other field keeps the driver's own
    /// encoding of that value. The 3.16.0-rc0 driver cannot build a `Value::Struct`
    /// (its fields are crate-private and decoding one is unimplemented), so the
    /// fields are given as the map a struct holds.
    #[test]
    fn struct_json_encodes_non_finite_fields_and_keeps_the_driver_shape() {
        let header = Arc::new(ConceptDocumentHeader {
            query_type: QueryType::ReadQuery,
        });
        let decimal = Value::Decimal(Decimal::from_parts(
            12,
            Decimal::FRACTIONAL_PART_DENOMINATOR / 2,
        ));
        let fields = HashMap::from([
            ("nan".to_string(), Some(Value::Double(f64::NAN))),
            ("inf".to_string(), Some(Value::Double(f64::INFINITY))),
            ("neg".to_string(), Some(Value::Double(f64::NEG_INFINITY))),
            ("ratio".to_string(), Some(Value::Double(0.25))),
            ("dec".to_string(), Some(decimal.clone())),
            ("n".to_string(), Some(Value::Integer(3))),
            ("flag".to_string(), Some(Value::Boolean(false))),
            ("missing".to_string(), None),
        ]);
        let json = struct_json("point", &fields, &header).unwrap();
        assert_eq!(
            serde_json::to_string(&json).unwrap(),
            r#"{"point":{"dec":"12.5dec","flag":false,"inf":"Infinity","missing":null,"n":3,"nan":"NaN","neg":"-Infinity","ratio":0.25}}"#
        );
        // Each finite or non-double field is exactly the driver's encoding of it.
        for (name, value) in [
            ("dec", decimal),
            ("n", Value::Integer(3)),
            ("flag", Value::Boolean(false)),
            ("ratio", Value::Double(0.25)),
        ] {
            let driver = serde_json::to_value(document(value_leaf(value)).into_json()).unwrap();
            assert_eq!(json["point"][name], driver, "{name}");
        }
    }

    /// Every other leaf keeps the driver's own encoding, with sorted keys.
    #[test]
    fn document_json_keeps_the_driver_encoding_of_other_leaves() {
        let date = chrono::NaiveDate::from_ymd_opt(2026, 11, 29).unwrap();
        let doc = || {
            document(Node::Map(HashMap::from([
                ("z".to_string(), value_leaf(Value::Double(1.5))),
                ("b".to_string(), value_leaf(Value::Boolean(true))),
                ("i".to_string(), attribute_leaf("n", Value::Integer(-4))),
                ("s".to_string(), value_leaf(Value::String("x".into()))),
                (
                    "d".to_string(),
                    value_leaf(Value::Decimal(Decimal::from_parts(
                        12,
                        Decimal::FRACTIONAL_PART_DENOMINATOR / 2,
                    ))),
                ),
                ("t".to_string(), value_leaf(Value::Date(date))),
                ("e".to_string(), Node::Leaf(Some(Leaf::Empty))),
                ("none".to_string(), Node::Leaf(None)),
                (
                    "ty".to_string(),
                    Node::Leaf(Some(Leaf::Concept(Concept::EntityType(EntityType {
                        label: "person".into(),
                    })))),
                ),
                ("l".to_string(), Node::List(vec![])),
            ])))
        };
        let driver = serde_json::to_value(doc().into_json()).unwrap();
        let ours = document_json(doc()).unwrap();
        assert_eq!(ours, driver);
        assert_eq!(
            serde_json::to_string(&ours).unwrap(),
            serde_json::to_string(&driver).unwrap()
        );
        assert_eq!(
            serde_json::to_string(&ours).unwrap(),
            r#"{"b":true,"d":"12.5dec","e":null,"i":-4,"l":[],"none":null,"s":"x","t":"2026-11-29","ty":{"kind":"entity","label":"person"},"z":1.5}"#
        );
        let no_root = ConceptDocument::new(
            Arc::new(ConceptDocumentHeader {
                query_type: QueryType::ReadQuery,
            }),
            None,
        );
        assert_eq!(document_json(no_root).unwrap(), Json::Null);
    }

    #[test]
    fn query_outcomes_serde_roundtrip_and_shape_snapshots() {
        assert_shape(
            &QueryOutcome {
                database: "d".into(),
                truncated: false,
                payload: QueryPayload::Documents {
                    documents: vec![json!({ "name": "x" })],
                },
            },
            json!({
                "database": "d",
                "kind": "documents",
                "documents": [{ "name": "x" }],
                "truncated": false,
            }),
        );
        let row = BTreeMap::from([(
            "n".to_string(),
            ConceptValue::Attribute {
                type_label: "name".into(),
                value: json!("x"),
            },
        )]);
        assert_shape(
            &QueryOutcome {
                database: "d".into(),
                truncated: true,
                payload: QueryPayload::Rows { rows: vec![row] },
            },
            json!({
                "database": "d",
                "kind": "rows",
                "rows": [{ "n": { "kind": "attribute", "type": "name", "value": "x" } }],
                "truncated": true,
            }),
        );
        assert_shape(
            &QueryOutcome {
                database: "d".into(),
                truncated: false,
                payload: QueryPayload::Ok,
            },
            json!({ "database": "d", "kind": "ok", "truncated": false }),
        );
        assert_eq!(QueryOpts::default().limit, Some(DEFAULT_QUERY_LIMIT));
        assert_eq!(QueryOpts::default().cap(), DEFAULT_QUERY_LIMIT);
        // No limit given is the default cap, never an unbounded buffered answer.
        assert_eq!(QueryOpts { limit: None }.cap(), 1_000);
        assert_eq!(QueryOpts { limit: Some(5) }.cap(), 5);
        assert_eq!(DEFAULT_QUERY_LIMIT, 1_000);
    }

    fn items(n: usize) -> futures_util::stream::Iter<std::vec::IntoIter<Result<usize, String>>> {
        futures_util::stream::iter((0..n).map(Ok).collect::<Vec<_>>())
    }

    fn fail(message: String) -> RuntimeError {
        RuntimeError::Query {
            message,
            source: None,
        }
    }

    #[tokio::test]
    async fn a_limited_stream_reads_one_extra_item_to_report_truncation() {
        for (n, limit, count, truncated) in [
            (0, Some(2), 0, false),
            (2, Some(2), 2, false),
            (3, Some(2), 2, true),
            (5, None, 5, false),
            (1, Some(0), 0, true),
            (0, Some(0), 0, false),
        ] {
            let mut seen = Vec::new();
            let summary = drain_limited(items(n), limit, fail, |i| {
                seen.push(i);
                Ok(())
            })
            .await
            .unwrap();
            assert_eq!(
                summary,
                QueryStreamSummary { count, truncated },
                "n={n} limit={limit:?}"
            );
            assert_eq!(seen, (0..count).collect::<Vec<_>>());
        }
    }

    #[tokio::test]
    async fn a_stream_error_is_propagated_not_treated_as_the_end() {
        let stream = futures_util::stream::iter(vec![Ok(1), Err("broken".to_string()), Ok(3)]);
        let mut seen = Vec::new();
        let err = drain_limited(stream, None, fail, |i| {
            seen.push(i);
            Ok(())
        })
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "broken");
        assert_eq!(seen, vec![1]);

        // An error in the extra item read to detect truncation is still an error.
        let stream = futures_util::stream::iter(vec![Ok(1), Err("late".to_string())]);
        let err = drain_limited(stream, Some(1), fail, |_| Ok(()))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "late");
    }

    #[tokio::test]
    async fn status_and_query_on_an_unreachable_orchestrated_server_carry_the_gecko_up_hint() {
        let db = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default()).database("d");
        let hint = "could not reach the orchestrated TypeDB at '127.0.0.1:1' — run `gecko up` \
                    first to start it (or set `[typedb] mode` to external/compose): Failed to \
                    begin read transaction: TypeDB connection error";
        let status = db.status().await.unwrap_err();
        assert!(status.to_string().starts_with(hint), "{status}");
        let query = db
            .query_stream("match $x isa thing;", None, |_| Ok(()))
            .await
            .unwrap_err();
        assert!(query.to_string().starts_with(hint), "{query}");
        let bounded = db
            .query("match $x isa thing;", QueryOpts::default())
            .await
            .unwrap_err();
        assert!(
            matches!(
                bounded,
                RuntimeError::TypeDbUnreachable {
                    orchestrated_hint: true,
                    ..
                }
            ),
            "{bounded}"
        );
    }
}
