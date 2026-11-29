//! Reading and running: the synced bundles, ad-hoc queries, and playbook runs.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use futures_util::{Stream, StreamExt};
use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::required::defines_attribute;
use gecko_engine::db::router::{DbError, TypeDbRouter};
use gecko_engine::pipeline::{self, PipelineError, PlaybookRun};
use gecko_engine::sandbox::engine::{ExecutionResult, FailureKind, HostImports};
use gecko_engine::sandbox::wasm_executor::{MAX_RUN_ARGS_LEN, MAX_TIMEOUT_MS};
use gecko_engine::sandbox::wasm_pool::SandboxPool;
use gecko_engine::state::registry::StateRegistry;
use gecko_extension_api::{ActorId, ConceptId, ProvenanceSource, RunContext};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};
use typedb_driver::Transaction;
use typedb_driver::answer::{ConceptDocument, ConceptRow, QueryAnswer};
use typedb_driver::concept::{Concept, Value};
use typedb_driver::given::{GivenRowEntry, GivenRows};

use crate::error::RuntimeError;
use crate::observer::RuntimeEvent;
use crate::ops::build_host_bridge;
use crate::{Database, RuntimeInner};

/// How many rows or documents a bounded [`Database::query`] returns by default.
pub const DEFAULT_QUERY_LIMIT: usize = 1_000;

/// The bundles synced into the database.
const STATUS_QUERY: &str =
    r#"match $b isa bundle, has bundle-name $name; fetch {"name": $name, "path": $b.bundle-path};"#;

/// One synced bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleStatus {
    pub name: String,
    /// The path the bundle was synced from, when one was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// The result of `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusOutcome {
    pub database: String,
    pub bundles: Vec<BundleStatus>,
}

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
#[serde(rename_all = "snake_case")]
pub enum TypeCategory {
    Entity,
    Relation,
    Attribute,
    Role,
}

/// A concept bound in a query row, encoded structurally.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

impl From<&Concept> for ConceptValue {
    fn from(concept: &Concept) -> Self {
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
/// and a struct as an object of its fields.
pub fn encode_value(value: &Value) -> Json {
    match value {
        Value::Boolean(b) => Json::Bool(*b),
        Value::Integer(i) => Json::from(*i),
        Value::Double(d) => match serde_json::Number::from_f64(*d) {
            Some(n) => Json::Number(n),
            None if d.is_nan() => Json::from("NaN"),
            None if *d > 0.0 => Json::from("Infinity"),
            None => Json::from("-Infinity"),
        },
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

/// Why a sandboxed run failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionFailure {
    pub kind: FailureKind,
    pub message: String,
}

/// The sandbox's verdict on a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionOutcome {
    pub success: bool,
    pub output: Json,
    pub duration_ms: u64,
    /// Set exactly when `success` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<ExecutionFailure>,
}

/// The result of `run`. A playbook that ran and failed is still an outcome, with
/// `execution.success` false.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunOutcome {
    pub database: String,
    /// The host-minted id of this run, stamped on every belief it wrote.
    pub run_id: String,
    pub actor: String,
    pub concept_id: String,
    /// The activated extensions, in registration order.
    pub extensions: Vec<String>,
    pub execution: ExecutionOutcome,
}

/// Parses `run --args`: a JSON object of at most [`MAX_RUN_ARGS_LEN`] bytes, both as
/// given and as re-serialized for the guest.
pub fn parse_run_args(raw: &str) -> Result<Map<String, Json>, RuntimeError> {
    let invalid = |message: String| RuntimeError::InvalidInput {
        field: "args".to_string(),
        message,
    };
    let too_long = |len: usize| {
        invalid(format!(
            "--args is {len} bytes; the limit is {MAX_RUN_ARGS_LEN}"
        ))
    };
    if raw.len() > MAX_RUN_ARGS_LEN {
        return Err(too_long(raw.len()));
    }
    let value: Json =
        serde_json::from_str(raw).map_err(|e| invalid(format!("--args is not valid JSON: {e}")))?;
    let Json::Object(map) = value else {
        return Err(invalid(
            r#"--args must be a JSON object, such as '{"logic_id": "detections/x"}'"#.to_string(),
        ));
    };
    let serialized = serialized_args_len(&map)?;
    if serialized > MAX_RUN_ARGS_LEN {
        return Err(too_long(serialized));
    }
    Ok(map)
}

/// The length of `args` serialized for the guest.
fn serialized_args_len(args: &Map<String, Json>) -> Result<usize, RuntimeError> {
    serde_json::to_string(args)
        .map(|s| s.len())
        .map_err(|e| RuntimeError::Internal {
            message: e.to_string(),
            source: Some(Box::new(e)),
        })
}

/// Turns the sandbox's result into an [`ExecutionOutcome`]. A failure the sandbox
/// reports without its kind or message is an internal fault.
fn execution_outcome(result: ExecutionResult) -> Result<ExecutionOutcome, RuntimeError> {
    let failure = match (result.success, result.failure_kind, result.error) {
        (true, _, _) => None,
        (false, Some(kind), Some(message)) => Some(ExecutionFailure { kind, message }),
        (false, _, _) => {
            return Err(RuntimeError::Internal {
                message: "the sandbox reported a failed run without its failure kind and message"
                    .to_string(),
                source: None,
            });
        }
    };
    Ok(ExecutionOutcome {
        success: result.success,
        output: result.output,
        duration_ms: result.duration_ms,
        failure,
    })
}

/// Passes each item of `stream` to `on_item`, at most `limit` of them (`None`: all).
/// One item past the limit is read to tell whether the answer was truncated. A
/// stream error ends the read as that error, never as a short answer.
async fn drain_limited<S, T, E, F>(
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

/// A query error whose message is `context: cause`.
fn stream_error(context: &str, err: typedb_driver::Error) -> RuntimeError {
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

/// A fetched document as JSON.
fn document_json(doc: ConceptDocument) -> Result<Json, RuntimeError> {
    serde_json::to_value(doc.into_json())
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

/// A bundle document of the status query as a [`BundleStatus`].
fn bundle_status(doc: Json) -> Result<BundleStatus, RuntimeError> {
    let malformed = || RuntimeError::Internal {
        message: format!("unexpected bundle document: {doc}"),
        source: None,
    };
    let name = doc
        .get("name")
        .and_then(Json::as_str)
        .ok_or_else(malformed)?
        .to_string();
    let path = match doc.get("path") {
        None | Some(Json::Null) => None,
        Some(Json::String(path)) => Some(path.clone()),
        Some(_) => return Err(malformed()),
    };
    Ok(BundleStatus { name, path })
}

/// A query's answer, with the connection and transaction it streams from.
struct OpenQuery {
    _db: TypeDbRouter,
    _tx: Transaction,
    answer: QueryAnswer,
}

/// A concept's executable program plus what running it needs: the
/// (informational) engine token, the capability scopes it grants, and its stored
/// timeout.
struct FetchedPlaybook {
    code_block: String,
    engine_type: String,
    scopes: Vec<String>,
    timeout_ms: Option<u64>,
}

/// Fetches a concept's code block, engine, granted scopes and timeout. Refuses a
/// concept that does not exist, is retired, has no program, or stores a
/// `timeout-ms` outside `1..=MAX_TIMEOUT_MS`.
///
/// Concept IDs are exact bundle-relative paths (unique across the bundles of one
/// database), and each concept has exactly one executable program (its
/// engine-matched code fences were concatenated at parse time), so there is no
/// ambiguity to resolve. `code` and `scopes` are list projections to tolerate the
/// 0-or-1 / 0-or-N cardinalities.
async fn fetch_playbook(
    inner: &RuntimeInner,
    db: &mut TypeDbRouter,
    concept_id: &str,
) -> Result<FetchedPlaybook, RuntimeError> {
    let db_err = |e, context| inner.db_error(e, Some(context));
    // A database whose schema lacks `retired-at` has no retired concept, and one
    // lacking `timeout-ms` stores no timeout, so each projection is omitted there.
    let schema = db
        .database_schema()
        .await
        .map_err(|e| db_err(e, "Failed to read schema"))?;
    let retired_projection = if defines_attribute(&schema, "retired-at") {
        r#","retired": [ $c.retired-at ]"#
    } else {
        ""
    };
    let timeout_projection = if defines_attribute(&schema, "timeout-ms") {
        r#","timeout": [ $c.timeout-ms ]"#
    } else {
        ""
    };
    let tx = db
        .begin_read()
        .await
        .map_err(|e| db_err(e, "Failed to begin read transaction"))?;

    let query = format!(
        r#"
        given $id: string;
        match $c isa concept, has concept-id $cid; $cid == $id;
        fetch {{
            "engine": $c.engine,
            "code": [ $c.code-block ],
            "scopes": [ $c.scope ]{retired_projection}{timeout_projection}
        }};
    "#
    );
    let mut given = GivenRows::new(vec!["id".to_string()], 1);
    given
        .push_row(vec![GivenRowEntry::Value(Value::String(
            concept_id.to_string(),
        ))])
        .map_err(|e| RuntimeError::internal("Failed to bind the concept id", e))?;

    let answer = tx
        .query_with_rows(&query, given)
        .await
        .map_err(|e| stream_error("Query failed", e))?;

    let mut doc_json: Option<Json> = None;
    if answer.is_document_stream() {
        let mut stream = answer.into_documents();
        // Surface a stream error rather than masking it as "not found".
        if let Some(item) = stream.next().await {
            let doc =
                item.map_err(|e| stream_error("error reading playbook document stream", e))?;
            doc_json = Some(serde_json::to_value(doc.into_json()).map_err(|e| {
                RuntimeError::internal("failed to serialize the playbook document", e)
            })?);
        }
    }

    let Some(json) = doc_json else {
        return Err(RuntimeError::NotFound {
            resource: "concept".to_string(),
            id: concept_id.to_string(),
            message: format!("Playbook '{concept_id}' not found."),
        });
    };

    // `retired` is a list projection: non-empty once a sync has retired the concept.
    if let Some(since) = json
        .get("retired")
        .and_then(Json::as_array)
        .and_then(|arr| arr.first())
    {
        let Some(since) = since.as_str() else {
            return Err(RuntimeError::Internal {
                message: format!("concept `{concept_id}` has a non-string `retired-at`: {since}"),
                source: None,
            });
        };
        return Err(RuntimeError::ConceptRetired {
            concept_id: concept_id.to_string(),
            since: since.to_string(),
        });
    }

    // `code` is a list projection: zero elements if the concept has no program.
    let code_block = json
        .get("code")
        .and_then(Json::as_array)
        .and_then(|arr| arr.first())
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    if code_block.trim().is_empty() {
        return Err(RuntimeError::NotExecutable {
            concept_id: concept_id.to_string(),
            message: format!(
                "Playbook '{concept_id}' has no executable program \
                 (no code fence matching its engine)."
            ),
        });
    }

    // The engine token is informational: every concept runs in the one WASM
    // boundary.
    let engine_type = json
        .get("engine")
        .and_then(Json::as_str)
        .unwrap_or("quickjs")
        .to_string();

    // Granted capability scopes gate host-extension calls in the sandbox (S3).
    let scopes: Vec<String> = json
        .get("scopes")
        .and_then(Json::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let timeout_ms = stored_timeout(concept_id, json.get("timeout"))?;

    Ok(FetchedPlaybook {
        code_block,
        engine_type,
        scopes,
        timeout_ms,
    })
}

/// Reads a playbook's stored `timeout-ms` from its list projection: none is `None`,
/// and one integer in `1..=MAX_TIMEOUT_MS` is the timeout. Anything else is
/// [`RuntimeError::InvalidTimeout`].
fn stored_timeout(concept_id: &str, projected: Option<&Json>) -> Result<Option<u64>, RuntimeError> {
    let invalid = |value: &Json, message: String| RuntimeError::InvalidTimeout {
        concept_id: concept_id.to_string(),
        value: value.clone(),
        max: MAX_TIMEOUT_MS,
        message,
        source: None,
    };
    let edit = "edit the playbook (a re-sync skips an unchanged file) and re-sync its bundle";
    let values: &[Json] = match projected {
        None => &[],
        Some(v) => v.as_array().map(Vec::as_slice).ok_or_else(|| {
            invalid(
                v,
                format!("concept '{concept_id}' has a malformed timeout-ms"),
            )
        })?,
    };
    match values {
        [] => Ok(None),
        [v] => match v.as_u64() {
            Some(t) if (1..=MAX_TIMEOUT_MS).contains(&t) => Ok(Some(t)),
            _ => Err(invalid(
                v,
                format!(
                    "concept '{concept_id}' has an invalid stored timeout-ms ({v}); it must be \
                     from 1 to {MAX_TIMEOUT_MS}; {edit}"
                ),
            )),
        },
        _ => Err(invalid(
            &Json::Array(values.to_vec()),
            format!("concept '{concept_id}' has more than one stored timeout-ms; {edit}"),
        )),
    }
}

impl Database {
    /// Opens a read transaction and runs `tql` in it.
    async fn open_query(&self, tql: &str) -> Result<OpenQuery, RuntimeError> {
        let mut db = self.inner.router(&self.name);
        let tx = db.begin_read().await.map_err(|e| {
            self.inner
                .db_error(e, Some("Failed to begin read transaction"))
        })?;
        let answer = tx.query(tql).await.map_err(query_error)?;
        Ok(OpenQuery {
            _db: db,
            _tx: tx,
            answer,
        })
    }

    /// The bundles synced into this database.
    pub async fn status(&self) -> Result<StatusOutcome, RuntimeError> {
        let OpenQuery { _db, _tx, answer } = self.open_query(STATUS_QUERY).await?;
        let mut bundles = Vec::new();
        if answer.is_document_stream() {
            drain_limited(
                answer.into_documents(),
                None,
                |e| stream_error("error reading bundle document stream", e),
                |doc| {
                    bundles.push(bundle_status(document_json(doc)?)?);
                    Ok(())
                },
            )
            .await?;
        }
        Ok(StatusOutcome {
            database: self.name.clone(),
            bundles,
        })
    }

    /// Runs the read query `tql` and returns its answer, at most `opts.cap()` rows
    /// or documents of it.
    pub async fn query(&self, tql: &str, opts: QueryOpts) -> Result<QueryOutcome, RuntimeError> {
        let OpenQuery { _db, _tx, answer } = self.open_query(tql).await?;
        let (payload, truncated) = if answer.is_row_stream() {
            let mut rows = Vec::new();
            let summary = drain_limited(
                answer.into_rows(),
                Some(opts.cap()),
                |e| stream_error("error reading query row stream", e),
                |row| {
                    let mut values = BTreeMap::new();
                    bound_columns(&row, |col, concept| {
                        values.insert(col.to_string(), ConceptValue::from(concept));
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
    /// or documents passes its answer once.
    pub async fn query_stream<F>(
        &self,
        tql: &str,
        limit: Option<usize>,
        mut on_item: F,
    ) -> Result<QueryStreamSummary, RuntimeError>
    where
        F: FnMut(QueryStreamItem) -> Result<(), RuntimeError>,
    {
        let OpenQuery { _db, _tx, answer } = self.open_query(tql).await?;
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
            on_item(QueryStreamItem::Ok(format!("{answer:?}")))?;
            Ok(QueryStreamSummary {
                count: 1,
                truncated: false,
            })
        }
    }

    /// Runs the playbook `concept_id` in the sandbox, with `args` as its
    /// `gecko.args`. A playbook that runs and fails is an `Ok` outcome whose
    /// `execution.success` is false; an error means it could not be run. `args`
    /// that serialize to more than [`MAX_RUN_ARGS_LEN`] bytes are refused as
    /// [`RuntimeError::InvalidInput`] before anything runs.
    ///
    /// One connection serves the whole run: the playbook fetch, the pipeline, and
    /// (through a graph handle onto the same driver) the host bridge.
    pub async fn run_playbook(
        &self,
        concept_id: &str,
        args: Option<&Map<String, Json>>,
    ) -> Result<RunOutcome, RuntimeError> {
        if let Some(args) = args {
            let len = serialized_args_len(args)?;
            if len > MAX_RUN_ARGS_LEN {
                return Err(RuntimeError::InvalidInput {
                    field: "args".to_string(),
                    message: format!(
                        "args serialize to {len} bytes; the limit is {MAX_RUN_ARGS_LEN}"
                    ),
                });
            }
        }
        let extensions = self.inner.extensions()?;
        self.observer.event(RuntimeEvent::ExecutingPlaybook {
            concept_id: concept_id.to_string(),
        });

        let mut db = self.inner.router(&self.name);
        let playbook = fetch_playbook(&self.inner, &mut db, concept_id).await?;
        let extension_names: Vec<String> =
            extensions.iter().map(|e| e.name().to_string()).collect();
        self.observer.event(RuntimeEvent::PlaybookResolved {
            concept_id: concept_id.to_string(),
            extensions: extension_names.clone(),
            engine: playbook.engine_type.clone(),
        });

        // Exactly one host-minted RunContext per run, bound to the executing concept.
        let run_ctx = RunContext::new(
            ActorId::new(self.inner.cfg.identity.actor.as_str()),
            ProvenanceSource::ExecutableDoc {
                concept_id: ConceptId::new(concept_id),
            },
            chrono::Utc::now(),
        );
        let handle = db
            .graph_handle()
            .await
            .map_err(|e| self.inner.db_error(e, None))?;
        let store = Arc::new(RouterGraphStore::from_handle(handle));
        let ext_cb = build_host_bridge(&run_ctx, &self.inner.cfg, store, &self.name, extensions)
            .await
            .map_err(|e| self.inner.with_mode(e))?;

        // The pipeline owns the state-handle lifecycle (RAII), the sandbox pool and
        // the execution record. The playbook's stored timeout bounds the run.
        let run = PlaybookRun {
            concept_id,
            program: &playbook.code_block,
            scopes: &playbook.scopes,
            timeout_ms: playbook.timeout_ms,
            args,
        };
        let result = pipeline::execute_playbook(
            &run,
            &mut db,
            &StateRegistry::new(),
            &SandboxPool::new(),
            &HostImports::default(),
            Some(ext_cb),
        )
        .await
        .map_err(|e| match e {
            PipelineError::Db(e) => self
                .inner
                .db_error(e, Some("Pipeline execution failed: Database error")),
            other => RuntimeError::internal("Pipeline execution failed", other),
        })?;

        Ok(RunOutcome {
            database: self.name.clone(),
            run_id: run_ctx.run_id.to_string(),
            actor: run_ctx.actor.as_str().to_string(),
            concept_id: concept_id.to_string(),
            extensions: extension_names,
            execution: execution_outcome(result.execution)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GeckoConfig;
    use crate::observer::RecordingObserver;
    use crate::ops::lifecycle::tests::assert_shape;
    use chrono::TimeZone as _;
    use gecko_engine::sandbox::engine::{ExecutionResult, FailureKind};
    use gecko_engine::sandbox::wasm_executor::{MAX_RUN_ARGS_LEN, MAX_TIMEOUT_MS};
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::Arc;
    use typedb_driver::concept::Value;
    use typedb_driver::concept::value::{Decimal, Duration, TimeZone};

    fn is_args_input(err: &RuntimeError) -> bool {
        matches!(err, RuntimeError::InvalidInput { field, .. } if field == "args")
    }

    #[test]
    fn parse_run_args_returns_typed_invalid_input_on_bad_json_non_object_and_oversize() {
        let bad_json = parse_run_args(r#"{"a":"#).unwrap_err();
        assert!(is_args_input(&bad_json), "{bad_json}");
        assert!(
            bad_json
                .to_string()
                .starts_with("--args is not valid JSON: "),
            "{bad_json}"
        );

        let not_object = parse_run_args("[]").unwrap_err();
        assert!(is_args_input(&not_object), "{not_object}");
        assert_eq!(
            not_object.to_string(),
            r#"--args must be a JSON object, such as '{"logic_id": "detections/x"}'"#
        );

        let oversize = parse_run_args(&"x".repeat(MAX_RUN_ARGS_LEN + 1)).unwrap_err();
        assert!(is_args_input(&oversize), "{oversize}");
        assert_eq!(
            oversize.to_string(),
            format!(
                "--args is {} bytes; the limit is {MAX_RUN_ARGS_LEN}",
                MAX_RUN_ARGS_LEN + 1
            )
        );
    }

    /// A library caller's oversized args map is refused as input before any
    /// connection: port 1 is unreachable, so a missing check fails on connect.
    #[tokio::test]
    async fn run_playbook_refuses_oversized_args_as_invalid_input() {
        let rt = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default());
        let mut args = Map::new();
        args.insert("blob".into(), json!("x".repeat(MAX_RUN_ARGS_LEN)));
        let err = rt
            .database("d")
            .run_playbook("playbooks/x", Some(&args))
            .await
            .unwrap_err();
        assert!(is_args_input(&err), "{err}");
        assert!(
            err.to_string()
                .ends_with(&format!("the limit is {MAX_RUN_ARGS_LEN}")),
            "{err}"
        );
    }

    /// A query the driver refuses keeps the driver error as its typed source, with
    /// the message a context-free [`DbError::Query`] classification gives.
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

    /// Regression test: an object parses into its map.
    #[test]
    fn run_args_parse_an_object() {
        let args = parse_run_args(r#"{"a":1}"#).unwrap();
        assert_eq!(args.len(), 1);
        assert_eq!(args["a"], json!(1));
    }

    /// Regression test: anything but an object is refused.
    #[test]
    fn run_args_refuse_a_non_object() {
        for raw in ["[]", "\"x\"", "null", "3"] {
            let err = parse_run_args(raw).unwrap_err().to_string();
            assert!(err.contains("must be a JSON object"), "{raw}: {err}");
        }
    }

    /// Regression test: text that is not JSON is refused.
    #[test]
    fn run_args_refuse_invalid_json() {
        let err = parse_run_args(r#"{"a":"#).unwrap_err().to_string();
        assert!(err.contains("not valid JSON"), "{err}");
    }

    /// Regression test: an oversized value is refused before it is parsed.
    #[test]
    fn run_args_refuse_an_oversized_value_before_parsing() {
        let raw = "x".repeat(MAX_RUN_ARGS_LEN + 1);
        let err = parse_run_args(&raw).unwrap_err().to_string();
        assert!(err.contains("1048576"), "{err}");
    }

    /// Regression test: the cap applies to the value as re-serialized for the guest.
    #[test]
    fn run_args_refuse_a_value_that_reserializes_over_the_cap() {
        // `1e15` re-serializes as `1000000000000000.0`, so the object grows.
        let items = vec!["1e15"; MAX_RUN_ARGS_LEN / 6];
        let raw = format!(r#"{{"n":[{}]}}"#, items.join(","));
        assert!(
            raw.len() <= MAX_RUN_ARGS_LEN,
            "the raw text is under the cap"
        );
        let err = parse_run_args(&raw).unwrap_err().to_string();
        assert!(err.contains("1048576"), "{err}");
    }

    /// Regression test: no stored timeout, or one in range, is read as is.
    #[test]
    fn stored_timeout_reads_none_or_one_value_in_range() {
        assert_eq!(stored_timeout("p", None).unwrap(), None);
        assert_eq!(stored_timeout("p", Some(&json!([]))).unwrap(), None);
        assert_eq!(stored_timeout("p", Some(&json!([500]))).unwrap(), Some(500));
        assert_eq!(
            stored_timeout("p", Some(&json!([MAX_TIMEOUT_MS]))).unwrap(),
            Some(MAX_TIMEOUT_MS)
        );
    }

    /// Regression test: any other stored timeout is a typed invalid timeout naming
    /// the concept, with the text the CLI printed.
    #[test]
    fn stored_timeout_refuses_anything_else() {
        for bad in [
            json!([0]),
            json!([MAX_TIMEOUT_MS + 1]),
            json!([-5]),
            json!([5.5]),
            json!(["500"]),
            json!([500, 600]),
            json!(500),
        ] {
            let err = stored_timeout("playbooks/p", Some(&bad)).unwrap_err();
            match &err {
                RuntimeError::InvalidTimeout {
                    concept_id, max, ..
                } => {
                    assert_eq!(concept_id, "playbooks/p");
                    assert_eq!(*max, MAX_TIMEOUT_MS);
                }
                other => panic!("{bad}: expected InvalidTimeout, got {other}"),
            }
            let text = err.to_string();
            assert!(
                text.contains("playbooks/p") && text.contains("timeout-ms"),
                "{bad}: {text}"
            );
        }
        assert_eq!(
            stored_timeout("p", Some(&json!([0])))
                .unwrap_err()
                .to_string(),
            format!(
                "concept 'p' has an invalid stored timeout-ms (0); it must be from 1 to \
                 {MAX_TIMEOUT_MS}; edit the playbook (a re-sync skips an unchanged file) and \
                 re-sync its bundle"
            )
        );
        assert_eq!(
            stored_timeout("p", Some(&json!([1, 2])))
                .unwrap_err()
                .to_string(),
            "concept 'p' has more than one stored timeout-ms; edit the playbook (a re-sync \
             skips an unchanged file) and re-sync its bundle"
        );
        assert_eq!(
            stored_timeout("p", Some(&json!(500)))
                .unwrap_err()
                .to_string(),
            "concept 'p' has a malformed timeout-ms"
        );
        let env = stored_timeout("p", Some(&json!([0])))
            .unwrap_err()
            .to_envelope();
        assert_eq!(env.field.as_deref(), Some("timeout_ms"));
        assert_eq!(
            env.details,
            Some(json!({ "concept_id": "p", "value": 0, "max": MAX_TIMEOUT_MS }))
        );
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
        ];
        for (value, expected) in cases {
            assert_eq!(encode_value(&value), expected, "{value}");
        }

        // The 3.15 driver neither builds nor decodes a struct value, so a `Struct`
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

    fn run_outcome(execution: ExecutionOutcome) -> RunOutcome {
        RunOutcome {
            database: "d".into(),
            run_id: "01J".into(),
            actor: "system".into(),
            concept_id: "playbooks/p".into(),
            extensions: vec!["mem-gecko".into()],
            execution,
        }
    }

    #[test]
    fn run_outcome_has_no_top_level_error_key_and_roundtrips() {
        let passing = run_outcome(ExecutionOutcome {
            success: true,
            output: json!({ "ok": 1 }),
            duration_ms: 12,
            failure: None,
        });
        let failing = run_outcome(ExecutionOutcome {
            success: false,
            output: serde_json::Value::Null,
            duration_ms: 3,
            failure: Some(ExecutionFailure {
                kind: FailureKind::Script,
                message: "boom".into(),
            }),
        });
        for outcome in [&passing, &failing] {
            let value = serde_json::to_value(outcome).unwrap();
            assert!(value.get("error").is_none(), "{value}");
            assert!(value.get("handle_id").is_none(), "{value}");
            assert!(value.get("engine").is_none(), "{value}");
            let back: RunOutcome = serde_json::from_value(value).unwrap();
            assert_eq!(&back, outcome);
        }
        assert_shape(
            &passing,
            json!({
                "database": "d",
                "run_id": "01J",
                "actor": "system",
                "concept_id": "playbooks/p",
                "extensions": ["mem-gecko"],
                "execution": { "success": true, "output": { "ok": 1 }, "duration_ms": 12 },
            }),
        );
        let value = serde_json::to_value(&failing).unwrap();
        assert_eq!(value["execution"]["failure"]["kind"], "script");
        assert_eq!(value["execution"]["failure"]["message"], "boom");
        assert_eq!(value["execution"]["success"], false);
    }

    #[test]
    fn execution_outcome_carries_the_failure_kind_and_message() {
        let ok = execution_outcome(ExecutionResult::succeeded(json!({ "r": 1 }), 7)).unwrap();
        assert_eq!(
            ok,
            ExecutionOutcome {
                success: true,
                output: json!({ "r": 1 }),
                duration_ms: 7,
                failure: None,
            }
        );
        let failed = execution_outcome(ExecutionResult::failed(
            FailureKind::Timeout,
            "timed out".into(),
            serde_json::Value::Null,
            9,
        ))
        .unwrap();
        assert_eq!(
            failed.failure,
            Some(ExecutionFailure {
                kind: FailureKind::Timeout,
                message: "timed out".into(),
            })
        );
        assert!(!failed.success);

        // A failure the sandbox reports without its kind is an internal fault, not a
        // failure with an invented kind.
        let mut kindless =
            ExecutionResult::failed(FailureKind::Trap, "t".into(), serde_json::Value::Null, 1);
        kindless.failure_kind = None;
        let err = execution_outcome(kindless).unwrap_err();
        assert!(matches!(err, RuntimeError::Internal { .. }), "{err}");
    }

    #[test]
    fn status_and_query_outcomes_serde_roundtrip_and_shape_snapshots() {
        assert_shape(
            &StatusOutcome {
                database: "d".into(),
                bundles: vec![
                    BundleStatus {
                        name: "a".into(),
                        path: None,
                    },
                    BundleStatus {
                        name: "b".into(),
                        path: Some("/bundles/b".into()),
                    },
                ],
            },
            json!({
                "database": "d",
                "bundles": [{ "name": "a" }, { "name": "b", "path": "/bundles/b" }],
            }),
        );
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

    #[tokio::test]
    async fn run_playbook_announces_the_run_then_reports_the_schema_read_failure() {
        let recording = Arc::new(RecordingObserver::default());
        let db = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default())
            .database("d")
            .with_observer(recording.clone());
        let err = db.run_playbook("playbooks/p", None).await.unwrap_err();
        assert!(
            matches!(
                err,
                RuntimeError::TypeDbUnreachable {
                    orchestrated_hint: true,
                    ..
                }
            ),
            "{err}"
        );
        assert!(
            err.to_string()
                .contains("(or set `[typedb] mode` to external/compose): Failed to read schema: "),
            "{err}"
        );
        assert!(
            matches!(
                recording.events().as_slice(),
                [RuntimeEvent::ExecutingPlaybook { concept_id }] if concept_id == "playbooks/p"
            ),
            "{:?}",
            recording.events()
        );
    }

    #[tokio::test]
    async fn run_playbook_refuses_a_bad_extension_selection_before_announcing_the_run() {
        let bad = GeckoConfig {
            extensions: crate::config::ExtSel {
                enabled: vec!["no-such-extension".into()],
            },
            ..GeckoConfig::default()
        };
        let recording = Arc::new(RecordingObserver::default());
        let db = crate::tests::runtime_at("127.0.0.1:1", bad)
            .database("d")
            .with_observer(recording.clone());
        let err = db.run_playbook("playbooks/p", None).await.unwrap_err();
        assert!(matches!(err, RuntimeError::Config { .. }), "{err}");
        assert!(recording.events().is_empty());
    }

    /// Regression test: the detect bridge needs cyber-gecko's declared belief edges.
    #[cfg(feature = "cyber")]
    #[test]
    fn cyber_bridge_requires_cyber_belief_edges() {
        use gecko_engine::db::RouterGraphStore;
        use gecko_engine::db::router::{DbConfig, TypeDbRouter};
        // A store that is never used: building the writer does not connect.
        let store = Arc::new(RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(
            TypeDbRouter::new(DbConfig {
                address: "127.0.0.1:1".to_string(),
                ..DbConfig::default()
            }),
        ))));
        let mem = Arc::new(
            mem_gecko::MemWriter::without_index(store)
                .with_belief_edges(mem_gecko::BeliefEdgeRegistry::default()),
        );
        let err = crate::ops::cyber_bridge_handles(&mem)
            .err()
            .expect("a writer with no cyber belief edges must refuse the cyber bridge");
        assert!(
            err.to_string().contains("declares no belief edges"),
            "unexpected error: {err}"
        );
    }
}
