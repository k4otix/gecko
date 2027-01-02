//! Playbook runs: their arguments, the concept they run, and the sandbox verdict.

use std::collections::BTreeMap;
use std::sync::Arc;

use futures_util::StreamExt;
use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::TypeDbRouter;
use gecko_engine::pipeline::{self, PlaybookRun};
use gecko_engine::sandbox::engine::{ExecutionResult, FailureKind, HostImports};
use gecko_engine::sandbox::wasm_executor::{MAX_RUN_ARGS_LEN, MAX_TIMEOUT_MS, RefusedScope};
use gecko_extension_api::ledger::ActorClass;
use gecko_extension_api::{ActorId, ConceptId, GraphSnapshots, ProvenanceSource, RunContext};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};
use tracing::warn;
use typedb_driver::concept::Value;
use typedb_driver::given::{GivenRowEntry, GivenRows};

use crate::error::RuntimeError;
use crate::files::layer::{FilesRun, files_layer};
use crate::http::layer::{HttpRun, http_layer};
use crate::observer::{Observer, RuntimeEvent};
use crate::ops::build_host_bridge;
use crate::ops::knowledge::{datetime, optional_str};
use crate::ops::permissions::{Off, decide, revoked_scopes};
use crate::ops::playbooks::{PlaybookLifecycle, check_retired, first_program, sorted_list};
use crate::owner::decision::{HostScope, Target, server_name};
use crate::{Database, RuntimeInner};
use gecko_engine::sandbox::{LogSink, RunControl};

/// How a cancellable playbook run ended.
#[derive(Debug)]
pub enum PlaybookRunExit {
    /// The run finished, successfully or not.
    Completed(Box<RunOutcome>),
    /// The run stopped because its cancel was requested.
    Cancelled,
}

/// A playbook run's arguments and whose authority its memory writes have.
///
/// Each surface has its own constructor. The writes are an agent's, since a playbook may be
/// a model's work, unless the person who starts the run on the command line or over HTTP
/// says that they are theirs; an MCP run cannot say so.
#[derive(Debug, Clone)]
pub struct RunOpts {
    args: Option<Map<String, Json>>,
    class: ActorClass,
}

impl RunOpts {
    /// A run started on the command line, with a person's authority when `as_human`.
    pub fn cli(as_human: bool) -> Self {
        Self::of_person(as_human)
    }

    /// A run started over HTTP, with a person's authority when `as_human`.
    pub fn http(as_human: bool) -> Self {
        Self::of_person(as_human)
    }

    /// A run started by an MCP client, always with an agent's authority.
    pub fn mcp() -> Self {
        Self {
            args: None,
            class: ActorClass::Agent,
        }
    }

    fn of_person(as_human: bool) -> Self {
        Self {
            args: None,
            class: if as_human {
                ActorClass::Human
            } else {
                ActorClass::Agent
            },
        }
    }

    /// This run with `args` as the playbook's `gecko.args`.
    pub fn with_args(self, args: Option<Map<String, Json>>) -> Self {
        Self { args, ..self }
    }

    /// The class the run's memory writes have.
    pub fn class(&self) -> ActorClass {
        self.class
    }
}

/// Why a sandboxed run failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExecutionFailure {
    pub kind: FailureKind,
    pub message: String,
}

/// The sandbox's verdict on a run: a success, or a failure with its kind and
/// message.
///
/// It serializes as `success`, `output`, `duration_ms`, `logs`, `logs_truncated`
/// and, for a failure, `failure`; deserializing refuses a value whose `success`
/// disagrees with its `failure`, and reads absent logs as none.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(with = "ExecutionOutcomeSchema")
)]
#[serde(try_from = "ExecutionOutcomeRecord")]
pub struct ExecutionOutcome {
    pub output: Json,
    pub duration_ms: u64,
    /// The lines the playbook wrote to stderr, success or failure: its
    /// `console.log` lines, and the guest runtime's abort message when it trapped.
    pub logs: Vec<String>,
    /// Whether the playbook logged more than `MAX_LOG_LEN` bytes or `MAX_LOG_LINES`
    /// lines and the rest was dropped.
    pub logs_truncated: bool,
    failure: Option<ExecutionFailure>,
}

impl ExecutionOutcome {
    /// A successful run with its output.
    pub fn succeeded(output: Json, duration_ms: u64) -> Self {
        ExecutionOutcome {
            output,
            duration_ms,
            logs: Vec::new(),
            logs_truncated: false,
            failure: None,
        }
    }

    /// A failed run with whatever output it produced.
    pub fn failed(failure: ExecutionFailure, output: Json, duration_ms: u64) -> Self {
        ExecutionOutcome {
            output,
            duration_ms,
            logs: Vec::new(),
            logs_truncated: false,
            failure: Some(failure),
        }
    }

    /// This outcome with the playbook's logs, and whether they were cut at the cap.
    pub fn with_logs(self, logs: Vec<String>, truncated: bool) -> Self {
        Self {
            logs,
            logs_truncated: truncated,
            ..self
        }
    }

    /// Whether the run succeeded.
    pub fn success(&self) -> bool {
        self.failure.is_none()
    }

    /// Why the run failed; `None` on success.
    pub fn failure(&self) -> Option<&ExecutionFailure> {
        self.failure.as_ref()
    }
}

/// The deserialized form of an [`ExecutionOutcome`].
#[derive(Deserialize)]
struct ExecutionOutcomeRecord {
    success: bool,
    output: Json,
    duration_ms: u64,
    #[serde(default)]
    logs: Vec<String>,
    #[serde(default)]
    logs_truncated: bool,
    #[serde(default)]
    failure: Option<ExecutionFailure>,
}

/// The serialized form of an [`ExecutionOutcome`], borrowing its fields.
#[derive(Serialize)]
struct ExecutionOutcomeView<'a> {
    success: bool,
    output: &'a Json,
    duration_ms: u64,
    logs: &'a [String],
    logs_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure: Option<&'a ExecutionFailure>,
}

/// The JSON Schema of an [`ExecutionOutcome`]: every field its `Serialize` writes,
/// `failure` only for a failed run, with the defaults deserializing applies.
#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[allow(dead_code, reason = "only its schema is used; it is never built")]
struct ExecutionOutcomeSchema {
    success: bool,
    output: Json,
    duration_ms: u64,
    #[serde(default)]
    logs: Vec<String>,
    #[serde(default)]
    logs_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure: Option<ExecutionFailure>,
}

impl Serialize for ExecutionOutcome {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ExecutionOutcomeView {
            success: self.success(),
            output: &self.output,
            duration_ms: self.duration_ms,
            logs: &self.logs,
            logs_truncated: self.logs_truncated,
            failure: self.failure.as_ref(),
        }
        .serialize(serializer)
    }
}

impl TryFrom<ExecutionOutcomeRecord> for ExecutionOutcome {
    type Error = String;

    fn try_from(record: ExecutionOutcomeRecord) -> Result<Self, Self::Error> {
        if record.success != record.failure.is_none() {
            return Err(format!(
                "inconsistent execution outcome: success {} with failure {:?}; a success has \
                 no failure and a failure has one",
                record.success, record.failure
            ));
        }
        Ok(ExecutionOutcome {
            output: record.output,
            duration_ms: record.duration_ms,
            logs: record.logs,
            logs_truncated: record.logs_truncated,
            failure: record.failure,
        })
    }
}

/// The result of `run`. A playbook that ran and failed is still an outcome, with
/// `execution.success` false.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunOutcome {
    pub database: String,
    /// The host-minted id of this run, stamped on every belief it wrote.
    pub run_id: String,
    pub actor: String,
    pub concept_id: String,
    /// The activated extensions, in registration order.
    pub extensions: Vec<String>,
    pub execution: ExecutionOutcome,
    /// The playbook's OKF lifecycle, when it is not stable, is replaced, or is stale.
    /// The run is never refused for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<PlaybookLifecycle>,
    /// The scopes the playbook declares that were off when the run started, turned off by a
    /// person or, for a connection or a folder, not turned on for this program or not for a
    /// run with a person's authority, by scope. Its calls to them were refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_scopes: Vec<String>,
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
    if args_over_limit(&map)? {
        return Err(invalid(format!(
            "--args serializes to more than {MAX_RUN_ARGS_LEN} bytes; the limit is {MAX_RUN_ARGS_LEN}"
        )));
    }
    Ok(map)
}

/// A writer that counts the bytes written and refuses the write that takes the
/// count past `limit`.
struct LimitedCounter {
    limit: usize,
    len: usize,
}

impl std::io::Write for LimitedCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.len += buf.len();
        if self.len > self.limit {
            return Err(std::io::Error::other("over the limit"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Whether `args` serialize for the guest to more than [`MAX_RUN_ARGS_LEN`] bytes,
/// found without building the serialization and stopping at the first byte past
/// the limit.
fn args_over_limit(args: &Map<String, Json>) -> Result<bool, RuntimeError> {
    let mut counter = LimitedCounter {
        limit: MAX_RUN_ARGS_LEN,
        len: 0,
    };
    match serde_json::to_writer(&mut counter, args) {
        Ok(()) => Ok(false),
        Err(e) if e.is_io() && counter.len > counter.limit => Ok(true),
        Err(e) => Err(RuntimeError::Internal {
            message: e.to_string(),
            source: Some(Box::new(e)),
        }),
    }
}

/// Refuses `args` that serialize for the guest to more than [`MAX_RUN_ARGS_LEN`]
/// bytes, as [`RuntimeError::InvalidInput`] on `args`.
pub fn check_run_args(args: &Map<String, Json>) -> Result<(), RuntimeError> {
    if args_over_limit(args)? {
        return Err(RuntimeError::InvalidInput {
            field: "args".to_string(),
            message: format!(
                "args serialize to more than {MAX_RUN_ARGS_LEN} bytes; the limit is \
                 {MAX_RUN_ARGS_LEN}"
            ),
        });
    }
    Ok(())
}

/// Turns the sandbox's result into an [`ExecutionOutcome`].
fn execution_outcome(result: ExecutionResult) -> ExecutionOutcome {
    let failure = result
        .failure_kind()
        .zip(result.error())
        .map(|(kind, message)| ExecutionFailure {
            kind,
            message: message.to_string(),
        });
    let outcome = match failure {
        None => ExecutionOutcome::succeeded(result.output, result.duration_ms),
        Some(failure) => ExecutionOutcome::failed(failure, result.output, result.duration_ms),
    };
    outcome.with_logs(result.logs, result.logs_truncated)
}

/// A run's [`LogSink`] that hands each line to its observer as
/// [`RuntimeEvent::PlaybookLog`], and the cut as
/// [`RuntimeEvent::PlaybookLogsTruncated`].
struct ObserverLogSink(Arc<dyn Observer>);

impl LogSink for ObserverLogSink {
    fn line(&self, line: String) {
        self.0.event(RuntimeEvent::PlaybookLog { line });
    }

    fn truncated(&self, limit_bytes: usize, limit_lines: usize) {
        self.0.event(RuntimeEvent::PlaybookLogsTruncated {
            limit_bytes,
            limit_lines,
        });
    }
}

/// A concept's executable program plus what running it needs: the
/// (informational) engine token, the capability scopes it grants, and its stored
/// timeout.
struct FetchedPlaybook {
    code_block: String,
    engine_type: String,
    scopes: Vec<String>,
    timeout_ms: Option<u64>,
    lifecycle: Option<PlaybookLifecycle>,
}

/// Fetches a concept's program, engine, granted scopes and timeout. Refuses a
/// concept that does not exist, is retired, has no program, or stores a
/// `timeout-ms` outside `1..=MAX_TIMEOUT_MS`.
///
/// Concept IDs are exact bundle-relative paths (unique across the bundles of one
/// database). A sync stores one program per concept (its engine-matched code
/// fences concatenated); the program run is the first stored `code-block` that is
/// not all whitespace. `code` and `scopes` are list projections to tolerate the
/// 0-or-N cardinalities.
async fn fetch_playbook(
    inner: &RuntimeInner,
    db: &mut TypeDbRouter,
    concept_id: &str,
) -> Result<FetchedPlaybook, RuntimeError> {
    let db_err = |e, context| inner.db_error(e, Some(context));
    let tx = db
        .begin_read()
        .await
        .map_err(|e| db_err(e, "Failed to begin read transaction"))?;

    let query = r#"
        given $id: string;
        match $c isa concept, has concept-id $cid; $cid == $id;
        fetch {
            "engine": $c.engine,
            "code": [ $c.code-block ],
            "scopes": [ $c.scope ],
            "retired": [ $c.retired-at ],
            "timeout": [ $c.timeout-ms ],
            "status": $c.okf-status,
            "stale_after": $c.stale-after,
            "superseded_by": [ match $so isa concept-supersession,
                                 links (superseded-concept: $c, replacing-concept: $sr);
                                 $sr has concept-id $srid; fetch { "id": $srid }; ]
        };
    "#;
    let mut given = GivenRows::new(vec!["id".to_string()], 1);
    given
        .push_row(vec![GivenRowEntry::Value(Value::String(
            concept_id.to_string(),
        ))])
        .map_err(|e| RuntimeError::internal("Failed to bind the concept id", e))?;

    let answer = tx
        .query_with_rows(query, given)
        .await
        .map_err(|e| inner.stream_error(db, "Query failed", e))?;

    let mut doc_json: Option<Json> = None;
    if answer.is_document_stream() {
        let mut stream = answer.into_documents();
        // Surface a stream error rather than masking it as "not found".
        if let Some(item) = stream.next().await {
            let doc = item
                .map_err(|e| inner.stream_error(db, "error reading playbook document stream", e))?;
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

    check_retired(concept_id, json.get("retired"))?;

    let Some(code_block) = first_program(json.get("code")) else {
        return Err(RuntimeError::NotExecutable {
            concept_id: concept_id.to_string(),
            message: format!(
                "Playbook '{concept_id}' has no executable program \
                 (no code fence matching its engine)."
            ),
        });
    };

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
    let lifecycle = PlaybookLifecycle::of(
        optional_str(&json, "status", "playbook")?,
        sorted_list(&json, "superseded_by", "playbook", |v| {
            v.get("id").and_then(Json::as_str)
        })?,
        datetime(&json, "stale_after")?,
        chrono::Utc::now(),
    );

    Ok(FetchedPlaybook {
        code_block,
        engine_type,
        scopes,
        timeout_ms,
        lifecycle,
    })
}

/// Reads a playbook's stored `timeout-ms` from its list projection: none is `None`,
/// and one integer in `1..=MAX_TIMEOUT_MS` is the timeout. Anything else is
/// [`RuntimeError::InvalidTimeout`].
pub(crate) fn stored_timeout(
    concept_id: &str,
    projected: Option<&Json>,
) -> Result<Option<u64>, RuntimeError> {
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

/// Refuses a caller that is not on a multi-thread Tokio runtime: another flavour,
/// or an executor that is not Tokio's at all.
fn require_multi_thread_runtime() -> Result<(), RuntimeError> {
    let found = match tokio::runtime::Handle::try_current() {
        Ok(handle) => match handle.runtime_flavor() {
            tokio::runtime::RuntimeFlavor::MultiThread => return Ok(()),
            flavor => format!("a {flavor:?} Tokio runtime"),
        },
        Err(_) => "no Tokio runtime".to_string(),
    };
    Err(RuntimeError::Internal {
        message: format!(
            "run_playbook needs a multi-thread Tokio runtime, not {found}: the sandbox's \
             host bridge blocks its worker thread on graph writes"
        ),
        source: None,
    })
}

impl Database {
    /// Runs the playbook `concept_id` in the sandbox as `opts` says, with its arguments as
    /// `gecko.args`. A playbook that runs and fails is an `Ok` outcome whose
    /// `execution.success` is false; an error means it could not be run. Arguments
    /// that serialize to more than [`MAX_RUN_ARGS_LEN`] bytes are refused as
    /// [`RuntimeError::InvalidInput`] before anything runs.
    ///
    /// The host bridge drives graph work from the sandbox's blocking call with
    /// `block_in_place`, so the call must run on a multi-thread Tokio runtime
    /// (`#[tokio::main]`, or `#[tokio::test(flavor = "multi_thread")]`); any other
    /// flavour, and an executor that is not Tokio's, is refused as
    /// [`RuntimeError::Internal`] before anything runs.
    ///
    /// One connection serves the whole run: the playbook fetch, the pipeline, and
    /// (through a graph handle onto the same driver) the host bridge.
    pub async fn run_playbook(
        &self,
        concept_id: &str,
        opts: RunOpts,
    ) -> Result<RunOutcome, RuntimeError> {
        let never = Arc::new(RunControl::default());
        match self
            .run_playbook_cancellable(concept_id, opts, &never)
            .await?
        {
            PlaybookRunExit::Completed(outcome) => Ok(*outcome),
            PlaybookRunExit::Cancelled => Err(RuntimeError::Internal {
                message: format!(
                    "the run of {concept_id}, which nothing cancelled, reported a cancel"
                ),
                source: None,
            }),
        }
    }

    /// [`Database::run_playbook`], stopped when `cancel` is requested: after the
    /// playbook is fetched, after the host bridge is built, or at the sandbox's next
    /// checkpoint. A stopped run is [`PlaybookRunExit::Cancelled`]; what it
    /// committed before it stopped stays, and its logs still reach the observer. A
    /// run that lost the server is that error, even when a cancel was requested.
    pub async fn run_playbook_cancellable(
        &self,
        concept_id: &str,
        opts: RunOpts,
        cancel: &Arc<RunControl>,
    ) -> Result<PlaybookRunExit, RuntimeError> {
        if let Some(args) = &opts.args {
            check_run_args(args)?;
        }
        require_multi_thread_runtime()?;
        let extensions = self.inner.extensions()?;
        self.observer.event(RuntimeEvent::ExecutingPlaybook {
            concept_id: concept_id.to_string(),
        });

        let mut db = self.inner.router(&self.name);
        let playbook = fetch_playbook(&self.inner, &mut db, concept_id).await?;
        if cancel.is_requested() {
            return Ok(PlaybookRunExit::Cancelled);
        }
        let extension_names: Vec<String> =
            extensions.iter().map(|e| e.name().to_string()).collect();
        self.observer.event(RuntimeEvent::PlaybookResolved {
            concept_id: concept_id.to_string(),
            extensions: extension_names.clone(),
            engine: playbook.engine_type.clone(),
        });

        // Exactly one host-minted RunContext per run, bound to the executing concept.
        let run_ctx = RunContext::new(
            ActorId::new(self.actor.as_str()),
            ProvenanceSource::ExecutableDoc {
                concept_id: ConceptId::new(concept_id),
            },
            chrono::Utc::now(),
        )
        .with_class(opts.class);
        let handle = db
            .graph_handle()
            .await
            .map_err(|e| self.inner.db_error(e, None))?;
        let store = Arc::new(RouterGraphStore::from_handle(handle));
        // Read the ledger head, playbook revocations, and schema support from one snapshot so
        // pre-flight checks share a single read transaction without caching revocations.
        let preflight = store
            .snapshot()
            .await
            .map_err(|e| self.read_error(e, "running a playbook"))?;
        let (head_res, off_res) = tokio::join!(
            gecko_ledger::require_head(&*preflight),
            revoked_scopes(&*preflight, concept_id),
        );
        head_res.map_err(|e| self.read_error(e, "running a playbook"))?;
        // Read once: a run keeps the permissions it started with.
        let off = off_res.map_err(|e| self.read_error(e, "reading a playbook's permissions"))?;
        let owned = self.inner.owned(&playbook.scopes).await?;
        let server = server_name(&self.inner.address);
        let program = self.program(&server, concept_id, &playbook.code_block, &playbook.scopes);
        let mut allowed = Vec::new();
        let mut refused = Vec::new();
        let mut connections = BTreeMap::new();
        let mut folders = BTreeMap::new();
        for state in decide(&program, &off, &owned) {
            let scope = state.scope.to_string();
            let as_human = opts.class == ActorClass::Human && HostScope::of(&scope).is_some();
            let off = state.off.or(as_human.then_some(Off::AsHuman));
            match (off, state.target) {
                (Some(off), _) => refused.push(RefusedScope {
                    refusal: off.refusal(&scope),
                    scope,
                }),
                (None, Some((target, _))) => {
                    match target {
                        Target::Connection(it) => {
                            connections.insert(it.name.clone(), it.clone());
                        }
                        Target::Folder(it) => {
                            folders.insert(it.name.clone(), it.clone());
                        }
                    }
                    allowed.push(scope);
                }
                (None, None) => allowed.push(scope),
            }
        }
        let mut revoked: Vec<String> = refused.iter().map(|r| r.scope.clone()).collect();
        revoked.sort();
        // A batch that names the attribute fails on a database without it, so the run is
        // not recorded as having scopes off there, rather than lose what it writes.
        let run_ctx = if revoked.is_empty() {
            run_ctx
        } else if gecko_ledger::keeps_revoked_scopes(&*preflight)
            .await
            .map_err(|e| self.read_error(e, "reading what a run records"))?
        {
            run_ctx.with_revoked_scopes(revoked.clone())
        } else {
            warn!(
                database = %self.name,
                "the database cannot record which scopes were off for this run; \
                 `gecko schema-init` adds what it lacks"
            );
            run_ctx
        };
        drop(preflight);
        let ext_cb = build_host_bridge(
            &run_ctx,
            &self.inner,
            Arc::clone(&store),
            &self.name,
            extensions,
        )
        .await
        .map_err(|e| self.inner.with_mode(e))?;
        let ext_cb = if connections.is_empty() {
            ext_cb
        } else {
            let run = HttpRun {
                database: self.name.clone(),
                concept_id: concept_id.to_string(),
                connections,
                own_ports: self.inner.own_ports(),
                control: Arc::clone(cancel),
                ctx: run_ctx.clone(),
            };
            http_layer(run, ext_cb)
        };
        let ext_cb = if folders.is_empty() {
            ext_cb
        } else {
            let run = FilesRun {
                database: self.name.clone(),
                concept_id: concept_id.to_string(),
                folders,
                control: Arc::clone(cancel),
                ctx: run_ctx.clone(),
            };
            files_layer(run, ext_cb)
        };
        if cancel.is_requested() {
            return Ok(PlaybookRunExit::Cancelled);
        }

        // The pipeline owns the state-handle lifecycle (RAII) and the execution
        // record; the sandbox pool and state registry are the runtime's, shared by
        // every run. The playbook's stored timeout bounds the run.
        let sink: Option<Arc<dyn LogSink>> = self
            .observer
            .wants_events()
            .then(|| Arc::new(ObserverLogSink(Arc::clone(&self.observer))) as Arc<dyn LogSink>);
        let run = PlaybookRun {
            concept_id,
            program: &playbook.code_block,
            scopes: &allowed,
            refused: &refused,
            timeout_ms: playbook.timeout_ms,
            args: opts.args.as_ref(),
            stop: Some(store.stop_flag()),
            cancel: Some(cancel),
            logs: sink.as_ref(),
        };
        let executed = pipeline::execute_playbook(
            &run,
            &mut db,
            &self.inner.resources.state,
            &self.inner.resources.sandbox,
            &HostImports::default(),
            Some(ext_cb),
        )
        .await;
        // A run whose graph store lost the server is that failure, whatever the
        // script made of it.
        let settled = self
            .inner
            .settle_run(&store, executed, concept_id, &run_ctx.run_id.to_string())
            .map(|result| execution_outcome(result.execution));
        let execution = settled?;
        if cancel.stopped() {
            return Ok(PlaybookRunExit::Cancelled);
        }
        Ok(PlaybookRunExit::Completed(Box::new(RunOutcome {
            database: self.name.clone(),
            run_id: run_ctx.run_id.to_string(),
            actor: run_ctx.actor.as_str().to_string(),
            concept_id: concept_id.to_string(),
            extensions: extension_names,
            execution,
            lifecycle: playbook.lifecycle,
            revoked_scopes: revoked,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GeckoConfig;
    use crate::observer::RecordingObserver;
    use crate::ops::lifecycle::tests::assert_shape;
    use gecko_engine::sandbox::engine::{ExecutionResult, FailureKind};
    use gecko_engine::sandbox::wasm_executor::{MAX_RUN_ARGS_LEN, MAX_TIMEOUT_MS};
    use gecko_engine::sandbox::{MAX_LOG_LEN, MAX_LOG_LINES};
    use serde_json::json;
    use std::sync::Arc;

    /// catches: a playbook run that has a person's authority without anyone saying so.
    #[test]
    fn a_run_is_an_agents_unless_a_person_says_otherwise() {
        for (opts, class) in [
            (RunOpts::cli(false), ActorClass::Agent),
            (RunOpts::http(false), ActorClass::Agent),
            (RunOpts::mcp(), ActorClass::Agent),
            (RunOpts::cli(true), ActorClass::Human),
            (RunOpts::http(true), ActorClass::Human),
        ] {
            assert_eq!(
                opts.clone().with_args(Some(Map::new())).class(),
                class,
                "{opts:?}"
            );
        }
    }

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
            .run_playbook("playbooks/x", RunOpts::mcp().with_args(Some(args)))
            .await
            .unwrap_err();
        assert!(is_args_input(&err), "{err}");
        assert!(
            err.to_string()
                .ends_with(&format!("the limit is {MAX_RUN_ARGS_LEN}")),
            "{err}"
        );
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

    fn run_outcome(execution: ExecutionOutcome) -> RunOutcome {
        RunOutcome {
            database: "d".into(),
            run_id: "01J".into(),
            actor: "system".into(),
            concept_id: "playbooks/p".into(),
            extensions: vec!["mem".into()],
            execution,
            lifecycle: None,
            revoked_scopes: vec![],
        }
    }

    #[test]
    fn run_outcome_has_no_top_level_error_key_and_roundtrips() {
        let passing = run_outcome(ExecutionOutcome::succeeded(json!({ "ok": 1 }), 12));
        let failing = run_outcome(ExecutionOutcome::failed(
            ExecutionFailure {
                kind: FailureKind::Script,
                message: "boom".into(),
            },
            serde_json::Value::Null,
            3,
        ));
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
                "extensions": ["mem"],
                "execution": {
                    "success": true,
                    "output": { "ok": 1 },
                    "duration_ms": 12,
                    "logs": [],
                    "logs_truncated": false,
                },
            }),
        );
        let value = serde_json::to_value(&failing).unwrap();
        assert_eq!(value["execution"]["failure"]["kind"], "script");
        assert_eq!(value["execution"]["failure"]["message"], "boom");
        assert_eq!(value["execution"]["success"], false);
    }

    /// The serialized text of each outcome, field order included.
    #[test]
    fn execution_outcome_wire_format_is_pinned_and_roundtrips() {
        let ok = ExecutionOutcome::succeeded(json!({ "r": 1 }), 7);
        let ok_text =
            r#"{"success":true,"output":{"r":1},"duration_ms":7,"logs":[],"logs_truncated":false}"#;
        assert_eq!(serde_json::to_string(&ok).unwrap(), ok_text);
        let bad = ExecutionOutcome::failed(
            ExecutionFailure {
                kind: FailureKind::Script,
                message: "boom".into(),
            },
            Json::Null,
            3,
        );
        let bad_text = r#"{"success":false,"output":null,"duration_ms":3,"logs":[],"logs_truncated":false,"failure":{"kind":"script","message":"boom"}}"#;
        assert_eq!(serde_json::to_string(&bad).unwrap(), bad_text);
        for (text, outcome) in [(ok_text, &ok), (bad_text, &bad)] {
            let back: ExecutionOutcome = serde_json::from_str(text).unwrap();
            assert_eq!(&back, outcome);
        }
    }

    #[test]
    fn execution_outcome_carries_logs() {
        let outcome = execution_outcome(
            ExecutionResult::failed(FailureKind::Script, "boom".into(), Json::Null, 1)
                .with_logs(vec!["a".into()], true),
        );
        assert_eq!(outcome.logs, vec!["a".to_string()]);
        assert!(outcome.logs_truncated);
        assert!(!outcome.success());
    }

    #[test]
    fn an_outcome_without_logs_reads_as_none() {
        let back: ExecutionOutcome =
            serde_json::from_str(r#"{"success":true,"output":1,"duration_ms":1}"#).unwrap();
        assert!(back.logs.is_empty());
        assert!(!back.logs_truncated);
    }

    #[test]
    fn the_observer_sink_maps_lines_and_the_cut() {
        let recording = Arc::new(RecordingObserver::default());
        let sink = ObserverLogSink(recording.clone());
        sink.line("a".into());
        sink.line("b".into());
        sink.truncated(MAX_LOG_LEN, MAX_LOG_LINES);
        assert!(
            matches!(
                recording.events().as_slice(),
                [
                    RuntimeEvent::PlaybookLog { line: a },
                    RuntimeEvent::PlaybookLog { line: b },
                    RuntimeEvent::PlaybookLogsTruncated { limit_bytes, limit_lines },
                ] if a == "a" && b == "b" && *limit_bytes == MAX_LOG_LEN
                    && *limit_lines == MAX_LOG_LINES
            ),
            "{:?}",
            recording.events()
        );
    }

    /// A serialized outcome whose `success` disagrees with its `failure` is refused.
    #[test]
    fn execution_outcome_refuses_a_success_that_disagrees_with_its_failure() {
        for text in [
            r#"{"success":true,"output":null,"duration_ms":1,"failure":{"kind":"script","message":"m"}}"#,
            r#"{"success":false,"output":null,"duration_ms":1}"#,
        ] {
            let err = serde_json::from_str::<ExecutionOutcome>(text)
                .err()
                .unwrap_or_else(|| panic!("{text} must be refused"));
            assert!(
                err.to_string().contains("inconsistent execution outcome"),
                "{text}: {err}"
            );
        }
    }

    #[test]
    fn execution_outcome_carries_the_failure_kind_and_message() {
        let ok = execution_outcome(ExecutionResult::succeeded(json!({ "r": 1 }), 7));
        assert_eq!(ok, ExecutionOutcome::succeeded(json!({ "r": 1 }), 7));
        assert!(ok.success());
        let failed = execution_outcome(ExecutionResult::failed(
            FailureKind::Timeout,
            "timed out".into(),
            serde_json::Value::Null,
            9,
        ));
        assert_eq!(
            failed.failure(),
            Some(&ExecutionFailure {
                kind: FailureKind::Timeout,
                message: "timed out".into(),
            })
        );
        assert!(!failed.success());
    }

    /// `block_in_place` panics on a current-thread runtime, so the call is refused
    /// there before any connection or event; `#[tokio::test]` is current-thread.
    #[tokio::test]
    async fn run_playbook_refuses_a_current_thread_runtime() {
        let recording = Arc::new(RecordingObserver::default());
        let db = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default())
            .database("d")
            .with_observer(recording.clone());
        let err = db
            .run_playbook("playbooks/p", RunOpts::mcp())
            .await
            .unwrap_err();
        assert!(matches!(err, RuntimeError::Internal { .. }), "{err}");
        assert!(err.to_string().contains("multi-thread"), "{err}");
        assert!(recording.events().is_empty());
    }

    /// Polled by an executor that is not Tokio's, the call is refused on its
    /// first poll instead of panicking for want of a runtime.
    #[test]
    fn run_playbook_refuses_an_executor_that_is_not_tokio() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};
        let db = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default()).database("d");
        let mut run = std::pin::pin!(db.run_playbook("playbooks/p", RunOpts::mcp()));
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(result) = run.as_mut().poll(&mut cx) else {
            panic!("the refusal needs no I/O");
        };
        let err = result.unwrap_err();
        assert!(matches!(err, RuntimeError::Internal { .. }), "{err}");
        assert!(err.to_string().contains("no Tokio runtime"), "{err}");
    }

    #[test]
    fn args_over_limit_stops_counting_past_the_limit() {
        let small: Map<String, Json> = serde_json::from_str(r#"{"a":1}"#).unwrap();
        assert!(!args_over_limit(&small).unwrap());
        let mut big = Map::new();
        big.insert("blob".into(), json!("x".repeat(MAX_RUN_ARGS_LEN)));
        assert!(args_over_limit(&big).unwrap());
    }

    #[test]
    fn check_run_args_refuses_only_args_over_the_limit() {
        let small: Map<String, Json> = serde_json::from_str(r#"{"a":1}"#).unwrap();
        check_run_args(&small).unwrap();
        let mut big = Map::new();
        big.insert("blob".into(), json!("x".repeat(MAX_RUN_ARGS_LEN)));
        let err = check_run_args(&big).unwrap_err();
        assert!(is_args_input(&err), "{err}");
        assert!(
            err.to_string()
                .ends_with(&format!("the limit is {MAX_RUN_ARGS_LEN}")),
            "{err}"
        );
    }

    /// The borrowed serialization pins the wire shape: field order, `failure`
    /// omitted on success.
    #[test]
    fn execution_outcome_serializes_borrowed_with_a_pinned_wire_format() {
        let ok = ExecutionOutcome::succeeded(json!({"r": 1}), 7);
        assert_eq!(
            serde_json::to_string(&ok).unwrap(),
            r#"{"success":true,"output":{"r":1},"duration_ms":7,"logs":[],"logs_truncated":false}"#
        );
        let failed = ExecutionOutcome::failed(
            ExecutionFailure {
                kind: FailureKind::Timeout,
                message: "t".into(),
            },
            Json::Null,
            9,
        );
        let text = serde_json::to_string(&failed).unwrap();
        assert!(
            text.starts_with(
                r#"{"success":false,"output":null,"duration_ms":9,"logs":[],"logs_truncated":false,"failure":{"#
            ),
            "{text}"
        );
        assert_eq!(
            serde_json::from_str::<ExecutionOutcome>(&text).unwrap(),
            failed
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn run_playbook_announces_the_run_then_reports_the_read_failure() {
        let recording = Arc::new(RecordingObserver::default());
        let db = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default())
            .database("d")
            .with_observer(recording.clone());
        let err = db
            .run_playbook("playbooks/p", RunOpts::mcp())
            .await
            .unwrap_err();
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
            err.to_string().contains(
                "(or set `[typedb] mode` to external/compose): \
                     Failed to begin read transaction: ",
            ),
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

    #[tokio::test(flavor = "multi_thread")]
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
        let err = db
            .run_playbook("playbooks/p", RunOpts::mcp())
            .await
            .unwrap_err();
        assert!(matches!(err, RuntimeError::Config { .. }), "{err}");
        assert!(recording.events().is_empty());
    }
}
