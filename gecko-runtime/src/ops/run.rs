//! Playbook runs: their arguments, the concept they run, and the sandbox verdict.

use std::sync::Arc;

use futures_util::StreamExt;
use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::required::defines_attribute;
use gecko_engine::db::router::TypeDbRouter;
use gecko_engine::pipeline::{self, PipelineError, PlaybookRun};
use gecko_engine::sandbox::engine::{ExecutionResult, FailureKind, HostImports};
use gecko_engine::sandbox::wasm_executor::{MAX_RUN_ARGS_LEN, MAX_TIMEOUT_MS};
use gecko_extension_api::{ActorId, ConceptId, ProvenanceSource, RunContext};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};
use typedb_driver::concept::Value;
use typedb_driver::given::{GivenRowEntry, GivenRows};

use crate::error::RuntimeError;
use crate::observer::RuntimeEvent;
use crate::ops::build_host_bridge;
use crate::ops::query::stream_error;
use crate::{Database, RuntimeInner};

/// Why a sandboxed run failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionFailure {
    pub kind: FailureKind,
    pub message: String,
}

/// The sandbox's verdict on a run: a success, or a failure with its kind and
/// message.
///
/// It serializes as `success`, `output`, `duration_ms` and, for a failure,
/// `failure`; deserializing refuses a value whose `success` disagrees with its
/// `failure`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(into = "ExecutionOutcomeRecord", try_from = "ExecutionOutcomeRecord")]
pub struct ExecutionOutcome {
    pub output: Json,
    pub duration_ms: u64,
    failure: Option<ExecutionFailure>,
}

impl ExecutionOutcome {
    /// A successful run with its output.
    pub fn succeeded(output: Json, duration_ms: u64) -> Self {
        ExecutionOutcome {
            output,
            duration_ms,
            failure: None,
        }
    }

    /// A failed run with whatever output it produced.
    pub fn failed(failure: ExecutionFailure, output: Json, duration_ms: u64) -> Self {
        ExecutionOutcome {
            output,
            duration_ms,
            failure: Some(failure),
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

/// The serialized form of an [`ExecutionOutcome`].
#[derive(Serialize, Deserialize)]
struct ExecutionOutcomeRecord {
    success: bool,
    output: Json,
    duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure: Option<ExecutionFailure>,
}

impl From<ExecutionOutcome> for ExecutionOutcomeRecord {
    fn from(outcome: ExecutionOutcome) -> Self {
        ExecutionOutcomeRecord {
            success: outcome.success(),
            output: outcome.output,
            duration_ms: outcome.duration_ms,
            failure: outcome.failure,
        }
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
            failure: record.failure,
        })
    }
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

/// Turns the sandbox's result into an [`ExecutionOutcome`].
fn execution_outcome(result: ExecutionResult) -> ExecutionOutcome {
    let failure = result
        .failure_kind()
        .zip(result.error())
        .map(|(kind, message)| ExecutionFailure {
            kind,
            message: message.to_string(),
        });
    match failure {
        None => ExecutionOutcome::succeeded(result.output, result.duration_ms),
        Some(failure) => ExecutionOutcome::failed(failure, result.output, result.duration_ms),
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
        let ext_cb = build_host_bridge(&run_ctx, &self.inner, store, &self.name, extensions)
            .await
            .map_err(|e| self.inner.with_mode(e))?;

        // The pipeline owns the state-handle lifecycle (RAII) and the execution
        // record; the sandbox pool and state registry are the runtime's, shared by
        // every run. The playbook's stored timeout bounds the run.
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
            &self.inner.resources.state,
            &self.inner.resources.sandbox,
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
            execution: execution_outcome(result.execution),
        })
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
    use serde_json::json;
    use std::sync::Arc;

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
            extensions: vec!["mem-gecko".into()],
            execution,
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
                "extensions": ["mem-gecko"],
                "execution": { "success": true, "output": { "ok": 1 }, "duration_ms": 12 },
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
        let ok_text = r#"{"success":true,"output":{"r":1},"duration_ms":7}"#;
        assert_eq!(serde_json::to_string(&ok).unwrap(), ok_text);
        let bad = ExecutionOutcome::failed(
            ExecutionFailure {
                kind: FailureKind::Script,
                message: "boom".into(),
            },
            Json::Null,
            3,
        );
        let bad_text = r#"{"success":false,"output":null,"duration_ms":3,"failure":{"kind":"script","message":"boom"}}"#;
        assert_eq!(serde_json::to_string(&bad).unwrap(), bad_text);
        for (text, outcome) in [(ok_text, &ok), (bad_text, &bad)] {
            let back: ExecutionOutcome = serde_json::from_str(text).unwrap();
            assert_eq!(&back, outcome);
        }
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
}
