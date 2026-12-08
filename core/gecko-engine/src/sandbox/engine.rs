//! Shared sandbox types.
//!
//! Common types used by the single WebAssembly executor ([`super::wasm_executor`]):
//! host-import descriptors, the extension-call bridge, and the execution result.

use serde::{Deserialize, Serialize};

use crate::okf::types::ScriptEngine;

// The host-import descriptor and the extension-call bridge are part of the
// extension contract, so they live in `gecko-extension-api`. Re-exported here
// under the `gecko_engine::sandbox::engine` paths used across the engine.
pub use gecko_extension_api::{ExtensionCallback, HostImportDef};

/// Collection of host-imported functions available to a sandbox.
#[derive(Debug, Clone, Default)]
pub struct HostImports {
    pub definitions: Vec<HostImportDef>,
}

/// Why a sandboxed execution failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FailureKind {
    /// The guest's script threw, or the guest could not start it.
    Script,
    /// The run hit its execution timeout.
    Timeout,
    /// The guest wrote more stdout than the output cap allows.
    OutputLimit,
    /// The guest trapped for a reason other than the timeout or output cap.
    Trap,
    /// The guest's stdout was empty, not JSON, or not a result envelope.
    InvalidOutput,
    /// The host could not prepare the run: bad run settings, linking or
    /// instantiation failed, or the engine did not initialize.
    Setup,
}

/// Result of a sandboxed script execution. Build one with
/// [`succeeded`](Self::succeeded) or [`failed`](Self::failed); a failed result
/// always carries both its kind and its message, and a successful one neither.
///
/// It serializes as `output`, `duration_ms`, `engine`, `success`, `error`,
/// `failure_kind`, `logs` and `logs_truncated`; deserializing refuses a value whose
/// `success`, `error` and `failure_kind` disagree, and reads absent logs as none.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "ExecutionRecord")]
pub struct ExecutionResult {
    /// Structured output from the script.
    pub output: serde_json::Value,
    /// Execution duration in milliseconds.
    pub duration_ms: u64,
    /// Which engine was used.
    pub engine: ScriptEngine,
    /// Why execution failed and its message; `None` on success.
    failure: Option<(FailureKind, String)>,
    /// The lines the guest wrote to stderr: its `console.log` lines, and the guest
    /// runtime's abort message when it trapped. Empty when the guest never started.
    pub logs: Vec<String>,
    /// Whether the guest wrote more stderr than `MAX_LOG_LEN` bytes or
    /// `MAX_LOG_LINES` lines and the rest was dropped.
    pub logs_truncated: bool,
}

impl ExecutionResult {
    /// A successful run with its output.
    pub fn succeeded(output: serde_json::Value, duration_ms: u64) -> Self {
        Self {
            output,
            duration_ms,
            engine: ScriptEngine::QuickJs,
            failure: None,
            logs: Vec::new(),
            logs_truncated: false,
        }
    }

    /// A failed run: its kind, message and whatever output it produced.
    pub fn failed(
        kind: FailureKind,
        message: String,
        output: serde_json::Value,
        duration_ms: u64,
    ) -> Self {
        Self {
            output,
            duration_ms,
            engine: ScriptEngine::QuickJs,
            failure: Some((kind, message)),
            logs: Vec::new(),
            logs_truncated: false,
        }
    }

    /// This result with the guest's logs, and whether they were cut at the cap.
    pub fn with_logs(self, logs: Vec<String>, truncated: bool) -> Self {
        Self {
            logs,
            logs_truncated: truncated,
            ..self
        }
    }

    /// Whether execution completed successfully.
    pub fn success(&self) -> bool {
        self.failure.is_none()
    }

    /// The error message of a failed run; `None` on success.
    pub fn error(&self) -> Option<&str> {
        self.failure.as_ref().map(|(_, message)| message.as_str())
    }

    /// Why execution failed; `None` on success.
    pub fn failure_kind(&self) -> Option<FailureKind> {
        self.failure.as_ref().map(|(kind, _)| *kind)
    }
}

/// The deserialized form of an [`ExecutionResult`].
#[derive(Deserialize)]
struct ExecutionRecord {
    output: serde_json::Value,
    duration_ms: u64,
    engine: ScriptEngine,
    success: bool,
    error: Option<String>,
    #[serde(default)]
    failure_kind: Option<FailureKind>,
    #[serde(default)]
    logs: Vec<String>,
    #[serde(default)]
    logs_truncated: bool,
}

/// The serialized form of an [`ExecutionResult`], borrowing its fields so that
/// serializing never copies the output.
#[derive(Serialize)]
struct ExecutionRecordRef<'a> {
    output: &'a serde_json::Value,
    duration_ms: u64,
    engine: &'a ScriptEngine,
    success: bool,
    error: Option<&'a str>,
    failure_kind: Option<FailureKind>,
    logs: &'a [String],
    logs_truncated: bool,
}

impl Serialize for ExecutionResult {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ExecutionRecordRef {
            output: &self.output,
            duration_ms: self.duration_ms,
            engine: &self.engine,
            success: self.success(),
            error: self.error(),
            failure_kind: self.failure_kind(),
            logs: &self.logs,
            logs_truncated: self.logs_truncated,
        }
        .serialize(serializer)
    }
}

impl TryFrom<ExecutionRecord> for ExecutionResult {
    type Error = String;

    fn try_from(record: ExecutionRecord) -> Result<Self, Self::Error> {
        let failure = match (record.success, record.failure_kind, record.error) {
            (true, None, None) => None,
            (false, Some(kind), Some(message)) => Some((kind, message)),
            (success, kind, error) => {
                return Err(format!(
                    "inconsistent execution result: success {success} with failure kind \
                     {kind:?} and error {error:?}; a success has neither, a failure both"
                ));
            }
        };
        Ok(ExecutionResult {
            output: record.output,
            duration_ms: record.duration_ms,
            engine: record.engine,
            failure,
            logs: record.logs,
            logs_truncated: record.logs_truncated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_result_constructors_keep_success_error_and_kind_in_step() {
        let ok = ExecutionResult::succeeded(serde_json::json!({"r": 1}), 7);
        assert!(ok.success());
        assert_eq!(ok.error(), None);
        assert_eq!(ok.failure_kind(), None);
        assert_eq!(ok.output, serde_json::json!({"r": 1}));
        assert_eq!(ok.duration_ms, 7);

        let bad = ExecutionResult::failed(
            FailureKind::Timeout,
            "m".to_string(),
            serde_json::Value::Null,
            9,
        );
        assert!(!bad.success());
        assert_eq!(bad.error(), Some("m"));
        assert_eq!(bad.failure_kind(), Some(FailureKind::Timeout));
        assert_eq!(bad.duration_ms, 9);

        assert_eq!(
            serde_json::to_value(FailureKind::InvalidOutput).unwrap(),
            "invalid_output"
        );

        let legacy: ExecutionResult = serde_json::from_value(serde_json::json!({
            "output": null,
            "duration_ms": 1,
            "engine": "quickjs",
            "success": true,
            "error": null
        }))
        .unwrap();
        assert_eq!(legacy.failure_kind(), None);
    }

    /// The serialized shape of each outcome, field order included.
    #[test]
    fn execution_result_wire_format_is_pinned_and_roundtrips() {
        let ok = ExecutionResult::succeeded(serde_json::json!({"r": 1}), 7);
        let ok_text = r#"{"output":{"r":1},"duration_ms":7,"engine":"quickjs","success":true,"error":null,"failure_kind":null,"logs":[],"logs_truncated":false}"#;
        assert_eq!(serde_json::to_string(&ok).unwrap(), ok_text);

        let bad = ExecutionResult::failed(
            FailureKind::Script,
            "boom".to_string(),
            serde_json::json!([1]),
            9,
        );
        let bad_text = r#"{"output":[1],"duration_ms":9,"engine":"quickjs","success":false,"error":"boom","failure_kind":"script","logs":[],"logs_truncated":false}"#;
        assert_eq!(serde_json::to_string(&bad).unwrap(), bad_text);

        for text in [ok_text, bad_text] {
            let back: ExecutionResult = serde_json::from_str(text).unwrap();
            assert_eq!(serde_json::to_string(&back).unwrap(), text);
        }
    }

    #[test]
    fn a_result_serializes_its_logs_and_defaults_them_when_absent() {
        let logged = ExecutionResult::succeeded(serde_json::json!(1), 1)
            .with_logs(vec!["x".to_string()], true);
        let text = serde_json::to_string(&logged).unwrap();
        assert!(
            text.ends_with(r#""logs":["x"],"logs_truncated":true}"#),
            "{text}"
        );
        let back: ExecutionResult = serde_json::from_str(&text).unwrap();
        assert_eq!(
            (back.logs, back.logs_truncated),
            (vec!["x".to_string()], true)
        );

        let bare: ExecutionResult = serde_json::from_value(serde_json::json!({
            "output": 1,
            "duration_ms": 1,
            "engine": "quickjs",
            "success": true,
            "error": null,
            "failure_kind": null
        }))
        .unwrap();
        assert!(bare.logs.is_empty());
        assert!(!bare.logs_truncated);
    }

    /// A serialized result whose success, error and failure kind disagree is
    /// refused rather than read into an inconsistent value.
    #[test]
    fn execution_result_refuses_an_inconsistent_serialized_value() {
        let base = |success: bool, error: serde_json::Value, kind: serde_json::Value| {
            serde_json::json!({
                "output": null,
                "duration_ms": 1,
                "engine": "quickjs",
                "success": success,
                "error": error,
                "failure_kind": kind,
            })
        };
        use serde_json::{Value::Null, json};
        for value in [
            base(true, json!("m"), Null),
            base(true, Null, json!("script")),
            base(true, json!("m"), json!("script")),
            base(false, Null, Null),
            base(false, json!("m"), Null),
            base(false, Null, json!("timeout")),
        ] {
            let err = serde_json::from_value::<ExecutionResult>(value.clone())
                .err()
                .unwrap_or_else(|| panic!("{value} must be refused"));
            assert!(
                err.to_string().contains("inconsistent execution result"),
                "{value}: {err}"
            );
        }
    }
}
