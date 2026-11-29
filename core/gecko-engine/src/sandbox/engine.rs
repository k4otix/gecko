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
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// The guest ran and reported `"success": false`, or its script threw.
    Script,
    /// The run hit its execution timeout.
    Timeout,
    /// The guest wrote more stdout than the output cap allows.
    OutputLimit,
    /// The guest trapped for a reason other than the timeout or output cap.
    Trap,
    /// The guest's stdout was empty or not JSON.
    InvalidOutput,
    /// The host could not prepare the run: bad run settings, linking or
    /// instantiation failed, or the engine did not initialize.
    Setup,
}

/// Result of a sandboxed script execution. Build one with
/// [`succeeded`](Self::succeeded) or [`failed`](Self::failed), which keep
/// `success`, `error` and `failure_kind` in agreement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionResult {
    /// Structured output from the script.
    pub output: serde_json::Value,
    /// Execution duration in milliseconds.
    pub duration_ms: u64,
    /// Which engine was used.
    pub engine: ScriptEngine,
    /// Whether execution completed successfully.
    pub success: bool,
    /// Error message if execution failed.
    pub error: Option<String>,
    /// Why execution failed; `None` on success.
    #[serde(default)]
    pub failure_kind: Option<FailureKind>,
}

impl ExecutionResult {
    /// A successful run with its output.
    pub fn succeeded(output: serde_json::Value, duration_ms: u64) -> Self {
        Self {
            output,
            duration_ms,
            engine: ScriptEngine::QuickJs,
            success: true,
            error: None,
            failure_kind: None,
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
            success: false,
            error: Some(message),
            failure_kind: Some(kind),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_result_constructors_keep_success_error_and_kind_in_step() {
        let ok = ExecutionResult::succeeded(serde_json::json!({"r": 1}), 7);
        assert!(ok.success);
        assert_eq!(ok.error, None);
        assert_eq!(ok.failure_kind, None);
        assert_eq!(ok.output, serde_json::json!({"r": 1}));
        assert_eq!(ok.duration_ms, 7);

        let bad = ExecutionResult::failed(
            FailureKind::Timeout,
            "m".to_string(),
            serde_json::Value::Null,
            9,
        );
        assert!(!bad.success);
        assert_eq!(bad.error.as_deref(), Some("m"));
        assert_eq!(bad.failure_kind, Some(FailureKind::Timeout));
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
        assert_eq!(legacy.failure_kind, None);
    }
}
