//! Sandbox execution pool.
//!
//! Holds the single WebAssembly executor (QuickJS guest), lazily initialized on
//! first use to avoid paying the WASM compilation cost until a program actually
//! runs. Execution is WASM-only, so there is no cross-engine dispatch — MCP/API/
//! DB/TypeQL are scope-gated host capabilities, not separate engines.

use std::sync::OnceLock;

use tracing::info;
use uuid::Uuid;

use super::engine::{ExecutionResult, ExtensionCallback, FailureKind, HostImports};
use super::wasm_executor::{SandboxRun, WasmExecutor};

/// Pool wrapping the lazily-initialized [`WasmExecutor`].
pub struct SandboxPool {
    wasm: OnceLock<Result<WasmExecutor, String>>,
}

impl SandboxPool {
    pub fn new() -> Self {
        Self {
            wasm: OnceLock::new(),
        }
    }

    /// Returns the WasmExecutor, initializing (and compiling the module) on first call.
    fn wasm_executor(&self) -> Result<&WasmExecutor, String> {
        self.wasm
            .get_or_init(|| {
                info!("Initializing WebAssembly sandbox engine");
                WasmExecutor::new().map_err(|e| format!("Failed to initialize Wasm engine: {e}"))
            })
            .as_ref()
            .map_err(std::clone::Clone::clone)
    }

    /// Execute a program in the WASM sandbox. The run's scopes are enforced by the
    /// host bridge (S3).
    pub async fn execute(
        &self,
        run: SandboxRun<'_>,
        handle_id: Uuid,
        host_imports: &HostImports,
        extension_callback: Option<ExtensionCallback>,
    ) -> ExecutionResult {
        match self.wasm_executor() {
            Ok(wasm) => {
                wasm.evaluate(run, handle_id, host_imports, extension_callback)
                    .await
            }
            Err(e) => ExecutionResult::failed(FailureKind::Setup, e, serde_json::Value::Null, 0),
        }
    }
}

impl Default for SandboxPool {
    fn default() -> Self {
        Self::new()
    }
}
