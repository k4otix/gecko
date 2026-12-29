//! Sandbox execution pool.
//!
//! Holds the single WebAssembly executor (QuickJS guest), initialized on first use
//! to avoid paying the WASM compilation cost until a program actually runs.
//! Execution is WASM-only, so there is no cross-engine dispatch — MCP/API/
//! DB/TypeQL are scope-gated host capabilities, not separate engines.

use std::path::{Path, PathBuf};

use tokio::sync::OnceCell;
use tracing::info;
use uuid::Uuid;

use super::engine::{ExecutionResult, ExtensionCallback, FailureKind, HostImports};
use super::wasm_executor::{SandboxRun, WasmExecutor};

/// Builds the executor; blocking work (an engine build and a module compile).
type ExecutorInit = fn(Option<&Path>) -> Result<WasmExecutor, String>;

/// Pool wrapping the [`WasmExecutor`], built on the first run. Concurrent first
/// runs wait on one build, which runs on the blocking pool; a failed build is not
/// kept, so the next run tries again.
pub struct SandboxPool {
    wasm: OnceCell<WasmExecutor>,
    init: ExecutorInit,
    cache_dir: Option<PathBuf>,
}

impl SandboxPool {
    pub fn new() -> Self {
        Self::with_init(build_executor, None)
    }

    /// A pool whose executor compiles the guest through the wasmtime cache in
    /// `cache_dir` (see [`WasmExecutor::with_compile_cache`]).
    pub fn with_compile_cache(cache_dir: PathBuf) -> Self {
        Self::with_init(build_executor, Some(cache_dir))
    }

    /// A pool whose executor `init` builds, given `cache_dir`.
    fn with_init(init: ExecutorInit, cache_dir: Option<PathBuf>) -> Self {
        Self {
            wasm: OnceCell::new(),
            init,
            cache_dir,
        }
    }

    /// Returns the WasmExecutor, building it (and compiling the module) off the
    /// async thread on the first successful call.
    async fn wasm_executor(&self) -> Result<&WasmExecutor, String> {
        self.wasm
            .get_or_try_init(|| {
                let init = self.init;
                let cache_dir = self.cache_dir.clone();
                async move {
                    info!("Initializing WebAssembly sandbox engine");
                    match tokio::task::spawn_blocking(move || init(cache_dir.as_deref())).await {
                        Ok(built) => built,
                        Err(e) => Err(e.to_string()),
                    }
                }
            })
            .await
            .map_err(|e| format!("Failed to initialize Wasm engine: {e}"))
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
        match self.wasm_executor().await {
            Ok(wasm) => {
                wasm.evaluate(run, handle_id, host_imports, extension_callback)
                    .await
            }
            Err(e) => ExecutionResult::failed(FailureKind::Setup, e, serde_json::Value::Null, 0),
        }
    }
}

fn build_executor(cache_dir: Option<&Path>) -> Result<WasmExecutor, String> {
    WasmExecutor::with_compile_cache(cache_dir).map_err(|e| e.to_string())
}

impl Default for SandboxPool {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn run(code: &str) -> SandboxRun<'_> {
        SandboxRun {
            code,
            scopes: &[],
            refused: &[],
            timeout_ms: None,
            args: None,
            stop: None,
            cancel: None,
            logs: None,
        }
    }

    static FLAKY_CALLS: AtomicUsize = AtomicUsize::new(0);

    /// Fails its first build, then builds the real executor.
    fn flaky_init(_: Option<&Path>) -> Result<WasmExecutor, String> {
        if FLAKY_CALLS.fetch_add(1, Ordering::SeqCst) == 0 {
            Err("transient".to_string())
        } else {
            WasmExecutor::new().map_err(|e| e.to_string())
        }
    }

    #[tokio::test]
    async fn a_failed_start_is_a_setup_failure_and_is_retried() {
        let pool = SandboxPool::with_init(flaky_init, None);
        let first = pool
            .execute(
                run("({ result: 1 })"),
                Uuid::new_v4(),
                &HostImports::default(),
                None,
            )
            .await;
        assert!(!first.success());
        assert_eq!(first.failure_kind(), Some(FailureKind::Setup));
        assert_eq!(
            first.error(),
            Some("Failed to initialize Wasm engine: transient")
        );

        let second = pool
            .execute(
                run("({ result: 1 })"),
                Uuid::new_v4(),
                &HostImports::default(),
                None,
            )
            .await;
        assert!(second.success(), "{:?}", second.error());
        assert_eq!(FLAKY_CALLS.load(Ordering::SeqCst), 2);
    }

    static COUNTED_CALLS: AtomicUsize = AtomicUsize::new(0);

    fn counted_init(_: Option<&Path>) -> Result<WasmExecutor, String> {
        COUNTED_CALLS.fetch_add(1, Ordering::SeqCst);
        WasmExecutor::new().map_err(|e| e.to_string())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_first_runs_build_the_executor_once() {
        let pool = std::sync::Arc::new(SandboxPool::with_init(counted_init, None));
        let runs: Vec<_> = (0..8)
            .map(|_| {
                let pool = std::sync::Arc::clone(&pool);
                tokio::spawn(async move { pool.wasm_executor().await.map(|_| ()) })
            })
            .collect();
        for r in runs {
            r.await.unwrap().unwrap();
        }
        assert_eq!(COUNTED_CALLS.load(Ordering::SeqCst), 1);
    }
}
