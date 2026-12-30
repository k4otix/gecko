//! The WebAssembly sandbox executor.
//!
//! All synced code is untrusted and runs here: a QuickJS (Boa) guest compiled to
//! WASM, hosted by wasmtime with strictly no filesystem or network access. The
//! guest reads its program from stdin and writes a JSON result to stdout.
//!
//! The executor is **async**: instantiation, `_start`, and the
//! `host_call_extension` bridge all run on the async path (`instantiate_async` /
//! `call_async` / `func_wrap_async`). The extension callback is a synchronous `Fn`,
//! but the plumbing is async so I/O-bound host capabilities (MCP, API, DB, TypeQL)
//! can be awaited on the same path.
//!
//! Safety limits (S1): a linear-memory cap and single instance/memory/table via
//! `StoreLimits`, plus an epoch-based execution timeout. Host capability calls are
//! default-deny and gated by the concept's granted `scopes` (S3).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use gecko_extension_api::{Scope, is_scope_part};
use uuid::Uuid;
use wasmtime::{
    Cache, CacheConfig, Caller, Config, Engine, Linker, Module, Store, StoreLimits,
    StoreLimitsBuilder, UpdateDeadline,
};
use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::{WasiCtxBuilder, p1::WasiP1Ctx};

use super::cache_dir::check_cache_dir;
use super::cancel::RunControl;
use super::engine::{ExecutionResult, ExtensionCallback, FailureKind, HostImports};
use super::log_pipe::{CappedLogPipe, LogSink, MAX_LOG_LEN, MAX_LOG_LINES};

// Embed the pre-compiled QuickJS (Boa) JavaScript WebAssembly binary.
const QUICKJS_WASM: &[u8] = include_bytes!("quickjs.wasm");

/// Maximum linear memory a guest may allocate (S1). Generous enough for a QuickJS
/// heap while still bounding a runaway allocation.
const MAX_MEMORY_BYTES: usize = 256 * 1024 * 1024;

/// Maximum table elements a guest may allocate (S1).
const MAX_TABLE_ELEMENTS: usize = 100_000;

/// Default execution timeout applied when a concept sets no `timeout-ms` (S1).
const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// The longest execution timeout a run may ask for, in milliseconds (10 minutes). A
/// `timeout-ms` must be in `1..=MAX_TIMEOUT_MS`.
pub const MAX_TIMEOUT_MS: u64 = 600_000;

/// How often the background ticker advances the epoch. A running guest reaches its
/// epoch deadline at every tick, where it yields its worker and its timeout is checked.
const EPOCH_TICK_MS: u64 = 10;

/// Cap on a guest-supplied extension/function name length (bytes). The guest hands
/// the host a `len`; reject an oversized one before allocating so a bogus length
/// cannot force a huge buffer at the untrusted boundary.
const MAX_IMPORT_NAME_LEN: usize = 256;

/// Cap on a guest-supplied args-JSON length (bytes) at the untrusted boundary, for
/// the same reason as [`MAX_IMPORT_NAME_LEN`].
const MAX_ARGS_JSON_LEN: usize = 8 * 1024 * 1024;

/// Cap on a host reply or error message held for the guest to read (bytes).
pub const MAX_REPLY_LEN: usize = 16 * 1024 * 1024;

/// The message stashed for a reply over [`MAX_REPLY_LEN`].
const REPLY_TOO_LARGE: &str = "host response exceeded 16 MiB";

/// The message stashed for an extension reply that was empty.
const EMPTY_REPLY: &str = "the extension returned an empty reply";

/// The message stashed for an extension error that carried none.
const EMPTY_ERROR: &str = "the extension call failed with an empty error";

/// Largest serialized run-arguments object (`GECKO_ARGS`) the guest is given, in bytes.
pub const MAX_RUN_ARGS_LEN: usize = 1024 * 1024;

/// A declared scope that a run may not use, and what a call to it is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedScope {
    /// The scope, as `ext:func`.
    pub scope: String,
    /// The refusal the guest gets.
    pub refusal: String,
}

/// One program to evaluate, with what the sandbox grants it.
#[derive(Clone, Copy)]
pub struct SandboxRun<'a> {
    /// The program source, fed to the guest via stdin.
    pub code: &'a str,
    /// The granted capability scopes; a `callExtension(ext, func)` is permitted only if
    /// `"ext:func"` is present (S3, default-deny).
    pub scopes: &'a [String],
    /// The declared scopes that this run may not use, which `scopes` leaves out. They only
    /// word the refusal of a call.
    pub refused: &'a [RefusedScope],
    /// Execution timeout in `1..=MAX_TIMEOUT_MS` milliseconds; defaults to
    /// [`DEFAULT_TIMEOUT_MS`].
    pub timeout_ms: Option<u64>,
    /// The run arguments the guest reads as `gecko.args`; `None` gives it `{}`.
    pub args: Option<&'a serde_json::Map<String, serde_json::Value>>,
    /// When raised after a host call reaches the extension callback, the guest
    /// stops there with a trap.
    pub stop: Option<&'a Arc<AtomicBool>>,
    /// When requested, the run stops at its next checkpoint: at entry, at an epoch
    /// tick, or before or after a host call.
    pub cancel: Option<&'a Arc<RunControl>>,
    /// Hears each log line while the guest runs: a line at its `\n`, an
    /// unterminated last line once the guest exits, and the cut notice once a cap
    /// makes the cut final.
    pub logs: Option<&'a Arc<dyn LogSink>>,
}

impl std::fmt::Debug for SandboxRun<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxRun")
            .field("code", &self.code)
            .field("scopes", &self.scopes)
            .field("refused", &self.refused)
            .field("timeout_ms", &self.timeout_ms)
            .field("args", &self.args)
            .field("stop", &self.stop)
            .field("cancel", &self.cancel)
            .field("logs", &self.logs.is_some())
            .finish()
    }
}

/// The trap a host call raises when the run's stop flag is up after it.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct RunStopped(String);

/// The trap a checkpoint raises when the run's cancel is requested.
#[derive(Debug, thiserror::Error)]
#[error("the run was cancelled")]
struct RunCancelled;

/// What the epoch callback does at a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tick {
    /// The run is past its deadline.
    Timeout,
    /// The run's cancel is requested.
    Cancel,
    /// The guest yields its worker and resumes.
    Yield,
}

/// The tick's decision: a run past its deadline is a timeout even when a cancel is
/// requested too.
fn tick(
    now: std::time::Instant,
    deadline: std::time::Instant,
    cancel: Option<&RunControl>,
) -> Tick {
    if now >= deadline {
        Tick::Timeout
    } else if cancel.is_some_and(RunControl::is_requested) {
        Tick::Cancel
    } else {
        Tick::Yield
    }
}

/// Whether a host call may reach the extension callback.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CallGate {
    Proceed,
    /// Refused with a reply the guest sees.
    Refuse(String),
    /// The run's cancel is requested: the guest stops here.
    Cancelled,
}

/// Checks a host call's names, then its scope (S3), then the run's cancel, so an
/// ungranted call is refused as ungranted whatever the cancel says.
/// `refused` only words the refusal: what may be called is what `scopes` holds.
fn call_gate(
    scopes: &[Scope],
    refused: &[RefusedScope],
    ext: &str,
    func: &str,
    cancel: Option<&RunControl>,
) -> CallGate {
    // A name that could never be a scope half is refused first, so no two calls can
    // share one scope.
    if !is_scope_part(ext) || !is_scope_part(func) {
        return CallGate::Refuse(
            "the extension and function names must be non-empty, with no ':' or whitespace"
                .to_string(),
        );
    }
    // S3: default-deny, checked before the args are read, so an ungranted call
    // learns nothing about its payload.
    if !scopes.iter().any(|s| s.grants(ext, func)) {
        let scope = format!("{ext}:{func}");
        return CallGate::Refuse(match refused.iter().find(|r| r.scope == scope) {
            Some(refused) => refused.refusal.clone(),
            None => format!("scope '{scope}' not granted to this concept"),
        });
    }
    if cancel.is_some_and(RunControl::is_requested) {
        return CallGate::Cancelled;
    }
    CallGate::Proceed
}

/// Why a guest-supplied string could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadError {
    /// Its length is over the cap.
    TooLong,
    /// `ptr..ptr + len` lies outside guest memory.
    OutOfBounds,
    /// Its bytes are not UTF-8.
    NotUtf8,
}

/// Borrows `len` bytes at `ptr` from guest memory `mem`, rejecting a `len` above `max`
/// before looking at the bytes (untrusted-boundary DoS guard).
fn read_guest_bytes(mem: &[u8], ptr: u32, len: u32, max: usize) -> Result<&[u8], ReadError> {
    if len as usize > max {
        return Err(ReadError::TooLong);
    }
    let start = ptr as usize;
    start
        .checked_add(len as usize)
        .and_then(|end| mem.get(start..end))
        .ok_or(ReadError::OutOfBounds)
}

/// Borrows `len` bytes at `ptr` from guest memory `mem` as UTF-8, rejecting a `len`
/// above `max` before looking at the bytes.
fn read_guest_str(mem: &[u8], ptr: u32, len: u32, max: usize) -> Result<&str, ReadError> {
    let bytes = read_guest_bytes(mem, ptr, len, max)?;
    std::str::from_utf8(bytes).map_err(|_| ReadError::NotUtf8)
}

/// Decodes a host call's args as the guest wrote them: at most [`MAX_ARGS_JSON_LEN`]
/// bytes of UTF-8 JSON. The guest writes compact JSON with sorted keys, so the value serializes
/// to the very text it sent, which is what an observation's digest is taken of.
#[doc(hidden)]
pub fn decode_guest_args(bytes: &[u8]) -> Result<serde_json::Value, String> {
    const WHAT: &str = "the args JSON";
    if bytes.len() > MAX_ARGS_JSON_LEN {
        return Err(read_error(WHAT, "8 MiB", ReadError::TooLong));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| read_error(WHAT, "8 MiB", ReadError::NotUtf8))?;
    serde_json::from_str(text).map_err(|e| format!("invalid args JSON: {e}"))
}

/// The message for a guest string `what` that failed `e`, `limit` being its cap.
fn read_error(what: &str, limit: &str, e: ReadError) -> String {
    match e {
        ReadError::TooLong => format!("{what} is over {limit}"),
        ReadError::OutOfBounds => format!("{what} lies outside guest memory"),
        ReadError::NotUtf8 => format!("{what} is not UTF-8"),
    }
}

/// The most a guest may write to stdout (10 MiB).
const MAX_OUTPUT_LEN: usize = 10 * 1024 * 1024;

/// The longest piece of non-JSON guest output an error quotes.
#[doc(hidden)]
pub const MAX_QUOTED_OUTPUT_LEN: usize = 1024;

/// What an `InvalidOutput` refusal says before quoting output that is not JSON.
#[doc(hidden)]
pub const NOT_JSON_PREFIX: &str = "guest output is not JSON: ";

/// What an `InvalidOutput` refusal says before quoting JSON that is not a result envelope.
#[doc(hidden)]
pub const NOT_ENVELOPE_PREFIX: &str = "guest output is not a result envelope: ";

/// At most [`MAX_QUOTED_OUTPUT_LEN`] bytes of `text`, cut on a char boundary and
/// marked `…` when cut.
fn quote(text: &str) -> String {
    let mut cut = text.len().min(MAX_QUOTED_OUTPUT_LEN);
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let marker = if cut < text.len() { "…" } else { "" };
    format!("{}{marker}", &text[..cut])
}

/// Reads the result envelope the guest writes to stdout: `{"ok": value}` is the
/// run's output, and `{"err": message}` a [`FailureKind::Script`] failure. Empty
/// output, output that is not JSON, and JSON that is not exactly one of those two
/// (an `err` that is not a non-blank string included) are
/// [`FailureKind::InvalidOutput`] failures.
fn read_guest_output(stdout: &str) -> Result<serde_json::Value, (FailureKind, String)> {
    let text = stdout.trim();
    if text.is_empty() {
        return Err((
            FailureKind::InvalidOutput,
            "guest wrote no output".to_string(),
        ));
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return Err((
            FailureKind::InvalidOutput,
            format!("{NOT_JSON_PREFIX}{}", quote(text)),
        ));
    };
    // The parsed tree is taken apart in place, never rebuilt, so a large result
    // costs one parse.
    if let serde_json::Value::Object(mut map) = value
        && map.len() == 1
    {
        if let Some(output) = map.remove("ok") {
            return Ok(output);
        }
        if let Some(serde_json::Value::String(message)) = map.remove("err")
            && !message.trim().is_empty()
        {
            return Err((FailureKind::Script, message));
        }
    }
    Err((
        FailureKind::InvalidOutput,
        format!("{NOT_ENVELOPE_PREFIX}{}", quote(text)),
    ))
}

/// Reads the guest's stdout bytes as the run does: lossily as UTF-8, then as a result
/// envelope (see [`read_guest_output`]).
#[doc(hidden)]
pub fn decode_guest_output(bytes: &[u8]) -> Result<serde_json::Value, (FailureKind, String)> {
    read_guest_output(&String::from_utf8_lossy(bytes))
}

/// Turns a host-call outcome into the bytes the guest will read and the length it
/// is told: `+len` for a reply, `-len` for an error message. A reply over
/// [`MAX_REPLY_LEN`] becomes an error, an error over it is truncated on a UTF-8
/// boundary, and an empty reply or error becomes an error with a message, so the
/// length is never 0.
fn stash_outcome(res: Result<String, String>) -> (Vec<u8>, i32) {
    let message = match res {
        Ok(reply) if reply.is_empty() => EMPTY_REPLY.to_string(),
        Ok(reply) if reply.len() <= MAX_REPLY_LEN => {
            let len = reply.len() as i32;
            return (reply.into_bytes(), len);
        }
        Ok(_) => REPLY_TOO_LARGE.to_string(),
        Err(e) if e.is_empty() => EMPTY_ERROR.to_string(),
        Err(mut e) => {
            if e.len() > MAX_REPLY_LEN {
                let mut cut = MAX_REPLY_LEN;
                while !e.is_char_boundary(cut) {
                    cut -= 1;
                }
                e.truncate(cut);
            }
            e
        }
    };
    let len = message.len() as i32;
    (message.into_bytes(), -len)
}

/// Takes the pending reply for a guest buffer of `out_cap` bytes. The reply is
/// taken before any check, so it can be read at most once: `-1` when none is
/// pending, `-2` when the buffer is too small (the reply is discarded).
fn take_reply(pending: &mut Option<Vec<u8>>, out_cap: u32) -> Result<Vec<u8>, i32> {
    let bytes = pending.take().ok_or(-1)?;
    if (out_cap as usize) < bytes.len() {
        return Err(-2);
    }
    Ok(bytes)
}

/// Takes the pending reply and copies it into guest memory `mem` at `out_ptr`,
/// returning its length, or `-1` none pending, `-2` buffer too small, `-3` buffer
/// outside guest memory. The reply is cleared in every case.
fn copy_reply(pending: &mut Option<Vec<u8>>, mem: &mut [u8], out_ptr: u32, out_cap: u32) -> i32 {
    let bytes = match take_reply(pending, out_cap) {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };
    let start = out_ptr as usize;
    match start
        .checked_add(bytes.len())
        .and_then(|end| mem.get_mut(start..end))
    {
        Some(dest) => {
            dest.copy_from_slice(&bytes);
            bytes.len() as i32
        }
        None => -3,
    }
}

/// The guest's exported linear memory, or a trap: neither import can answer a guest
/// without one.
fn guest_memory<T>(caller: &mut Caller<'_, T>) -> wasmtime::Result<wasmtime::Memory> {
    match caller.get_export("memory") {
        Some(wasmtime::Extern::Memory(m)) => Ok(m),
        _ => Err(wasmtime::Error::msg("guest exports no linear memory")),
    }
}

/// Store data threaded into each execution: the WASI context, the S1 resource
/// limiter, the concept's granted scopes (S3), and the extension-call bridge.
struct ExecutorCtx {
    wasi: WasiP1Ctx,
    limits: StoreLimits,
    allowed_scopes: Vec<Scope>,
    /// The declared scopes this run may not use.
    refused: Vec<RefusedScope>,
    extension_callback: Option<ExtensionCallback>,
    /// The outcome of the last `host_call_extension`, until `host_read_reply` takes it.
    pending_reply: Option<Vec<u8>>,
    /// The run's stop flag, checked after every host call that reached the
    /// extension callback.
    stop: Option<Arc<AtomicBool>>,
    /// The run's cancel, checked before and after every host call that passes S3.
    cancel: Option<Arc<RunControl>>,
}

/// The environment variable naming a directory for the guest's compile cache. It
/// takes precedence over the directory a caller passes, so separate processes (a
/// CI job's test processes, say) can share one compiled guest.
pub const COMPILE_CACHE_ENV: &str = "GECKO_WASMTIME_CACHE_DIR";

/// Advances an engine's epoch every [`EPOCH_TICK_MS`] on a background thread named
/// `gecko-wasm-epoch`, which exits once the ticker is dropped.
struct Ticker(Arc<AtomicBool>);

impl Ticker {
    /// Starts the thread; fails when the OS cannot create it.
    fn start(engine: &Engine) -> std::io::Result<Self> {
        let shutdown = Arc::new(AtomicBool::new(false));
        let ticker_shutdown = Arc::clone(&shutdown);
        let ticker_engine = engine.clone();
        std::thread::Builder::new()
            .name("gecko-wasm-epoch".to_string())
            .spawn(move || {
                while !ticker_shutdown.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(EPOCH_TICK_MS));
                    ticker_engine.increment_epoch();
                }
            })?;
        Ok(Ticker(shutdown))
    }
}

impl Drop for Ticker {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// A compiled guest module, its engine, and the one ticker advancing that engine's
/// epoch. Clones share all three.
#[derive(Clone)]
struct Guest {
    engine: Engine,
    module: Module,
    _ticker: Arc<Ticker>,
}

/// The embedded guest, compiled once per process and shared by every executor.
static EMBEDDED_GUEST: std::sync::Mutex<Option<Guest>> = std::sync::Mutex::new(None);

/// Compiles `wasm` on a new engine, through the wasmtime cache in `cache_dir` when
/// one is given and opens, and starts the engine's ticker.
fn compile(wasm: &[u8], cache_dir: Option<&Path>) -> Result<Guest> {
    // A compute-only execution environment. Host capabilities (MCP/API/DB) are
    // I/O-bound, so the host bridge and guest calls run on the async path
    // (`instantiate_async`/`call_async`/`func_wrap_async`). Async support is
    // always on, so no explicit `async_support` toggle is needed.
    let mut config = Config::new();

    // Trim features we do not need; keep bulk memory / multi-value (used by
    // the QuickJS guest and multi-return host imports).
    config.wasm_simd(false);
    config.wasm_relaxed_simd(false);
    config.wasm_bulk_memory(true);
    config.wasm_multi_value(true);

    // Epoch interruption backs the execution timeout.
    config.epoch_interruption(true);

    if let Some(dir) = cache_dir {
        match open_cache(dir) {
            Ok(cache) => {
                config.cache(Some(cache));
            }
            Err(e) => tracing::warn!(
                "guest compile cache {} unavailable, compiling in memory: {e}",
                dir.display()
            ),
        }
    }

    let engine = Engine::new(&config)?;

    // Compiled before the ticker starts so a compile failure leaves no thread behind.
    let module = Module::from_binary(&engine, wasm)?;
    let ticker = Arc::new(Ticker::start(&engine)?);
    Ok(Guest {
        engine,
        module,
        _ticker: ticker,
    })
}

/// The wasmtime compile cache in `dir`, after [`check_cache_dir`] accepts it.
fn open_cache(dir: &Path) -> std::result::Result<Cache, String> {
    let dir = check_cache_dir(dir)?;
    let mut cache_config = CacheConfig::new();
    cache_config.with_directory(&dir);
    Cache::new(cache_config).map_err(|e| format!("{e:#}"))
}

pub struct WasmExecutor {
    guest: Guest,
}

impl WasmExecutor {
    /// An executor running the embedded JavaScript guest, compiled without a disk
    /// cache unless [`COMPILE_CACHE_ENV`] names one.
    pub fn new() -> Result<Self> {
        Self::with_compile_cache(None)
    }

    /// An executor running the embedded JavaScript guest. The guest is compiled once
    /// per process, by the first call; that compile reads and fills the wasmtime
    /// cache in [`COMPILE_CACHE_ENV`]'s directory, else in `cache_dir`, and a later
    /// call's `cache_dir` has no effect. The cache is
    /// best-effort: one that cannot open is logged and the guest compiles in memory.
    pub fn with_compile_cache(cache_dir: Option<&Path>) -> Result<Self> {
        let mut shared = EMBEDDED_GUEST.lock().unwrap_or_else(|e| e.into_inner());
        let guest = match shared.as_ref() {
            Some(guest) => guest.clone(),
            None => {
                let env_dir = std::env::var_os(COMPILE_CACHE_ENV)
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from);
                let dir = env_dir.as_deref().or(cache_dir);
                let guest = compile(QUICKJS_WASM, dir)?;
                *shared = Some(guest.clone());
                guest
            }
        };
        Ok(Self { guest })
    }

    /// An executor running the guest module `wasm`, which exports `_start`, on an
    /// engine of its own.
    #[cfg(test)]
    fn with_module(wasm: &[u8]) -> Result<Self> {
        Ok(Self {
            guest: compile(wasm, None)?,
        })
    }

    /// Evaluate a JavaScript program in the sandbox.
    ///
    /// - `run`: the program, its scopes, timeout and run arguments.
    /// - `handle_id`: opaque handle for host state access (reserved for host imports).
    /// - `host_imports`: available host-import descriptors (reserved).
    /// - `extension_callback`: bridge invoked for permitted host-capability calls.
    pub async fn evaluate(
        &self,
        run: SandboxRun<'_>,
        _handle_id: Uuid,
        _host_imports: &HostImports,
        extension_callback: Option<ExtensionCallback>,
    ) -> ExecutionResult {
        let SandboxRun {
            code,
            scopes,
            refused,
            timeout_ms,
            args,
            stop,
            cancel,
            logs,
        } = run;
        let start_time = std::time::Instant::now();
        let elapsed_ms = || u64::try_from(start_time.elapsed().as_millis()).unwrap_or(0);
        let fail = |kind: FailureKind, msg: String| {
            ExecutionResult::failed(kind, msg, serde_json::Value::Null, elapsed_ms())
        };
        let cancelled = || {
            if let Some(cancel) = cancel {
                cancel.mark_stopped();
            }
            fail(FailureKind::Trap, RunCancelled.to_string())
        };

        if cancel.is_some_and(|c| c.is_requested()) {
            return cancelled();
        }

        if let Some(t) = timeout_ms
            && !(1..=MAX_TIMEOUT_MS).contains(&t)
        {
            return fail(
                FailureKind::Setup,
                format!("timeout-ms {t} is out of range; it must be from 1 to {MAX_TIMEOUT_MS}"),
            );
        }
        let timeout_ms = timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);

        let mut allowed_scopes = Vec::with_capacity(scopes.len());
        for s in scopes {
            let Some(scope) = Scope::parse(s) else {
                return fail(
                    FailureKind::Setup,
                    format!(
                        "granted scope '{s}' is not 'ext:func' (each half non-empty, with no \
                         ':' or whitespace)"
                    ),
                );
            };
            allowed_scopes.push(scope);
        }

        // The run arguments travel in the guest's otherwise empty environment.
        let args_json = match args {
            Some(map) => match serde_json::to_string(map) {
                Ok(json) => json,
                Err(e) => {
                    return fail(
                        FailureKind::Setup,
                        format!("Failed to serialize run args: {e}"),
                    );
                }
            },
            None => "{}".to_string(),
        };
        if args_json.len() > MAX_RUN_ARGS_LEN {
            return fail(
                FailureKind::Setup,
                format!(
                    "run args (GECKO_ARGS) are {} bytes; the limit is {MAX_RUN_ARGS_LEN}",
                    args_json.len()
                ),
            );
        }

        // 1. Virtual stdin (program), stdout (JSON result) and stderr (the run's
        //    logs). No fs or network.
        let stdin = MemoryInputPipe::new(code.to_string());
        let stdout = MemoryOutputPipe::new(MAX_OUTPUT_LEN);
        let stderr = CappedLogPipe::new(MAX_LOG_LEN, MAX_LOG_LINES, logs.map(Arc::clone));

        let mut wasi_builder = WasiCtxBuilder::new();
        wasi_builder.stdin(stdin);
        wasi_builder.stdout(stdout.clone());
        wasi_builder.stderr(stderr.clone());
        wasi_builder.env("GECKO_ARGS", &args_json);
        let wasi_ctx = wasi_builder.build_p1();

        // 2. Store data: WASI, S1 limits, S3 scopes, extension bridge.
        let ctx = ExecutorCtx {
            wasi: wasi_ctx,
            limits: StoreLimitsBuilder::new()
                .memory_size(MAX_MEMORY_BYTES)
                .table_elements(MAX_TABLE_ELEMENTS)
                .instances(1)
                .memories(1)
                .tables(1)
                .trap_on_grow_failure(true)
                .build(),
            allowed_scopes,
            refused: refused.to_vec(),
            extension_callback,
            pending_reply: None,
            stop: stop.cloned(),
            cancel: cancel.cloned(),
        };
        let mut store = Store::new(&self.guest.engine, ctx);
        store.limiter(|ctx| &mut ctx.limits);

        // At every epoch tick the guest yields its worker to the runtime, so a guest
        // that spins without a host call never starves other tasks, and is stopped
        // once the wall clock passes its timeout (time queued or in host calls
        // included). Tokio's `yield_now` lets ready tasks and the I/O and timer
        // drivers run before the guest resumes.
        let deadline = start_time + Duration::from_millis(timeout_ms);
        if let Some(control) = cancel {
            control.set_deadline(deadline);
        }
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(move |ctx| {
            match tick(
                std::time::Instant::now(),
                deadline,
                ctx.data().cancel.as_deref(),
            ) {
                Tick::Timeout => Ok(UpdateDeadline::Interrupt),
                Tick::Cancel => Err(wasmtime::Error::new(RunCancelled)),
                Tick::Yield => Ok(UpdateDeadline::YieldCustom(
                    1,
                    Box::pin(tokio::task::yield_now()),
                )),
            }
        });

        // 3. Link WASI Preview 1 (async) imports.
        let mut linker: Linker<ExecutorCtx> = Linker::new(&self.guest.engine);
        if let Err(e) = wasmtime_wasi::p1::add_to_linker_async(&mut linker, |ctx| &mut ctx.wasi) {
            return fail(FailureKind::Setup, format!("Failed to link WASI: {e}"));
        }

        // 4. Link the host-call bridge (S5: propagate link errors). A call runs the
        //    extension callback at most once and stashes its outcome; the guest
        //    sizes a buffer from the returned length and reads it with
        //    `host_read_reply`.
        if let Err(e) = linker.func_wrap_async(
            "env",
            "host_call_extension",
            |mut caller: Caller<'_, ExecutorCtx>,
             (
                ext_name_ptr,
                ext_name_len,
                func_name_ptr,
                func_name_len,
                args_json_ptr,
                args_json_len,
            ): (u32, u32, u32, u32, u32, u32)|
             -> Box<dyn Future<Output = wasmtime::Result<i32>> + Send + '_> {
                Box::new(async move {
                    // A reply is read at most once, and never by a later call.
                    caller.data_mut().pending_reply = None;
                    let memory = guest_memory(&mut caller)?;

                    let mut called = None;
                    let mut cancelled_before = false;
                    let res: Result<String, String> = (|| {
                        let mem = memory.data(&caller);
                        let ext_name =
                            read_guest_str(mem, ext_name_ptr, ext_name_len, MAX_IMPORT_NAME_LEN)
                                .map_err(|e| read_error("the extension name", "256 bytes", e))?;
                        let func_name =
                            read_guest_str(mem, func_name_ptr, func_name_len, MAX_IMPORT_NAME_LEN)
                                .map_err(|e| read_error("the function name", "256 bytes", e))?;

                        let data = caller.data();
                        match call_gate(
                            &data.allowed_scopes,
                            &data.refused,
                            ext_name,
                            func_name,
                            data.cancel.as_deref(),
                        ) {
                            CallGate::Proceed => {}
                            CallGate::Refuse(reply) => return Err(reply),
                            CallGate::Cancelled => {
                                cancelled_before = true;
                                return Err(String::new());
                            }
                        }

                        let args_json =
                            read_guest_bytes(mem, args_json_ptr, args_json_len, MAX_ARGS_JSON_LEN)
                                .map_err(|e| read_error("the args JSON", "8 MiB", e))?;
                        let args = decode_guest_args(args_json)?;
                        let callback = caller
                            .data()
                            .extension_callback
                            .clone()
                            .ok_or_else(|| "No extensions loaded".to_string())?;
                        called = Some(format!("{ext_name}.{func_name}"));
                        callback(ext_name, func_name, args).map(|v| v.to_string())
                    })();
                    if cancelled_before {
                        return Err(wasmtime::Error::new(RunCancelled));
                    }

                    // A raised stop flag ends the run at the call that raised it; it
                    // is checked before the cancel, so a lost server wins.
                    if let (Some(call), Some(stop)) = (&called, &caller.data().stop)
                        && stop.load(Ordering::SeqCst)
                    {
                        return Err(wasmtime::Error::new(RunStopped(format!(
                            "{call}: the run was stopped by the host"
                        ))));
                    }
                    if called.is_some()
                        && caller
                            .data()
                            .cancel
                            .as_deref()
                            .is_some_and(RunControl::is_requested)
                    {
                        return Err(wasmtime::Error::new(RunCancelled));
                    }
                    let (bytes, ret) = stash_outcome(res);
                    caller.data_mut().pending_reply = Some(bytes);
                    Ok(ret)
                })
            },
        ) {
            return fail(
                FailureKind::Setup,
                format!("Failed to link host_call_extension: {e}"),
            );
        }

        // The guest reads the stashed outcome into a buffer it sized from the
        // returned length: `len` on success, `-1` none pending, `-2` buffer too
        // small, `-3` out-of-bounds write. The reply is cleared either way.
        if let Err(e) = linker.func_wrap(
            "env",
            "host_read_reply",
            |mut caller: Caller<'_, ExecutorCtx>,
             out_ptr: u32,
             out_cap: u32|
             -> wasmtime::Result<i32> {
                let memory = guest_memory(&mut caller)?;
                let (mem, ctx) = memory.data_and_store_mut(&mut caller);
                Ok(copy_reply(&mut ctx.pending_reply, mem, out_ptr, out_cap))
            },
        ) {
            return fail(
                FailureKind::Setup,
                format!("Failed to link host_read_reply: {e}"),
            );
        }

        // 5. Instantiate and run `_start` on the async path.
        let instance = match linker
            .instantiate_async(&mut store, &self.guest.module)
            .await
        {
            Ok(i) => i,
            Err(e) => {
                return fail(
                    FailureKind::Setup,
                    format!("Failed to instantiate Wasm module: {e}"),
                );
            }
        };
        let start_func = match instance.get_typed_func::<(), ()>(&mut store, "_start") {
            Ok(f) => f,
            Err(e) => return fail(FailureKind::Setup, format!("Failed to find _start: {e}")),
        };
        // Every outcome of a started guest carries what it logged, failures included.
        let result = if let Err(e) = start_func.call_async(&mut store, ()).await {
            if e.downcast_ref::<wasmtime::Trap>() == Some(&wasmtime::Trap::Interrupt) {
                fail(
                    FailureKind::Timeout,
                    format!("execution timed out after {timeout_ms} ms"),
                )
            } else if let Some(stopped) = e.downcast_ref::<RunStopped>() {
                fail(FailureKind::Trap, stopped.to_string())
            } else if e.downcast_ref::<RunCancelled>().is_some() {
                cancelled()
            } else if stdout.contents().len() >= MAX_OUTPUT_LEN {
                // A full pipe refuses the guest's write, and the guest aborts on it.
                fail(
                    FailureKind::OutputLimit,
                    "guest output exceeded the 10 MiB limit".to_string(),
                )
            } else {
                fail(FailureKind::Trap, format!("JS Execution trap: {e}"))
            }
        } else {
            // 6. Parse the JSON the guest wrote to stdout.
            match decode_guest_output(&stdout.contents()) {
                Ok(output) => ExecutionResult::succeeded(output, elapsed_ms()),
                Err((kind, message)) => fail(kind, message),
            }
        };
        stderr.finish();
        let (logs, truncated) = stderr.logs();
        result.with_logs(logs, truncated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// A module whose `_start` returns without writing to stdout.
    const SILENT_MODULE: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic, version
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type: () -> ()
        0x03, 0x02, 0x01, 0x00, // func 0 has type 0
        0x07, 0x0a, 0x01, 0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, // export
        0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // body: end
    ];

    async fn evaluate_with(
        executor: &WasmExecutor,
        code: &str,
        timeout_ms: Option<u64>,
    ) -> ExecutionResult {
        executor
            .evaluate(
                SandboxRun {
                    code,
                    scopes: &[],
                    refused: &[],
                    timeout_ms,
                    args: None,
                    stop: None,
                    cancel: None,
                    logs: None,
                },
                Uuid::new_v4(),
                &HostImports::default(),
                None,
            )
            .await
    }

    fn owned(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|l| l.to_string()).collect()
    }

    #[tokio::test]
    async fn console_log_lines_reach_the_result() {
        let r = evaluate_with(
            &WasmExecutor::new().unwrap(),
            r#"console.log("one"); console.log("two", 2); ({ok: true})"#,
            None,
        )
        .await;
        assert!(r.success(), "{:?}", r.error());
        assert_eq!(r.output, serde_json::json!({"ok": true}));
        assert_eq!(r.logs, owned(&["one", "two 2"]));
        assert!(!r.logs_truncated);
    }

    #[tokio::test]
    async fn an_embedded_newline_splits_and_an_empty_log_is_one_empty_line() {
        let r = evaluate_with(
            &WasmExecutor::new().unwrap(),
            r#"console.log("a\nb"); console.log(); 1"#,
            None,
        )
        .await;
        assert_eq!(r.logs, owned(&["a", "b", ""]));
    }

    #[tokio::test]
    async fn a_run_with_no_logs_has_none() {
        let r = evaluate_with(&WasmExecutor::new().unwrap(), "1", None).await;
        assert!(r.success(), "{:?}", r.error());
        assert!(r.logs.is_empty());
        assert!(!r.logs_truncated);
    }

    #[tokio::test]
    async fn logs_past_the_cap_are_dropped_and_the_run_still_succeeds() {
        let r = evaluate_with(
            &WasmExecutor::new().unwrap(),
            r#"for (let i = 0; i < 2000; i++) console.log("x".repeat(1000)); ({done: true})"#,
            None,
        )
        .await;
        assert!(r.success(), "{:?}", r.error());
        assert_eq!(r.output, serde_json::json!({"done": true}));
        assert!(r.logs_truncated);
        // 1001-byte lines: the cap keeps 1047 whole lines and the head of the next.
        let whole = MAX_LOG_LEN / 1001;
        assert_eq!(r.logs.len(), whole + 1);
        assert!(r.logs[..whole].iter().all(|l| l.len() == 1000));
        assert_eq!(r.logs[whole], "x".repeat(MAX_LOG_LEN - whole * 1001));
    }

    #[tokio::test]
    async fn logs_past_the_line_cap_are_dropped_and_the_run_still_succeeds() {
        let r = evaluate_with(
            &WasmExecutor::new().unwrap(),
            r#"for (let i = 0; i < 20000; i++) console.log(""); ({done: true})"#,
            None,
        )
        .await;
        assert!(r.success(), "{:?}", r.error());
        assert!(r.logs_truncated);
        assert_eq!(r.logs.len(), MAX_LOG_LINES);
    }

    #[tokio::test]
    async fn a_run_stopped_by_the_host_keeps_its_logs() {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let cb: ExtensionCallback = Arc::new(move |_, _, _| {
            flag.store(true, Ordering::SeqCst);
            Err("lost".into())
        });
        let r = WasmExecutor::new()
            .unwrap()
            .evaluate(
                SandboxRun {
                    code: r#"console.log("before"); gecko.callExtension("t", "f", {})"#,
                    scopes: &["t:f".to_string()],
                    refused: &[],
                    timeout_ms: None,
                    args: None,
                    stop: Some(&stop),
                    cancel: None,
                    logs: None,
                },
                Uuid::new_v4(),
                &HostImports::default(),
                Some(cb),
            )
            .await;
        assert_eq!(r.error(), Some("t.f: the run was stopped by the host"));
        assert_eq!(r.logs.first().map(String::as_str), Some("before"));
    }

    #[tokio::test]
    async fn a_timed_out_run_keeps_its_logs() {
        let r = evaluate_with(
            &WasmExecutor::new().unwrap(),
            r#"console.log("before"); while (true) {}"#,
            Some(200),
        )
        .await;
        assert_eq!(
            r.failure_kind(),
            Some(FailureKind::Timeout),
            "{:?}",
            r.error()
        );
        assert_eq!(r.logs, owned(&["before"]));
    }

    #[tokio::test]
    async fn a_thrown_error_keeps_its_logs() {
        let r = evaluate_with(
            &WasmExecutor::new().unwrap(),
            r#"console.log("before"); throw new Error("boom")"#,
            None,
        )
        .await;
        assert!(!r.success());
        assert_eq!(r.logs, owned(&["before"]));
    }

    #[tokio::test]
    async fn an_output_limit_run_keeps_its_logs() {
        let r = evaluate_with(
            &WasmExecutor::new().unwrap(),
            r#"console.log("before"); "x".repeat(11 * 1024 * 1024)"#,
            None,
        )
        .await;
        assert_eq!(
            r.failure_kind(),
            Some(FailureKind::OutputLimit),
            "{:?}",
            r.error()
        );
        assert_eq!(r.logs.first().map(String::as_str), Some("before"));
        assert!(
            r.logs.len() > 1,
            "the guest's abort message follows: {:?}",
            r.logs
        );
    }

    #[tokio::test]
    async fn logs_never_mix_with_output() {
        let r = evaluate_with(
            &WasmExecutor::new().unwrap(),
            r#"console.log('{"a":1}'); ({b: 2})"#,
            None,
        )
        .await;
        assert_eq!(r.output, serde_json::json!({"b": 2}));
        assert_eq!(r.logs, owned(&[r#"{"a":1}"#]));
    }

    #[tokio::test]
    async fn a_setup_failure_has_no_logs() {
        let r = evaluate_with(&WasmExecutor::new().unwrap(), "1", Some(0)).await;
        assert_eq!(
            r.failure_kind(),
            Some(FailureKind::Setup),
            "{:?}",
            r.error()
        );
        assert!(r.logs.is_empty());
        assert!(!r.logs_truncated);
    }

    /// A script that catches the first call's error and calls again, then reports
    /// success.
    const CATCH_AND_RETRY: &str = r#"try { gecko.callExtension("t", "f", {}); } catch (e) {}
gecko.callExtension("t", "f", {});
({ success: true })"#;

    /// Runs [`CATCH_AND_RETRY`] with `stop`, over a callback that counts its calls
    /// and answers with `reply` after raising `stop` when `raise` is set.
    async fn catch_and_retry(
        stop: &Arc<AtomicBool>,
        raise: bool,
        reply: Result<serde_json::Value, String>,
    ) -> (ExecutionResult, usize) {
        let calls = Arc::new(AtomicUsize::new(0));
        let (seen, flag) = (Arc::clone(&calls), Arc::clone(stop));
        let cb: ExtensionCallback = Arc::new(move |_, _, _| {
            seen.fetch_add(1, Ordering::SeqCst);
            if raise {
                flag.store(true, Ordering::SeqCst);
            }
            reply.clone()
        });
        let result = WasmExecutor::new()
            .unwrap()
            .evaluate(
                SandboxRun {
                    code: CATCH_AND_RETRY,
                    scopes: &["t:f".to_string()],
                    refused: &[],
                    timeout_ms: None,
                    args: None,
                    stop: Some(stop),
                    cancel: None,
                    logs: None,
                },
                Uuid::new_v4(),
                &HostImports::default(),
                Some(cb),
            )
            .await;
        (result, calls.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn a_raised_stop_flag_traps_the_guest_at_that_host_call() {
        let stop = Arc::new(AtomicBool::new(false));
        let (r, calls) = catch_and_retry(&stop, true, Err("lost".into())).await;
        assert!(!r.success());
        assert_eq!(r.failure_kind(), Some(FailureKind::Trap), "{:?}", r.error());
        assert_eq!(r.error(), Some("t.f: the run was stopped by the host"));
        assert_eq!(calls, 1, "the guest ran no further host call");
    }

    #[tokio::test]
    async fn a_stop_flag_that_stays_down_changes_nothing() {
        let stop = Arc::new(AtomicBool::new(false));
        let (r, calls) = catch_and_retry(&stop, false, Ok(serde_json::json!({}))).await;
        assert!(r.success(), "{:?}", r.error());
        assert_eq!(calls, 2);
    }

    #[test]
    fn tick_checks_the_timeout_before_the_cancel() {
        let now = std::time::Instant::now();
        let raised = RunControl::default();
        raised.request();
        let earlier = now - Duration::from_millis(1);
        let later = now + Duration::from_secs(1);
        assert_eq!(tick(now, earlier, Some(&raised)), Tick::Timeout);
        assert_eq!(tick(now, later, Some(&raised)), Tick::Cancel);
        assert_eq!(tick(now, later, Some(&RunControl::default())), Tick::Yield);
        assert_eq!(tick(now, later, None), Tick::Yield);
    }

    #[test]
    fn call_gate_refuses_an_ungranted_call_before_checking_cancel() {
        let scopes = [Scope::parse("ext:a").unwrap()];
        let raised = RunControl::default();
        raised.request();
        assert_eq!(
            call_gate(&scopes, &[], "ext", "b", Some(&raised)),
            CallGate::Refuse("scope 'ext:b' not granted to this concept".to_string())
        );
        assert_eq!(
            call_gate(&scopes, &[], "bad name", "b", Some(&raised)),
            CallGate::Refuse(
                "the extension and function names must be non-empty, with no ':' or whitespace"
                    .to_string()
            )
        );
        assert_eq!(
            call_gate(&scopes, &[], "ext", "a", Some(&raised)),
            CallGate::Cancelled
        );
        assert_eq!(call_gate(&scopes, &[], "ext", "a", None), CallGate::Proceed);
        assert_eq!(
            call_gate(&scopes, &[], "ext", "a", Some(&RunControl::default())),
            CallGate::Proceed
        );
    }

    /// catches: a declared scope that may not be used worded as one the playbook never
    /// declared, or the other way round.
    #[test]
    fn call_gate_words_a_refused_scope_apart() {
        let scopes = [Scope::parse("ext:a").unwrap()];
        let off = [RefusedScope {
            scope: "ext:b".to_string(),
            refusal: "scope 'ext:b' is turned off for this playbook".to_string(),
        }];
        let refused = |text: &str| CallGate::Refuse(text.to_string());
        assert_eq!(
            call_gate(&scopes, &off, "ext", "b", None),
            refused("scope 'ext:b' is turned off for this playbook")
        );
        assert_eq!(
            call_gate(&scopes, &off, "ext", "c", None),
            refused("scope 'ext:c' not granted to this concept")
        );
        assert_eq!(
            call_gate(&scopes, &off, "ext", "a", None),
            CallGate::Proceed
        );
    }

    /// catches: a host call that waits past the end of its run, having no deadline or a wrong
    /// one to go by.
    #[tokio::test]
    async fn a_host_call_can_read_when_its_run_ends() {
        let control = Arc::new(RunControl::default());
        assert_eq!(control.deadline(), None, "no run has started");
        let seen = Arc::new(std::sync::Mutex::new(None));
        let cb: ExtensionCallback = {
            let (control, seen) = (Arc::clone(&control), Arc::clone(&seen));
            Arc::new(move |_, _, _| {
                *seen.lock().unwrap() = control.deadline();
                Ok(serde_json::json!(null))
            })
        };
        const CALL: &str = r#"gecko.callExtension("t", "f", {})"#;
        let timeout = Duration::from_secs(20);
        let before = std::time::Instant::now();
        let result = evaluate_cancellable(CALL, Some(20_000), &control, None, Some(cb)).await;
        let after = std::time::Instant::now();
        assert!(result.success(), "{:?}", result.error());
        let deadline = seen.lock().unwrap().expect("a deadline during the run");
        assert!((before + timeout..=after + timeout).contains(&deadline));
    }

    /// Runs `code` with scope `t:f` granted, `cancel`, `stop` and `cb`.
    async fn evaluate_cancellable(
        code: &str,
        timeout_ms: Option<u64>,
        cancel: &Arc<RunControl>,
        stop: Option<&Arc<AtomicBool>>,
        cb: Option<ExtensionCallback>,
    ) -> ExecutionResult {
        WasmExecutor::new()
            .unwrap()
            .evaluate(
                SandboxRun {
                    code,
                    scopes: &["t:f".to_string()],
                    refused: &[],
                    timeout_ms,
                    args: None,
                    stop,
                    cancel: Some(cancel),
                    logs: None,
                },
                Uuid::new_v4(),
                &HostImports::default(),
                cb,
            )
            .await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_raised_cancel_stops_a_spinning_guest() {
        let cancel = Arc::new(RunControl::default());
        // The guest's one host call marks it running; the cancel is raised after
        // that, so it lands on an epoch tick and not on the entry checkpoint.
        let started = Arc::new(tokio::sync::Notify::new());
        let (signal, raiser) = (Arc::clone(&started), Arc::clone(&cancel));
        tokio::spawn(async move {
            signal.notified().await;
            tokio::time::sleep(Duration::from_millis(30)).await;
            raiser.request();
        });
        let cb: ExtensionCallback = Arc::new(move |_, _, _| {
            started.notify_one();
            Ok(serde_json::json!({}))
        });
        let run = evaluate_cancellable(
            r#"gecko.callExtension("t", "f", {}); console.log("before"); while (true) {}"#,
            Some(60_000),
            &cancel,
            None,
            Some(cb),
        );
        let r = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .expect("the cancel stopped the guest");
        assert_eq!(r.failure_kind(), Some(FailureKind::Trap), "{:?}", r.error());
        assert_eq!(r.error(), Some("the run was cancelled"));
        assert_eq!(r.logs, owned(&["before"]));
        assert!(cancel.stopped());
    }

    #[tokio::test]
    async fn a_cancel_raised_before_the_run_stops_it_at_entry() {
        let cancel = Arc::new(RunControl::default());
        cancel.request();
        let r =
            evaluate_cancellable(r#"console.log("ran"); ({})"#, None, &cancel, None, None).await;
        assert_eq!(r.failure_kind(), Some(FailureKind::Trap), "{:?}", r.error());
        assert_eq!(r.error(), Some("the run was cancelled"));
        assert!(r.logs.is_empty(), "{:?}", r.logs);
        assert!(cancel.stopped());
    }

    #[tokio::test]
    async fn a_cancel_raised_during_a_host_call_stops_after_it() {
        let cancel = Arc::new(RunControl::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let (seen, raiser) = (Arc::clone(&calls), Arc::clone(&cancel));
        let cb: ExtensionCallback = Arc::new(move |_, _, _| {
            seen.fetch_add(1, Ordering::SeqCst);
            raiser.request();
            Ok(serde_json::json!({ "ok": true }))
        });
        let r = evaluate_cancellable(
            r#"gecko.callExtension("t", "f", {}); console.log("after"); ({})"#,
            None,
            &cancel,
            None,
            Some(cb),
        )
        .await;
        assert_eq!(r.error(), Some("the run was cancelled"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(r.logs.is_empty(), "{:?}", r.logs);
        assert!(cancel.stopped());
    }

    #[tokio::test]
    async fn a_lost_server_wins_over_a_cancel_at_the_same_call() {
        let cancel = Arc::new(RunControl::default());
        let stop = Arc::new(AtomicBool::new(false));
        let (raiser, flag) = (Arc::clone(&cancel), Arc::clone(&stop));
        let cb: ExtensionCallback = Arc::new(move |_, _, _| {
            raiser.request();
            flag.store(true, Ordering::SeqCst);
            Ok(serde_json::json!({}))
        });
        let r = evaluate_cancellable(
            r#"gecko.callExtension("t", "f", {}); ({})"#,
            None,
            &cancel,
            Some(&stop),
            Some(cb),
        )
        .await;
        assert_eq!(r.error(), Some("t.f: the run was stopped by the host"));
        assert!(!cancel.stopped());
    }

    #[tokio::test]
    async fn a_cancel_never_raised_changes_nothing() {
        let cancel = Arc::new(RunControl::default());
        let r = evaluate_cancellable("({ result: 1 })", None, &cancel, None, None).await;
        assert!(r.success(), "{:?}", r.error());
        assert!(!cancel.stopped());
    }

    #[tokio::test]
    async fn failure_kind_distinguishes_script_invalid_output_and_timeout() {
        let guest = WasmExecutor::new().unwrap();

        let ok = evaluate_with(&guest, "({ result: 1 })", None).await;
        assert!(ok.success(), "{:?}", ok.error());
        assert_eq!(ok.failure_kind(), None);

        let script = evaluate_with(&guest, "throw new Error('boom')", None).await;
        assert_eq!(script.failure_kind(), Some(FailureKind::Script));
        assert!(script.error().unwrap_or_default().contains("boom"));

        let timeout = evaluate_with(&guest, "while (true) {}", Some(30)).await;
        assert_eq!(timeout.failure_kind(), Some(FailureKind::Timeout));
        assert!(!timeout.success());

        let silent = WasmExecutor::with_module(SILENT_MODULE).unwrap();
        let invalid = evaluate_with(&silent, "", None).await;
        assert_eq!(invalid.failure_kind(), Some(FailureKind::InvalidOutput));
        assert_eq!(invalid.error(), Some("guest wrote no output"));
    }

    #[test]
    fn executors_share_one_compiled_guest() {
        let a = WasmExecutor::new().unwrap();
        let b = WasmExecutor::with_compile_cache(Some(Path::new("/nonexistent"))).unwrap();
        assert!(Engine::same(&a.guest.engine, &b.guest.engine));
        assert!(Arc::ptr_eq(&a.guest._ticker, &b.guest._ticker));
    }

    #[test]
    fn a_compile_fills_its_cache_directory() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("wasmtime");
        compile(SILENT_MODULE, Some(&cache)).unwrap();
        let entries = walk(&cache);
        assert!(
            !entries.is_empty(),
            "nothing cached under {}",
            cache.display()
        );
    }

    #[tokio::test]
    async fn an_unusable_cache_directory_compiles_in_memory() {
        let relative = compile(SILENT_MODULE, Some(Path::new("relative/cache"))).unwrap();
        assert!(!Path::new("relative").exists());
        let silent = WasmExecutor { guest: relative };
        let r = evaluate_with(&silent, "", None).await;
        assert_eq!(r.failure_kind(), Some(FailureKind::InvalidOutput));
    }

    /// Every file below `dir`.
    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                files.extend(walk(&path));
            } else {
                files.push(path);
            }
        }
        files
    }

    /// Spawns a task that counts the ticks of a 5 ms interval: it can only count while
    /// the runtime gets to run it.
    fn probe() -> Arc<std::sync::atomic::AtomicUsize> {
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&ticks);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(5));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        ticks
    }

    const SPIN: &str = "while (true) {}";

    #[tokio::test]
    async fn a_spinning_guest_leaves_other_tasks_running() {
        let guest = WasmExecutor::new().unwrap();
        let ticks = probe();
        let r = evaluate_with(&guest, SPIN, Some(1_000)).await;
        let seen = ticks.load(Ordering::SeqCst);
        assert_eq!(
            r.failure_kind(),
            Some(FailureKind::Timeout),
            "{:?}",
            r.error()
        );
        assert!(seen >= 5, "the probe ticked {seen} times beside a 1 s spin");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_spinning_guest_leaves_the_one_worker_to_other_tasks() {
        // The test body runs on the test thread, not the worker, so the run is
        // spawned onto the one worker the probe needs. The multi-thread scheduler's
        // LIFO slot is what tells a Tokio yield from wasmtime's self-waking one.
        let guest = Arc::new(WasmExecutor::new().unwrap());
        let ticks = probe();
        let run = Arc::clone(&guest);
        let r = tokio::spawn(async move { evaluate_with(&run, SPIN, Some(1_000)).await })
            .await
            .unwrap();
        let seen = ticks.load(Ordering::SeqCst);
        assert_eq!(
            r.failure_kind(),
            Some(FailureKind::Timeout),
            "{:?}",
            r.error()
        );
        assert!(seen >= 5, "the probe ticked {seen} times beside a 1 s spin");
    }

    #[tokio::test]
    async fn several_spinning_guests_each_time_out_on_time() {
        // Five guests on one thread each yield once per five ticks, so a deadline
        // that counted callbacks would stretch each run to about five times its
        // timeout.
        let guest = WasmExecutor::new().unwrap();
        let (a, b, c, d, e) = tokio::join!(
            evaluate_with(&guest, SPIN, Some(500)),
            evaluate_with(&guest, SPIN, Some(500)),
            evaluate_with(&guest, SPIN, Some(500)),
            evaluate_with(&guest, SPIN, Some(500)),
            evaluate_with(&guest, SPIN, Some(500)),
        );
        for r in [a, b, c, d, e] {
            assert_eq!(
                r.failure_kind(),
                Some(FailureKind::Timeout),
                "{:?}",
                r.error()
            );
            assert!(
                r.duration_ms < 1_500,
                "a 500 ms run took {} ms",
                r.duration_ms
            );
        }
    }

    #[tokio::test]
    async fn dropping_a_spinning_run_leaves_the_executor_usable() {
        let guest = WasmExecutor::new().unwrap();
        tokio::select! {
            _ = evaluate_with(&guest, SPIN, Some(2_000)) => panic!("finished"),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        let ok = evaluate_with(&guest, "({ result: 1 })", None).await;
        assert!(ok.success(), "{:?}", ok.error());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn dropping_a_spinning_run_on_a_worker_leaves_the_executor_usable() {
        // Regression: a run aborted at a yield on a multi-thread runtime, as a host
        // that times out a request would, leaves the executor serving the next run.
        let guest = Arc::new(WasmExecutor::new().unwrap());
        let run = Arc::clone(&guest);
        let spinning = tokio::spawn(async move { evaluate_with(&run, SPIN, Some(2_000)).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        spinning.abort();
        assert!(spinning.await.unwrap_err().is_cancelled());
        let next = Arc::clone(&guest);
        let ok = tokio::spawn(async move { evaluate_with(&next, "({ result: 1 })", None).await })
            .await
            .unwrap();
        assert!(ok.success(), "{:?}", ok.error());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_guest_spinning_after_a_host_call_leaves_the_worker_free_and_times_out() {
        // Regression: the bridge's block_in_place and the yield coexist. The
        // block_in_place hands the worker's core to another thread, so the spin
        // that follows runs off the worker whether or not it yields; the yield
        // itself is pinned by a_spinning_guest_leaves_the_one_worker_to_other_tasks.
        let guest = Arc::new(WasmExecutor::new().unwrap());
        let ticks = probe();
        let cb: ExtensionCallback = Arc::new(|_, _, _| {
            tokio::task::block_in_place(|| std::thread::sleep(Duration::from_millis(20)));
            Ok(serde_json::json!({}))
        });
        let r = tokio::spawn(async move {
            guest
                .evaluate(
                    SandboxRun {
                        code: r#"gecko.callExtension("t", "f", {}); while (true) {}"#,
                        scopes: &["t:f".to_string()],
                        refused: &[],
                        timeout_ms: Some(500),
                        args: None,
                        stop: None,
                        cancel: None,
                        logs: None,
                    },
                    Uuid::new_v4(),
                    &HostImports::default(),
                    Some(cb),
                )
                .await
        })
        .await
        .unwrap();
        let seen = ticks.load(Ordering::SeqCst);
        assert_eq!(
            r.failure_kind(),
            Some(FailureKind::Timeout),
            "{:?}",
            r.error()
        );
        assert!(
            seen >= 5,
            "the probe ticked {seen} times beside a 500 ms spin"
        );
    }

    #[tokio::test]
    async fn a_spin_never_times_out_before_its_timeout() {
        // Regression: the deadline is never early.
        let guest = WasmExecutor::new().unwrap();
        let r = evaluate_with(&guest, SPIN, Some(100)).await;
        assert_eq!(
            r.failure_kind(),
            Some(FailureKind::Timeout),
            "{:?}",
            r.error()
        );
        assert!(
            r.duration_ms >= 100,
            "a 100 ms run stopped at {} ms",
            r.duration_ms
        );
    }

    #[tokio::test]
    async fn a_one_ms_timeout_times_out() {
        // Regression: the smallest timeout stops promptly.
        let guest = WasmExecutor::new().unwrap();
        let r = evaluate_with(&guest, SPIN, Some(1)).await;
        assert_eq!(
            r.failure_kind(),
            Some(FailureKind::Timeout),
            "{:?}",
            r.error()
        );
        assert!(
            r.duration_ms < 1_000,
            "a 1 ms run took {} ms",
            r.duration_ms
        );
    }

    #[tokio::test]
    async fn a_neighbour_that_holds_the_thread_does_not_stretch_the_timeout() {
        // Regression: a neighbour holding the thread for 40 ms at a time lets several
        // epochs pass per callback; the wall-clock deadline still stops the run.
        let guest = WasmExecutor::new().unwrap();
        let neighbour = tokio::spawn(async {
            loop {
                std::thread::sleep(Duration::from_millis(40));
                tokio::task::yield_now().await;
            }
        });
        let r = evaluate_with(&guest, SPIN, Some(500)).await;
        neighbour.abort();
        assert_eq!(
            r.failure_kind(),
            Some(FailureKind::Timeout),
            "{:?}",
            r.error()
        );
        assert!(
            r.duration_ms < 1_200,
            "a 500 ms run took {} ms",
            r.duration_ms
        );
    }

    fn invalid(error: &str) -> Result<serde_json::Value, (FailureKind, String)> {
        Err((FailureKind::InvalidOutput, error.to_string()))
    }

    fn quote_of(stdout: &str) -> String {
        let (kind, err) = read_guest_output(stdout).expect_err("a failure");
        assert_eq!(kind, FailureKind::InvalidOutput);
        err.strip_prefix("guest output is not JSON: ")
            .expect("a non-JSON error")
            .to_string()
    }

    #[test]
    fn empty_stdout_is_no_output() {
        for stdout in ["", "  \n"] {
            assert_eq!(
                read_guest_output(stdout),
                invalid("guest wrote no output"),
                "{stdout:?}"
            );
        }
    }

    #[test]
    fn non_json_stdout_fails_with_a_quote() {
        assert_eq!(
            read_guest_output("hello\n"),
            invalid("guest output is not JSON: hello")
        );
        assert_eq!(quote_of("{\"a\":1}x"), "{\"a\":1}x");
    }

    #[test]
    fn a_long_non_json_quote_is_cut_on_a_char_boundary() {
        let stdout = format!("{}é{}", "a".repeat(1023), "b".repeat(10));
        assert_eq!(quote_of(&stdout), format!("{}…", "a".repeat(1023)));
    }

    #[test]
    fn a_quote_of_exactly_the_limit_is_not_marked_cut() {
        assert_eq!(quote_of(&"a".repeat(1024)), "a".repeat(1024));
    }

    #[test]
    fn an_ok_envelope_is_the_output() {
        for (stdout, output) in [
            (r#"{"ok":{"result":1}}"#, serde_json::json!({ "result": 1 })),
            (r#"{"ok":null}"#, serde_json::Value::Null),
            (
                r#"{"ok":{"success":false,"error":"x"}}"#,
                serde_json::json!({ "success": false, "error": "x" }),
            ),
            ("  {\"ok\": 1}\n", serde_json::json!(1)),
        ] {
            assert_eq!(read_guest_output(stdout), Ok(output), "{stdout}");
        }
    }

    #[test]
    fn an_err_envelope_is_a_script_failure() {
        assert_eq!(
            read_guest_output(r#"{"err":"boom"}"#),
            Err((FailureKind::Script, "boom".to_string()))
        );
    }

    #[test]
    fn a_bad_envelope_is_invalid_output() {
        for stdout in [
            r#"{"ok":1,"err":"x"}"#,
            r#"{"ok":1,"extra":2}"#,
            r#"{"result":1}"#,
            r#"{"err":7}"#,
            r#"{"err":null}"#,
            r#"{"err":""}"#,
            r#"{"err":"  "}"#,
            "[1]",
            "5",
        ] {
            let (kind, err) = read_guest_output(stdout).expect_err(stdout);
            assert_eq!(kind, FailureKind::InvalidOutput, "{stdout}");
            assert_eq!(
                err,
                format!("guest output is not a result envelope: {stdout}"),
                "{stdout}"
            );
        }
    }

    #[test]
    fn a_pre_envelope_failure_is_invalid_output() {
        let (kind, _) = read_guest_output(r#"{"success":false,"error":"boom"}"#)
            .expect_err("the old failure shape");
        assert_eq!(kind, FailureKind::InvalidOutput);
    }

    #[test]
    fn a_long_bad_envelope_is_quoted_on_a_char_boundary() {
        let stdout = format!("{{\"result\":\"{}\"}}", "é".repeat(600));
        let (kind, err) = read_guest_output(&stdout).expect_err("a bad envelope");
        assert_eq!(kind, FailureKind::InvalidOutput);
        let quote = err
            .strip_prefix("guest output is not a result envelope: ")
            .expect("an envelope error");
        let cut = quote.strip_suffix('…').expect("marked cut");
        assert!(cut.len() <= 1024 && stdout.starts_with(cut), "{cut}");
    }

    #[test]
    fn stash_outcome_caps_an_oversized_reply() {
        let (bytes, ret) = stash_outcome(Ok("x".repeat(MAX_REPLY_LEN + 1)));
        assert_eq!(bytes, b"host response exceeded 16 MiB");
        assert_eq!(ret, -29);
    }

    #[test]
    fn stash_outcome_returns_a_reply_with_its_length() {
        let (bytes, ret) = stash_outcome(Ok("{}".to_string()));
        assert_eq!(bytes, b"{}");
        assert_eq!(ret, 2);
    }

    #[test]
    fn stash_outcome_refuses_an_empty_reply() {
        let (bytes, ret) = stash_outcome(Ok(String::new()));
        assert!(ret < 0, "an empty reply is an error, never length 0");
        assert_eq!(bytes, EMPTY_REPLY.as_bytes());
    }

    #[test]
    fn stash_outcome_gives_an_empty_error_a_message() {
        let (bytes, ret) = stash_outcome(Err(String::new()));
        assert!(ret < 0);
        assert_eq!(bytes.len(), ret.unsigned_abs() as usize);
    }

    #[test]
    fn stash_outcome_truncates_an_oversized_error_on_a_char_boundary() {
        let (bytes, ret) = stash_outcome(Err("é".repeat(MAX_REPLY_LEN)));
        assert!(bytes.len() <= MAX_REPLY_LEN);
        assert!(String::from_utf8(bytes.clone()).is_ok(), "valid UTF-8");
        assert_eq!(ret, -(bytes.len() as i32));
    }

    #[test]
    fn take_reply_reads_once() {
        let mut pending = Some(b"{}".to_vec());
        assert_eq!(take_reply(&mut pending, 2), Ok(b"{}".to_vec()));
        assert_eq!(take_reply(&mut pending, 2), Err(-1));
    }

    #[test]
    fn read_guest_str_names_each_failure() {
        let mem = b"ok\xff\xfe".to_vec();
        assert_eq!(read_guest_str(&mem, 0, 2, 8), Ok("ok"));
        assert_eq!(read_guest_str(&mem, 0, 9, 8), Err(ReadError::TooLong));
        assert_eq!(read_guest_str(&mem, 3, 2, 8), Err(ReadError::OutOfBounds));
        assert_eq!(
            read_guest_str(&mem, u32::MAX, 2, 8),
            Err(ReadError::OutOfBounds)
        );
        assert_eq!(read_guest_str(&mem, 2, 2, 8), Err(ReadError::NotUtf8));
        assert_eq!(
            read_guest_str(&mem, 0, u32::MAX, 8),
            Err(ReadError::TooLong)
        );
    }

    #[test]
    fn read_guest_bytes_checks_the_cap_before_the_bounds() {
        let mem = b"ok\xff\xfe".to_vec();
        assert_eq!(
            read_guest_bytes(&mem, u32::MAX, u32::MAX, 8),
            Err(ReadError::TooLong)
        );
        assert_eq!(read_guest_bytes(&mem, 3, 2, 8), Err(ReadError::OutOfBounds));
        assert_eq!(read_guest_bytes(&mem, 2, 2, 8), Ok(&b"\xff\xfe"[..]));
    }

    #[test]
    fn decode_guest_args_names_each_failure() {
        assert_eq!(
            decode_guest_args(&vec![b' '; MAX_ARGS_JSON_LEN + 1]),
            Err("the args JSON is over 8 MiB".to_string())
        );
        assert_eq!(
            decode_guest_args(b"\xff"),
            Err("the args JSON is not UTF-8".to_string())
        );
        let err = decode_guest_args(b"{").expect_err("not JSON");
        assert!(err.starts_with("invalid args JSON: "), "{err}");
        assert_eq!(
            decode_guest_args(br#"{"a":1}"#),
            Ok(serde_json::json!({ "a": 1 }))
        );
    }

    proptest::proptest! {
        /// catches: a number the parse rounds, so that an extension is called with other
        /// arguments than the guest sent and their digest is of another text.
        #[test]
        fn decoded_args_have_the_text_the_guest_sent(bits in proptest::num::u64::ANY) {
            let sent = serde_json::json!({ "x": f64::from_bits(bits) }).to_string();
            let read = decode_guest_args(sent.as_bytes()).expect("valid args");
            proptest::prop_assert_eq!(read.to_string(), sent);
        }
    }

    /// The quote inside an `InvalidOutput` refusal that starts with `NOT_JSON_PREFIX`.
    fn not_json_quote(bytes: &[u8]) -> String {
        let (kind, msg) = decode_guest_output(bytes).expect_err("not JSON");
        assert_eq!(kind, FailureKind::InvalidOutput, "{msg}");
        msg.strip_prefix(NOT_JSON_PREFIX)
            .unwrap_or_else(|| panic!("{msg}"))
            .to_string()
    }

    #[test]
    fn decode_guest_output_quotes_invalid_utf8_on_a_char_boundary() {
        let mut bytes = b"\xff".to_vec();
        bytes.extend(std::iter::repeat_n(b'x', 1020));
        bytes.extend("étail".as_bytes());
        let quote = not_json_quote(&bytes);
        assert!(quote.contains('\u{FFFD}'), "{quote}");
        let cut = quote.strip_suffix('…').expect("marked as cut");
        assert_eq!(cut.len(), 1023);
    }

    #[test]
    fn decode_guest_output_cuts_before_a_replacement_char_across_the_cap() {
        let mut bytes = vec![b'x'; 1023];
        bytes.extend(b"\xfftail");
        let quote = not_json_quote(&bytes);
        let cut = quote.strip_suffix('…').expect("marked as cut");
        assert_eq!(cut, "x".repeat(1023));
    }

    #[test]
    fn decode_guest_output_reads_an_ok_envelope() {
        assert_eq!(
            decode_guest_output(br#"{"ok":5}"#),
            Ok(serde_json::json!(5))
        );
    }

    #[test]
    fn boundary_messages_name_the_failed_check() {
        assert_eq!(
            read_error("the args JSON", "8 MiB", ReadError::TooLong),
            "the args JSON is over 8 MiB"
        );
        assert_eq!(
            read_error("the extension name", "256 bytes", ReadError::OutOfBounds),
            "the extension name lies outside guest memory"
        );
        assert_eq!(
            read_error("the function name", "256 bytes", ReadError::NotUtf8),
            "the function name is not UTF-8"
        );
    }

    #[test]
    fn copy_reply_refuses_an_out_of_bounds_buffer_and_clears() {
        let mut mem = vec![0u8; 16];
        let mut pending = Some(b"{}".to_vec());
        assert_eq!(copy_reply(&mut pending, &mut mem, 15, 2), -3);
        assert_eq!(
            copy_reply(&mut pending, &mut mem, 0, 2),
            -1,
            "the reply was cleared"
        );

        let mut pending = Some(b"{}".to_vec());
        assert_eq!(copy_reply(&mut pending, &mut mem, 4, 2), 2);
        assert_eq!(&mem[4..6], b"{}");
    }

    #[test]
    fn take_reply_clears_on_a_short_buffer() {
        let mut pending = Some(b"{}".to_vec());
        assert_eq!(take_reply(&mut pending, 1), Err(-2));
        assert_eq!(take_reply(&mut pending, 2), Err(-1));
    }
}
