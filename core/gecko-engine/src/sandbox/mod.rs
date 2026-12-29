//! Script sandbox engine.
//!
//! All synced code is untrusted and runs inside one WebAssembly sandbox boundary
//! (wasmtime + a QuickJS guest). MCP/API/DB/TypeQL access is exposed as
//! scope-gated host capabilities, not as separate engines.

mod cache_dir;
mod cancel;
pub mod engine;
mod log_pipe;
pub mod mem_host;
pub mod observe;
pub mod wasm_executor;
pub mod wasm_pool;

pub use cancel::RunControl;
pub use log_pipe::{LogSink, MAX_LOG_LEN, MAX_LOG_LINES};
