//! A stdio MCP server over `gecko-runtime`.
//!
//! [`GeckoMcp`] serves on a multi-thread Tokio runtime (`#[tokio::main]`, or
//! `#[tokio::test(flavor = "multi_thread")]`): the runtime refuses a playbook run on
//! any other flavour, so `run` fails there.
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod config;
#[cfg(test)]
pub(crate) mod prop;
mod result;
mod server;
pub mod startup;

pub use config::{McpConfig, ToolPolicy, validate_startup};
pub use gecko_runtime::policy::validate_database_name;
pub use result::MAX_RESULT_BYTES;
pub use server::{
    CHECK_TOOL, CYBER_READ_TOOLS, CYBER_WRITE_TOOLS, GeckoMcp, READ_TOOLS, WRITE_TOOLS,
    offered_tools,
};
