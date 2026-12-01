//! A stdio MCP server over `gecko-runtime`.
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod config;
// Consumed by the tool handlers.
#[allow(dead_code)]
mod result;

pub use config::{McpConfig, ToolPolicy, validate_database_name, validate_startup};
