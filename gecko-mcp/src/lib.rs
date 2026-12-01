//! A stdio MCP server over `gecko-runtime`.
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod config;

pub use config::{McpConfig, ToolPolicy, validate_database_name, validate_startup};
