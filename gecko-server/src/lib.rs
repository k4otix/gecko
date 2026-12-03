//! A localhost HTTP API over `gecko-runtime`.

#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod config;
pub mod db;
pub mod error;
pub mod extract;
pub mod locks;
pub mod openapi;
pub mod routes;
pub mod security;
pub mod state;
pub mod token;
