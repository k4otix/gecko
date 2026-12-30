//! The files a playbook can read: those in folders the owner names in `gecko.toml`, each off
//! for a playbook until a person approves its program.
//!
//! A playbook names a folder and never where it is. Nothing is ever written.

pub(crate) mod config;
pub(crate) mod layer;
pub(crate) mod request;
pub(crate) mod tree;
