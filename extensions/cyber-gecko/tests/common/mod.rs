//! What the detect tests share: a throwaway database, and the ledger on it.
//!
//! Needs a TypeDB on `localhost:1729` (admin/password).

#[path = "../../../../gecko-bin/tests/common/mod.rs"]
mod database;
mod ledger;

pub use database::TestDb;
pub use ledger::{apply_schemas, ledger};

/// The root types of what the ledger writes, which a bundle sync must leave as it was.
pub const BELIEF_TIER_ROOTS: &[&str] = &["memory-item", "agent", "doc-run"];
