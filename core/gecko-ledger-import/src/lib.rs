//! Moves the memory of a database of the mem-gecko schema into a new run-ledger database.
//!
//! [`export()`] reads everything an old database remembers into an [`Export`], which
//! [`file`](mod@file) writes to a file and reads back. [`import()`] writes one to a new
//! database in a single transaction, and [`verify()`] compares what each actor believes in the
//! two. Both sides are reached by query alone, so the tool needs no code of the old store.
//!
//! An import writes past the ledger's authority rules: it states what was recorded, by whom
//! and when, and mints no stamp of its own. That is why it is a crate no other crate may
//! depend on (`scripts/check-extension-deps.sh`). What it writes still leaves at most one
//! ending in force per belief, and the head at the greatest imported stamp.

use gecko_extension_api::{EpistemicError, GraphReader};

mod export;
pub mod file;
mod import;
mod plan;
mod report;
mod schema_text;
mod tql;
mod verify;

pub use export::export;
pub use file::{Entity, Export, Player, Relation};
pub use import::import;
pub use report::{Report, Tally};
pub use verify::{Difference, Point, Verification, verify};

type Result<T> = std::result::Result<T, Error>;

/// Why an export, an import or a comparison stopped. An import that stops has written
/// nothing.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Graph(#[from] EpistemicError),
    /// The export file cannot be read, or is not whole.
    #[error("the export file is unusable: {0}")]
    File(String),
    /// Rows of the old database that have no place in the new one, each with its reason.
    #[error("{} row(s) have no place in a run ledger:\n  {}", .0.len(), .0.join("\n  "))]
    Unplaceable(Vec<String>),
    /// Nodes that edges link and the new database does not hold.
    #[error(
        "the new database lacks {} node(s) that memory links to; sync the bundles they come from \
         into it first:\n  {}",
        .0.len(),
        .0.join("\n  ")
    )]
    MissingPlayers(Vec<String>),
    /// The new database cannot take an import.
    #[error("{0}; nothing was imported")]
    Target(String),
}

/// A database to read: one snapshot of it, and its schema as TypeQL text.
#[derive(Clone, Copy)]
pub struct Source<'a> {
    pub snapshot: &'a dyn GraphReader,
    pub schema: &'a str,
}
