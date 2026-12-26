//! The run ledger: a memory store whose beliefs are written once and never changed.
//!
//! A belief stops holding when an ending names it, and holds again when that ending is
//! withdrawn. `verification/ledger/SPEC.md` defines every operation and read; its section
//! numbers are cited here as `SPEC n`.
//!
//! The crate owns its schema and its TypeQL and reaches the graph only through the
//! [`Store`] seam. [`SCHEMA`] is applied over the engine's core schema, in place of
//! mem-gecko's, and [`Ledger::init`] then writes the head every other batch needs.

use std::sync::Arc;

use gecko_extension_api::{Embedder, EpistemicError, GraphSnapshots, GraphStore, MemId};

mod draft;
mod embed;
mod head;
mod items;
pub mod reads;
mod row;
mod schema;
mod stored;
mod tql;
mod writer;

pub use schema::{SCHEMA, reserved_role};

type Result<T> = std::result::Result<T, EpistemicError>;

/// What a ledger needs of a graph: batches stamped above a floor, and reads that share
/// one snapshot. Every type with both has it.
pub trait Store: GraphStore + GraphSnapshots {}

impl<T: GraphStore + GraphSnapshots + ?Sized> Store for T {}

/// The run ledger of one database.
///
/// The store's stamper supplies every recorded time, so a test chooses the clock on its
/// store.
pub struct Ledger {
    store: Arc<dyn Store>,
    embedder: Option<Arc<dyn Embedder>>,
}

impl Ledger {
    /// The ledger in `store`. Without an `embedder` its beliefs carry no embedding.
    pub fn new(store: Arc<dyn Store>, embedder: Option<Arc<dyn Embedder>>) -> Self {
        Self { store, embedder }
    }

    /// Makes a database that holds [`SCHEMA`] ready to write to: gives it its head when it
    /// has none, and otherwise changes nothing. Any number of processes may call it at
    /// once.
    pub async fn init(&self) -> Result<()> {
        head::init(&*self.store).await
    }
}

/// Mints an id under `prefix`, as in `mem/bel`.
fn mint(prefix: &str) -> MemId {
    MemId(format!("{prefix}/{}", ulid::Ulid::generate()))
}
