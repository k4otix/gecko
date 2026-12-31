//! The run ledger: a memory store whose beliefs are written once and never changed.
//!
//! A belief stops holding when an ending names it, and holds again when that ending is
//! withdrawn. `verification/ledger/SPEC.md` defines every operation and read; its section
//! numbers are cited here as `SPEC n`.
//!
//! The crate owns its schema and its TypeQL and reaches the graph only through the
//! [`Store`] seam. [`SCHEMA`] is applied over the engine's core schema, and
//! [`Ledger::init`] then writes the head every other batch needs.

use std::sync::Arc;

use gecko_extension_api::{Embedder, EpistemicError, GraphSnapshots, GraphStore, MemId};

mod draft;
mod edges;
mod embed;
mod head;
mod index;
mod items;
mod lexical;
pub mod reads;
mod recall;
#[cfg(test)]
mod recursion;
mod row;
mod run_scopes;
mod schema;
mod stored;
mod tql;
mod writer;

pub use edges::{BeliefEdgeRegistry, ExtensionFragment, RegistryError};
pub use head::require_head;
pub use index::{EmbeddingRebuild, EmbeddingStatus};
pub use lexical::identifiers;
pub use recall::{MAX_CHUNKS, Thresholds};
pub use run_scopes::keeps_revoked_scopes;
pub use schema::{SCHEMA, TIER_ROOTS, reserved_role};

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
    edges: edges::Edges,
    thresholds: Thresholds,
}

impl Ledger {
    /// The ledger in `store`. Without an `embedder` its beliefs carry no embedding.
    pub fn new(store: Arc<dyn Store>, embedder: Option<Arc<dyn Embedder>>) -> Self {
        Self {
            store,
            embedder,
            edges: edges::Edges::default(),
            thresholds: Thresholds::default(),
        }
    }

    /// This ledger going by `thresholds` where it compares embeddings.
    pub fn with_thresholds(self, thresholds: Thresholds) -> Self {
        Self { thresholds, ..self }
    }

    /// This ledger with the extension edges of `registry`, which [`Ledger::init`] stores the
    /// scopes of and [`Ledger::edge_writer_for`] writes.
    pub fn with_belief_edges(mut self, registry: BeliefEdgeRegistry) -> Self {
        self.edges = edges::Edges::new(registry);
        self
    }

    /// Makes a database that holds [`SCHEMA`] ready to write to: gives it its head when it
    /// has none, and stores the scope of each registered extension edge as now declared.
    /// Otherwise it changes nothing; the scope of an edge no registered extension declares
    /// stays. Any number of processes may call it at once.
    pub async fn init(&self) -> Result<()> {
        head::init(&*self.store).await?;
        edges::store_scopes(&*self.store, &self.edges).await
    }
}

/// Mints an id under `prefix`, as in `mem/bel`.
fn mint(prefix: &str) -> MemId {
    MemId(format!("{prefix}/{}", ulid::Ulid::generate()))
}
