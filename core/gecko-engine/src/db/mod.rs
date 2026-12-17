//! TypeDB transaction routing and connection management.

pub mod graph_store;
pub mod label;
pub mod required;
pub mod router;
pub mod schema_apply;
pub mod surface;
mod unknown_label;
pub mod write_stamp;

/// The core schema text the engine applies before any extension fragment.
pub const CORE_SCHEMA: &str = include_str!("../../schema/core_schema.tql");

pub use graph_store::{RouterGraphStore, TransactionReader, run_graph_writes};
pub use label::validate_schema_label;
pub use router::{GraphHandle, WriteTransaction};
