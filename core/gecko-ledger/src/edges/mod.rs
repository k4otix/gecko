//! Extension edges: relations that an extension declares and attaches to beliefs. They are
//! written in one batch with their belief and never changed.

use std::collections::HashSet;
use std::sync::Mutex;

mod registry;
mod request;
mod scan;
mod scope;
mod writer;

pub use registry::{BeliefEdgeRegistry, ExtensionFragment, RegistryError};
pub(crate) use request::{Handover, NewEdges, require_none_lost};
pub(crate) use scan::statements;
#[cfg(test)]
pub(crate) use scan::strip_comments_and_strings;
pub(crate) use scope::{store as store_scopes, stored as stored_scopes};

/// The extension edges a ledger may write.
#[derive(Default)]
pub(crate) struct Edges {
    pub(crate) registry: BeliefEdgeRegistry,
    /// The relations whose declarations the database schema was found to match.
    confirmed: Mutex<HashSet<&'static str>>,
}

impl Edges {
    pub(crate) fn new(registry: BeliefEdgeRegistry) -> Self {
        Self {
            registry,
            ..Self::default()
        }
    }
}
