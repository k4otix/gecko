//! The registry of extension-declared relations that link a new belief to domain records.

mod registry;
mod scan;

pub use registry::{BeliefEdgeRegistry, ExtensionFragment, RegistryError};

/// The relation labels a schema fragment introduces.
pub(crate) fn relation_labels(fragment: &str) -> Vec<String> {
    scan::statements(fragment)
        .into_iter()
        .filter_map(|s| s.introduces("relation").map(str::to_string))
        .collect()
}
