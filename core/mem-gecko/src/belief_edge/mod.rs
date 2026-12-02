//! The registry of extension-declared relations that link a new belief to domain records.

mod registry;
mod scan;

pub use registry::{BeliefEdgeRegistry, ExtensionFragment, RegistryError};

/// The relation labels a schema fragment and its migrations introduce.
pub(crate) fn relation_labels(fragment: &str, migrations: &[&str]) -> Vec<String> {
    std::iter::once(fragment)
        .chain(migrations.iter().copied())
        .flat_map(scan::statements)
        .filter_map(|s| s.introduces("relation").map(str::to_string))
        .collect()
}
