//! The registry of extension-declared relations that link a new belief to domain records.

mod domain;
mod registry;
mod scan;

pub(crate) use domain::is_domain_relation;
pub use registry::{BeliefEdgeRegistry, ExtensionFragment, RegistryError};
#[cfg(test)]
pub(crate) use scan::strip_comments_and_strings;

/// The relation labels a schema fragment introduces.
pub(crate) fn relation_labels(fragment: &str) -> Vec<String> {
    scan::statements(fragment)
        .into_iter()
        .filter_map(|s| s.introduces("relation").map(str::to_string))
        .collect()
}
