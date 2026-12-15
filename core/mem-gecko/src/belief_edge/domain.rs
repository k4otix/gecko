//! Which relation labels are domain edges rather than mem's own or leftovers of cut ones.

use std::collections::HashSet;
use std::sync::LazyLock;

/// Relations the cuts removed that older databases keep as inert leftovers.
const CUT_RELATIONS: &[&str] = &[
    "scoped",
    "population-member",
    "divergence-precedence",
    "consolidation-step",
    "goal-hierarchy",
    "execution",
    "tool-invocation",
    "contextualizes",
    "evidence",
    "justification",
    "support",
    "attack",
    "sighting-of",
];

/// Mem's own relations, which are never domain edges.
static MEM_RELATIONS: LazyLock<HashSet<String>> = LazyLock::new(|| {
    use gecko_extension_api::GeckoExtension;
    super::relation_labels(crate::MemGecko::new().schema())
        .into_iter()
        .collect()
});

/// Whether `label` names a domain-edge relation: neither one of mem's own relations nor
/// a leftover of a cut one.
pub(crate) fn is_domain_relation(label: &str) -> bool {
    !MEM_RELATIONS.contains(label) && !CUT_RELATIONS.contains(&label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_domain_relation_classifies_mem_cut_and_domain_labels() {
        assert!(!is_domain_relation("supersession"));
        assert!(!is_domain_relation("derivation"));
        assert!(!is_domain_relation("belief-validity"));
        assert!(!is_domain_relation("evidence"));
        assert!(is_domain_relation("probe-link"));
    }
}
