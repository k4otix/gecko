//! The ledger's schema, and the role names no other schema may declare.

use std::collections::HashSet;
use std::sync::LazyLock;

use crate::edges::statements;

/// The ledger's types and functions, as one `define` applied over the engine's core schema.
/// TypeDB takes a single `define` per query, so the functions continue that of the types.
pub const SCHEMA: &str = concat!(
    include_str!("../schema/ledger_types.tql"),
    include_str!("../schema/ledger_functions.tql")
);

/// The entity types that, with their subtypes, hold the ledger's data. No other writer may
/// add, change or remove an instance of one, nor of a relation only they play in. A bundle
/// sync guards them.
pub const TIER_ROOTS: [&str; 5] = [
    "memory-item",
    "agent",
    "doc-run",
    "ledger-head",
    "edge-scope",
];

/// A role the ledger's reads match by name alone, with no relation type beside it.
#[derive(Clone, Copy)]
pub(crate) struct ReservedRole {
    pub(crate) role: &'static str,
    /// The one relation that has it.
    pub(crate) relation: &'static str,
}

pub(crate) const RESERVED_ROLES: [ReservedRole; 2] = [
    ReservedRole {
        role: "ended",
        relation: "ending",
    },
    ReservedRole {
        role: "withdrawn",
        relation: "withdrawal",
    },
];

/// The first reserved role that `schema` declares, if it declares one.
///
/// A read finds the ending of a belief by the role `ended` and the withdrawal of an edge by
/// the role `withdrawn`. A second relation with such a role would be taken for one of them
/// and change which beliefs hold, so an extension's schema must declare neither.
pub fn reserved_role(schema: &str) -> Option<&'static str> {
    declared(schema, "relates").find_map(|declared| {
        RESERVED_ROLES
            .into_iter()
            .map(|reserved| reserved.role)
            .find(|role| *role == declared)
    })
}

/// Whether the relation type `label` is one of the ledger's own. Any other relation that a
/// belief plays a role in is an extension's.
pub(crate) fn is_own_relation(label: &str) -> bool {
    static OWN: LazyLock<HashSet<String>> =
        LazyLock::new(|| declared(SCHEMA, "relation").collect());
    OWN.contains(label)
}

/// Every label that `schema` declares after `keyword`, in order. Words in comments and
/// strings are not read, so documentation may use any of them.
fn declared(schema: &str, keyword: &'static str) -> impl Iterator<Item = String> {
    statements(schema).into_iter().flat_map(move |statement| {
        statement
            .following(keyword)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: an ending or a withdrawal that a second relation's role makes up, because
    /// the reads match these two roles without naming their relation.
    #[test]
    fn a_reserved_role_belongs_to_one_relation() {
        for ReservedRole { role, .. } in RESERVED_ROLES {
            let uses = declared(SCHEMA, "relates").filter(|r| *r == role).count();
            assert_eq!(uses, 1, "`{role}`");
        }
    }

    /// catches: an extension's reserved role missed for how it is laid out, or a schema
    /// refused for a word in a comment, a documentation string or a longer label.
    #[test]
    fn a_reserved_role_is_found_wherever_it_is_declared() {
        for (schema, found) in [
            ("relation cut, relates withdrawn;", Some("withdrawn")),
            ("cut relates\n  # which\n  ended @card(1);", Some("ended")),
            ("relation x sub y, relates ended as done;", Some("ended")),
            ("relation x, relates ended[];", Some("ended")),
            (r#"relation x @doc("\"relates ended"), relates part;"#, None),
            ("relation x, relates part; # relates ended", None),
            (
                "relation x, relates ended-early, relates un-withdrawn;",
                None,
            ),
            ("belief plays ending:ended;", None),
            ("relation x;\n# which\rx relates ended;", Some("ended")),
        ] {
            assert_eq!(reserved_role(schema), found, "{schema}");
        }
    }

    #[test]
    fn queries_use_current_relation_syntax() {
        use gecko_extension_api::relation_syntax::deprecated_relation_lines;
        for (file, text) in [
            ("schema/*.tql", SCHEMA),
            ("src/tql/edges.rs", include_str!("tql/edges.rs")),
            ("src/tql/end.rs", include_str!("tql/end.rs")),
            ("src/tql/head.rs", include_str!("tql/head.rs")),
            ("src/tql/index.rs", include_str!("tql/index.rs")),
            ("src/tql/items.rs", include_str!("tql/items.rs")),
            ("src/tql/links.rs", include_str!("tql/links.rs")),
            ("src/tql/reads.rs", include_str!("tql/reads.rs")),
            (
                "src/tql/reads/anomalies.rs",
                include_str!("tql/reads/anomalies.rs"),
            ),
            ("src/tql/reads/card.rs", include_str!("tql/reads/card.rs")),
            ("src/tql/reads/diff.rs", include_str!("tql/reads/diff.rs")),
            (
                "src/tql/reads/domain_edges.rs",
                include_str!("tql/reads/domain_edges.rs"),
            ),
            (
                "src/tql/reads/linked.rs",
                include_str!("tql/reads/linked.rs"),
            ),
            ("src/tql/reads/list.rs", include_str!("tql/reads/list.rs")),
            ("src/tql/reads/rows.rs", include_str!("tql/reads/rows.rs")),
            (
                "src/tql/reads/observations.rs",
                include_str!("tql/reads/observations.rs"),
            ),
            (
                "src/tql/reads/provenance.rs",
                include_str!("tql/reads/provenance.rs"),
            ),
            (
                "src/tql/reads/recalls.rs",
                include_str!("tql/reads/recalls.rs"),
            ),
            ("src/tql/reads/runs.rs", include_str!("tql/reads/runs.rs")),
            ("src/tql/recall.rs", include_str!("tql/recall.rs")),
            (
                "src/tql/reads/timeline.rs",
                include_str!("tql/reads/timeline.rs"),
            ),
            (
                "src/tql/reads/watermark.rs",
                include_str!("tql/reads/watermark.rs"),
            ),
            ("src/tql/run.rs", include_str!("tql/run.rs")),
            ("src/tql/undermined.rs", include_str!("tql/undermined.rs")),
        ] {
            let lines = deprecated_relation_lines(text);
            assert!(
                lines.is_empty(),
                "{file} writes a role list before `isa` at {lines:?}"
            );
        }
    }
}
