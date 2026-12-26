//! The ledger's schema, and the role names no other schema may declare.

/// The ledger's types and functions, as one `define` applied over the engine's core schema.
/// TypeDB takes a single `define` per query, so the functions continue that of the types.
pub const SCHEMA: &str = concat!(
    include_str!("../schema/ledger_types.tql"),
    include_str!("../schema/ledger_functions.tql")
);

/// The roles the ledger's reads match by name alone, with no relation type beside them.
const RESERVED_ROLES: [&str; 2] = ["ended", "withdrawn"];

/// The first reserved role that `schema` declares, if it declares one.
///
/// A read finds the ending of a belief by the role `ended` and the withdrawal of an edge by
/// the role `withdrawn`. A second relation with such a role would be taken for one of them
/// and change which beliefs hold, so an extension's schema must declare neither.
pub fn reserved_role(schema: &str) -> Option<&'static str> {
    declared(schema, "relates").find_map(|role| {
        RESERVED_ROLES
            .into_iter()
            .find(|reserved| *reserved == role)
    })
}

/// Whether the relation type `label` is one of the ledger's own. Any other relation that a
/// belief plays a role in is an extension's.
pub(crate) fn is_own_relation(label: &str) -> bool {
    declared(SCHEMA, "relation").any(|own| own == label)
}

/// Every label that `schema` declares after `keyword`, in order. Words in comments and
/// strings are not read, so documentation may use any of them.
fn declared<'a>(schema: &'a str, keyword: &'static str) -> impl Iterator<Item = &'a str> {
    let mut after_keyword = false;
    words(schema).filter(move |word| {
        let is_label = after_keyword;
        after_keyword = !is_label && *word == keyword;
        is_label
    })
}

/// The keywords and labels of TypeQL `text`, without its comments and strings.
fn words(text: &str) -> impl Iterator<Item = &str> {
    let in_word = |c: char| c.is_alphanumeric() || c == '-' || c == '_';
    let mut rest = text;
    std::iter::from_fn(move || {
        loop {
            let first = rest.chars().next()?;
            let end = match first {
                '#' => rest.find('\n').unwrap_or(rest.len()),
                '"' | '\'' => string_end(rest, first),
                c if in_word(c) => {
                    let end = rest.find(|c| !in_word(c)).unwrap_or(rest.len());
                    let (word, after) = rest.split_at(end);
                    rest = after;
                    return Some(word);
                }
                c => c.len_utf8(),
            };
            rest = &rest[end..];
        }
    })
}

/// Where the string that `text` starts with ends, its closing `quote` included.
fn string_end(text: &str, quote: char) -> usize {
    let mut escaped = false;
    for (i, c) in text.char_indices().skip(1) {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == quote {
            return i + 1;
        }
    }
    text.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: an ending or a withdrawal that a second relation's role makes up, because
    /// the reads match these two roles without naming their relation.
    #[test]
    fn a_reserved_role_belongs_to_one_relation() {
        for role in RESERVED_ROLES {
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
        ] {
            assert_eq!(reserved_role(schema), found, "{schema}");
        }
    }

    #[test]
    fn queries_use_current_relation_syntax() {
        use gecko_extension_api::relation_syntax::deprecated_relation_lines;
        for (file, text) in [
            ("schema/*.tql", SCHEMA),
            ("src/tql/end.rs", include_str!("tql/end.rs")),
            ("src/tql/head.rs", include_str!("tql/head.rs")),
            ("src/tql/items.rs", include_str!("tql/items.rs")),
            ("src/tql/links.rs", include_str!("tql/links.rs")),
            ("src/tql/reads.rs", include_str!("tql/reads.rs")),
            ("src/tql/reads/card.rs", include_str!("tql/reads/card.rs")),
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
            ("src/tql/run.rs", include_str!("tql/run.rs")),
        ] {
            let lines = deprecated_relation_lines(text);
            assert!(
                lines.is_empty(),
                "{file} writes a role list before `isa` at {lines:?}"
            );
        }
    }
}
