//! What a read cannot ask of a schema, taken from its TypeQL text: which attributes are keys
//! and what type of value each holds.

use std::collections::{BTreeSet, HashMap};

/// The attributes of a schema.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Attributes {
    /// The labels that some type owns as its key.
    pub(crate) keys: BTreeSet<String>,
    /// The value type of each label that declares one itself.
    pub(crate) values: HashMap<String, String>,
}

/// The attributes `schema` declares.
pub(crate) fn attributes(schema: &str) -> Attributes {
    let tokens = tokens(schema);
    let mut found = Attributes::default();
    // The attribute a clause is about: one being declared, or one being owned.
    let (mut declared, mut owned) = (None, None);
    let mut rest = tokens.iter().map(String::as_str);
    while let Some(token) = rest.next() {
        match token {
            "attribute" => declared = rest.next(),
            "entity" | "relation" | ";" => (declared, owned) = (None, None),
            "owns" => owned = rest.next(),
            "," => owned = None,
            "value" => {
                if let (Some(label), Some(ty)) = (declared, rest.next()) {
                    found.values.insert(label.to_owned(), ty.to_owned());
                }
            }
            "@key" => found.keys.extend(owned.map(str::to_owned)),
            _ => {}
        }
    }
    found
}

/// The words of `schema`, with `,` and `;` on their own, and no comments, strings or
/// arguments of annotations.
fn tokens(schema: &str) -> Vec<String> {
    let mut tokens = vec![String::new()];
    let mut chars = schema.chars();
    let mut depth = 0;
    while let Some(c) = chars.next() {
        match c {
            '#' => {
                chars.by_ref().find(|c| *c == '\n');
                tokens.push(String::new());
            }
            '"' | '\'' => {
                while let Some(inner) = chars.next() {
                    match inner {
                        '\\' => drop(chars.next()),
                        _ if inner == c => break,
                        _ => {}
                    }
                }
            }
            '(' => depth += 1,
            ')' => depth -= 1,
            _ if depth > 0 => {}
            ',' | ';' => tokens.extend([c.to_string(), String::new()]),
            _ if c.is_whitespace() => tokens.push(String::new()),
            _ => tokens.last_mut().expect("never empty").push(c),
        }
    }
    tokens.retain(|token| !token.is_empty());
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: a key or a value type missed for its layout, or read out of a comment or a
    /// documentation string.
    #[test]
    fn keys_and_value_types_are_read_whatever_the_layout() {
        let found = attributes(
            r##"define
              attribute a-id @doc("(1) or 2) owns b @key; attribute c, value double;"), value string;
              attribute n value integer; # attribute c, value double; owns b @key
              attribute v, value vector(4, "float32") @index(hnsw:cosine);
              attribute k,
                value string @values("x", "y");
              entity e @abstract, owns n @card(0..1), owns a-id @key, plays r:x;
              e owns k @key;"##,
        );
        assert_eq!(found.keys, ["a-id", "k"].map(String::from).into());
        let value = |label: &str| found.values.get(label).map(String::as_str);
        assert_eq!(
            [value("a-id"), value("n"), value("k"), value("c")],
            [Some("string"), Some("integer"), Some("string"), None]
        );
    }
}
