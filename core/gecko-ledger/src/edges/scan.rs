//! Splits a TypeQL schema fragment into statements of whole tokens, for the registry's
//! position rules.
//!
//! The scanner does not model the grammar. It strips comments and string literals and
//! tokenizes, so the registry can refuse anything it cannot prove safe (fail closed).

/// The query keyword in force for a statement: the last leading `define`, `redefine` or
/// `undefine` seen in the same text, at the start of this statement or an earlier one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Define,
    Redefine,
    Undefine,
}

/// One `;`-terminated statement, as whole tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Statement {
    tokens: Vec<String>,
    mode: Mode,
}

impl Statement {
    /// Whether `token` occurs in the statement as a whole token.
    pub(super) fn has(&self, token: &str) -> bool {
        self.tokens.iter().any(|t| t == token)
    }

    /// The query keyword in force for this statement.
    pub(super) fn mode(&self) -> Mode {
        self.mode
    }

    /// Every token of the statement.
    pub(super) fn tokens(&self) -> impl Iterator<Item = &str> {
        self.tokens.iter().map(String::as_str)
    }

    /// The label that directly follows the first `fun` token anywhere in the statement.
    /// This is wider than `fun` at the statement start, so it matches the engine's
    /// line-based function detector.
    pub(super) fn introduces_function(&self) -> Option<&str> {
        self.tokens
            .windows(2)
            .find(|w| w[0] == "fun")
            .map(|w| w[1].as_str())
    }

    /// The statement after a leading `define`/`redefine`/`undefine` and then a leading
    /// `entity`/`relation`/`attribute`.
    fn body(&self) -> &[String] {
        let mut rest = self.tokens.as_slice();
        if let [t, tail @ ..] = rest
            && matches!(t.as_str(), "define" | "redefine" | "undefine")
        {
            rest = tail;
        }
        if let [t, tail @ ..] = rest
            && matches!(t.as_str(), "entity" | "relation" | "attribute")
        {
            rest = tail;
        }
        rest
    }

    /// The type the statement is about: its first token after the leading keywords, when
    /// that token can be a label.
    pub(super) fn first_label(&self) -> Option<&str> {
        self.body()
            .first()
            .map(String::as_str)
            .filter(|t| is_label(t))
    }

    /// Whether the statement renames a type (`[kind] <label> label <new>`) or a role
    /// (`<relation>:<role> label <new>`), the two shapes a TypeQL rename takes.
    pub(super) fn renames(&self) -> bool {
        match self.body() {
            [old, l, new] => l == "label" && is_label(old) && is_label(new),
            [rel, role, l, new] => l == "label" && is_label(rel) && is_label(role) && is_label(new),
            _ => false,
        }
    }

    /// Every token that directly follows a `keyword` token.
    pub(crate) fn following(&self, keyword: &str) -> impl Iterator<Item = &str> {
        self.tokens
            .windows(2)
            .filter(move |w| w[0] == keyword)
            .map(|w| w[1].as_str())
    }

    /// Every type the statement names as a supertype.
    pub(super) fn supertypes(&self) -> impl Iterator<Item = &str> {
        self.following("sub")
    }

    /// The label this statement introduces with `[define] <kind> <label>`, where `kind` is
    /// `entity`, `relation` or `attribute`.
    pub(super) fn introduces(&self, kind: &str) -> Option<&str> {
        let rest = match self.tokens.first().map(String::as_str) {
            Some("define") => &self.tokens[1..],
            _ => self.tokens.as_slice(),
        };
        match rest {
            [k, label, ..] if k == kind && is_label(label) => Some(label),
            _ => None,
        }
    }
}

/// Returns the statements of `fragment`, with comments and string literals removed.
pub(crate) fn statements(fragment: &str) -> Vec<Statement> {
    let mut mode = Mode::Define;
    tokenize(&strip_comments_and_strings(fragment))
        .split(|t| t == ";")
        .filter(|s| !s.is_empty())
        .map(|s| {
            match s[0].as_str() {
                "define" => mode = Mode::Define,
                "redefine" => mode = Mode::Redefine,
                "undefine" => mode = Mode::Undefine,
                _ => {}
            }
            Statement {
                tokens: s.to_vec(),
                mode,
            }
        })
        .collect()
}

/// Removes `#` comments up to the next `\n` or `\r` and `"…"` / `'…'` literals (honoring `\`
/// escapes). An unterminated quote is kept as ordinary text, so it cannot hide the
/// statements after it.
pub(crate) fn strip_comments_and_strings(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '#' => {
                while i < chars.len() && !matches!(chars[i], '\n' | '\r') {
                    i += 1;
                }
            }
            quote @ ('"' | '\'') => match closing_quote(&chars, i + 1, quote) {
                Some(end) => {
                    out.push(' ');
                    i = end + 1;
                }
                None => {
                    out.push(quote);
                    i += 1;
                }
            },
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// The index of the `quote` that closes a literal whose body starts at `start`.
fn closing_quote(chars: &[char], start: usize, quote: char) -> Option<usize> {
    let mut i = start;
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 2,
            c if c == quote => return Some(i),
            _ => i += 1,
        }
    }
    None
}

/// Splits on whitespace and `, ( ) : { } [ ]`, keeps each `;` as its own token, and starts a
/// new token at each `@`, since a label ends before an attached annotation.
fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for c in text.chars() {
        if c.is_whitespace() || matches!(c, ',' | '(' | ')' | ':' | '{' | '}' | '[' | ']' | ';') {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            if c == ';' {
                tokens.push(";".to_owned());
            }
        } else {
            if c == '@' && !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            current.push(c);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Whether `token` can be a type label: it does not start with `$`, `@`, an ASCII digit or
/// ASCII punctuation other than `_`. Keywords are not excluded, since a label may spell one.
fn is_label(token: &str) -> bool {
    token
        .chars()
        .next()
        .is_some_and(|c| c == '_' || !(c.is_ascii_digit() || c.is_ascii_punctuation()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: a word of a comment or a string read as schema, or schema hidden by one.
    #[test]
    fn comments_and_strings_hide_nothing_else() {
        for (text, tokens) in [
            ("a # b\nc", vec!["a", "c"]),
            ("a # b\rc", vec!["a", "c"]),
            (r#"a @doc("b; \" # c") d"#, vec!["a", "@doc", "d"]),
            (r"a @doc('b;c # \'d') e", vec!["a", "@doc", "e"]),
            ("a \"b", vec!["a", "\"b"]),
            ("a@abstract,b:c[d]", vec!["a", "@abstract", "b", "c", "d"]),
        ] {
            let found = statements(text);
            assert_eq!(found.len(), 1, "{text}: {found:?}");
            assert_eq!(found[0].tokens().collect::<Vec<_>>(), tokens, "{text}");
        }
    }

    /// catches: a later statement of an `undefine` or `redefine` taken for a definition.
    #[test]
    fn a_query_keyword_holds_until_the_next() {
        let modes: Vec<Mode> =
            statements("entity a; define b; undefine owns x from a; c; redefine d; define e;")
                .iter()
                .map(Statement::mode)
                .collect();
        use Mode::{Define, Redefine, Undefine};
        assert_eq!(
            modes,
            [Define, Define, Undefine, Undefine, Redefine, Define]
        );
    }

    /// catches: a rename missed, or a label named `label` and a `$t label …` pattern of a
    /// function taken for one.
    #[test]
    fn a_rename_is_told_from_other_uses_of_label() {
        for (text, renames) in [
            ("redefine belief label idea;", true),
            ("redefine entity belief label idea;", true),
            ("redefine ending:ended label old;", true),
            ("entity label sub concept;", false),
            ("entity sighting sub label;", false),
            ("match $t label belief;", false),
        ] {
            assert_eq!(statements(text)[0].renames(), renames, "{text}");
        }
    }
}
