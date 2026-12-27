//! The words and identifiers of a text, and how many of a recall's another text contains
//! (SPEC 5.10).

use std::collections::{HashMap, HashSet};

/// The most words, and the most identifiers, of a recall's text that count.
const MAX_TERMS: usize = 64;

/// Words that say nothing about what a text is about.
#[rustfmt::skip]
const STOP_WORDS: &[&str] = &[
    "a", "an", "and", "and/or", "are", "as", "at", "be", "by", "can", "do", "does", "e.g", "for",
    "from", "has", "have", "how", "i", "i.e", "if", "in", "is", "it", "its", "my", "not", "of", "on",
    "or", "same", "so", "still", "that", "the", "their", "there", "they", "this", "to", "up", "was",
    "what", "when", "while", "why", "with", "you", "your",
];

/// The identifiers a recall of `text` looks for, as `text` writes them, in its order and at
/// most 64: names such as `CVE-2031-1234`, `10.0.0.1`, `detect/mod.rs` or `adoptNext`.
pub fn identifiers(text: &str) -> Vec<String> {
    named(text).into_iter().map(|(name, _)| name).collect()
}

/// The identifiers of `text`, each as written and in lowercase, distinct in lowercase.
fn named(text: &str) -> Vec<(String, String)> {
    let mut seen = HashSet::new();
    pieces(text)
        .filter(|piece| is_identifier(piece))
        .map(|piece| (piece.to_owned(), lowercase(piece)))
        .filter(|(_, lower)| !is_stop_word(lower) && seen.insert(lower.clone()))
        .take(MAX_TERMS)
        .collect()
}

/// What a recall looks for in the text of a belief.
#[derive(Debug)]
pub(crate) struct Terms {
    /// Each word with its place among them.
    words: HashMap<String, usize>,
    /// Each identifier as written and in lowercase.
    identifiers: Vec<(String, String)>,
}

/// How much of a recall's text a belief contains.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Matched {
    /// The share of the words, 0 when there are none.
    pub(crate) words: f64,
    /// The identifiers, as the recall writes them, in its order.
    pub(crate) identifiers: Vec<String>,
    /// The share of the identifiers, 0 when there are none.
    pub(crate) identifier_share: f64,
}

impl Terms {
    /// The terms of a recall's `text`.
    pub(crate) fn of(text: &str) -> Self {
        let mut found = HashMap::new();
        for word in words(&lowercase(text)) {
            if found.len() == MAX_TERMS {
                break;
            }
            let place = found.len();
            found.entry(word.to_owned()).or_insert(place);
        }
        Self {
            words: found,
            identifiers: named(text),
        }
    }

    /// Which of these terms `text` contains.
    pub(crate) fn matched(&self, text: &str) -> Matched {
        let text = lowercase(text);
        let mut present = vec![false; self.words.len()];
        // What is not a word is none of these either.
        for word in tokens(&text) {
            if let Some(&place) = self.words.get(word) {
                present[place] = true;
            }
        }
        let identifiers: Vec<String> = self
            .identifiers
            .iter()
            .filter(|(_, lower)| contains(&text, lower))
            .map(|(name, _)| name.clone())
            .collect();
        Matched {
            words: share(present.iter().filter(|p| **p).count(), present.len()),
            identifier_share: share(identifiers.len(), self.identifiers.len()),
            identifiers,
        }
    }
}

/// `count` of `all`, and 0 of none.
fn share(count: usize, all: usize) -> f64 {
    if all == 0 {
        0.0
    } else {
        count as f64 / all as f64
    }
}

/// `text` in lowercase, each character by itself and with one lowercase sigma, so that what is
/// cut out of a text reads the same as it does within it.
fn lowercase(text: &str) -> String {
    text.chars()
        .flat_map(char::to_lowercase)
        .map(|c| if c == 'ς' { 'σ' } else { c })
        .collect()
}

/// The parts of `text` between whitespace, quotes, brackets and list punctuation, without the
/// relative start of a path or the punctuation of a sentence around them.
fn pieces(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_whitespace() || "`'\"()[]{}<>,;|‘’“”".contains(c))
        .map(|piece| {
            let mut piece = piece;
            while let Some(rest) = piece.strip_prefix("./").or(piece.strip_prefix("../")) {
                piece = rest;
            }
            piece.trim_matches(['.', ':', '!', '?', '*'])
        })
        .filter(|piece| piece.contains(char::is_alphanumeric))
}

/// Each piece of `text`, then the parts of that piece between characters no word has.
fn tokens(text: &str) -> impl Iterator<Item = &str> {
    pieces(text)
        .flat_map(|piece| std::iter::once(piece).chain(piece.split(|c| !is_word_character(c))))
}

/// The words of `lower`, a text in lowercase.
fn words(lower: &str) -> impl Iterator<Item = &str> {
    tokens(lower).filter(|word| {
        word.chars().nth(1).is_some() && word.contains(char::is_alphanumeric) && !is_stop_word(word)
    })
}

fn is_stop_word(lower: &str) -> bool {
    STOP_WORDS.contains(&lower)
}

fn is_word_character(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Whether `piece` names one thing by its form: a number that is not a year, or a name with a
/// digit, with punctuation between word characters, or with a capital inside it.
fn is_identifier(piece: &str) -> bool {
    if piece.bytes().all(|b| b.is_ascii_digit()) {
        let year = piece.len() == 4 && (piece.starts_with("19") || piece.starts_with("20"));
        return piece.len() >= 3 && !year;
    }
    piece.contains(|c: char| c.is_ascii_digit()) || is_joined(piece) || has_inner_capital(piece)
}

/// Whether a run of joining punctuation stands between two word characters of `piece`.
fn is_joined(piece: &str) -> bool {
    let (mut after_word, mut in_run) = (false, false);
    for c in piece.chars() {
        let word = is_word_character(c);
        if in_run && word {
            return true;
        }
        in_run = "_/#:.@\\".contains(c) && (in_run || after_word);
        after_word = word;
    }
    false
}

fn has_inner_capital(piece: &str) -> bool {
    piece
        .as_bytes()
        .windows(2)
        .any(|pair| pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase())
}

/// Whether `name` occurs in `text`, both in lowercase, and is not part of a longer name there:
/// no ASCII letter, digit or `_` adjoins an end of `name` that is itself one.
fn contains(text: &str, name: &str) -> bool {
    let joins = |a: Option<char>, b: Option<char>| {
        let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        word(a) && word(b)
    };
    let (first, last) = (name.chars().next(), name.chars().next_back());
    let step = first.map_or(1, char::len_utf8);
    let mut from = 0;
    while let Some(at) = text[from..].find(name) {
        let (start, end) = (from + at, from + at + name.len());
        let before = text[..start].chars().next_back();
        let after = text[end..].chars().next();
        if !joins(before, first) && !joins(last, after) {
            return true;
        }
        from = start + step;
    }
    false
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// catches: a spelling the rules admit or refuse going the other way.
    #[test]
    fn identifiers_are_recognised() {
        let cases: [(&str, &[&str]); 12] = [
            (
                "see ./detect/mod.rs, ../src/main.rs",
                &["detect/mod.rs", "src/main.rs"],
            ),
            ("T1059,T1003", &["T1059", "T1003"]),
            ("adoptNext(id) TypeDB", &["adoptNext", "TypeDB"]),
            ("“REP44”?", &["REP44"]),
            ("Ledger::recall __init__", &["Ledger::recall", "__init__"]),
            ("CVE-2031-1234's 10.0.0.1:", &["CVE-2031-1234", "10.0.0.1"]),
            ("187 42 1999 2026 2100", &["187", "2100"]),
            ("HNSW HTTPServer gecko-ledger e.g. and/or ___ -> ==", &[]),
            ("rep44 REP44 Rep44", &["rep44"]),
            ("", &[]),
            ("the is of", &[]),
            ("?! ...", &[]),
        ];
        for (text, expected) in cases {
            assert_eq!(identifiers(text), expected, "{text}");
        }
    }

    /// catches: a match inside a longer name, a boundary that takes any letter for one, a
    /// search that gives up at the first occurrence or skips overlapping ones, and lowercasing
    /// that depends on a character's neighbours.
    #[test]
    fn an_identifier_is_contained_as_a_whole() {
        for (identifier, text, contained) in [
            ("detect/mod.rs", "src/detect/mod.rs:565", true),
            ("./detect/mod.rs", "src/detect/mod.rs:565", true),
            ("src/detect/", "src/detect/mod.rs", true),
            ("#187", "gecko#187", true),
            ("REP44", "错误REP44错误", true),
            ("T1059", "T1059.001", true),
            ("invoice.pdf", "invoice.pdf.exe", true),
            ("N8", "N81 and N8", true),
            ("N8", "N81", false),
            ("CVE-2031-1234", "CVE-2031-12345", false),
            ("10.0.0.1", "110.0.0.1", false),
            ("a/a", "ba/a/a", true),
            ("3.16.0", "v3.16.0", false),
            ("c97945e", "c97945e1f0aa", false),
            ("rep44", "REP44", true),
            ("1ΑΣ", "1ΑΣ'b", true),
            ("οδος1", "ΟΔΟΣ1", true),
        ] {
            let found = Terms::of(identifier).matched(text).identifiers;
            assert_eq!(
                found.len(),
                usize::from(contained),
                "{identifier} in {text}"
            );
        }
    }

    /// catches: a share of the belief's words, a repeat counted twice, an identifier missing
    /// from the words, a stop word counted, and a NaN when there is nothing to count.
    #[test]
    fn shares_count_the_terms_of_the_recall() {
        // Words: rep44, loader, drops.
        let m = Terms::of("the REP44 loader: Loader drops").matched("A loader named rep44");
        assert!((m.words - 2.0 / 3.0).abs() < 1e-12, "{m:?}");
        assert_eq!(m.identifiers, ["REP44"]);
        assert_eq!(m.identifier_share, 1.0);
        // Words: gecko-ledger, gecko, ledger.
        let m = Terms::of("gecko-ledger").matched("the ledger");
        assert!((m.words - 1.0 / 3.0).abs() < 1e-12, "{m:?}");
        let m = Terms::of("REP44 STC2").matched("only STC2");
        assert_eq!(m.identifiers, ["STC2"]);
        assert_eq!(m.identifier_share, 0.5);
        for nothing in ["", "the of", "-> ?!"] {
            let m = Terms::of(nothing).matched("the of -> x");
            assert_eq!(m, Matched::default(), "{nothing}");
        }
    }

    /// catches: a cap on a belief's words, which loses what a long belief says last, and none
    /// on a recall's terms.
    #[test]
    fn only_the_recall_is_capped() {
        let long: String = (0..100).map(|i| format!("word{i} ")).collect();
        let found = identifiers(&long);
        assert_eq!(found.len(), 64);
        assert_eq!(found[63], "word63");
        assert_eq!(Terms::of("word99").matched(&long).words, 1.0);
        let m = Terms::of(&long).matched("word63 word64");
        assert_eq!(m.words, 1.0 / 64.0);
    }

    proptest! {
        /// catches: positions taken in the wrong copy of a text, and a slice inside a
        /// character.
        #[test]
        fn every_text_contains_its_own_terms(
            text in "[a-zA-Z0-9_ΑΣσςİß错 ./:@#\\-'“(),]{0,60}"
        ) {
            let m = Terms::of(&text).matched(&text);
            let looked_for = identifiers(&text);
            let whole = if looked_for.is_empty() { 0.0 } else { 1.0 };
            prop_assert_eq!(m.identifiers, looked_for);
            prop_assert_eq!(m.identifier_share, whole);
            prop_assert!(m.words == 1.0 || (m.words == 0.0 && whole == 0.0), "{}", m.words);
        }
    }
}
