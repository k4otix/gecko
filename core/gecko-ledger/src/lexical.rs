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

/// One identifier a recall looks for, with its lowercase form and KMP prefix table.
#[derive(Debug)]
struct Identifier {
    name: String,
    lower: String,
    borders: Vec<usize>,
}

/// What a recall looks for in the text of a belief.
#[derive(Debug)]
pub(crate) struct Terms {
    /// Each word with its place among them.
    words: HashMap<String, usize>,
    /// Each identifier as written, in lowercase, and with its KMP borders.
    identifiers: Vec<Identifier>,
}

/// How much of a recall's text a belief contains, with matched identifiers packed in a bitmask.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct MatchedMask {
    /// The share of the words, 0 when there are none.
    pub(crate) words: f64,
    /// Bit `i` is set when the `i`-th recall identifier occurs in the belief's text.
    pub(crate) id_mask: u64,
    /// The share of the identifiers, 0 when there are none.
    pub(crate) identifier_share: f64,
}

/// How much of a recall's text a belief contains.
#[cfg(test)]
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
        let identifiers = named(text)
            .into_iter()
            .map(|(name, lower)| {
                let borders = kmp_borders(lower.as_bytes());
                Identifier {
                    name,
                    lower,
                    borders,
                }
            })
            .collect();
        Self {
            words: found,
            identifiers,
        }
    }

    /// Which of these terms `text` contains, with matched identifiers packed into a bitmask.
    pub(crate) fn matched_mask(&self, text: &str) -> MatchedMask {
        if self.words.is_empty() && self.identifiers.is_empty() {
            return MatchedMask::default();
        }
        let text = lowercase(text);
        let mut word_mask: u64 = 0;
        if !self.words.is_empty() {
            // What is not a word is none of these either.
            for word in tokens(&text) {
                if let Some(&place) = self.words.get(word) {
                    word_mask |= 1u64 << place;
                }
            }
        }
        let mut id_mask: u64 = 0;
        for (i, id) in self.identifiers.iter().enumerate() {
            if contains(&text, &id.lower, &id.borders) {
                id_mask |= 1u64 << i;
            }
        }
        MatchedMask {
            words: share(word_mask.count_ones() as usize, self.words.len()),
            id_mask,
            identifier_share: share(id_mask.count_ones() as usize, self.identifiers.len()),
        }
    }

    /// The identifiers named by `mask`, as the recall writes them, in its order.
    pub(crate) fn expand_identifiers(&self, mut mask: u64) -> Vec<String> {
        if mask == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(mask.count_ones() as usize);
        while mask != 0 {
            let i = mask.trailing_zeros() as usize;
            if let Some(id) = self.identifiers.get(i) {
                out.push(id.name.clone());
            }
            mask &= mask - 1;
        }
        out
    }

    /// Which of these terms `text` contains.
    #[cfg(test)]
    pub(crate) fn matched(&self, text: &str) -> Matched {
        let mask = self.matched_mask(text);
        Matched {
            words: mask.words,
            identifiers: self.expand_identifiers(mask.id_mask),
            identifier_share: mask.identifier_share,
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
    if text.is_ascii() {
        return text.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
        } else {
            for lower in c.to_lowercase() {
                out.push(if lower == 'ς' { 'σ' } else { lower });
            }
        }
    }
    out
}

/// The parts of `text` between whitespace, quotes, brackets and list punctuation, without the
/// relative start of a path or the punctuation of a sentence around them.
fn pieces(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '`' | '\''
                    | '"'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | ','
                    | ';'
                    | '|'
                    | '‘'
                    | '’'
                    | '“'
                    | '”'
            )
    })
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
    pieces(text).flat_map(|piece| {
        let mut parts = piece.split(|c| !is_word_character(c));
        let first = parts.next().filter(|first| first.len() != piece.len());
        std::iter::once(piece).chain(first).chain(parts)
    })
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
        in_run = matches!(c, '_' | '/' | '#' | ':' | '.' | '@' | '\\') && (in_run || after_word);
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
/// no ASCII letter, digit or `_` adjoins an end of `name` that is itself one. `borders` is
/// [`kmp_borders`] of `name`.
fn contains(text: &str, name: &str, borders: &[usize]) -> bool {
    let Some(first) = text.find(name) else {
        return false;
    };
    let (text, name) = (text.as_bytes(), name.as_bytes());
    let word = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    let stands_alone = |at: usize| {
        let before = at.checked_sub(1).and_then(|before| text.get(before));
        !(word(before) && word(name.first()))
            && !(word(name.last()) && word(text.get(at + name.len())))
    };
    stands_alone(first)
        || places(&text[first + 1..], name, borders).any(|at| stands_alone(first + 1 + at))
}

/// For each prefix of `name`, the length of the longest proper prefix that is also a suffix
/// (Knuth, Morris and Pratt).
fn kmp_borders(name: &[u8]) -> Vec<usize> {
    let mut borders = vec![0; name.len()];
    let mut matched = 0;
    for at in 1..name.len() {
        while matched > 0 && name[at] != name[matched] {
            matched = borders[matched - 1];
        }
        matched += usize::from(name[at] == name[matched]);
        borders[at] = matched;
    }
    borders
}

/// Every place of `name`, which is not empty, in `text`, those that overlap included, in time
/// linear in both (Knuth, Morris and Pratt), using its precomputed `borders`.
fn places<'a>(
    text: &'a [u8],
    name: &'a [u8],
    borders: &'a [usize],
) -> impl Iterator<Item = usize> + 'a {
    let mut matched = 0;
    text.iter().enumerate().filter_map(move |(at, byte)| {
        while matched > 0 && (matched == name.len() || *byte != name[matched]) {
            matched = borders[matched - 1];
        }
        matched += usize::from(*byte == name[matched]);
        (matched == name.len()).then(|| at + 1 - matched)
    })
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

    /// catches: a search that compares the whole name again at every place its end rules out,
    /// which takes minutes on a text that a caller can send.
    #[test]
    fn a_text_of_repeated_names_is_searched_in_linear_time() {
        let period = "aa/";
        for (text, name) in [
            ("0".repeat(200_000), "0".repeat(100_000)),
            (period.repeat(60_000), period.repeat(30_000) + "a"),
        ] {
            let began = std::time::Instant::now();
            let borders = kmp_borders(name.as_bytes());
            assert!(!contains(&text, &name, &borders));
            let took = began.elapsed();
            // Seconds more than a linear search takes, and seconds less than the other.
            assert!(took < std::time::Duration::from_secs(2), "{took:?}");
        }
    }

    /// catches: a place skipped, or a wrong one taken, when a name repeats within itself.
    #[test]
    fn every_place_of_a_name_is_found() {
        // Every text of 1 to `longest` of two letters.
        let texts = |longest: u32| {
            (1..=longest).flat_map(|length| {
                (0..1_u32 << length).map(move |bits| -> Vec<u8> {
                    (0..length)
                        .map(|i| b"ab"[(bits >> i & 1) as usize])
                        .collect()
                })
            })
        };
        let names: Vec<(Vec<u8>, Vec<usize>)> = texts(6)
            .map(|name| {
                let borders = kmp_borders(&name);
                (name, borders)
            })
            .collect();
        for text in texts(10) {
            for (name, borders) in &names {
                let found: Vec<usize> = places(&text, name, borders).collect();
                let expected: Vec<usize> = (0..text.len())
                    .filter(|at| text[*at..].starts_with(name))
                    .collect();
                assert_eq!(found, expected, "{name:?} in {text:?}");
            }
        }
    }

    /// catches: plain words emitted twice by `tokens`, or compound words losing their parts.
    #[test]
    fn tokens_do_not_duplicate_plain_words() {
        let plain: Vec<&str> = tokens("alpha beta_1").collect();
        assert_eq!(plain, ["alpha", "beta_1"]);
        let compound: Vec<&str> = tokens("gecko-ledger").collect();
        assert_eq!(compound, ["gecko-ledger", "gecko", "ledger"]);
    }

    /// catches: bitmask matching and identifier expansion drifting from `matched`.
    #[test]
    fn matched_mask_expands_in_recall_order() {
        let terms = Terms::of("check CVE-2031-1234 and detect/mod.rs for REP44");
        let mask = terms.matched_mask("REP44 touched detect/mod.rs");
        assert_eq!(mask.id_mask, 0b110);
        assert_eq!(
            terms.expand_identifiers(mask.id_mask),
            ["detect/mod.rs", "REP44"]
        );
        assert_eq!(terms.expand_identifiers(0), Vec::<String>::new());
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
