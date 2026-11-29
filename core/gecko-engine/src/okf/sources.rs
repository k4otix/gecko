//! OKF `sources` frontmatter (OKF §5.1): the materials a concept derives from.
//!
//! It follows the provenance rules (`provenance.rs`). An entry without a usable
//! `resource` is skipped with a warning (§11.2 rule 3), and a signal that cannot be
//! read is left untyped with a warning; neither is ever replaced by an invented value.
//! Whenever anything was skipped or left untyped, or an entry carries a key §5.1 does
//! not define, the whole `sources` value is kept as written in `metadata-json`.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde_yaml::Value;

use super::parser::{scalar_string, yaml_as_written};
use super::provenance::{is_empty_value, parse_time};
use super::types::OkfSourceSignals;

/// The keys §5.1 defines for one `sources` entry.
const ENTRY_KEYS: [&str; 7] = [
    "resource",
    "id",
    "title",
    "author",
    "usage_count",
    "last_modified",
    "usage_window",
];

/// One readable `sources` entry: its `resource` as written, and its typed signals.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceEntry {
    pub resource: String,
    pub signals: OkfSourceSignals,
}

/// A concept's `sources`: its readable entries in order, the value as written, and
/// whether that value must stay in `metadata-json`.
#[derive(Debug, Clone)]
pub struct ConceptSources {
    pub entries: Vec<SourceEntry>,
    pub raw: Value,
    pub keep_raw: bool,
}

/// The warning for a `sources` value at `key` that cannot be read.
fn invalid(path: &str, key: &str, value: &Value) -> String {
    format!(
        "Concept file '{path}' has an invalid '{key}' ({}); it is kept in metadata-json \
         and not typed",
        yaml_as_written(value)
    )
}

/// A `usage_window`'s `(from, to)`.
type Window = (DateTime<Utc>, DateTime<Utc>);

/// A `usage_window` that cannot be read.
struct BadWindow;

/// Takes `sources`, and with it the sibling `usage_window`, out of `map`. It is `None`
/// when `sources` is absent, and a sibling `usage_window` then stays in `map`. A sibling
/// window that is malformed (warned) or carries a key other than `from` and `to`
/// (quietly) is put back into `map`, so it lands in `metadata-json`.
pub fn take_sources(
    map: &mut HashMap<String, Value>,
    path: &str,
    warnings: &mut Vec<String>,
) -> Option<ConceptSources> {
    let raw = map.remove("sources")?;

    let sibling = match map.remove("usage_window") {
        None => None,
        Some(v) => match read_window(&v) {
            Ok((window, extra)) => {
                if extra {
                    map.insert("usage_window".to_string(), v);
                }
                window
            }
            Err(BadWindow) => {
                warnings.push(invalid(path, "usage_window", &v));
                map.insert("usage_window".to_string(), v);
                None
            }
        },
    };

    let mut keep_raw = false;
    let items = match &raw {
        Value::Sequence(seq) => seq.as_slice(),
        Value::Mapping(_) => std::slice::from_ref(&raw),
        _ => {
            warnings.push(invalid(path, "sources", &raw));
            return Some(ConceptSources {
                entries: Vec::new(),
                raw,
                keep_raw: true,
            });
        }
    };

    let mut entries = Vec::new();
    let mut ids: HashSet<String> = HashSet::new();
    for (i, item) in items.iter().enumerate() {
        let key = |sub: &str| format!("sources[{i}].{sub}");
        let Some(m) = item.as_mapping() else {
            warnings.push(invalid(path, &format!("sources[{i}]"), item));
            keep_raw = true;
            continue;
        };
        let field = |name: &str| m.get(name).filter(|v| !is_empty_value(v));
        let Some(resource) = field("resource")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|r| !r.is_empty())
        else {
            warnings.push(invalid(path, &format!("sources[{i}]"), item));
            keep_raw = true;
            continue;
        };
        keep_raw |= m
            .keys()
            .any(|k| !k.as_str().is_some_and(|k| ENTRY_KEYS.contains(&k)));

        let mut signals = OkfSourceSignals::default();
        let mut text = |name: &str, keep_raw: &mut bool| -> Option<String> {
            let v = field(name)?;
            match scalar_string(v.clone()).filter(|s| !s.trim().is_empty()) {
                Some(s) => Some(s),
                None => {
                    warnings.push(invalid(path, &key(name), v));
                    *keep_raw = true;
                    None
                }
            }
        };
        signals.id = text("id", &mut keep_raw);
        signals.title = text("title", &mut keep_raw);
        signals.author = text("author", &mut keep_raw);
        if let Some(v) = field("usage_count") {
            match v.as_i64().filter(|n| *n >= 0) {
                Some(n) => signals.usage_count = Some(n),
                None => {
                    warnings.push(invalid(path, &key("usage_count"), v));
                    keep_raw = true;
                }
            }
        }
        if let Some(v) = field("last_modified") {
            match parse_time(v) {
                Some(t) => signals.last_modified = Some(t),
                None => {
                    warnings.push(invalid(path, &key("last_modified"), v));
                    keep_raw = true;
                }
            }
        }
        // `Some` when the entry states its own window, `Some(None)` when that window
        // cannot be read: the sibling then never stands in for it.
        let mut own_window: Option<Option<Window>> = None;
        if let Some(v) = field("usage_window") {
            match read_window(v) {
                Ok((window, extra)) => {
                    own_window = Some(window);
                    keep_raw |= extra;
                }
                Err(BadWindow) => {
                    warnings.push(invalid(path, &key("usage_window"), v));
                    keep_raw = true;
                    own_window = Some(None);
                }
            }
        }
        // A window is the range of a count (§5.1), so it is kept only with one.
        if signals.usage_count.is_some() {
            signals.usage_window = own_window.unwrap_or(sibling);
        }

        // One footnote label has one meaning: a later entry reusing an `id` is skipped.
        if let Some(id) = &signals.id
            && !ids.insert(id.clone())
        {
            warnings.push(format!(
                "Concept file '{path}' has a 'sources[{i}]' whose id '{id}' an earlier \
                 entry already uses; it is skipped and kept in metadata-json"
            ));
            keep_raw = true;
            continue;
        }
        entries.push(SourceEntry {
            resource: resource.to_string(),
            signals,
        });
    }

    Some(ConceptSources {
        entries,
        raw,
        keep_raw,
    })
}

/// A `usage_window` mapping: both `from` and `to` timestamps with `from <= to`, and
/// whether it carries another key. An empty window is `None`.
fn read_window(v: &Value) -> Result<(Option<Window>, bool), BadWindow> {
    if is_empty_value(v) {
        return Ok((None, false));
    }
    let m = v.as_mapping().ok_or(BadWindow)?;
    let from = m.get("from").and_then(parse_time).ok_or(BadWindow)?;
    let to = m.get("to").and_then(parse_time).ok_or(BadWindow)?;
    if from > to {
        return Err(BadWindow);
    }
    let extra = m.keys().any(|k| !matches!(k.as_str(), Some("from" | "to")));
    Ok((Some((from, to)), extra))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `take_sources` on a frontmatter `yaml`, returning its result, the warnings,
    /// and what is left of the map.
    fn take(yaml: &str) -> (Option<ConceptSources>, Vec<String>, HashMap<String, Value>) {
        let mut map: HashMap<String, Value> = serde_yaml::from_str(yaml).unwrap();
        let mut warnings = Vec::new();
        let sources = take_sources(&mut map, "page.md", &mut warnings);
        (sources, warnings, map)
    }

    fn time(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn resources(s: &ConceptSources) -> Vec<&str> {
        s.entries.iter().map(|e| e.resource.as_str()).collect()
    }

    #[test]
    fn a_list_of_entries_is_read_in_order() {
        let (s, w, map) = take(
            r#"
sources:
  - id: ga4
    resource: https://example.com/schema
    title: GA4 schema
    author: "team:ga4-docs"
    usage_count: 5000
    last_modified: "2026-05-30T00:00:00Z"
    usage_window: { from: "2026-06-01T00:00:00Z", to: "2026-06-30T00:00:00Z" }
  - resource: /tables/orders.md
"#,
        );
        let s = s.unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert!(!s.keep_raw);
        assert!(!map.contains_key("sources"));
        assert_eq!(
            resources(&s),
            ["https://example.com/schema", "/tables/orders.md"]
        );
        assert_eq!(
            s.entries[0].signals,
            OkfSourceSignals {
                id: Some("ga4".into()),
                title: Some("GA4 schema".into()),
                author: Some("team:ga4-docs".into()),
                usage_count: Some(5000),
                last_modified: Some(time("2026-05-30T00:00:00Z")),
                usage_window: Some((time("2026-06-01T00:00:00Z"), time("2026-06-30T00:00:00Z"))),
            }
        );
        assert_eq!(s.entries[1].signals, OkfSourceSignals::default());
    }

    #[test]
    fn a_resource_is_trimmed() {
        let (s, w, _) = take("sources:\n  - { resource: \" https://x \" }\n");
        let s = s.unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(resources(&s), ["https://x"]);
    }

    #[test]
    fn a_single_mapping_is_one_entry() {
        let (s, w, _) = take("sources: { resource: https://x }");
        let s = s.unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(resources(&s), ["https://x"]);
    }

    #[test]
    fn a_bad_entry_is_skipped_with_a_warning() {
        let (s, w, _) = take(
            r#"
sources:
  - just a string
  - title: no resource
  - resource: "   "
  - resource: https://kept
"#,
        );
        let s = s.unwrap();
        assert_eq!(resources(&s), ["https://kept"]);
        assert!(s.keep_raw);
        assert_eq!(w.len(), 3, "{w:?}");
        for (i, shown) in [(0, "just a string"), (1, "no resource"), (2, "resource")] {
            assert!(
                w[i].contains("page.md") && w[i].contains(&format!("'sources[{i}]'")),
                "{}",
                w[i]
            );
            assert!(w[i].contains(shown), "{}", w[i]);
        }
    }

    #[test]
    fn a_bad_signal_is_untyped_and_warned() {
        for (signal, value) in [
            ("usage_count", "-1"),
            ("usage_count", "1.5"),
            ("usage_count", "lots"),
            ("usage_count", "9223372036854775808"),
            ("last_modified", "2026-13-01"),
            ("usage_window", "{ from: \"2026-06-01\" }"),
            (
                "usage_window",
                "{ from: \"2026-07-01\", to: \"2026-06-01\" }",
            ),
            ("title", "[a]"),
        ] {
            // A window is kept only with a count, so the window cases carry one.
            let count = if signal == "usage_window" {
                "    usage_count: 1\n"
            } else {
                ""
            };
            let (s, w, _) = take(&format!(
                "sources:\n  - resource: https://x\n{count}    {signal}: {value}\n"
            ));
            let s = s.unwrap();
            assert_eq!(resources(&s), ["https://x"], "{signal}: {value}");
            assert!(s.keep_raw, "{signal}: {value}");
            assert_eq!(w.len(), 1, "{signal}: {value}: {w:?}");
            assert!(w[0].contains(&format!("'sources[0].{signal}'")), "{}", w[0]);
            let e = &s.entries[0].signals;
            match signal {
                "usage_count" => assert_eq!(e.usage_count, None),
                "last_modified" => assert_eq!(e.last_modified, None),
                "usage_window" => assert_eq!(e.usage_window, None),
                _ => assert_eq!(e.title, None),
            }
        }
    }

    #[test]
    fn a_scalar_signal_is_its_string_form() {
        let (s, w, _) =
            take("sources:\n  - { resource: a, id: 1 }\n  - { resource: b, id: true }\n");
        let s = s.unwrap();
        assert!(w.is_empty(), "{w:?}");
        let ids: Vec<_> = s.entries.iter().map(|e| e.signals.id.as_deref()).collect();
        assert_eq!(ids, [Some("1"), Some("true")]);
    }

    #[test]
    fn empty_signals_are_absent() {
        let (s, w, _) = take(
            "sources:\n  - { resource: a, id: \"\", author: null, usage_count: 3, usage_window: [] }\n",
        );
        let s = s.unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert!(!s.keep_raw);
        let e = &s.entries[0].signals;
        assert_eq!((e.id.as_deref(), e.author.as_deref()), (None, None));
        assert_eq!(e.usage_window, None);
    }

    #[test]
    fn an_unknown_entry_key_keeps_the_raw_value_quietly() {
        let (s, w, _) = take("sources:\n  - { resource: a, x-weight: 3 }\n");
        let s = s.unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert!(s.keep_raw);
        assert_eq!(resources(&s), ["a"]);
    }

    #[test]
    fn a_non_list_sources_is_present_and_empty() {
        let (s, w, _) = take("sources: 5");
        let s = s.unwrap();
        assert_eq!(s.raw, Value::from(5));
        assert!(s.entries.is_empty());
        assert!(s.keep_raw);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("'sources'"), "{}", w[0]);
    }

    const JUNE: &str = "{ from: \"2026-06-01\", to: \"2026-06-30\" }";
    const JULY: &str = "{ from: \"2026-07-01\", to: \"2026-07-31\" }";

    #[test]
    fn the_entry_window_wins_over_the_sibling() {
        let (s, w, map) = take(&format!(
            "usage_window: {JUNE}\nsources:\n  - {{ resource: a, usage_count: 1, usage_window: {JULY} }}\n"
        ));
        let s = s.unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert!(!map.contains_key("usage_window"));
        assert_eq!(
            s.entries[0].signals.usage_window,
            Some((time("2026-07-01T00:00:00Z"), time("2026-07-31T00:00:00Z")))
        );
    }

    #[test]
    fn the_sibling_window_applies_to_counted_entries_only() {
        let (s, _, _) = take(&format!(
            "usage_window: {JUNE}\nsources:\n  - {{ resource: a, usage_count: 1 }}\n  - {{ resource: b }}\n"
        ));
        let s = s.unwrap();
        let june = Some((time("2026-06-01T00:00:00Z"), time("2026-06-30T00:00:00Z")));
        assert_eq!(s.entries[0].signals.usage_window, june);
        assert_eq!(s.entries[1].signals.usage_window, None);
    }

    #[test]
    fn a_bad_entry_window_is_not_replaced_by_the_sibling() {
        let (s, w, _) = take(&format!(
            "usage_window: {JUNE}\nsources:\n  - {{ resource: a, usage_count: 1, usage_window: {{ from: \"2026-07-01\" }} }}\n"
        ));
        let s = s.unwrap();
        assert_eq!(s.entries[0].signals.usage_window, None);
        assert!(s.keep_raw);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("'sources[0].usage_window'"), "{}", w[0]);
    }

    #[test]
    fn a_bad_sibling_window_stays_in_metadata() {
        let (s, w, map) = take(
            "usage_window: { from: \"2026-06-01\" }\nsources:\n  - { resource: a, usage_count: 1 }\n",
        );
        let s = s.unwrap();
        assert!(map.contains_key("usage_window"));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("'usage_window'"), "{}", w[0]);
        assert_eq!(s.entries[0].signals.usage_window, None);
    }

    #[test]
    fn a_sibling_window_with_an_unknown_key_stays_quietly() {
        let (s, w, map) = take(
            "usage_window: { from: \"2026-06-01\", to: \"2026-06-30\", x-tz: utc }\nsources:\n  - { resource: a, usage_count: 1 }\n",
        );
        let s = s.unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert!(map.contains_key("usage_window"));
        assert!(s.entries[0].signals.usage_window.is_some());
    }

    /// Regression: without `sources`, a sibling `usage_window` is left for `metadata-json`.
    #[test]
    fn a_window_without_sources_stays_in_metadata() {
        let (s, w, map) = take(&format!("usage_window: {JUNE}"));
        assert!(s.is_none());
        assert!(w.is_empty(), "{w:?}");
        assert!(map.contains_key("usage_window"));
    }

    #[test]
    fn a_duplicate_id_skips_the_later_entry() {
        let (s, w, _) = take("sources:\n  - { resource: a, id: k }\n  - { resource: b, id: k }\n");
        let s = s.unwrap();
        assert_eq!(resources(&s), ["a"]);
        assert!(s.keep_raw);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("'sources[1]'") && w[0].contains("'k'"),
            "{}",
            w[0]
        );
    }

    #[test]
    fn two_ids_on_one_target_are_two_entries() {
        let (s, w, _) = take("sources:\n  - { resource: a, id: k }\n  - { resource: a, id: j }\n");
        let s = s.unwrap();
        assert!(w.is_empty(), "{w:?}");
        assert!(!s.keep_raw);
        assert_eq!(resources(&s), ["a", "a"]);
    }
}
