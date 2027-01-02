//! The intelligence sources, found by what they say, and how much each holds.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};

use gecko_extension_api::GraphReader;

use super::catalog::cut_chars;
use super::links::scope_of;
use super::request::MAX_NAME_CHARS;
use super::{
    DetectError, Matched, MatchedKind, ReportsRequest, SourceCounts, SourceReportRow, SourceReports,
};
use crate::intel::convert::OBSERVABLE_KINDS;
use crate::intel::read::{Access, IndicatorValue, Intel, RecordRow, Thing, ThingKind};
use crate::intel::source_name;
use crate::stix::normalize::normalize_ioc;

/// The most titles of its reports that a source's row shows.
const MAX_TITLES: usize = 10;

/// The longest value or pattern of an indicator that a reply shows, in characters.
pub(super) const MAX_VALUE_CHARS: usize = 2000;

/// The sources that `access` allows and `req` finds: an exact match before a part of a name,
/// then the latest import.
pub async fn reports(
    graph: &dyn GraphReader,
    access: Access,
    req: &ReportsRequest,
) -> Result<SourceReports, DetectError> {
    let intel = Intel::read(graph, access).await?;
    reports_with(graph, req, &intel).await
}

/// [`reports`] over an already-loaded [`Intel`] snapshot.
pub async fn reports_with(
    graph: &dyn GraphReader,
    req: &ReportsRequest,
    intel: &Intel,
) -> Result<SourceReports, DetectError> {
    let search = match &req.q {
        Some(q) => Some(Search::new(q, intel.values(graph).await?)),
        None => None,
    };
    let mut found = Vec::new();
    for (id, source) in &intel.sources {
        let matched = match &search {
            None => None,
            Some(search) => match search.find(intel, id) {
                None => continue,
                matched => matched,
            },
        };
        let is_part = matched.as_ref().is_some_and(|m| m.is_part);
        found.push((is_part, Reverse(source.imported_at), id, matched));
    }
    found.sort_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));
    let total = found.len() as u64;
    found.truncate(req.limit.get());

    let rows = found.into_iter().map(|(.., id, matched)| {
        let source = &intel.sources[id];
        let titles = intel.records_of(id).filter(|r| r.is_report());
        SourceReportRow {
            source: id.clone(),
            marking: source.marking,
            imported_at: source.imported_at,
            titles: titles
                .filter_map(|r| r.title.as_deref())
                .take(MAX_TITLES)
                .map(|t| cut_chars(t, MAX_NAME_CHARS))
                .collect(),
            flow_scope: intel.flow_of(id).and_then(scope_of),
            counts: counts(intel, id),
            matched: matched.map(|m| Matched {
                kind: m.kind,
                text: match m.kind {
                    MatchedKind::Value => cut_chars(&m.text, MAX_VALUE_CHARS),
                    _ => cut_chars(&m.text, MAX_NAME_CHARS),
                },
            }),
        }
    });
    Ok(SourceReports {
        total,
        withheld_sources: intel.withheld,
        reports: rows.collect(),
    })
}

/// The list of a source's `report` that a record is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Part {
    Report,
    Threat,
    Software,
    Technique,
    OtherTechnique,
    Vulnerability,
    Indicator,
    Other,
}

impl Part {
    /// That of `record`, which is of `thing`.
    fn of(record: &RecordRow, thing: Option<&Thing>) -> Part {
        let Some(thing) = thing else {
            let kind = record.kind.as_str();
            return if record.is_report() {
                Part::Report
            } else if kind == "indicator" || OBSERVABLE_KINDS.contains(&kind) {
                Part::Indicator
            } else {
                Part::Other
            };
        };
        match thing.kind() {
            ThingKind::Actor | ThingKind::Campaign => Part::Threat,
            ThingKind::Software => Part::Software,
            ThingKind::Technique if thing.concept_id.is_some() && thing.is_live() => {
                Part::Technique
            }
            ThingKind::Technique => Part::OtherTechnique,
            ThingKind::Vulnerability => Part::Vulnerability,
            ThingKind::Other => Part::Other,
        }
    }
}

/// The records of `source` in each list, by the id that the list gives them: several records
/// of one thing are one entry. The steps of a flow are in none.
pub(super) fn parts<'a>(
    intel: &'a Intel,
    source: &str,
) -> BTreeMap<Part, BTreeMap<&'a str, Vec<&'a RecordRow>>> {
    let mut parts: BTreeMap<Part, BTreeMap<&str, Vec<&RecordRow>>> = BTreeMap::new();
    for record in intel.records_of(source).filter(|r| !r.is_step()) {
        let thing = intel.thing_of(&record.key);
        let id = thing.map_or(record.id(), |t| &t.id);
        let part = parts.entry(Part::of(record, thing)).or_default();
        part.entry(id).or_default().push(record);
    }
    parts
}

/// How much `source` has of each kind.
pub(super) fn counts(intel: &Intel, source: &str) -> SourceCounts {
    let parts = parts(intel, source);
    let of = |part: Part| parts.get(&part).map_or(0, BTreeMap::len);
    let mut statements = 0usize;
    let mut step_statements = 0usize;
    for s in intel.statements_of(source) {
        if intel.is_of_a_step(s) {
            step_statements += 1;
        } else {
            statements += 1;
        }
    }
    SourceCounts {
        reports: of(Part::Report),
        threats: of(Part::Threat),
        software: of(Part::Software),
        techniques: of(Part::Technique),
        other_techniques: of(Part::OtherTechnique),
        vulnerabilities: of(Part::Vulnerability),
        indicators: of(Part::Indicator),
        others: of(Part::Other),
        statements,
        steps: intel.records_of(source).filter(|r| r.is_step()).count(),
        step_statements,
    }
}

/// What a source was found by.
struct Found<'a> {
    /// Whether the search is only a part of the text.
    is_part: bool,
    kind: MatchedKind,
    text: Cow<'a, str>,
}

/// The IOC types whose `normalize_ioc` form can differ from the untyped form.
const TYPED_IOCS: [&str; 8] = [
    "domain",
    "ipv4",
    "ipv6",
    "url",
    "email-addr",
    "file-sha256",
    "file-sha1",
    "file-md5",
];

/// Precomputed normalized forms of the query string for IOC comparison.
struct QueryForms {
    generic: String,
    by_type: HashMap<&'static str, String>,
}

impl QueryForms {
    fn new(q: &str) -> QueryForms {
        // In lower case first, since a defanged scheme is written in either.
        let lower = q.to_ascii_lowercase();
        let generic = normalize_ioc("", &lower);
        let mut by_type = HashMap::new();
        for ty in TYPED_IOCS {
            let norm = normalize_ioc(ty, &lower);
            if norm != generic {
                by_type.insert(ty, norm);
            }
        }
        QueryForms { generic, by_type }
    }

    fn matches(&self, ioc_type: Option<&str>, text: &str) -> bool {
        let lower = text.to_ascii_lowercase();
        let typed_wanted = ioc_type
            .and_then(|t| self.by_type.get(t))
            .map(String::as_str);
        let cand_generic = normalize_ioc("", &lower);
        if cand_generic == self.generic || typed_wanted.is_some_and(|w| cand_generic == w) {
            return true;
        }
        if let Some(t) = ioc_type {
            let cand_typed = normalize_ioc(t, &lower);
            if cand_typed == self.generic || typed_wanted.is_some_and(|w| cand_typed == w) {
                return true;
            }
        }
        false
    }
}

/// A search of the sources.
struct Search {
    lower: String,
    forms: QueryForms,
    /// By record key.
    values: BTreeMap<String, IndicatorValue>,
}

impl Search {
    fn new(q: &str, values: BTreeMap<String, IndicatorValue>) -> Search {
        Search {
            lower: q.to_lowercase(),
            forms: QueryForms::new(q),
            values,
        }
    }

    /// The best match in `source`: an exact one before a part, then in the order of
    /// [`MatchedKind`], then the first by record key.
    fn find<'a>(&'a self, intel: &'a Intel, source: &'a str) -> Option<Found<'a>> {
        let mut best: Option<Found<'a>> = self.named(source);
        let mut consider = |cand: Found<'a>| {
            let rank = (cand.is_part, cand.kind);
            if best.as_ref().is_none_or(|b| rank < (b.is_part, b.kind)) {
                best = Some(cand);
            }
        };
        for record in intel.records_of(source) {
            // An operator's title is `AND` or `OR`, which names nothing.
            let titles = record
                .title
                .iter()
                .filter(|_| record.kind != "attack-operator")
                .map(|t| (MatchedKind::Title, t.as_str()));
            let names = record.other_names.iter();
            let names = names.map(|n| (MatchedKind::OtherName, n.as_str()));
            let ids = record.attack_ids().map(|id| (MatchedKind::AttackId, id));
            let cve_ids = record.cve_id.iter();
            let cve_ids = cve_ids.map(|id| (MatchedKind::CveId, id.as_str()));
            for (kind, text) in titles.chain(names).chain(ids).chain(cve_ids) {
                if let Some(found) = self.matches(kind, text) {
                    consider(found);
                }
            }
            if let Some(value) = self.values.get(&record.key)
                && let Some(text) = value_with_forms(value, &self.forms)
            {
                consider(Found {
                    is_part: false,
                    kind: MatchedKind::Value,
                    text,
                });
            }
        }
        best
    }

    /// `source` by its own name, without the prefix that every source's id has. A search that has
    /// the prefix is the beginning of a name.
    fn named<'a>(&self, source: &'a str) -> Option<Found<'a>> {
        let wanted = source_name(&self.lower);
        let name = source_name(source).to_lowercase();
        let has_prefix = wanted.len() < self.lower.len();
        let is_in_name = if has_prefix {
            name.starts_with(wanted)
        } else {
            name.contains(wanted)
        };
        (!wanted.is_empty() && is_in_name).then(|| Found {
            is_part: name != wanted,
            kind: MatchedKind::Source,
            text: source.into(),
        })
    }

    /// Whether `text` is or contains the search, in any case.
    fn matches<'a>(&self, kind: MatchedKind, text: &'a str) -> Option<Found<'a>> {
        let lower = text.to_lowercase();
        lower.contains(&self.lower).then(|| Found {
            is_part: lower != self.lower,
            kind,
            text: text.into(),
        })
    }
}

/// The value of `value`, or the literal of its pattern, that `forms` matches as a whole, either
/// of them defanged or not and in any case.
fn value_with_forms<'a>(value: &'a IndicatorValue, forms: &QueryForms) -> Option<Cow<'a, str>> {
    let ioc_type = value.ioc_type.as_deref();
    if let Some(stored) = value
        .value
        .as_deref()
        .filter(|v| forms.matches(ioc_type, v))
    {
        return Some(stored.into());
    }
    literals(value.pattern.as_deref()?).find(|literal| forms.matches(ioc_type, literal))
}

#[cfg(test)]
fn value_of<'a>(value: &'a IndicatorValue, q: &str) -> Option<Cow<'a, str>> {
    value_with_forms(value, &QueryForms::new(q))
}

/// The quoted values of a STIX pattern, their escapes read. A quoted part of a path, as in
/// `file:hashes.'SHA-256'`, is a name and no value.
fn literals(pattern: &str) -> impl Iterator<Item = Cow<'_, str>> {
    let mut rest = pattern;
    std::iter::from_fn(move || {
        loop {
            let start = rest.find('\'')?;
            let is_name = rest[..start].ends_with('.');
            let text = &rest[start + 1..];
            let mut is_escaped = false;
            let end = text.find(|c| {
                let ends = c == '\'' && !is_escaped;
                is_escaped = c == '\\' && !is_escaped;
                ends
            })?;
            rest = &text[end + 1..];
            if !is_name {
                return Some(unescaped(&text[..end]));
            }
        }
    })
}

/// `literal` with each `\'` and `\\` as the character it stands for.
fn unescaped(literal: &str) -> Cow<'_, str> {
    if !literal.contains('\\') {
        return literal.into();
    }
    let mut text = String::with_capacity(literal.len());
    let mut chars = literal.chars();
    while let Some(c) = chars.next() {
        text.push(match c {
            '\\' => chars.next().unwrap_or(c),
            _ => c,
        });
    }
    text.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: the prefix that every source's id has taken for a name, or a search that begins
    /// with it and finds the middle of one.
    #[test]
    fn a_source_is_found_by_its_own_name() {
        for (q, source, is_part) in [
            ("acme", "intel/acme", Some(false)),
            ("INTEL/Acme", "intel/acme", Some(false)),
            ("acme", "intel/Acme", Some(false)),
            ("intel/ac", "intel/acme", Some(true)),
            ("cm", "intel/acme", Some(true)),
            ("intel/cm", "intel/acme", None),
            ("intel", "intel/acme", None),
            ("intel/", "intel/acme", None),
            ("INTEL/", "intel/acme", None),
            ("intel", "intel/intel-471", Some(true)),
        ] {
            let search = Search::new(q, BTreeMap::new());
            let intel = Intel::default();
            let found = search.find(&intel, source);
            let part = found.as_ref().map(|f| f.is_part);
            assert_eq!(part, is_part, "{q} in {source}");
            assert!(found.is_none_or(|f| f.text == source), "{q}");
        }
    }

    /// catches: an indicator pasted as people write them, or found only by a stored value, that
    /// is missed; a part of one that finds what has nothing to do with it.
    #[test]
    fn a_value_is_found_whole_in_any_form() {
        let of = |ioc_type: Option<&str>, value: Option<&str>, pattern: Option<&str>| {
            let own = |text: Option<&str>| text.map(String::from);
            IndicatorValue {
                ioc_type: own(ioc_type),
                value: own(value),
                pattern: own(pattern),
            }
        };
        let hash = "d41d8cd98f00b204e9800998ecf8427e";
        let md5 = of(
            None,
            None,
            Some("[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']"),
        );
        let either = "[file:hashes.'SHA-256' = 'aa' OR domain-name:value = 'Evil.example']";
        let either = of(None, None, Some(either));
        let url = of(Some("url"), Some("http://evil.example/a"), None);
        let in_pattern = of(None, None, Some("[url:value = 'http://evil.example/a']"));
        let defanged = of(None, None, Some("[url:value = 'hxxp://bad[.]example']"));
        let shouted = of(None, None, Some("[url:value = 'HXXP://bad[.]example']"));
        let quoted = of(None, None, Some(r"[file:name = 'it\'s C:\\a']"));
        for (value, q, found) in [
            (&md5, hash.to_uppercase().as_str(), Some(hash)),
            (&md5, &hash[..31], None),
            (&md5, "file:hashes", None),
            (
                &url,
                "hxxp://EVIL[.]example/a",
                Some("http://evil.example/a"),
            ),
            (
                &in_pattern,
                "HXXP://EVIL[.]example/a",
                Some("http://evil.example/a"),
            ),
            (&in_pattern, "evil.example", None),
            (&quoted, r"it's c:\a", Some(r"it's C:\a")),
            (&either, "evil[.]EXAMPLE", Some("Evil.example")),
            (&either, "sha-256", None),
            (
                &defanged,
                "http://bad.example",
                Some("hxxp://bad[.]example"),
            ),
            (
                &defanged,
                "hxxp://bad[.]example",
                Some("hxxp://bad[.]example"),
            ),
            (&shouted, "http://bad.example", Some("HXXP://bad[.]example")),
            (&defanged, "bad.example", None),
        ] {
            assert_eq!(value_of(value, q).as_deref(), found, "{q} in {value:?}");
        }
    }
}
