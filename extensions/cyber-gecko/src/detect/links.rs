//! Who says that two things are linked: ATT&CK, or a statement of an intelligence source; and
//! the sources that a reply names.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use gecko_extension_api::GraphReader;
use serde_json::Value;

use super::catalog::cut_chars;
use super::matrix::stored_stix_if_any;
use super::request::MAX_NAME_CHARS;
use super::{
    DetectError, GivenAs, Link, LoadedCollection, Named, ReplySource, Said, field, live, read,
};
use crate::intel::read::{Intel, RecordRow, StatementDetails, StatementRow, Thing};

/// The source of whatever `sync-stix` loaded. An intelligence source's id begins with
/// `intel/`.
pub(super) const ATTACK: &str = "attack";

/// A link that ATT&CK alone has.
pub(super) fn by_attack() -> Link {
    Link {
        said: vec![Said {
            source: ATTACK.into(),
            quote: None,
            confidence: None,
            from: None,
            until: None,
            given_as: None,
        }],
        more: 0,
    }
}

/// The most statements that a link shows.
const MAX_SAID: usize = 10;

/// The longest text of a source that a reply quotes, in characters.
pub(super) const MAX_QUOTE_CHARS: usize = 500;

/// Who says that two things are linked, before the sources' texts are read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Linked<'a> {
    pub attack: bool,
    /// By source and STIX id.
    pub stated: Vec<&'a StatementRow>,
}

impl<'a> Linked<'a> {
    /// The statements that a reply shows.
    fn shown(&self) -> &[&'a StatementRow] {
        let most = MAX_SAID - usize::from(self.attack);
        &self.stated[..self.stated.len().min(most)]
    }

    /// The keys of the statements whose details [`link`](Self::link) needs.
    pub fn keys(&self) -> impl Iterator<Item = &'a str> {
        self.shown().iter().map(|s| s.key.as_str())
    }

    pub fn is_stated_by(&self, source: &str) -> bool {
        self.stated.iter().any(|s| s.source == source)
    }

    /// The link as a reply shows it.
    pub fn link(&self, intel: &Intel, details: &BTreeMap<String, StatementDetails>) -> Link {
        let attack = self.attack.then(|| Said {
            source: ATTACK.into(),
            quote: None,
            confidence: None,
            from: None,
            until: None,
            given_as: None,
        });
        let stated = self.shown().iter().map(|statement| {
            let details = details.get(&statement.key).cloned().unwrap_or_default();
            let replaced = |key: &str| {
                let record = intel.record(key)?;
                record.replaced_id().map(String::from)
            };
            let (subject, object) = (replaced(&statement.subject), replaced(&statement.object));
            Said {
                source: statement.source.clone(),
                quote: details.text.map(|t| cut_chars(&t, MAX_QUOTE_CHARS)),
                confidence: details.confidence,
                from: details.from,
                until: details.until,
                given_as: (subject.is_some() || object.is_some())
                    .then_some(GivenAs { subject, object }),
            }
        });
        Link {
            said: attack.into_iter().chain(stated).collect(),
            more: self.stated.len() - self.shown().len(),
        }
    }
}

/// Every statement of one verb, by either of the things it links.
pub(super) struct Stated<'a> {
    /// By the id of the thing it is about, with the thing that is related to.
    pub from: HashMap<&'a str, Vec<(&'a Thing, &'a StatementRow)>>,
    /// By the id of that other thing, with the thing it is about.
    pub to: HashMap<&'a str, Vec<(&'a Thing, &'a StatementRow)>>,
}

impl<'a> Stated<'a> {
    pub fn of(intel: &'a Intel, verb: &str) -> Stated<'a> {
        let (mut from, mut to) = (HashMap::new(), HashMap::new());
        for statement in intel.statements.iter().filter(|s| s.verb == verb) {
            let ends = (
                intel.thing_of(&statement.subject),
                intel.thing_of(&statement.object),
            );
            if let (Some(subject), Some(object)) = ends {
                let on: &mut Vec<_> = from.entry(subject.id.as_str()).or_default();
                on.push((object, statement));
                let by: &mut Vec<_> = to.entry(object.id.as_str()).or_default();
                by.push((subject, statement));
            }
        }
        Stated { from, to }
    }
}

/// The records of `together`, without those of a source that `uses` has a statement of: it
/// says more than that it names the two.
pub(super) fn only_named(together: &[&RecordRow], uses: Option<&Linked<'_>>) -> Vec<Named> {
    let states = |source: &str| uses.is_some_and(|linked| linked.is_stated_by(source));
    together
        .iter()
        .filter(|record| !states(&record.source))
        .map(|record| Named {
            source: record.source.clone(),
            id: record.id().to_string(),
            title: record
                .title
                .as_deref()
                .map(|t| cut_chars(t, MAX_NAME_CHARS)),
        })
        .collect()
}

/// The sources `ids`, `attack` first, each with its marking.
pub(super) fn reply_sources(
    ids: &BTreeSet<String>,
    intel: &Intel,
    attack: ReplySource,
) -> Vec<ReplySource> {
    let attack = ids.contains(ATTACK).then_some(attack);
    let others = ids.iter().filter_map(|id| {
        let source = intel.sources.get(id)?;
        Some(ReplySource {
            id: id.clone(),
            marking: source.marking,
            imported_at: source.imported_at,
            collections: vec![],
        })
    });
    attack.into_iter().chain(others).collect()
}

/// The sources that `link` names.
pub(super) fn sources_of(link: &Link) -> impl Iterator<Item = String> {
    link.said.iter().map(|s| s.source.clone())
}

/// ATT&CK as a source, with every live STIX collection of the database.
pub(super) async fn attack_source(graph: &dyn GraphReader) -> Result<ReplySource, DetectError> {
    let query = format!(
        "match $m isa cyber-object, has concept-type \"x-mitre-collection\", has concept-id $c; {} \
               containment (container: $b, member: $m); $b isa bundle, has bundle-name $n; \
         fetch {{ \"concept_id\": $c, \"bundle\": $n, \"metadata\": $m.metadata-json }};",
        live("m")
    );
    let mut collections = BTreeSet::new();
    for row in read(graph, &query, &[], &[]).await? {
        let stix = stored_stix_if_any(&row)?.unwrap_or_default();
        let text = |name: &str| stix.get(name).and_then(Value::as_str).map(str::to_string);
        // One without a name says nothing about what was loaded.
        if let Some(name) = text("name") {
            collections.insert(LoadedCollection {
                bundle: field(&row, "bundle")?,
                name,
                version: text("x_mitre_version"),
            });
        }
    }
    Ok(ReplySource {
        id: ATTACK.into(),
        marking: None,
        imported_at: None,
        collections: collections.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: a statement cut without a count, or ATT&CK's own word cut for others.
    #[test]
    fn a_link_shows_ten() {
        let statements: Vec<StatementRow> = (0..12)
            .map(|n| StatementRow {
                key: format!("s{n:02}:r"),
                stix_id: "r".into(),
                source: format!("intel/s{n:02}"),
                verb: "uses".into(),
                subject: "a".into(),
                object: "b".into(),
            })
            .collect();
        for (attack, shown, first) in [(true, 9, "attack"), (false, 10, "intel/s00")] {
            let linked = Linked {
                attack,
                stated: statements.iter().collect(),
            };
            let link = linked.link(&Intel::default(), &BTreeMap::new());
            assert_eq!((link.said.len(), link.more), (10, 12 - shown));
            assert_eq!(link.said[0].source, first);
            let last = format!("intel/s{:02}", shown - 1);
            assert_eq!(link.said[9].source, last);
            assert_eq!(linked.keys().count(), shown);
        }
    }
}
