//! What a source's records are in ATT&CK and in other sources, by the industry's own ids and
//! never by name. Nothing here is stored: a match is found again at each read, so a later
//! ATT&CK is matched as soon as it is synced.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use gecko_extension_api::{EpistemicError, GraphReader};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::labels::id_kind;
use super::{Content, Marking, Record, source_id, source_name};
use crate::detect::{
    DetectError, Replacement, datetime, field, opt_str, read, read_rows, replacements,
};

/// How many ids a list in a reply names.
pub const MAX_LISTED: usize = 20;

/// By what a record was matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    StixId,
    /// The ATT&CK id, on an object of the same kind.
    AttackId,
    /// The ATT&CK id, on an object of another kind only: the source and ATT&CK disagree.
    OtherKind,
}

/// The ATT&CK object that a record is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub concept_id: String,
    /// The object's ATT&CK id, which a retired one keeps as its former id.
    pub attack_id: Option<String>,
    pub retired: bool,
    /// The live object that replaces a retired one.
    pub replaced_by: Option<Replacement>,
    pub how: How,
}

/// Some ids of a list, and how many it has.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Listed {
    pub count: usize,
    /// The first 20, in order.
    pub first: Vec<String>,
}

impl Listed {
    pub fn of(ids: &BTreeSet<String>) -> Listed {
        Listed {
            count: ids.len(),
            first: ids.iter().take(MAX_LISTED).cloned().collect(),
        }
    }
}

/// An ATT&CK id that ATT&CK has retired.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RetiredId {
    pub attack_id: String,
    /// The live id that replaces it, when ATT&CK names one.
    pub replaced_by: Option<String>,
}

/// How many of a source's objects neither ATT&CK nor another source has. An object known by a
/// name alone is always among them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OnlyHere {
    pub actors: usize,
    pub campaigns: usize,
    pub software: usize,
    pub techniques: usize,
}

/// What of a source was recognised. Indicators, observables and vulnerabilities are in none of
/// the lists, since ATT&CK has none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Recognised {
    /// ATT&CK ids that this database's ATT&CK does not have.
    pub unknown_attack_ids: Listed,
    /// How many ids are retired in ATT&CK.
    pub retired_attack_ids: usize,
    /// The first 20 of those, in order.
    pub retired_first: Vec<RetiredId>,
    /// ATT&CK ids that ATT&CK has only on an object of another kind.
    pub other_kind: Listed,
    /// How many objects the file names without holding them, and ATT&CK has.
    pub stubs_in_attack: usize,
    /// The STIX ids of those ATT&CK does not have.
    pub unmatched_stubs: Listed,
    pub only_here: OnlyHere,
}

/// One source, as `intel-sources` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IntelSourceRow {
    pub name: String,
    /// The most restrictive marking in its file; none when the file has none.
    pub marking: Option<Marking>,
    pub imported_at: Option<DateTime<Utc>>,
    pub records: usize,
    pub statements: usize,
    pub mentions: usize,
    /// Whether it was removed while a belief refers to it, so that only its name is left.
    pub retired: bool,
}

/// An ATT&CK object that shares an id with a record.
struct Object {
    concept_id: String,
    attack_id: Option<String>,
    kind: String,
    retired: bool,
}

/// The ATT&CK objects whose `attr` is one of `ids`, by that id and in order of concept id.
/// `attr` is one of this module's own attribute names, never input.
async fn objects(
    graph: &dyn GraphReader,
    attr: &str,
    ids: &BTreeSet<&str>,
) -> Result<BTreeMap<String, Vec<Object>>, DetectError> {
    let rows: Vec<Vec<&str>> = ids.iter().map(|id| vec![*id]).collect();
    let query = format!(
        "given $i: string; \
         match $o isa! $t, has {attr} $a, has concept-id $c; $a == $i; \
               $t sub cyber-object; let $kind = label($t); \
         fetch {{ \"id\": $a, \"concept_id\": $c, \"kind\": $kind, \
                  \"attack_id\": $o.attack-id, \"retired_id\": $o.retired-attack-id, \
                  \"revoked\": $o.revoked, \"deprecated\": $o.deprecated, \
                  \"retired_at\": $o.retired-at }};"
    );
    let mut found: BTreeMap<String, Vec<Object>> = BTreeMap::new();
    for row in read_rows(graph, &query, &["i"], &rows).await? {
        let object = Object {
            concept_id: field(&row, "concept_id")?,
            attack_id: opt_str(&row, "attack_id").or_else(|| opt_str(&row, "retired_id")),
            kind: field(&row, "kind")?,
            retired: row["revoked"] == true
                || row["deprecated"] == true
                || !row["retired_at"].is_null(),
        };
        found.entry(field(&row, "id")?).or_default().push(object);
    }
    for objects in found.values_mut() {
        objects.sort_by(|a, b| a.concept_id.cmp(&b.concept_id));
    }
    Ok(found)
}

fn with<'a>(found: &'a BTreeMap<String, Vec<Object>>, id: Option<&str>) -> &'a [Object] {
    id.and_then(|id| found.get(id)).map_or(&[], Vec::as_slice)
}

/// For each of `records`, by its key, the ATT&CK object it is: the one with its STIX id; or
/// else the one of its kind with its ATT&CK id, the live one before a retired one; or else a
/// live one of another kind. A record that matches none is not in the answer.
pub async fn resolve(
    graph: &dyn GraphReader,
    records: &BTreeMap<String, Record>,
) -> Result<BTreeMap<String, Match>, DetectError> {
    let stix_ids = records.values().filter_map(|r| r.stix_id.as_deref());
    let attack_ids: BTreeSet<&str> = records
        .values()
        .filter_map(|r| r.attack_id.as_deref())
        .collect();
    let stix_ids = stix_ids.collect();
    let (by_stix, live, retired) = tokio::try_join!(
        objects(graph, "stix-id", &stix_ids),
        objects(graph, "attack-id", &attack_ids),
        objects(graph, "retired-attack-id", &attack_ids),
    )?;

    let mut matches = BTreeMap::new();
    for (key, record) in records {
        let by_id = record.attack_id.as_deref();
        let (live, retired) = (with(&live, by_id), with(&retired, by_id));
        let of_kind = |o: &&Object| id_kind(&o.kind) == id_kind(&record.kind);
        let found = with(&by_stix, record.stix_id.as_deref())
            .first()
            .map(|o| (o, How::StixId))
            .or_else(|| {
                let same = live.iter().chain(retired).find(of_kind);
                same.map(|o| (o, How::AttackId))
            })
            .or_else(|| live.first().map(|o| (o, How::OtherKind)));
        if let Some((object, how)) = found {
            let matched = Match {
                concept_id: object.concept_id.clone(),
                attack_id: object.attack_id.clone(),
                retired: object.retired,
                replaced_by: None,
                how,
            };
            matches.insert(key.clone(), matched);
        }
    }

    let gone: BTreeSet<String> = matches
        .values()
        .filter(|m| m.retired)
        .map(|m| m.concept_id.clone())
        .collect();
    if !gone.is_empty() {
        let replacements = replacements(graph, &gone, "cyber-object").await?;
        for matched in matches.values_mut().filter(|m| m.retired) {
            matched.replaced_by = replacements.get(&matched.concept_id).cloned();
        }
    }
    Ok(matches)
}

/// What the reply to an import of `content` as the source `name` says of it. An earlier import
/// under that name is not compared with.
pub async fn recognised(
    graph: &dyn GraphReader,
    name: &str,
    content: &Content,
) -> Result<Recognised, DetectError> {
    let (matches, elsewhere) = tokio::try_join!(
        resolve(graph, &content.records),
        in_other_sources(graph, name, &content.records),
    )?;

    let (mut unknown, mut other_kind) = (BTreeSet::new(), BTreeSet::new());
    let (mut retired, mut unmatched) = (BTreeSet::new(), BTreeSet::new());
    let mut out = Recognised::default();
    for (key, record) in &content.records {
        let matched = matches.get(key);
        match matched {
            None => unknown.extend(record.attack_id.clone()),
            Some(m) if m.how == How::OtherKind => other_kind.extend(record.attack_id.clone()),
            Some(m) if m.retired => {
                retired.extend(m.attack_id.clone().map(|attack_id| RetiredId {
                    attack_id,
                    replaced_by: m.replaced_by.clone().map(|r| r.attack_id),
                }))
            }
            Some(_) => {}
        }
        let Some(kind) = id_kind(&record.kind) else {
            continue;
        };
        if record.stub {
            match matched {
                Some(_) => out.stubs_in_attack += 1,
                None => unmatched.extend(record.stix_id.clone()),
            }
            continue;
        }
        let in_attack = matched.is_some_and(|m| m.how != How::OtherKind);
        if !in_attack && !elsewhere.contains(key) {
            match kind {
                "actor" => out.only_here.actors += 1,
                "campaign" => out.only_here.campaigns += 1,
                "software" => out.only_here.software += 1,
                "attack-pattern" => out.only_here.techniques += 1,
                _ => {}
            }
        }
    }
    out.unknown_attack_ids = Listed::of(&unknown);
    out.other_kind = Listed::of(&other_kind);
    out.unmatched_stubs = Listed::of(&unmatched);
    out.retired_attack_ids = retired.len();
    out.retired_first = retired.into_iter().take(MAX_LISTED).collect();
    Ok(out)
}

/// The keys of those of `records` that a source other than `name` holds or names, by STIX id
/// or by ATT&CK id and kind.
async fn in_other_sources(
    graph: &dyn GraphReader,
    name: &str,
    records: &BTreeMap<String, Record>,
) -> Result<BTreeSet<String>, DetectError> {
    let own = source_id(name);
    let stix_wanted: BTreeSet<&str> = records
        .values()
        .filter_map(|r| r.stix_id.as_deref())
        .collect();
    let attack_wanted: BTreeSet<&str> = records
        .values()
        .filter_map(|r| r.attack_id.as_deref())
        .collect();
    let (by_stix, by_attack) = tokio::try_join!(
        read_other_source_ids(graph, &own, "stix-id", stix_wanted),
        read_other_source_ids(graph, &own, "attack-id", attack_wanted),
    )?;
    Ok(records
        .iter()
        .filter(|(_, r)| {
            let stix = r.stix_id.clone().map(|id| (id, None));
            let attack = r.attack_id.clone().map(|id| (id, id_kind(&r.kind)));
            stix.is_some_and(|id| by_stix.contains(&id))
                || attack.is_some_and(|id| by_attack.contains(&id))
        })
        .map(|(key, _)| key.clone())
        .collect())
}

async fn read_other_source_ids(
    graph: &dyn GraphReader,
    own: &str,
    attr: &'static str,
    wanted: BTreeSet<&str>,
) -> Result<BTreeSet<(String, Option<&'static str>)>, DetectError> {
    let rows: Vec<Vec<&str>> = wanted.into_iter().map(|id| vec![id]).collect();
    let query = format!(
        "given $i: string; \
         match $a isa {attr}; $a == $i; \
         match $r isa intel-record, has $a; \
               intel-content (source: $s, record: $r); \
         fetch {{ \"id\": $a, \"kind\": $r.stix-kind, \"source\": $s.concept-id }};"
    );
    let mut held: BTreeSet<(String, Option<&'static str>)> = BTreeSet::new();
    for row in read_rows(graph, &query, &["i"], &rows).await? {
        if field(&row, "source")? != own {
            // A STIX id is one object's; an ATT&CK id is one object's of each kind.
            let kind = (attr == "attack-id")
                .then(|| field(&row, "kind"))
                .transpose()?;
            held.insert((field(&row, "id")?, kind.as_deref().and_then(id_kind)));
        }
    }
    Ok(held)
}

/// Refuses a database without ATT&CK's techniques, against which nothing could be matched. A
/// schema that does not define them is one.
pub async fn check_attack(graph: &dyn GraphReader) -> Result<(), DetectError> {
    let query = "match $t isa attack-pattern, has attack-id $a; limit 1; fetch { \"id\": $a };";
    let found = match read(graph, query, &[], &[]).await {
        Err(DetectError::Epistemic(EpistemicError::SchemaMismatch { .. })) => vec![],
        other => other?,
    };
    if found.is_empty() {
        return Err(DetectError::invalid(
            "database",
            "the database holds no ATT&CK techniques to match a source against; sync ATT&CK \
             into it first, with `gecko sync-stix`",
        ));
    }
    Ok(())
}

/// Refuses the name `name` when its bundle holds anything but the source, which a sync under
/// the name would delete. It names no type of this extension's schema, since it runs before
/// that is applied.
pub async fn check_bundle(graph: &dyn GraphReader, name: &str) -> Result<(), DetectError> {
    let id = source_id(name);
    let query = "given $n: string; \
                 match $b isa bundle, has bundle-name $bn; $bn == $n; \
                       containment (container: $b, member: $c); \
                       $c isa! $t, has concept-id $id; let $kind = label($t); \
                 fetch { \"id\": $id, \"kind\": $kind };";
    for row in read(graph, query, &["n"], &[&id]).await? {
        if field(&row, "id")? != id || field(&row, "kind")? != "intel-source" {
            return Err(DetectError::invalid(
                "source",
                format!(
                    "the bundle `{id}` holds documents, not a source, and they would be deleted; \
                     choose another name"
                ),
            ));
        }
    }
    Ok(())
}

/// The `marking` of a source's row.
pub(super) fn marking_of(row: &Value) -> Option<Marking> {
    match &row["marking"] {
        Value::Null => None,
        marking => Some(serde_json::from_value(marking.clone()).unwrap_or(Marking::Unknown)),
    }
}

/// Every source, by name.
pub async fn sources(graph: &dyn GraphReader) -> Result<Vec<IntelSourceRow>, DetectError> {
    let [records, statements, mentions] = [
        "intel-content (source: $s, record: $x);",
        "$x isa intel-statement, links (stated-by: $s);",
        "intel-content (source: $s, record: $r); $x isa intel-mention, links (naming: $r);",
    ]
    .map(|pattern| {
        format!(
            "match $s isa intel-source, has concept-id $c; {pattern} \
             reduce $n = count($x) groupby $c; fetch {{ \"id\": $c, \"count\": $n }};"
        )
    });
    let count = async |query: &str| -> Result<BTreeMap<String, usize>, DetectError> {
        let mut counts = BTreeMap::new();
        for row in read(graph, query, &[], &[]).await? {
            let count = row["count"].as_u64().ok_or_else(|| {
                DetectError::Malformed(format!("a source's row has no count: {row}"))
            })?;
            counts.insert(field(&row, "id")?, count as usize);
        }
        Ok(counts)
    };
    let query = "match $s isa intel-source, has concept-id $c; \
                 fetch { \"id\": $c, \"marking\": $s.tlp, \"imported_at\": $s.timestamp, \
                         \"retired_at\": $s.retired-at };";
    let (records, statements, mentions, source_rows) = tokio::try_join!(
        count(&records),
        count(&statements),
        count(&mentions),
        read(graph, query, &[], &[]),
    )?;
    let mut sources = Vec::new();
    for row in source_rows {
        let id = field(&row, "id")?;
        let of = |counts: &BTreeMap<String, usize>| counts.get(&id).copied().unwrap_or_default();
        sources.push(IntelSourceRow {
            name: source_name(&id).to_string(),
            marking: marking_of(&row),
            imported_at: datetime(&row, "imported_at")?,
            records: of(&records),
            statements: of(&statements),
            mentions: of(&mentions),
            retired: !row["retired_at"].is_null(),
        });
    }
    sources.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(sources)
}

/// Whether the source `name` is retired, or `None` when there is no such source.
pub async fn is_retired(graph: &dyn GraphReader, name: &str) -> Result<Option<bool>, DetectError> {
    let query = "given $i: string; \
                 match $s isa intel-source, has concept-id $c; $c == $i; \
                 fetch { \"retired_at\": $s.retired-at };";
    let rows = read(graph, query, &["i"], &[&source_id(name)]).await?;
    Ok(rows.first().map(|row| !row["retired_at"].is_null()))
}
