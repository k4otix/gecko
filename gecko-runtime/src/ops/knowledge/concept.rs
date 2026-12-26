//! One concept in full: its list row, content, metadata, verifications,
//! supersession, citations, links, hierarchy and linked beliefs, read in one read
//! transaction.

use std::num::NonZeroUsize;
use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use gecko_engine::db::TransactionReader;
use gecko_engine::db::router::DbError;
use gecko_engine::db::surface::belief_tier_surface;
use gecko_extension_api::{ActorId, GraphReader, GraphValue};
use gecko_ledger::reads::{self, LinkedBelief, ReadScope};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use super::concepts::{CONCEPT, ConceptRow, concept_row, row_fields};
use super::{datetime, optional_str, required};
use crate::Database;
use crate::error::RuntimeError;
use crate::ops::non_blank;
use crate::ops::playbooks::{PlaybookTimeout, first_program, playbook_timeout, sorted_list};

/// The most linked beliefs a concept detail carries.
pub const MAX_LINKED_BELIEFS: usize = 100;

/// [`MAX_LINKED_BELIEFS`] as the cap the linked-belief read takes.
const LINKED_BELIEF_CAP: NonZeroUsize =
    NonZeroUsize::new(MAX_LINKED_BELIEFS).expect("MAX_LINKED_BELIEFS is not zero");

/// Classifies a failed belief-tier surface read on the server at `address`: a
/// connection failure keeps its own class, and any other failure is a storage
/// error, since the surface queries are the runtime's own.
fn surface_error(err: DbError, address: &str, doing: &str) -> RuntimeError {
    match err {
        DbError::Unreachable(_) | DbError::Auth(_) | DbError::ConnectionConfig(_) => {
            RuntimeError::from_db(err, address, Some(doing))
        }
        other => RuntimeError::storage(doing, other),
    }
}

/// One OKF verified event: who confirmed the concept, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Verification {
    pub verified_by: String,
    pub verified_at: DateTime<Utc>,
}

/// What a citation cites: another concept, by id, or an external resource, as
/// written.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CitationTarget {
    Concept(String),
    External(String),
}

/// One citation a concept makes, with the OKF source signals it stores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Citation {
    pub target: CitationTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_last_modified: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_window_from: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_window_to: Option<DateTime<Utc>>,
    /// The text of the body link the citation came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_text: Option<String>,
}

impl Citation {
    /// Every field, the target first, then the source id and the link text, so a sort
    /// is total and keeps that order.
    #[allow(clippy::type_complexity)]
    fn sort_key(
        &self,
    ) -> (
        &CitationTarget,
        &Option<String>,
        &Option<String>,
        &Option<String>,
        &Option<String>,
        &Option<i64>,
        &Option<DateTime<Utc>>,
        &Option<DateTime<Utc>>,
        &Option<DateTime<Utc>>,
    ) {
        (
            &self.target,
            &self.source_id,
            &self.link_text,
            &self.source_title,
            &self.source_author,
            &self.usage_count,
            &self.source_last_modified,
            &self.usage_window_from,
            &self.usage_window_to,
        )
    }
}

impl Ord for Citation {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for Citation {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// One end of a `concept-link`: the concept at the other end, and the link's text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConceptLink {
    pub concept_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_text: Option<String>,
}

/// One concept in full, every list sorted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConceptDetail {
    pub database: String,
    /// The actor the read ran as.
    pub actor: String,
    #[serde(flatten)]
    pub row: ConceptRow,
    /// Its whole markdown body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Its code blocks, sorted.
    pub code_blocks: Vec<String>,
    /// The program `gecko run` executes, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// The host-capability scopes it grants, sorted.
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hash: Option<String>,
    /// The actor that produced its current content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_by: Option<String>,
    #[serde(flatten)]
    pub timeout: PlaybookTimeout,
    /// Its `metadata-json`, when that parses as a JSON object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Map<String, Json>>,
    /// Its `metadata-json` as stored, when that does not parse as a JSON object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_raw: Option<String>,
    /// Its verification events, by `verified_at` then `verified_by`.
    pub verifications: Vec<Verification>,
    /// The concepts that replace it.
    pub superseded_by: Vec<String>,
    /// The concepts it replaces, at most [`MAX_CONCEPT_EDGES`], first by concept id.
    pub supersedes: Vec<String>,
    /// Whether more concepts are replaced by it than are listed.
    pub supersedes_truncated: bool,
    /// The citations it makes: concept targets first, then external, each by target,
    /// then by `source_id`, then by `link_text`.
    pub citations: Vec<Citation>,
    /// The concepts citing it, at most [`MAX_CONCEPT_EDGES`], first by concept id.
    pub cited_by: Vec<String>,
    /// Whether more concepts cite it than are listed.
    pub cited_by_truncated: bool,
    /// Its links to other concepts, by `concept_id` then `link_text`.
    pub links_out: Vec<ConceptLink>,
    /// The links to it from other concepts, by `concept_id` then `link_text`, at most
    /// [`MAX_CONCEPT_EDGES`].
    pub links_in: Vec<ConceptLink>,
    /// Whether more distinct links to it exist than are listed.
    pub links_in_truncated: bool,
    pub parents: Vec<String>,
    /// The concepts directly beneath it, at most [`MAX_CONCEPT_EDGES`], first by
    /// concept id.
    pub children: Vec<String>,
    /// Whether more concepts are beneath it than are listed.
    pub children_truncated: bool,
    /// The beliefs visible to the actor linked to it by a belief-tier relation, newest
    /// first by id, at most [`MAX_LINKED_BELIEFS`].
    pub linked_beliefs: Vec<LinkedBelief>,
    /// Whether more linked beliefs are visible than are listed.
    pub linked_beliefs_truncated: bool,
}

/// A concept's document: everything a [`ConceptDetail`] carries but the database,
/// the actor and the linked beliefs, every list sorted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConceptDoc {
    #[serde(flatten)]
    pub row: ConceptRow,
    /// Its whole markdown body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Its code blocks, sorted.
    pub code_blocks: Vec<String>,
    /// The program `gecko run` executes, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// The host-capability scopes it grants, sorted.
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hash: Option<String>,
    /// The actor that produced its current content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_by: Option<String>,
    #[serde(flatten)]
    pub timeout: PlaybookTimeout,
    /// Its `metadata-json`, when that parses as a JSON object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Map<String, Json>>,
    /// Its `metadata-json` as stored, when that does not parse as a JSON object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_raw: Option<String>,
    /// Its verification events, by `verified_at` then `verified_by`.
    pub verifications: Vec<Verification>,
    /// The concepts that replace it.
    pub superseded_by: Vec<String>,
    /// The concepts it replaces, at most [`MAX_CONCEPT_EDGES`], first by concept id.
    pub supersedes: Vec<String>,
    /// Whether more concepts are replaced by it than are listed.
    pub supersedes_truncated: bool,
    /// The citations it makes: concept targets first, then external, each by target,
    /// then by `source_id`, then by `link_text`.
    pub citations: Vec<Citation>,
    /// The concepts citing it, at most [`MAX_CONCEPT_EDGES`], first by concept id.
    pub cited_by: Vec<String>,
    /// Whether more concepts cite it than are listed.
    pub cited_by_truncated: bool,
    /// Its links to other concepts, by `concept_id` then `link_text`.
    pub links_out: Vec<ConceptLink>,
    /// The links to it from other concepts, by `concept_id` then `link_text`, at most
    /// [`MAX_CONCEPT_EDGES`].
    pub links_in: Vec<ConceptLink>,
    /// Whether more distinct links to it exist than are listed.
    pub links_in_truncated: bool,
    pub parents: Vec<String>,
    /// The concepts directly beneath it, at most [`MAX_CONCEPT_EDGES`], first by
    /// concept id.
    pub children: Vec<String>,
    /// Whether more concepts are beneath it than are listed.
    pub children_truncated: bool,
}

/// The `fetch` stage of the detail read over `$c`. A citation target's concept id is a
/// sub-query of its own: the target may be an external resource, which owns no
/// `concept-id`.
fn detail_fetch() -> &'static str {
    static TEXT: LazyLock<String> = LazyLock::new(|| {
        format!(
            r#"fetch {{
{row},
  "body": $c.body,
  "code": [ $c.code-block ],
  "engine": $c.engine,
  "scopes": [ $c.scope ],
  "resource_uri": $c.resource-uri,
  "timestamp": $c.timestamp,
  "synced_at": $c.synced-at,
  "file_hash": $c.file-hash,
  "metadata": $c.metadata-json,
  "generated_by": $c.generated-by,
  "timeout": [ $c.timeout-ms ],
  "verifications": [ match $v isa verification, links (verified-concept: $c),
                       has verified-by $vb, has verified-at $va;
                     fetch {{ "by": $vb, "at": $va }}; ],
  "superseded_by": [ match $so isa concept-supersession,
                       links (superseded-concept: $c, replacing-concept: $sr);
                       $sr has concept-id $srid; fetch {{ "id": $srid }}; ],
  "citations": [ match $ci isa citation, links (citing-concept: $c, cited-resource: $ct);
    fetch {{
        "url": [ match $ct has target-url $ctu; fetch {{ "u": $ctu }}; ],
        "concept": [ match $ct has concept-id $ctid; fetch {{ "id": $ctid }}; ],
        "link_text": $ci.link-text,
        "source_id": $ci.source-id, "source_title": $ci.source-title,
        "source_author": $ci.source-author, "usage_count": $ci.usage-count,
        "source_last_modified": $ci.source-last-modified,
        "usage_window_from": $ci.usage-window-from,
        "usage_window_to": $ci.usage-window-to
    }}; ],
  "links_out": [ match $lo isa concept-link, links (source: $c, target: $lot);
                 $lot has concept-id $lotid;
                 fetch {{ "id": $lotid, "text": $lo.link-text }}; ],
  "parents": [ match $hp isa hierarchy, links (parent: $hpc, child: $c);
               $hpc has concept-id $hpid; fetch {{ "id": $hpid }}; ]
}};"#,
            row = row_fields()
        )
    });
    &TEXT
}

/// The most entries each of a concept's inbound lists (`links_in`, `cited_by`,
/// `children`, `supersedes`) carries.
pub const MAX_CONCEPT_EDGES: usize = 100;

/// [`MAX_CONCEPT_EDGES`] as the cap the inbound reads take.
const CONCEPT_EDGE_CAP: NonZeroUsize =
    NonZeroUsize::new(MAX_CONCEPT_EDGES).expect("MAX_CONCEPT_EDGES is not zero");

/// An inbound list of concept ids, each entry written by another concept's file.
#[derive(Debug, Clone, Copy)]
enum Inbound {
    /// The concepts citing it.
    CitedBy,
    /// The concepts directly beneath it.
    Children,
    /// The concepts it replaces.
    Supersedes,
}

/// A read over `$c`, the concept whose id is `$id`, returning the distinct ids
/// `var` that `pattern` binds, ascending, at most one past [`MAX_CONCEPT_EDGES`]. The
/// `groupby` makes the ids distinct before the `limit`, so two edges from one
/// concept take one place.
fn distinct_ids(pattern: &str, var: &str) -> String {
    format!(
        "given $id: string;\n\
         match $c isa concept, has concept-id $cid; $cid == $id;\n{pattern}\n\
         reduce $n = count groupby {var};\n\
         sort {var} asc; limit {limit};\n\
         fetch {{ \"id\": {var} }};",
        limit = MAX_CONCEPT_EDGES + 1
    )
}

/// The ids of the concepts on the other end of `list`, read by [`distinct_ids`].
fn inbound_ids_query(list: Inbound) -> &'static str {
    static CITED_BY: LazyLock<String> = LazyLock::new(|| {
        distinct_ids(
            "$cb isa citation, links (citing-concept: $cs, cited-resource: $c);\n\
             $cs has concept-id $csid;",
            "$csid",
        )
    });
    static CHILDREN: LazyLock<String> = LazyLock::new(|| {
        distinct_ids(
            "$hc isa hierarchy, links (parent: $c, child: $hcc);\n\
             $hcc has concept-id $hcid;",
            "$hcid",
        )
    });
    static SUPERSEDES: LazyLock<String> = LazyLock::new(|| {
        distinct_ids(
            "$si isa concept-supersession, links (superseded-concept: $sd, replacing-concept: $c);\n\
             $sd has concept-id $sdid;",
            "$sdid",
        )
    });
    match list {
        Inbound::CitedBy => &CITED_BY,
        Inbound::Children => &CHILDREN,
        Inbound::Supersedes => &SUPERSEDES,
    }
}

/// The pattern binding `$lisid`, the id of a concept linking to `$c`.
const LINKS_IN: &str = "$li isa concept-link, links (source: $lis, target: $c);\n\
                        $lis has concept-id $lisid;";

/// The ids of the concepts linking to the concept, read by [`distinct_ids`].
fn links_in_sources_query() -> &'static str {
    static TEXT: LazyLock<String> = LazyLock::new(|| distinct_ids(LINKS_IN, "$lisid"));
    &TEXT
}

/// The links to the concept from the concepts whose id is at most `$last`: the
/// sources [`links_in_sources_query`] kept, since it read them in ascending order.
fn links_in_query() -> &'static str {
    static TEXT: LazyLock<String> = LazyLock::new(|| {
        format!(
            "given $id: string, $last: string;\n\
             match $c isa concept, has concept-id $cid; $cid == $id;\n{LINKS_IN}\n\
             $lisid <= $last;\n\
             fetch {{ \"id\": $lisid, \"text\": $li.link-text }};"
        )
    });
    &TEXT
}

/// A list cut at a cap, and whether it left an entry out.
#[derive(Debug, Clone, PartialEq)]
struct Capped<T> {
    items: Vec<T>,
    truncated: bool,
}

impl<T> Default for Capped<T> {
    fn default() -> Self {
        Capped {
            items: Vec::new(),
            truncated: false,
        }
    }
}

/// The first `cap` of the sorted, distinct `ids`.
fn capped_ids(mut ids: Vec<String>, cap: NonZeroUsize) -> Capped<String> {
    let truncated = ids.len() > cap.get();
    ids.truncate(cap.get());
    Capped {
        items: ids,
        truncated,
    }
}

/// The first `cap` of the sorted, distinct `entries` read from the kept sources;
/// `more_sources` says whether a source was left out before they were read.
fn capped_links(
    more_sources: bool,
    mut entries: Vec<ConceptLink>,
    cap: NonZeroUsize,
) -> Capped<ConceptLink> {
    let truncated = more_sources || entries.len() > cap.get();
    entries.truncate(cap.get());
    Capped {
        items: entries,
        truncated,
    }
}

/// The last of the ascending source `ids` kept under `cap`, and whether more were
/// read than the cap keeps; `None` when there are none, so no links are read.
fn last_kept(ids: &[String], cap: NonZeroUsize) -> Option<(&str, bool)> {
    let kept = ids.get(..cap.get()).unwrap_or(ids);
    kept.last()
        .map(|last| (last.as_str(), ids.len() > cap.get()))
}

/// The list `field` of the `noun` document `doc`: absent or null is empty; anything
/// but an array is an internal error naming the field.
fn items<'a>(doc: &'a Json, field: &str, noun: &str) -> Result<&'a [Json], RuntimeError> {
    match doc.get(field) {
        None | Some(Json::Null) => Ok(&[]),
        Some(Json::Array(items)) => Ok(items),
        Some(other) => Err(RuntimeError::Internal {
            message: format!("{noun} field `{field}` is not a list: {other}"),
            source: None,
        }),
    }
}

/// The ids of the `{ "id": … }` documents of the list `field`, sorted.
fn ids(doc: &Json, field: &str) -> Result<Vec<String>, RuntimeError> {
    sorted_list(doc, field, CONCEPT, |d| d.get("id").and_then(Json::as_str))
}

/// The `metadata-json` text as an object, or as the raw text when it is not one.
fn metadata(raw: Option<String>) -> (Option<serde_json::Map<String, Json>>, Option<String>) {
    match raw {
        None => (None, None),
        Some(text) => match serde_json::from_str::<Json>(&text) {
            Ok(Json::Object(map)) => (Some(map), None),
            _ => (None, Some(text)),
        },
    }
}

/// The citation document `doc` of [`detail_fetch`].
fn citation(doc: &Json) -> Result<Citation, RuntimeError> {
    let first = |field: &str, key: &str| -> Result<Option<String>, RuntimeError> {
        match items(doc, field, "citation")?.first() {
            None => Ok(None),
            Some(d) => {
                required(d, key, "citation target", Json::as_str).map(|s| Some(s.to_string()))
            }
        }
    };
    let target = match (first("concept", "id")?, first("url", "u")?) {
        (Some(id), _) => CitationTarget::Concept(id),
        (None, Some(url)) => CitationTarget::External(url),
        (None, None) => {
            return Err(RuntimeError::Internal {
                message: format!("citation without a concept or external target: {doc}"),
                source: None,
            });
        }
    };
    let usage_count = match doc.get("usage_count") {
        None | Some(Json::Null) => None,
        Some(v) => Some(v.as_i64().ok_or_else(|| RuntimeError::Internal {
            message: format!("citation field `usage_count` is not an integer: {v}"),
            source: None,
        })?),
    };
    Ok(Citation {
        target,
        source_id: optional_str(doc, "source_id", "citation")?,
        source_title: optional_str(doc, "source_title", "citation")?,
        source_author: optional_str(doc, "source_author", "citation")?,
        usage_count,
        source_last_modified: datetime(doc, "source_last_modified")?,
        usage_window_from: datetime(doc, "usage_window_from")?,
        usage_window_to: datetime(doc, "usage_window_to")?,
        link_text: optional_str(doc, "link_text", "citation")?,
    })
}

/// The `{ "id", "text" }` link documents of the list `field`, sorted.
fn links(doc: &Json, field: &str) -> Result<Vec<ConceptLink>, RuntimeError> {
    let mut out = items(doc, field, CONCEPT)?
        .iter()
        .map(|d| {
            Ok(ConceptLink {
                concept_id: required(d, "id", "concept link", Json::as_str)?.to_string(),
                link_text: optional_str(d, "text", "concept link")?,
            })
        })
        .collect::<Result<Vec<_>, RuntimeError>>()?;
    out.sort_by(|a, b| (&a.concept_id, &a.link_text).cmp(&(&b.concept_id, &b.link_text)));
    // A `{ concept_id, link_text? }` entry cannot show how many links it stands
    // for, so equal entries collapse into one.
    out.dedup();
    Ok(out)
}

/// A concept's four inbound lists, each cut at [`MAX_CONCEPT_EDGES`].
#[derive(Debug, Clone, Default, PartialEq)]
struct InboundLists {
    cited_by: Capped<String>,
    children: Capped<String>,
    supersedes: Capped<String>,
    links_in: Capped<ConceptLink>,
}

/// The document `doc` of [`detail_fetch`] as a [`ConceptDoc`] with the `inbound`
/// lists, `is_stale` judged against `now`.
fn concept_doc(
    doc: &Json,
    inbound: InboundLists,
    now: DateTime<Utc>,
) -> Result<ConceptDoc, RuntimeError> {
    let row = concept_row(doc, now)?;
    let mut verifications = items(doc, "verifications", CONCEPT)?
        .iter()
        .map(|v| {
            Ok(Verification {
                verified_by: required(v, "by", "verification", Json::as_str)?.to_string(),
                verified_at: datetime(v, "at")?.ok_or_else(|| RuntimeError::Internal {
                    message: format!("verification without `at`: {v}"),
                    source: None,
                })?,
            })
        })
        .collect::<Result<Vec<_>, RuntimeError>>()?;
    verifications
        .sort_by(|a, b| (a.verified_at, &a.verified_by).cmp(&(b.verified_at, &b.verified_by)));
    let mut citations = items(doc, "citations", CONCEPT)?
        .iter()
        .map(citation)
        .collect::<Result<Vec<_>, _>>()?;
    citations.sort();
    let (metadata, metadata_raw) = metadata(optional_str(doc, "metadata", CONCEPT)?);
    Ok(ConceptDoc {
        body: optional_str(doc, "body", CONCEPT)?,
        code_blocks: sorted_list(doc, "code", CONCEPT, Json::as_str)?,
        program: first_program(doc.get("code")),
        engine: optional_str(doc, "engine", CONCEPT)?,
        scopes: sorted_list(doc, "scopes", CONCEPT, Json::as_str)?,
        resource_uri: optional_str(doc, "resource_uri", CONCEPT)?,
        timestamp: datetime(doc, "timestamp")?,
        synced_at: datetime(doc, "synced_at")?,
        file_hash: optional_str(doc, "file_hash", CONCEPT)?,
        generated_by: optional_str(doc, "generated_by", CONCEPT)?,
        timeout: playbook_timeout(&row.concept_id, doc.get("timeout")),
        metadata,
        metadata_raw,
        verifications,
        superseded_by: ids(doc, "superseded_by")?,
        supersedes: inbound.supersedes.items,
        citations,
        cited_by: inbound.cited_by.items,
        cited_by_truncated: inbound.cited_by.truncated,
        links_out: links(doc, "links_out")?,
        links_in: inbound.links_in.items,
        links_in_truncated: inbound.links_in.truncated,
        parents: ids(doc, "parents")?,
        children: inbound.children.items,
        children_truncated: inbound.children.truncated,
        supersedes_truncated: inbound.supersedes.truncated,
        row,
    })
}

impl ConceptDetail {
    /// The detail of `doc` in `database`, read as `actor`, with no linked beliefs.
    fn from_doc(database: String, actor: String, doc: ConceptDoc) -> ConceptDetail {
        let ConceptDoc {
            row,
            body,
            code_blocks,
            program,
            engine,
            scopes,
            resource_uri,
            timestamp,
            synced_at,
            file_hash,
            generated_by,
            timeout,
            metadata,
            metadata_raw,
            verifications,
            superseded_by,
            supersedes,
            supersedes_truncated,
            citations,
            cited_by,
            cited_by_truncated,
            links_out,
            links_in,
            links_in_truncated,
            parents,
            children,
            children_truncated,
        } = doc;
        ConceptDetail {
            database,
            actor,
            row,
            body,
            code_blocks,
            program,
            engine,
            scopes,
            resource_uri,
            timestamp,
            synced_at,
            file_hash,
            generated_by,
            timeout,
            metadata,
            metadata_raw,
            verifications,
            superseded_by,
            supersedes,
            supersedes_truncated,
            citations,
            cited_by,
            cited_by_truncated,
            links_out,
            links_in,
            links_in_truncated,
            parents,
            children,
            children_truncated,
            linked_beliefs: Vec::new(),
            linked_beliefs_truncated: false,
        }
    }
}

impl Database {
    /// The document of the concept `id`, retired or not, read on `reader`, `is_stale`
    /// judged against `now`; `None` when no concept has that id.
    pub(crate) async fn concept_doc_on(
        &self,
        reader: &TransactionReader,
        id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ConceptDoc>, RuntimeError> {
        let doing = "reading a concept";
        let tql = format!(
            "given $id: string;\n\
             match $c isa concept, has concept-id $cid; $cid == $id;\n\
             $c isa! $t; let $et = label($t);\n{}",
            detail_fetch()
        );
        let docs = reader
            .read(
                &tql,
                &["id".to_string()],
                &[GraphValue::String(id.to_string())],
            )
            .await
            .map_err(|e| self.read_error(e, doing))?;
        match docs.as_slice() {
            [] => Ok(None),
            [doc] => {
                let inbound = self.inbound(reader, id).await?;
                concept_doc(doc, inbound, now).map(Some)
            }
            _ => Err(RuntimeError::Internal {
                message: format!("concept `{id}` matched {} documents", docs.len()),
                source: None,
            }),
        }
    }

    /// The `{ "id" }` or `{ "id", "text" }` documents `query` reads on `reader` with
    /// `params`, as the list `"l"` of one document, so [`ids`] and [`links`] parse it.
    async fn inbound_docs(
        &self,
        reader: &TransactionReader,
        query: &str,
        params: &[(&str, &str)],
    ) -> Result<Json, RuntimeError> {
        let (vars, row): (Vec<String>, Vec<GraphValue>) = params
            .iter()
            .map(|(k, v)| (k.to_string(), GraphValue::String(v.to_string())))
            .unzip();
        let docs = reader
            .read(query, &vars, &row)
            .await
            .map_err(|e| self.read_error(e, "reading a concept"))?;
        Ok(Json::Object(serde_json::Map::from_iter([(
            "l".to_string(),
            Json::Array(docs),
        )])))
    }

    /// The inbound lists of the concept `id`, read on `reader`, each cut at
    /// [`MAX_CONCEPT_EDGES`].
    async fn inbound(
        &self,
        reader: &TransactionReader,
        id: &str,
    ) -> Result<InboundLists, RuntimeError> {
        let by_id = [("id", id)];
        let mut lists = Vec::with_capacity(3);
        for list in [Inbound::CitedBy, Inbound::Children, Inbound::Supersedes] {
            let doc = self
                .inbound_docs(reader, inbound_ids_query(list), &by_id)
                .await?;
            lists.push(capped_ids(ids(&doc, "l")?, CONCEPT_EDGE_CAP));
        }
        let [cited_by, children, supersedes]: [Capped<String>; 3] =
            lists.try_into().expect("three lists");

        let doc = self
            .inbound_docs(reader, links_in_sources_query(), &by_id)
            .await?;
        let sources = ids(&doc, "l")?;
        let links_in = match last_kept(&sources, CONCEPT_EDGE_CAP) {
            None => Capped::default(),
            Some((last, more_sources)) => {
                let doc = self
                    .inbound_docs(reader, links_in_query(), &[("id", id), ("last", last)])
                    .await?;
                capped_links(more_sources, links(&doc, "l")?, CONCEPT_EDGE_CAP)
            }
        };
        Ok(InboundLists {
            cited_by,
            children,
            supersedes,
            links_in,
        })
    }

    /// The concept `id` in full, retired or not, read in one read transaction.
    pub async fn concept(&self, id: &str) -> Result<ConceptDetail, RuntimeError> {
        non_blank("id", id)?;
        let doing = "reading a concept";
        let now = Utc::now();
        let mut db = self.inner.router(&self.name);
        let handle = db
            .graph_handle()
            .await
            .map_err(|e| self.inner.db_error(e, Some(doing)))?;
        let reader = TransactionReader::open(handle.clone())
            .await
            .map_err(|e| self.inner.db_error(e, Some(doing)))?;
        let doc = self
            .concept_doc_on(&reader, id, now)
            .await?
            .ok_or_else(|| RuntimeError::NotFound {
                resource: "concept".to_string(),
                id: id.to_string(),
                message: format!("concept `{id}` not found"),
            })?;
        let mut detail =
            ConceptDetail::from_doc(self.name.clone(), self.actor.as_str().to_string(), doc);
        let doing = "reading linked beliefs";
        // The surface is schema, not data, so it is read in its own transaction.
        let surface = async {
            let tx = handle.begin_read().await?;
            belief_tier_surface(&tx, &gecko_ledger::TIER_ROOTS).await
        }
        .await
        .map_err(|e| {
            self.inner
                .with_mode(surface_error(e, &self.inner.address, doing))
        })?;
        let actor = ActorId::new(self.actor.as_str());
        let scope = ReadScope::new(&reader, &actor, now);
        let linked = reads::linked_beliefs(&scope, id, &surface.relations, LINKED_BELIEF_CAP)
            .await
            .map_err(|e| self.read_error(e, doing))?;
        detail.linked_beliefs = linked.beliefs;
        detail.linked_beliefs_truncated = linked.truncated;
        Ok(detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_failed_surface_read_is_a_storage_error_unless_the_server_is_lost() {
        let doing = "reading linked beliefs";
        for err in [
            DbError::Query("refused".into()),
            DbError::Schema("refused".into()),
            DbError::Transaction("refused".into()),
        ] {
            let mapped = surface_error(err, "localhost:1729", doing);
            assert!(matches!(mapped, RuntimeError::Storage { .. }), "{mapped:?}");
            assert!(mapped.to_string().starts_with(doing), "{mapped}");
        }
        assert!(matches!(
            surface_error(DbError::Unreachable("gone".into()), "x", doing),
            RuntimeError::TypeDbUnreachable { .. }
        ));
        assert!(matches!(
            surface_error(DbError::Auth("denied".into()), "x", doing),
            RuntimeError::TypeDbAuthFailed { .. }
        ));
        assert!(matches!(
            surface_error(DbError::ConnectionConfig("bad".into()), "x", doing),
            RuntimeError::TypeDbConnectionConfig { .. }
        ));
    }

    #[test]
    fn detail_fetch_names_every_section() {
        let now = detail_fetch();
        for label in [
            "verification",
            "concept-supersession",
            "source-id",
            "generated-by",
            "timeout-ms",
            "has concept-id $ctid",
        ] {
            assert!(now.contains(label), "{label}: {now}");
        }
    }

    #[test]
    fn detail_fetch_reads_no_inbound_list() {
        for gone in [
            "\"cited_by\"",
            "\"links_in\"",
            "\"children\"",
            "\"supersedes\"",
        ] {
            assert!(!detail_fetch().contains(gone), "{gone}");
        }
        for kept in [
            "\"links_out\"",
            "\"parents\"",
            "\"citations\"",
            "\"superseded_by\"",
        ] {
            assert!(detail_fetch().contains(kept), "{kept}");
        }
    }

    #[test]
    fn metadata_is_an_object_or_raw() {
        assert!(metadata(Some(r#"{"a":1}"#.into())).0.is_some());
        for raw in ["not json", "[1,2]", "\"s\"", "null"] {
            assert_eq!(metadata(Some(raw.into())), (None, Some(raw.to_string())));
        }
        assert_eq!(metadata(None), (None, None));
    }

    #[test]
    fn citations_read_their_target_and_signals() {
        let c = citation(&json!({
            "concept": [{ "id": "kb/b" }], "url": [], "link_text": null, "usage_count": 3
        }))
        .unwrap();
        assert_eq!(c.target, CitationTarget::Concept("kb/b".into()));
        assert_eq!(c.usage_count, Some(3));
        let e = citation(&json!({ "url": [{ "u": "https://x" }], "link_text": "X" })).unwrap();
        assert_eq!(e.target, CitationTarget::External("https://x".into()));
        assert_eq!(e.link_text.as_deref(), Some("X"));
        for bad in [
            json!({ "url": [] }),
            json!({ "url": [{ "u": "x" }], "usage_count": "many" }),
            json!({ "url": "x" }),
        ] {
            assert!(
                matches!(citation(&bad), Err(RuntimeError::Internal { .. })),
                "{bad}"
            );
        }
        assert!(
            CitationTarget::Concept("z".into()) < CitationTarget::External("a".into()),
            "concept targets sort first"
        );
    }

    #[test]
    fn detail_sorts_every_list() {
        let now = Utc::now();
        let d = concept_doc(
            &json!({
                "id": "kb/a", "entity_type": "concept", "programs": 1,
                "code": ["b", " ", "a"],
                "scopes": ["z", "a"],
                "verifications": [
                    { "by": "y", "at": "2026-01-02T00:00:00" },
                    { "by": "x", "at": "2026-01-02T00:00:00" },
                    { "by": "z", "at": "2026-01-01T00:00:00" }
                ],
                "citations": [
                    { "url": [{ "u": "https://b" }] },
                    { "url": [{ "u": "https://a" }], "source_id": "2" },
                    { "url": [{ "u": "https://a" }], "source_id": "1" },
                    { "url": [], "concept": [{ "id": "kb/z" }] }
                ],
                "links_out": [ { "id": "kb/b", "text": "y" }, { "id": "kb/b", "text": "x" },
                               { "id": "kb/a", "text": null } ],
                "parents": [{ "id": "p2" }, { "id": "p1" }],
                "timeout": [250]
            }),
            InboundLists {
                cited_by: Capped {
                    items: vec!["kb/z".into()],
                    truncated: true,
                },
                ..InboundLists::default()
            },
            now,
        )
        .unwrap();
        assert_eq!(d.code_blocks, [" ", "a", "b"]);
        assert_eq!(d.program.as_deref(), Some("b"));
        assert_eq!(d.scopes, ["a", "z"]);
        let by: Vec<&str> = d
            .verifications
            .iter()
            .map(|v| v.verified_by.as_str())
            .collect();
        assert_eq!(by, ["z", "x", "y"]);
        let targets: Vec<(CitationTarget, Option<String>)> = d
            .citations
            .iter()
            .map(|c| (c.target.clone(), c.source_id.clone()))
            .collect();
        assert_eq!(
            targets,
            [
                (CitationTarget::Concept("kb/z".into()), None),
                (
                    CitationTarget::External("https://a".into()),
                    Some("1".into())
                ),
                (
                    CitationTarget::External("https://a".into()),
                    Some("2".into())
                ),
                (CitationTarget::External("https://b".into()), None),
            ]
        );
        let out: Vec<(&str, Option<&str>)> = d
            .links_out
            .iter()
            .map(|l| (l.concept_id.as_str(), l.link_text.as_deref()))
            .collect();
        assert_eq!(
            out,
            [("kb/a", None), ("kb/b", Some("x")), ("kb/b", Some("y"))]
        );
        assert_eq!(d.parents, ["p1", "p2"]);
        assert_eq!(d.timeout, PlaybookTimeout::Valid(250));
        assert!(d.supersedes.is_empty() && !d.supersedes_truncated);
        assert_eq!(d.cited_by, ["kb/z"]);
        assert!(d.cited_by_truncated);
    }

    #[test]
    fn citations_tie_break_on_link_text_and_entry_errors_name_the_entry() {
        let doc = |citations: Json, links: Json| {
            json!({ "id": "kb/a", "entity_type": "concept", "programs": 0,
                    "citations": citations, "links_out": links })
        };
        let d = concept_doc(
            &doc(
                json!([{ "url": [{ "u": "https://a" }], "link_text": "b" },
                       { "url": [{ "u": "https://a" }], "link_text": "a" }]),
                json!([]),
            ),
            InboundLists::default(),
            Utc::now(),
        )
        .unwrap();
        let texts: Vec<Option<&str>> = d.citations.iter().map(|c| c.link_text.as_deref()).collect();
        assert_eq!(texts, [Some("a"), Some("b")]);
        let message = |r: Result<ConceptDoc, RuntimeError>| match r {
            Err(RuntimeError::Internal { message, .. }) => message,
            other => panic!("expected Internal, got {other:?}"),
        };
        let bad_link = message(concept_doc(
            &doc(json!([]), json!([{ "id": 1 }])),
            InboundLists::default(),
            Utc::now(),
        ));
        assert!(
            bad_link.starts_with("concept link field `id`"),
            "{bad_link}"
        );
        let bad_citation = message(concept_doc(
            &doc(json!([{ "url": "x" }]), json!([])),
            InboundLists::default(),
            Utc::now(),
        ));
        assert!(
            bad_citation.starts_with("citation field `url`"),
            "{bad_citation}"
        );
    }

    /// `s` with every run of whitespace collapsed to one space.
    fn squash(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn cap(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap()
    }

    fn strings(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    fn link(id: &str, text: &str) -> ConceptLink {
        ConceptLink {
            concept_id: id.into(),
            link_text: Some(text.into()),
        }
    }

    #[test]
    fn inbound_queries_are_distinct_sorted_and_limited() {
        let limit = format!("limit {};", MAX_CONCEPT_EDGES + 1);
        // The distinct id is what is grouped, sorted and fetched.
        for (q, var) in [
            (inbound_ids_query(Inbound::CitedBy), "$csid"),
            (inbound_ids_query(Inbound::Children), "$hcid"),
            (inbound_ids_query(Inbound::Supersedes), "$sdid"),
            (links_in_sources_query(), "$lisid"),
        ] {
            let line = format!("groupby {var}; sort {var} asc; {limit}");
            assert!(squash(q).contains(&line), "{line}: {q}");
            assert!(q.contains(&format!("\"id\": {var}")), "{q}");
            assert!(q.contains("given $id: string;"), "{q}");
        }
        for (list, roles) in [
            (
                Inbound::CitedBy,
                "citation, links (citing-concept: $cs, cited-resource: $c)",
            ),
            (
                Inbound::Children,
                "hierarchy, links (parent: $c, child: $hcc)",
            ),
            (
                Inbound::Supersedes,
                "concept-supersession, links (superseded-concept: $sd, replacing-concept: $c)",
            ),
        ] {
            let q = inbound_ids_query(list);
            assert!(squash(q).contains(roles), "{roles}: {q}");
        }
        assert!(
            squash(links_in_sources_query())
                .contains("concept-link, links (source: $lis, target: $c)"),
            "{}",
            links_in_sources_query()
        );
    }

    #[test]
    fn links_in_step_two_reads_only_the_kept_sources() {
        let q = links_in_query();
        assert!(q.contains("$lisid <= $last"), "{q}");
        assert!(q.contains("given $id: string, $last: string;"), "{q}");
        assert!(
            squash(q).contains("concept-link, links (source: $lis, target: $c)"),
            "{q}"
        );
        assert!(q.contains("\"text\": $li.link-text"), "{q}");
        assert!(!q.contains("limit"), "{q}");
    }

    #[test]
    fn capped_ids_flags_only_past_the_cap() {
        let c = capped_ids(strings(&["a", "b"]), cap(2));
        assert_eq!((c.items, c.truncated), (strings(&["a", "b"]), false));
        let c = capped_ids(strings(&["a", "b", "c"]), cap(2));
        assert_eq!((c.items, c.truncated), (strings(&["a", "b"]), true));
        let c = capped_ids(Vec::new(), cap(2));
        assert_eq!((c.items, c.truncated), (Vec::<String>::new(), false));
        let ids: Vec<String> = (0..=MAX_CONCEPT_EDGES).map(|i| format!("{i:03}")).collect();
        let c = capped_ids(ids[..MAX_CONCEPT_EDGES].to_vec(), CONCEPT_EDGE_CAP);
        assert_eq!((c.items.len(), c.truncated), (MAX_CONCEPT_EDGES, false));
        let c = capped_ids(ids.clone(), CONCEPT_EDGE_CAP);
        assert_eq!(c.items, ids[..MAX_CONCEPT_EDGES]);
        assert!(c.truncated);
    }

    #[test]
    fn capped_links_flags_extra_entries_from_kept_sources() {
        let c = capped_links(
            false,
            vec![link("a", "x"), link("b", "x"), link("b", "y")],
            cap(2),
        );
        assert_eq!(
            (c.items, c.truncated),
            (vec![link("a", "x"), link("b", "x")], true)
        );
        let c = capped_links(false, vec![link("a", "x"), link("b", "x")], cap(2));
        assert_eq!(
            (c.items, c.truncated),
            (vec![link("a", "x"), link("b", "x")], false)
        );
        let c = capped_links(true, vec![link("a", "x"), link("b", "x")], cap(2));
        assert_eq!(
            (c.items, c.truncated),
            (vec![link("a", "x"), link("b", "x")], true)
        );
    }

    #[test]
    fn last_kept_is_none_without_sources() {
        assert_eq!(last_kept(&[], cap(2)), None);
        assert_eq!(last_kept(&strings(&["a"]), cap(2)), Some(("a", false)));
        assert_eq!(last_kept(&strings(&["a", "b"]), cap(2)), Some(("b", false)));
        assert_eq!(
            last_kept(&strings(&["a", "b", "c"]), cap(2)),
            Some(("b", true))
        );
    }

    #[tokio::test]
    async fn concept_refuses_a_blank_id_before_io() {
        let db =
            crate::tests::runtime_at("127.0.0.1:1", crate::GeckoConfig::default()).database("x");
        match db.concept(" ").await {
            Err(RuntimeError::InvalidInput { field, .. }) => assert_eq!(field, "id"),
            other => panic!("expected InvalidInput on id, got {other:?}"),
        }
        let err = db.concept("kb/a").await.unwrap_err();
        assert_eq!(
            err.to_envelope().code,
            crate::ErrorCode::TypedbUnreachable,
            "{err:?}"
        );
    }
}
