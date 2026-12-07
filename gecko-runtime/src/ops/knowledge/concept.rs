//! One concept in full: its list row, content, metadata, verifications,
//! supersession, citations, links, hierarchy and linked beliefs, read in one read
//! transaction.

use std::num::NonZeroUsize;

use chrono::{DateTime, Utc};
use gecko_engine::db::TransactionReader;
use gecko_engine::db::router::DbError;
use gecko_engine::db::surface::belief_tier_surface;
use gecko_extension_api::{ActorId, GraphReader, GraphValue};
use mem_gecko::reads::{self, LinkedBelief, ReadScope};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use super::concepts::{CONCEPT, ConceptRow, concept_row, row_fields};
use super::{ConceptAttrs, PRE_BITEMPORAL_NOTE, datetime, optional_str, required};
use crate::Database;
use crate::error::RuntimeError;
use crate::ops::non_blank;
use crate::ops::playbooks::{PlaybookTimeout, first_program, playbook_timeout, sorted_list};

/// The most linked beliefs a concept detail carries.
pub const MAX_LINKED_BELIEFS: usize = 100;

/// [`MAX_LINKED_BELIEFS`] as the cap the linked-belief read takes.
const LINKED_BELIEF_CAP: NonZeroUsize =
    NonZeroUsize::new(MAX_LINKED_BELIEFS).expect("MAX_LINKED_BELIEFS is not zero");

/// How a concept detail answers its linked beliefs, by what the schema defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkedBeliefMode {
    /// No belief tier: an empty list and no note.
    NoBeliefTier,
    /// A belief tier the belief rows cannot be read from: an empty list and the note.
    Note(&'static str),
    /// Read the linked beliefs.
    Read,
}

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

/// How the linked beliefs are answered on a schema with `attrs`.
fn linked_belief_mode(attrs: ConceptAttrs) -> LinkedBeliefMode {
    match (attrs.belief_tier, attrs.belief_validity) {
        (false, _) => LinkedBeliefMode::NoBeliefTier,
        (true, false) => LinkedBeliefMode::Note(PRE_BITEMPORAL_NOTE),
        (true, true) => LinkedBeliefMode::Read,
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
    /// The concepts it replaces.
    pub supersedes: Vec<String>,
    /// The citations it makes: concept targets first, then external, each by target,
    /// then by `source_id`, then by `link_text`.
    pub citations: Vec<Citation>,
    /// The concepts citing it.
    pub cited_by: Vec<String>,
    /// Its links to other concepts, by `concept_id` then `link_text`.
    pub links_out: Vec<ConceptLink>,
    /// The links to it from other concepts, by `concept_id` then `link_text`.
    pub links_in: Vec<ConceptLink>,
    pub parents: Vec<String>,
    pub children: Vec<String>,
    /// The beliefs visible to the actor linked to it by a belief-tier relation, newest
    /// first by id, at most [`MAX_LINKED_BELIEFS`].
    pub linked_beliefs: Vec<LinkedBelief>,
    /// Whether more linked beliefs are visible than are listed.
    pub linked_beliefs_truncated: bool,
    /// Why the linked beliefs could not be read, when they could not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_beliefs_note: Option<String>,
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
    /// The concepts it replaces.
    pub supersedes: Vec<String>,
    /// The citations it makes: concept targets first, then external, each by target,
    /// then by `source_id`, then by `link_text`.
    pub citations: Vec<Citation>,
    /// The concepts citing it.
    pub cited_by: Vec<String>,
    /// Its links to other concepts, by `concept_id` then `link_text`.
    pub links_out: Vec<ConceptLink>,
    /// The links to it from other concepts, by `concept_id` then `link_text`.
    pub links_in: Vec<ConceptLink>,
    pub parents: Vec<String>,
    pub children: Vec<String>,
}

/// `entry` when `defined`, else nothing.
fn when(defined: bool, entry: &str) -> &str {
    if defined { entry } else { "" }
}

/// The `fetch` stage of the detail read over `$c`, naming only the labels and role
/// plays `attrs` says are defined; a section that needs an undefined one is left out
/// and reads as empty.
fn detail_fetch(attrs: ConceptAttrs) -> String {
    let generated_by = when(attrs.generated_by, r#", "generated_by": $c.generated-by"#);
    let timeout = when(attrs.timeout_ms, r#", "timeout": [ $c.timeout-ms ]"#);
    let verifications = when(
        attrs.verification,
        r#",
  "verifications": [ match $v isa verification, links (verified-concept: $c),
                       has verified-by $vb, has verified-at $va;
                     fetch { "by": $vb, "at": $va }; ]"#,
    );
    let supersession = when(
        attrs.supersession,
        r#",
  "superseded_by": [ match $so isa concept-supersession,
                       links (superseded-concept: $c, replacing-concept: $sr);
                       $sr has concept-id $srid; fetch { "id": $srid }; ],
  "supersedes": [ match $si isa concept-supersession,
                    links (superseded-concept: $sd, replacing-concept: $c);
                    $sd has concept-id $sdid; fetch { "id": $sdid }; ]"#,
    );
    let signals = when(
        attrs.citation_signals,
        r#",
        "source_id": $ci.source-id, "source_title": $ci.source-title,
        "source_author": $ci.source-author, "usage_count": $ci.usage-count,
        "source_last_modified": $ci.source-last-modified,
        "usage_window_from": $ci.usage-window-from,
        "usage_window_to": $ci.usage-window-to"#,
    );
    // A concept target's id is a sub-query of its own: the target may be an
    // external resource, which owns no `concept-id`.
    let concept_target = when(
        attrs.concept_cited,
        r#",
        "concept": [ match $ct has concept-id $ctid; fetch { "id": $ctid }; ]"#,
    );
    let cited_by = when(
        attrs.concept_cited,
        r#",
  "cited_by": [ match $cb isa citation, links (citing-concept: $cs, cited-resource: $c);
                $cs has concept-id $csid; fetch { "id": $csid }; ]"#,
    );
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
  "metadata": $c.metadata-json{generated_by}{timeout}{verifications}{supersession},
  "citations": [ match $ci isa citation, links (citing-concept: $c, cited-resource: $ct);
    fetch {{
        "url": [ match $ct has target-url $ctu; fetch {{ "u": $ctu }}; ]{concept_target},
        "link_text": $ci.link-text{signals}
    }}; ]{cited_by},
  "links_out": [ match $lo isa concept-link, links (source: $c, target: $lot);
                 $lot has concept-id $lotid;
                 fetch {{ "id": $lotid, "text": $lo.link-text }}; ],
  "links_in": [ match $li isa concept-link, links (source: $lis, target: $c);
                $lis has concept-id $lisid;
                fetch {{ "id": $lisid, "text": $li.link-text }}; ],
  "parents": [ match $hp isa hierarchy, links (parent: $hpc, child: $c);
               $hpc has concept-id $hpid; fetch {{ "id": $hpid }}; ],
  "children": [ match $hc isa hierarchy, links (parent: $c, child: $hcc);
                $hcc has concept-id $hcid; fetch {{ "id": $hcid }}; ]
}};"#,
        row = row_fields(attrs)
    )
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

/// The document `doc` of [`detail_fetch`] as a [`ConceptDoc`], `is_stale` judged
/// against `now`.
fn concept_doc(doc: &Json, now: DateTime<Utc>) -> Result<ConceptDoc, RuntimeError> {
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
        supersedes: ids(doc, "supersedes")?,
        citations,
        cited_by: ids(doc, "cited_by")?,
        links_out: links(doc, "links_out")?,
        links_in: links(doc, "links_in")?,
        parents: ids(doc, "parents")?,
        children: ids(doc, "children")?,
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
            citations,
            cited_by,
            links_out,
            links_in,
            parents,
            children,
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
            citations,
            cited_by,
            links_out,
            links_in,
            parents,
            children,
            linked_beliefs: Vec::new(),
            linked_beliefs_truncated: false,
            linked_beliefs_note: None,
        }
    }
}

impl Database {
    /// The document of the concept `id`, retired or not, read on `reader`, `is_stale`
    /// judged against `now`; `None` when no concept has that id.
    pub(crate) async fn concept_doc_on(
        &self,
        reader: &TransactionReader,
        attrs: ConceptAttrs,
        id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ConceptDoc>, RuntimeError> {
        let doing = "reading a concept";
        let tql = format!(
            "given $id: string;\n\
             match $c isa concept, has concept-id $cid; $cid == $id;\n\
             $c isa! $t; let $et = label($t);\n{}",
            detail_fetch(attrs)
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
            [doc] => concept_doc(doc, now).map(Some),
            _ => Err(RuntimeError::Internal {
                message: format!("concept `{id}` matched {} documents", docs.len()),
                source: None,
            }),
        }
    }

    /// The concept `id` in full, retired or not, read in one read transaction.
    pub async fn concept(&self, id: &str) -> Result<ConceptDetail, RuntimeError> {
        non_blank("id", id)?;
        let doing = "reading a concept";
        let now = Utc::now();
        let mut db = self.inner.router(&self.name);
        let attrs = ConceptAttrs::read(&self.inner, &mut db).await?;
        let handle = db
            .graph_handle()
            .await
            .map_err(|e| self.inner.db_error(e, Some(doing)))?;
        let reader = TransactionReader::open(handle.clone())
            .await
            .map_err(|e| self.inner.db_error(e, Some(doing)))?;
        let doc = self
            .concept_doc_on(&reader, attrs, id, now)
            .await?
            .ok_or_else(|| RuntimeError::NotFound {
                resource: "concept".to_string(),
                id: id.to_string(),
                message: format!("concept `{id}` not found"),
            })?;
        let mut detail =
            ConceptDetail::from_doc(self.name.clone(), self.actor.as_str().to_string(), doc);
        match linked_belief_mode(attrs) {
            LinkedBeliefMode::NoBeliefTier => {}
            LinkedBeliefMode::Note(note) => detail.linked_beliefs_note = Some(note.to_string()),
            LinkedBeliefMode::Read => {
                let doing = "reading linked beliefs";
                // The surface is schema, not data, so it is read in its own transaction.
                let surface = async {
                    let tx = handle.begin_read().await?;
                    belief_tier_surface(&tx, mem_gecko::BELIEF_TIER_ROOT).await
                }
                .await
                .map_err(|e| {
                    self.inner
                        .with_mode(surface_error(e, &self.inner.address, doing))
                })?;
                let actor = ActorId::new(self.actor.as_str());
                let scope = ReadScope::new(&reader, &actor, now);
                let linked =
                    reads::linked_beliefs(&scope, id, &surface.relations, LINKED_BELIEF_CAP)
                        .await
                        .map_err(|e| self.read_error(e, doing))?;
                detail.linked_beliefs = linked.beliefs;
                detail.linked_beliefs_truncated = linked.truncated;
            }
        }
        Ok(detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn current() -> ConceptAttrs {
        ConceptAttrs::from_schema(gecko_engine::db::CORE_SCHEMA)
    }

    fn pre_o2() -> ConceptAttrs {
        ConceptAttrs::from_schema(include_str!(
            "../../../tests/fixtures/core_schema_pre_o2.tql"
        ))
    }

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
    fn detail_fetch_names_only_defined_labels() {
        let now = detail_fetch(current());
        for label in [
            "verification",
            "concept-supersession",
            "source-id",
            "generated-by",
            "timeout-ms",
            "has concept-id $ctid",
            "cited_by",
        ] {
            assert!(now.contains(label), "{label}: {now}");
        }
        let old = detail_fetch(pre_o2());
        for label in [
            "verification",
            "concept-supersession",
            "source-id",
            "generated-by",
            "$ctid",
            "cited_by",
        ] {
            assert!(!old.contains(label), "{label}: {old}");
        }
        assert!(
            old.contains("target-url") && old.contains("timeout-ms"),
            "{old}"
        );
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
        assert!(d.supersedes.is_empty() && d.cited_by.is_empty());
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
            Utc::now(),
        ));
        assert!(
            bad_link.starts_with("concept link field `id`"),
            "{bad_link}"
        );
        let bad_citation = message(concept_doc(
            &doc(json!([{ "url": "x" }]), json!([])),
            Utc::now(),
        ));
        assert!(
            bad_citation.starts_with("citation field `url`"),
            "{bad_citation}"
        );
    }

    #[test]
    fn linked_belief_mode_follows_the_schema() {
        let attrs = |belief_tier, belief_validity| ConceptAttrs {
            belief_tier,
            belief_validity,
            ..current()
        };
        assert_eq!(
            linked_belief_mode(attrs(false, false)),
            LinkedBeliefMode::NoBeliefTier
        );
        assert_eq!(
            linked_belief_mode(attrs(true, false)),
            LinkedBeliefMode::Note(PRE_BITEMPORAL_NOTE)
        );
        assert_eq!(
            linked_belief_mode(attrs(true, true)),
            LinkedBeliefMode::Read
        );
        assert_eq!(
            PRE_BITEMPORAL_NOTE,
            "the memory schema predates belief-validity intervals; \
             run schema-init or a sync to migrate it"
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
