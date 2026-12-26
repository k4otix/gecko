//! Observations: the receipts of the calls the host executed, and who may read which part of
//! one (SPEC 3.3).
//!
//! A receipt has two audiences. Its owner reads all of it. Whoever can see a belief that
//! cites it reads the call, its outcome, its digests, its size and its summary, but not the
//! `output_tail` of the summary: that is whatever a command printed, secrets included. To
//! anyone else it does not exist. Every view reads an observation through [`receipts`], which
//! holds all of this.

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::slice;

use gecko_extension_api::ledger::CallOutcome;
use gecko_extension_api::{DateTime, EpistemicError, MemId, kebab};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{DEFAULT_PAGE, MAX_PAGE, ReadScope, ids};
use crate::items::{self, Kind};
use crate::{Result, row, tql};

/// A recorded call, without the output of the command it ran.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ObservationSummary {
    pub id: String,
    pub extension: String,
    pub function: String,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabCallOutcome")
    )]
    pub outcome: CallOutcome,
    pub args_digest: String,
    pub result_digest: String,
    /// The size of the whole result in bytes.
    pub result_size: u64,
    /// A few typed facts about the result.
    pub summary: Value,
    pub owner: String,
    pub run_id: String,
    pub created_at: DateTime,
}

/// One observation, the beliefs that cite it and, for its owner, what the command printed
/// last.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ObservationView {
    pub observation: ObservationSummary,
    /// The beliefs the reader can see that cite it, by id.
    pub cited_by: Vec<String>,
    /// The end of the output of the command it ran; only its owner gets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tail: Option<String>,
}

/// What to list. Both filters are optional.
#[derive(Debug, Clone)]
pub struct ObservationQuery {
    /// Only the calls of this run.
    pub run_id: Option<String>,
    /// The most rows to return, at most [`MAX_PAGE`].
    pub limit: NonZeroUsize,
    /// The last id of the previous page; this page starts below it.
    pub cursor: Option<String>,
}

impl Default for ObservationQuery {
    /// No filter, the first page of [`DEFAULT_PAGE`] rows.
    fn default() -> Self {
        ObservationQuery {
            run_id: None,
            limit: DEFAULT_PAGE,
            cursor: None,
        }
    }
}

/// One page of the list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ObservationPage {
    pub observations: Vec<ObservationSummary>,
    pub has_more: bool,
    /// The cursor for the next page, when there is one.
    pub next_cursor: Option<String>,
}

/// The observation `id`. One that the reader may not read is `NotFound`, as one that does
/// not exist is.
pub async fn observation(scope: &ReadScope<'_>, id: &MemId) -> Result<ObservationView> {
    let ids = slice::from_ref(id);
    let mut found = receipts(scope, ids).await?;
    items::require("id", Kind::OBSERVATION, ids, |id| found.contains_key(id))?;
    found
        .remove(id)
        .ok_or_else(|| EpistemicError::Storage(format!("observation `{id}` has no receipt")))
}

/// The observations the reader owns that match `query`, newest first by id.
pub async fn observation_list(
    scope: &ReadScope<'_>,
    query: &ObservationQuery,
) -> Result<ObservationPage> {
    let limit = query.limit.get();
    if limit > MAX_PAGE {
        return Err(EpistemicError::InvalidInput(format!(
            "limit: a page has at most {MAX_PAGE} observations, not {limit}"
        )));
    }
    // One row past the page says whether more follow.
    let read = tql::reads::observations::page_read(
        scope.actor,
        query.run_id.as_deref(),
        query.cursor.as_deref(),
        limit + 1,
    );
    let mut ids = ids(scope.snapshot, read).await?;
    let has_more = ids.len() > limit;
    ids.truncate(limit);
    Ok(ObservationPage {
        observations: summaries(scope, &ids).await?,
        has_more,
        next_cursor: ids.pop().filter(|_| has_more).map(|id| id.0),
    })
}

/// Those of the observations `ids`, all distinct, that the reader may read, each with its
/// output tail when the reader owns it and never otherwise. The tail is taken out of the
/// summary for every reader, so that no view can pass it on with one.
pub(crate) async fn receipts(
    scope: &ReadScope<'_>,
    ids: &[MemId],
) -> Result<HashMap<MemId, ObservationView>> {
    tql::reads::observations::receipts_read(scope.actor, ids)
        .run(scope.snapshot)
        .await?
        .iter()
        .map(|doc| {
            let view = receipt(doc, scope.actor.as_str())?;
            Ok((MemId::from(view.observation.id.as_str()), view))
        })
        .collect()
}

/// The summaries of the observations `ids`, all ones the reader may read, in their order.
pub(crate) async fn summaries(
    scope: &ReadScope<'_>,
    ids: &[MemId],
) -> Result<Vec<ObservationSummary>> {
    let mut found = receipts(scope, ids).await?;
    ids.iter()
        .map(|id| {
            found
                .remove(id)
                .map(|view| view.observation)
                .ok_or_else(|| {
                    EpistemicError::Storage(format!("observation `{id}` has no receipt"))
                })
        })
        .collect()
}

/// The receipt of `doc` as `actor` reads it.
fn receipt(doc: &Value, actor: &str) -> Result<ObservationView> {
    let mut summary: Value = serde_json::from_str(row::string(doc, "summary")?)
        .map_err(|e| EpistemicError::Storage(format!("a call summary is not JSON: {e}")))?;
    let tail = summary
        .as_object_mut()
        .and_then(|summary| summary.remove("output_tail"));
    let owner = row::string(doc, "owner")?;
    let mut cited_by = row::list(doc, "cited_by")?
        .iter()
        .map(|citing| row::string(citing, "id").map(str::to_owned))
        .collect::<Result<Vec<_>>>()?;
    cited_by.sort();
    cited_by.dedup();
    let size = doc
        .get("size")
        .and_then(Value::as_u64)
        .ok_or_else(|| EpistemicError::Storage(format!("a graph document lacks a size: {doc}")))?;
    Ok(ObservationView {
        observation: ObservationSummary {
            id: row::string(doc, "id")?.to_owned(),
            extension: row::string(doc, "extension")?.to_owned(),
            function: row::string(doc, "function")?.to_owned(),
            outcome: row::parsed(doc, "outcome", CallOutcome::from_str)?,
            args_digest: row::string(doc, "args")?.to_owned(),
            result_digest: row::string(doc, "result")?.to_owned(),
            result_size: size,
            summary,
            owner: owner.to_owned(),
            run_id: row::string(doc, "run")?.to_owned(),
            created_at: row::datetime(doc, "at")?,
        },
        cited_by,
        output_tail: tail
            .filter(|_| owner == actor)
            .and_then(|tail| tail.as_str().map(str::to_owned)),
    })
}
