//! Belief rows and the statuses computed for them (SPEC 2.4, 5.5 to 5.7).
//!
//! Every function takes the ids of one page and makes one query for all of them. The ids
//! must be distinct and name beliefs the scope's actor can see: a row or a status says
//! something about its belief, and nothing here checks again who may know it.

use std::collections::{HashMap, HashSet};

use gecko_extension_api::ledger::{Audience, Method, Tier, Undermined};
use gecko_extension_api::{BeliefState, DateTime, EpistemicError, MemId, kebab};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::ReadScope;
use crate::{Result, row, tql};

/// One belief, as every list of beliefs shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BeliefRow {
    pub id: String,
    /// The claim. The ledger's schema requires one.
    pub text: Option<String>,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabMethod")
    )]
    pub method: Method,
    /// The tier of its method.
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabTier")
    )]
    pub entrenchment: Tier,
    pub confidence: Option<f64>,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabAudience")
    )]
    pub visibility: Audience,
    pub owners: Vec<String>,
    /// When it was written. The ledger's schema requires it.
    pub recorded_from: Option<DateTime>,
    /// By its ending in force, also one whose effective time is still to come: superseded
    /// when that has a successor, whether or not the reader sees it, and retracted when not.
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabBeliefState")
    )]
    pub state: BeliefState,
    /// Whether it holds at the scope's time.
    pub holds_now: bool,
    /// Whether a contradiction in force has another claim the reader can see.
    pub contested: bool,
}

/// One belief with what its direct supports say of it, as the list shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BeliefListRow {
    #[serde(flatten)]
    pub row: BeliefRow,
    /// Whether it cites a call that succeeded; `None` unless its method claims that.
    pub supported: Option<bool>,
    /// What became of the supports the reader can see; `None` when all are intact.
    #[serde(default, with = "kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabUndermined>")
    )]
    pub undermined: Option<Undermined>,
    /// The messages it cites that the reader can see, in the order they were said. Only in a
    /// list that asked for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub messages: Option<Vec<CitedMessage>>,
    /// How many other sources its provenance names to the reader. Given with `messages`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_sources: Option<usize>,
}

/// An episode that a belief cites: a message, with its author in front when it has one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CitedMessage {
    pub id: String,
    pub text: String,
    /// When it was said.
    pub event_time: DateTime,
}

/// The rows of beliefs `ids`, all of which the scope's actor can see, in their order and by
/// what is recorded now. For a caller that a reply of the ledger named them to: it checks no
/// visibility.
pub async fn belief_rows(scope: &ReadScope<'_>, ids: &[MemId]) -> Result<Vec<BeliefRow>> {
    rows(scope, ids, None).await
}

/// The rows of `ids`, in their order. `contested` is as recorded up to `known_at`, when
/// given; everything else is as recorded now.
pub(crate) async fn rows(
    scope: &ReadScope<'_>,
    ids: &[MemId],
    known_at: Option<DateTime>,
) -> Result<Vec<BeliefRow>> {
    let rows_read = tql::reads::rows::rows_read(ids, scope.now);
    let (docs, contested) = tokio::try_join!(
        rows_read.run(scope.snapshot),
        contested(scope, ids, known_at),
    )?;
    let mut by_id = HashMap::new();
    for doc in &docs {
        by_id.insert(row::string(doc, "id")?, doc);
    }
    ids.iter()
        .map(|id| {
            let doc = by_id
                .get(id.as_str())
                .ok_or_else(|| EpistemicError::Storage(format!("belief `{id}` has no row")))?;
            belief_row(doc, contested.contains(id))
        })
        .collect()
}

/// [`rows`] with what their direct supports say of them.
pub(crate) async fn list_rows(
    scope: &ReadScope<'_>,
    ids: &[MemId],
    known_at: Option<DateTime>,
) -> Result<Vec<BeliefListRow>> {
    let (rows, supported, undermined) = tokio::try_join!(
        rows(scope, ids, known_at),
        supported(scope, ids),
        undermined(scope, ids),
    )?;
    Ok(rows
        .into_iter()
        .map(|row| BeliefListRow {
            supported: supported.get(row.id.as_str()).copied(),
            undermined: undermined.get(row.id.as_str()).copied(),
            messages: None,
            other_sources: None,
            row,
        })
        .collect())
}

fn belief_row(doc: &Value, contested: bool) -> Result<BeliefRow> {
    let method = row::parsed(doc, "method", Method::from_str)?;
    let state = match row::list(doc, "ending")?.first() {
        None => BeliefState::Asserted,
        Some(ending) if row::list(ending, "replaced")?.is_empty() => BeliefState::Retracted,
        Some(_) => BeliefState::Superseded,
    };
    Ok(BeliefRow {
        id: row::string(doc, "id")?.to_owned(),
        text: Some(row::string(doc, "text")?.to_owned()),
        method,
        entrenchment: method.tier(),
        confidence: row::optional(doc, "confidence", row::double)?,
        visibility: row::parsed(doc, "visibility", Audience::from_str)?,
        owners: vec![row::string(doc, "owner")?.to_owned()],
        recorded_from: Some(row::datetime(doc, "created")?),
        state,
        holds_now: !row::list(doc, "holds")?.is_empty(),
        contested,
    })
}

/// Whether each of `ids` cites an observation of a call that succeeded (SPEC 5.5). A belief
/// whose method claims no such call is left out.
pub(crate) async fn supported(
    scope: &ReadScope<'_>,
    ids: &[MemId],
) -> Result<HashMap<MemId, bool>> {
    tql::reads::rows::supported_read(ids)
        .run(scope.snapshot)
        .await?
        .iter()
        .map(|doc| {
            let supported = !row::list(doc, "receipts")?.is_empty();
            Ok((row::string(doc, "id")?.into(), supported))
        })
        .collect()
}

/// What became of the direct supports of each of `ids` that the scope's actor can see (SPEC
/// 5.6). A belief whose supports are all intact is left out.
///
/// Only the support has to be visible. Its last version decides whether it is intact even
/// when hidden: a later version is never less visible than the one before it, unless an
/// import wrote it so.
pub(crate) async fn undermined(
    scope: &ReadScope<'_>,
    ids: &[MemId],
) -> Result<HashMap<MemId, Undermined>> {
    let docs = tql::reads::rows::undermined_read(scope.actor, ids, scope.now)
        .run(scope.snapshot)
        .await?;
    let mut found = HashMap::new();
    for doc in &docs {
        let id = MemId::from(row::string(doc, "id")?);
        if !row::list(doc, "refuted")?.is_empty() {
            found.insert(id, Undermined::Refuted);
        } else {
            found.entry(id).or_insert(Undermined::Expired);
        }
    }
    Ok(found)
}

/// Which of `ids` a contradiction in force sets against another claim that the scope's actor
/// can see (SPEC 5.7), now or as recorded up to `known_at`.
pub(crate) async fn contested(
    scope: &ReadScope<'_>,
    ids: &[MemId],
    known_at: Option<DateTime>,
) -> Result<HashSet<MemId>> {
    tql::reads::rows::contested_read(scope.actor, ids, known_at)
        .run(scope.snapshot)
        .await?
        .iter()
        .map(|doc| row::string(doc, "id").map(MemId::from))
        .collect()
}
