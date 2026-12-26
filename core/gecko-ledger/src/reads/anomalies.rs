//! The anomaly queue (SPEC 5.7): the contradictions of which the reader can see at least
//! two claims, newest first.

use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroUsize;

use gecko_extension_api::{DateTime, EpistemicError, MemId};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::blast::blast_radii;
use super::rows::{BeliefRow, rows};
use super::scope_labels::out_of_scope;
use super::{ReadScope, ids, page_size};
use crate::{Result, row, tql};

/// Whether an anomaly's conflict still stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum AnomalyStatus {
    /// The contradiction is in force, and at least two visible claims hold.
    Active,
    /// It is in force, and fewer than two visible claims hold.
    Resolved,
    /// It is withdrawn.
    Dismissed,
}

impl AnomalyStatus {
    /// The status's kebab-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Resolved => "resolved",
            Self::Dismissed => "dismissed",
        }
    }
}

/// Which page of the queue to read.
#[derive(Debug, Clone)]
pub struct AnomalyQuery {
    /// Only this status; every status when `None`.
    pub status: Option<AnomalyStatus>,
    /// Recorded time: the anomalies recorded by then, with their status as of then.
    pub known_at: Option<DateTime>,
    /// The most rows to return, at most [`MAX_PAGE`](super::MAX_PAGE).
    pub limit: NonZeroUsize,
    /// The last anomaly id of the previous page; this page starts below it.
    pub cursor: Option<String>,
}

/// One anomaly in the queue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AnomalyRow {
    pub id: String,
    /// The contradiction, which the anomaly's id withdraws as well.
    pub edge_id: String,
    pub status: AnomalyStatus,
    /// Always `None`: a contradiction in the ledger records no condition.
    pub condition: Option<String>,
    pub created_at: DateTime,
    /// The run that filed it. The ledger's schema requires one.
    pub run_id: Option<String>,
    /// How many distinct beliefs the reader can see in the blast radii of the visible
    /// claims. It is of the present, so a queue as of a past time leaves it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blast_radius_size: Option<u64>,
    /// The visible claims, by id. Their rows are of the present, `contested` excepted: with
    /// a past `known_at`, an anomaly active then can show claims that hold no more.
    pub claims: Vec<BeliefRow>,
}

/// One page of the queue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AnomalyPage {
    pub anomalies: Vec<AnomalyRow>,
    pub has_more: bool,
    /// The last anomaly id of the page, when more follow.
    pub next_cursor: Option<String>,
}

/// The anomalies of which the scope's actor can see two claims and that match `query`,
/// newest first by id.
///
/// Leaves out an anomaly when a visible claim carries an extension edge that the stored
/// scopes keep out of the queue. An edge on a hidden claim changes nothing, since a missing
/// row would tell of it.
///
/// Its number of queries does not depend on the size of the page.
pub async fn anomaly_list(scope: &ReadScope<'_>, query: &AnomalyQuery) -> Result<AnomalyPage> {
    let limit = page_size(query.limit, "anomalies")?;
    let labels = out_of_scope(scope.snapshot, |scope| scope.anomaly_queue).await?;
    // One row past the page says whether more follow.
    let read = tql::reads::anomalies::page_read(scope.actor, scope.now, query, &labels, limit + 1);
    let mut ids = ids(scope.snapshot, read).await?;
    let has_more = ids.len() > limit;
    ids.truncate(limit);
    Ok(AnomalyPage {
        anomalies: anomalies(scope, &ids, query.known_at).await?,
        has_more,
        next_cursor: ids.pop().filter(|_| has_more).map(|id| id.0),
    })
}

/// The rows of the anomalies `ids`, which the scope's actor can see, in their order.
async fn anomalies(
    scope: &ReadScope<'_>,
    ids: &[MemId],
    known_at: Option<DateTime>,
) -> Result<Vec<AnomalyRow>> {
    let docs = tql::reads::anomalies::anomalies_read(scope.actor, scope.now, ids, known_at)
        .run(scope.snapshot)
        .await?;
    let mut found = HashMap::new();
    for doc in &docs {
        let claims = row::list(doc, "claims")?
            .iter()
            .map(|doc| row::string(doc, "id").map(MemId::from))
            .collect::<Result<BTreeSet<_>>>()?;
        found.insert(row::string(doc, "id")?, (doc, claims));
    }
    let claims: BTreeSet<&MemId> = found.values().flat_map(|(_, claims)| claims).collect();
    let claims: Vec<MemId> = claims.into_iter().cloned().collect();
    let rows: HashMap<String, BeliefRow> = rows(scope, &claims, known_at)
        .await?
        .into_iter()
        .map(|row| (row.id.clone(), row))
        .collect();
    let radii = match known_at {
        None => Some(blast_radii(scope.snapshot, scope.actor, &claims, scope.now).await?),
        Some(_) => None,
    };

    ids.iter()
        .map(|id| {
            let (doc, claims) = found
                .get(id.as_str())
                .ok_or_else(|| EpistemicError::Storage(format!("anomaly `{id}` has no row")))?;
            let blast_radius_size = radii.as_ref().map(|radii| {
                let reached = claims.iter().filter_map(|claim| radii.get(claim));
                reached.flatten().collect::<BTreeSet<_>>().len() as u64
            });
            Ok(AnomalyRow {
                id: id.0.clone(),
                edge_id: row::string(doc, "edge")?.to_owned(),
                status: status(doc)?,
                condition: None,
                created_at: row::datetime(doc, "at")?,
                run_id: Some(row::string(doc, "run")?.to_owned()),
                blast_radius_size,
                claims: claims
                    .iter()
                    .filter_map(|claim| rows.get(claim.as_str()).cloned())
                    .collect(),
            })
        })
        .collect()
}

fn status(doc: &Value) -> Result<AnomalyStatus> {
    Ok(if row::list(doc, "in_force")?.is_empty() {
        AnomalyStatus::Dismissed
    } else if row::list(doc, "conflicting")?.is_empty() {
        AnomalyStatus::Resolved
    } else {
        AnomalyStatus::Active
    })
}
