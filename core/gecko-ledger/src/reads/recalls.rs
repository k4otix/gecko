//! Recalls as a view shows them. They are episodic context: no read of what depends on what
//! follows them (I10).

use std::collections::{BTreeSet, HashMap};

use gecko_extension_api::{DateTime, MemId};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::ReadScope;
use crate::{Result, row, tql};

/// One visible belief a recall surfaced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SurfacedView {
    pub id: String,
    pub similarity: Option<f64>,
    /// Whether a belief the reader can see, which drew on this recall, cites it.
    pub was_used: bool,
}

/// One recall as the reader may see it: only visible beliefs are named.
#[derive(Debug, Clone)]
pub(crate) struct Recall {
    pub(crate) event_time: DateTime,
    pub(crate) method: Option<String>,
    /// Only for the recall's owner, so nobody else can count hidden items.
    pub(crate) candidate_count: Option<i64>,
    /// By id.
    pub(crate) surfaced: Vec<SurfacedView>,
    /// The ids of the beliefs it informed, sorted.
    pub(crate) informed: Vec<String>,
}

/// The recalls `ids`, all ones the reader may be shown.
pub(crate) async fn recalls(
    scope: &ReadScope<'_>,
    ids: &[MemId],
) -> Result<HashMap<MemId, Recall>> {
    tql::reads::recalls::recalls_read(scope.actor, ids)
        .run(scope.snapshot)
        .await?
        .iter()
        .map(|doc| Ok((row::string(doc, "id")?.into(), recall(doc)?)))
        .collect()
}

fn recall(doc: &Value) -> Result<Recall> {
    let ids = |key| {
        row::list(doc, key)?
            .iter()
            .map(|item| row::string(item, "id").map(str::to_owned))
            .collect::<Result<BTreeSet<_>>>()
    };
    let cited = ids("cited")?;
    let mut surfaced = row::list(doc, "surfaced")?
        .iter()
        .map(|item| {
            let id = row::string(item, "id")?.to_owned();
            Ok(SurfacedView {
                similarity: row::optional(item, "similarity", row::double)?,
                was_used: cited.contains(&id),
                id,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    surfaced.sort_by(|a, b| a.id.cmp(&b.id));
    surfaced.dedup_by(|a, b| a.id == b.id);
    let mine = !row::list(doc, "mine")?.is_empty();
    Ok(Recall {
        event_time: row::datetime(doc, "at")?,
        method: row::optional(doc, "method", row::string)?.map(str::to_owned),
        candidate_count: doc
            .get("candidates")
            .and_then(Value::as_i64)
            .filter(|_| mine),
        surfaced,
        informed: ids("informed")?.into_iter().collect(),
    })
}
