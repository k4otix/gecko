//! The blast-radius preview: the beliefs a retraction would undermine, exactly as
//! `retract` reports them.

use gecko_extension_api::{BeliefState, Entrenchment, EpistemicError, Visibility, kebab};
use serde::{Deserialize, Serialize};

use super::list::{Contested, rows};
use super::{ReadScope, Result, target_visible};
use crate::tql::visible_blast_dependents;
use crate::writer::required_str;

/// The preview of retracting one belief.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BlastPreviewView {
    pub target: BlastTarget,
    /// Sorted by id.
    pub dependents: Vec<BlastDependent>,
}

/// The belief the preview is for; its state says whether `retract` would refuse.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BlastTarget {
    pub id: String,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabBeliefState")
    )]
    pub state: BeliefState,
    pub holds_now: bool,
    #[serde(default, with = "kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>")
    )]
    pub entrenchment: Option<Entrenchment>,
}

/// A belief the retraction would undermine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BlastDependent {
    pub id: String,
    pub text: Option<String>,
    #[serde(default, with = "kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>")
    )]
    pub entrenchment: Option<Entrenchment>,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabVisibility")
    )]
    pub visibility: Visibility,
    pub owners: Vec<String>,
}

/// The preview of retracting belief `id`; `None` when it does not exist, is hidden
/// from the actor, or is not a belief.
pub async fn blast_radius_preview(
    scope: &ReadScope<'_>,
    id: &str,
) -> Result<Option<BlastPreviewView>> {
    if !target_visible(scope, id).await? {
        return Ok(None);
    }
    let target = rows(scope, &[id.to_string()], Contested::Skip)
        .await?
        .pop()
        .ok_or_else(|| EpistemicError::Storage(format!("belief `{id}` has no row")))?;
    let mut p = scope.params();
    p.s("rid", id.to_string());
    p.dt("now", scope.now);
    let (q, v, r) = p.read(&format!(
        "match $r isa memory-item, has concept-id $rc; $rc == $rid;
               {}
         fetch {{ \"id\": $mid }};",
        visible_blast_dependents()
    ));
    let mut ids = scope
        .graph
        .read(&q, &v, &r)
        .await?
        .iter()
        .map(|d| required_str(d, "id"))
        .collect::<Result<Vec<_>>>()?;
    ids.sort();
    ids.dedup();
    let dependents = rows(scope, &ids, Contested::Skip)
        .await?
        .into_iter()
        .map(|row| BlastDependent {
            id: row.id,
            text: row.text,
            entrenchment: row.entrenchment,
            visibility: row.visibility,
            owners: row.owners,
        })
        .collect();
    Ok(Some(BlastPreviewView {
        target: BlastTarget {
            id: target.id,
            state: target.state,
            holds_now: target.holds_now,
            entrenchment: target.entrenchment,
        },
        dependents,
    }))
}
