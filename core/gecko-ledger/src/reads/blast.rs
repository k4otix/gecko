//! The blast radius (SPEC 5.4), and its preview for a belief about to be ended.

use std::collections::{BTreeSet, HashMap};
use std::slice;

use gecko_extension_api::ledger::{Audience, Method, Tier};
use gecko_extension_api::{
    ActorId, BeliefState, DateTime, EpistemicError, GraphReader, MemId, RunContext, kebab,
};
use serde::{Deserialize, Serialize};

use super::ReadScope;
use super::rows::rows;
use crate::items::{self, Kind};
use crate::{Ledger, Result, row, tql};

/// The most dependents a [`BlastPreviewView`] lists.
pub const PREVIEW_CAP: usize = 500;

/// What ending one belief would leave without a support.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BlastPreviewView {
    pub target: BlastTarget,
    /// The beliefs in its blast radius, by id, cut to [`PREVIEW_CAP`].
    pub dependents: Vec<BlastDependent>,
    /// How many there are, before the cut.
    pub dependents_total: u64,
    /// Whether the list was cut.
    pub truncated: bool,
}

/// The belief the preview is for. Its state says whether it can still be ended.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BlastTarget {
    pub id: String,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabMethod")
    )]
    pub method: Method,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabTier")
    )]
    pub entrenchment: Tier,
    pub holds_now: bool,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabBeliefState")
    )]
    pub state: BeliefState,
}

/// A belief that depends on the target, directly or through others.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BlastDependent {
    pub id: String,
    pub text: Option<String>,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabMethod")
    )]
    pub method: Method,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabTier")
    )]
    pub entrenchment: Tier,
    pub owners: Vec<String>,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabAudience")
    )]
    pub visibility: Audience,
}

/// The preview of ending belief `id`: its [blast radius](Ledger::blast_radius) at the
/// scope's time. An `id` that is hidden, missing or no belief is `NotFound`.
pub async fn blast_radius_preview(scope: &ReadScope<'_>, id: &MemId) -> Result<BlastPreviewView> {
    let mut dependents = blast_radius(scope.snapshot, scope.actor, id, scope.now).await?;
    let dependents_total = dependents.len() as u64;
    let truncated = dependents.len() > PREVIEW_CAP;
    dependents.truncate(PREVIEW_CAP);
    let target = rows(scope, slice::from_ref(id), None)
        .await?
        .pop()
        .ok_or_else(|| EpistemicError::Storage(format!("belief `{id}` has no row")))?;
    let dependents = rows(scope, &dependents, None)
        .await?
        .into_iter()
        .map(|row| BlastDependent {
            id: row.id,
            text: row.text,
            method: row.method,
            entrenchment: row.entrenchment,
            owners: row.owners,
            visibility: row.visibility,
        })
        .collect();
    Ok(BlastPreviewView {
        target: BlastTarget {
            id: target.id,
            method: target.method,
            entrenchment: target.entrenchment,
            holds_now: target.holds_now,
            state: target.state,
        },
        dependents,
        dependents_total,
        truncated,
    })
}

impl Ledger {
    /// The beliefs that depend on belief `id`, directly or through others, sorted by id.
    ///
    /// They are those the actor of `ctx` can see that hold at the run's own time; the paths
    /// to them also lead through beliefs that are hidden or do not hold. An `id` that is
    /// hidden or missing is `NotFound`.
    pub async fn blast_radius(&self, ctx: &RunContext, id: &MemId) -> Result<Vec<MemId>> {
        let snapshot = self.store.snapshot().await?;
        blast_radius(&*snapshot, &ctx.actor, id, ctx.occurred_at).await
    }
}

/// The blast radius of belief `id` at `now`, sorted, once `actor` is known to see `id`.
async fn blast_radius(
    snapshot: &dyn GraphReader,
    actor: &ActorId,
    id: &MemId,
    now: DateTime,
) -> Result<Vec<MemId>> {
    let ids = slice::from_ref(id);
    let seen = items::visible(snapshot, actor, Kind::BELIEF, ids).await?;
    items::require("id", Kind::BELIEF, ids, |id| seen.contains(id))?;
    let mut radii = blast_radii(snapshot, actor, ids, now).await?;
    Ok(radii.remove(id).into_iter().flatten().collect())
}

/// The blast radius at `now` of each of the beliefs `roots`, which are distinct and visible
/// to `actor`. One that is empty is left out.
pub(crate) async fn blast_radii(
    snapshot: &dyn GraphReader,
    actor: &ActorId,
    roots: &[MemId],
    now: DateTime,
) -> Result<HashMap<MemId, BTreeSet<MemId>>> {
    let docs = tql::reads::blast_radii_read(actor, roots, now)
        .run(snapshot)
        .await?;
    let mut radii: HashMap<MemId, BTreeSet<MemId>> = HashMap::new();
    for doc in &docs {
        radii
            .entry(row::string(doc, "root")?.into())
            .or_default()
            .insert(row::string(doc, "id")?.into());
    }
    Ok(radii)
}
