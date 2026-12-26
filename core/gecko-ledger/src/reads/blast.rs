//! The blast radius (SPEC 5.4).

use std::slice;

use gecko_extension_api::{MemId, RunContext};

use super::ids;
use crate::items::{self, Kind};
use crate::{Ledger, Result, tql};

impl Ledger {
    /// The beliefs that depend on belief `id`, directly or through others, sorted by id.
    ///
    /// They are those the actor of `ctx` can see that hold at the run's own time; the paths
    /// to them also lead through beliefs that are hidden or do not hold. An `id` that is
    /// hidden or missing is `NotFound`.
    pub async fn blast_radius(&self, ctx: &RunContext, id: &MemId) -> Result<Vec<MemId>> {
        let snapshot = self.store.snapshot().await?;
        let seen =
            items::visible(&*snapshot, &ctx.actor, Kind::BELIEF, slice::from_ref(id)).await?;
        items::require("id", Kind::BELIEF, slice::from_ref(id), |id| {
            seen.contains(id)
        })?;
        ids(
            &*snapshot,
            tql::reads::blast_radius_read(&ctx.actor, id, ctx.occurred_at),
        )
        .await
    }
}
