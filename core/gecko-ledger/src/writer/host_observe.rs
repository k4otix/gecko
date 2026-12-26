//! `host_observe` (SPEC 4.3).

use gecko_extension_api::ledger::{ActorClass, ObservationDraft};
use gecko_extension_api::{EpistemicError, MemId, PendingObservation, RunContext};

use crate::{Ledger, Result, head, mint, tql};

impl Ledger {
    /// Records `drafts`, calls the host executed outside the sandbox, as private
    /// observations of the actor of `ctx`, which must be a host run. Returns their ids in
    /// the order given.
    ///
    /// It is not part of [`LedgerWriter`](gecko_extension_api::ledger::LedgerWriter), so
    /// nothing that holds a caller's writer can reach it. A call made inside a playbook is
    /// instead [held by its run](RunContext::push_observation) until a belief cites it.
    pub async fn host_observe(
        &self,
        ctx: &RunContext,
        drafts: Vec<ObservationDraft>,
    ) -> Result<Vec<MemId>> {
        if ctx.class != ActorClass::Host {
            return Err(EpistemicError::InvalidInput(
                "only a host run records observations".into(),
            ));
        }
        if drafts.is_empty() {
            return Ok(Vec::new());
        }
        let mut ops = tql::run::ensure_ops(ctx);
        let mut ids = Vec::with_capacity(drafts.len());
        for draft in drafts {
            let observation = PendingObservation {
                id: mint("mem/obs"),
                draft,
                event_time: ctx.occurred_at,
            };
            ops.push(tql::items::observation_op(ctx, &observation));
            ids.push(observation.id);
        }
        head::commit_beside(&*self.store, &ops).await?;
        Ok(ids)
    }
}
