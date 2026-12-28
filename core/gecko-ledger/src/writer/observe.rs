//! `observe` (SPEC 4.2).

use gecko_extension_api::ledger::Audience;
use gecko_extension_api::{DateTime, MemId, RunContext};

use crate::{Ledger, Result, draft, head, mint, tql};

impl Ledger {
    /// Records an episode, private to the actor. `event_time` defaults to the run's time.
    pub async fn observe(
        &self,
        ctx: &RunContext,
        text: &str,
        event_time: Option<DateTime>,
    ) -> Result<MemId> {
        draft::require_writer(ctx)?;
        let id = mint("mem/ep");
        let mut ops = tql::run::ensure_ops(ctx);
        let event_time = event_time.unwrap_or(ctx.occurred_at);
        ops.push(tql::items::episode_op(
            ctx,
            &id,
            text,
            event_time,
            Audience::Private,
        ));
        head::commit_beside(&*self.store, &ops).await?;
        Ok(id)
    }
}
