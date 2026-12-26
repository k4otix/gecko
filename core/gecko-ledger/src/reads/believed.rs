//! What is believed at an instant (SPEC 5.3).

use gecko_extension_api::{DateTime, MemId, RunContext};

use super::ids;
use crate::{Ledger, Result, tql};

impl Ledger {
    /// The beliefs the actor of `ctx` can see that hold at world time `t`, by all that is
    /// recorded now: the latest start first, then by id.
    pub async fn believed_at(&self, ctx: &RunContext, t: DateTime) -> Result<Vec<MemId>> {
        ids(&*self.store, tql::reads::believed_at_read(&ctx.actor, t)).await
    }

    /// The beliefs the actor of `ctx` can see that held at world time `t`, by what was
    /// recorded up to `c`, in the order of [`Ledger::believed_at`].
    pub async fn believed_as_of(
        &self,
        ctx: &RunContext,
        t: DateTime,
        c: DateTime,
    ) -> Result<Vec<MemId>> {
        ids(
            &*self.store,
            tql::reads::believed_as_of_read(&ctx.actor, t, c),
        )
        .await
    }
}
