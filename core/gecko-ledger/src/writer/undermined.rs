//! What a write that ended a belief left undermined, for its reply (SPEC 4.6 and 4.7).

use gecko_extension_api::ledger::UnderminedBeliefs;
use gecko_extension_api::{MemId, RunContext};
use tracing::warn;

use crate::reads::{self, ReadScope, rows};
use crate::{Ledger, Result, tql};

/// The most beliefs one reply names.
const MAX_NAMED: usize = 100;

/// How many dependents are looked at together.
const STEP: usize = 512;

impl Ledger {
    /// The beliefs that cite or rest on belief `ended`, or on an earlier version of it, and
    /// are undermined now that the write that ended it has committed. That write succeeded
    /// whatever becomes of this read, so a failure is only described.
    pub(super) async fn undermined_by(
        &self,
        ctx: &RunContext,
        ended: &MemId,
    ) -> std::result::Result<UnderminedBeliefs, String> {
        self.read_undermined(ctx, ended).await.map_err(|e| {
            warn!(belief = %ended, error = %e, "what the end of a belief undermined is unknown");
            format!("the write succeeded, but the beliefs it undermined could not be read: {e}")
        })
    }

    async fn read_undermined(&self, ctx: &RunContext, ended: &MemId) -> Result<UnderminedBeliefs> {
        let snapshot = self.store.snapshot().await?;
        let scope = ReadScope::new(&*snapshot, &ctx.actor, ctx.occurred_at);
        let read = tql::undermined::dependents_read(&ctx.actor, ended);
        let dependents = reads::ids(&*snapshot, read).await?;
        let mut beliefs = Vec::new();
        for step in dependents.chunks(STEP) {
            let mut undermined = rows::undermined(&scope, step).await?;
            // In the order of the ids.
            let found = step.iter().filter_map(|id| undermined.remove_entry(id));
            beliefs.extend(found.take(MAX_NAMED + 1 - beliefs.len()));
            if beliefs.len() > MAX_NAMED {
                break;
            }
        }
        let more = beliefs.len() > MAX_NAMED;
        beliefs.truncate(MAX_NAMED);
        Ok(UnderminedBeliefs { beliefs, more })
    }
}
