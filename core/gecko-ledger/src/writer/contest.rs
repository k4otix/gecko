//! `contest` (SPEC 4.8).

use async_trait::async_trait;
use gecko_extension_api::ledger::Contested;
use gecko_extension_api::validation::contest_refusal;
use gecko_extension_api::{AnomalyId, EdgeId, EpistemicError, GraphReader, MemId, RunContext};

use crate::head::{self, Attempt, Batch};
use crate::items::{self, Kind};
use crate::{Ledger, Result, draft, mint, tql};

impl Ledger {
    /// Records that `claims`, two or more distinct beliefs, cannot all hold. It changes
    /// none of them.
    pub async fn contest(&self, ctx: &RunContext, claims: &[MemId]) -> Result<Contested> {
        draft::require_writer(ctx)?;
        if let Some(refusal) = contest_refusal(claims) {
            return Err(EpistemicError::InvalidInput(refusal));
        }
        let contest = Contest {
            ctx,
            claims,
            filed: Contested {
                anomaly: AnomalyId(mint("mem/anom").0),
                edge: EdgeId(mint("mem/edge").0),
            },
        };
        head::commit(&*self.store, &contest).await
    }
}

/// One call of `contest`.
struct Contest<'a> {
    ctx: &'a RunContext,
    claims: &'a [MemId],
    filed: Contested,
}

#[async_trait]
impl Attempt for Contest<'_> {
    type Reply = Contested;

    async fn prepare(&self, snapshot: &dyn GraphReader) -> Result<Batch<Contested>> {
        let Self { ctx, claims, filed } = self;
        let visible = items::visible(snapshot, &ctx.actor, Kind::BELIEF, claims).await?;
        items::require("claims", Kind::BELIEF, claims, |id| visible.contains(id))?;
        let mut ops = tql::run::ensure_ops(ctx);
        ops.push(tql::links::contest_op(
            ctx,
            &filed.anomaly,
            &filed.edge,
            claims,
        ));
        Ok(Batch {
            ops,
            reply: filed.clone(),
        })
    }
}
