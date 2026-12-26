//! `assert` (SPEC 4.5).

use async_trait::async_trait;
use gecko_extension_api::ledger::{Audience, Draft};
use gecko_extension_api::{GraphReader, MemId, PendingObservation, RunContext};

use crate::draft::{self, Checked, NewBelief, Support, Window};
use crate::embed::{Embedding, embed};
use crate::head::{self, Attempt, Batch};
use crate::{Ledger, Result, mint, tql};

impl Ledger {
    /// Writes a new belief, and with it the pending observations it cites.
    pub async fn assert(&self, ctx: &RunContext, draft: Draft) -> Result<MemId> {
        draft::require_writer(ctx)?;
        let checked = draft::check(ctx, draft, ctx.occurred_at)?;
        let pending = ctx.observations();
        if self.embedder.is_some() {
            // A refused call must not pay for an embedding.
            let snapshot = self.store.snapshot().await?;
            checked.support(&*snapshot, ctx, &pending).await?;
        }
        let assertion = Assertion {
            ctx,
            id: mint("mem/bel"),
            embedding: embed(self.embedder.as_ref(), &checked.draft.text).await,
            checked,
            pending,
        };
        let support = head::commit(&*self.store, &assertion).await?;
        support.mark_persisted(ctx);
        Ok(assertion.id)
    }
}

/// One call of `assert`.
struct Assertion<'a> {
    ctx: &'a RunContext,
    id: MemId,
    checked: Checked,
    pending: Vec<PendingObservation>,
    embedding: Option<Embedding>,
}

#[async_trait]
impl Attempt for Assertion<'_> {
    type Reply = Support;

    async fn prepare(&self, snapshot: &dyn GraphReader) -> Result<Batch<Support>> {
        let Self { ctx, checked, .. } = self;
        let support = checked.support(snapshot, ctx, &self.pending).await?;
        let belief = NewBelief {
            id: &self.id,
            checked,
            window: checked.window.unwrap_or(Window {
                from: ctx.occurred_at,
                to: None,
            }),
            visibility: checked.draft.visibility.unwrap_or(Audience::Private),
            support: &support,
            embedding: self.embedding.as_ref(),
        };
        let mut ops = tql::run::ensure_ops(ctx);
        ops.extend(draft::belief_ops(ctx, &belief));
        Ok(Batch {
            ops,
            reply: support,
        })
    }
}
