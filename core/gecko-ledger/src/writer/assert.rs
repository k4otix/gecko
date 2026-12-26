//! `assert` (SPEC 4.5).

use async_trait::async_trait;
use gecko_extension_api::ledger::{Audience, Draft};
use gecko_extension_api::{GraphReader, MemId, PendingObservation, RunContext};

use crate::draft::{self, Checked, NewBelief, Support, Window};
use crate::edges::NewEdges;
use crate::embed::{Embedding, embed};
use crate::head::{self, Attempt, Batch};
use crate::{Ledger, Result, mint, tql};

impl Ledger {
    /// Writes a new belief, and with it the pending observations it cites.
    pub async fn assert(&self, ctx: &RunContext, draft: Draft) -> Result<MemId> {
        draft::require_writer(ctx)?;
        self.assert_carrying(ctx, draft, NewEdges::none(&self.edges))
            .await
    }

    /// `assert` after its check 1, with `edges` in the batch.
    pub(crate) async fn assert_carrying(
        &self,
        ctx: &RunContext,
        draft: Draft,
        edges: NewEdges<'_>,
    ) -> Result<MemId> {
        let checked = draft::check(ctx, draft, ctx.occurred_at)?;
        let pending = ctx.observations();
        if self.embedder.is_some() {
            // A refused call must not pay for an embedding.
            let snapshot = self.store.snapshot().await?;
            checked.support(&*snapshot, ctx, &pending).await?;
            edges.check(&*snapshot).await?;
        }
        let assertion = Assertion {
            ctx,
            id: mint("mem/bel"),
            embedding: embed(self.embedder.as_ref(), &checked.draft.text).await,
            checked,
            pending,
            edges,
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
    edges: NewEdges<'a>,
}

#[async_trait]
impl Attempt for Assertion<'_> {
    type Reply = Support;

    async fn prepare(&self, snapshot: &dyn GraphReader) -> Result<Batch<Support>> {
        let Self { ctx, checked, .. } = self;
        let support = checked.support(snapshot, ctx, &self.pending).await?;
        self.edges.check(snapshot).await?;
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
        ops.extend(self.edges.ops(&self.id));
        Ok(Batch {
            ops,
            reply: support,
        })
    }
}
