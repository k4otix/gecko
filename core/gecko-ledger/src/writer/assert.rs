//! `assert` (SPEC 4.5).

use async_trait::async_trait;
use gecko_extension_api::ledger::{
    AssertRequest, Asserted, Audience, Draft, EndRequest, NearDuplicates,
};
use gecko_extension_api::validation::proceed_refusal;
use gecko_extension_api::{GraphReader, MemId, PendingObservation, RunContext};

use crate::draft::{self, Checked, NewBelief, Support, Window, invalid};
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

    /// Writes a new belief unless the ledger has near duplicates of it, which it then
    /// returns. The request can have it written all the same, or in place of another belief.
    pub async fn assert_request(&self, ctx: &RunContext, req: AssertRequest) -> Result<Asserted> {
        draft::require_writer(ctx)?;
        if let Some(refusal) = proceed_refusal(req.proceed, req.replaces.as_ref()) {
            return invalid(refusal);
        }
        if let Some(id) = req.replaces {
            let replacement = EndRequest {
                id,
                successor: Some(req.draft),
                effective_at: None,
                same_claim: false,
                reason: None,
                max_tier: None,
            };
            return Ok(Asserted::Replaced(self.end(ctx, replacement).await?));
        }
        if req.proceed {
            return Ok(Asserted::Written(self.assert(ctx, req.draft).await?));
        }
        let assertion = self
            .assertion(ctx, req.draft, NewEdges::none(&self.edges))
            .await?;
        let compared = Compared {
            ledger: self,
            assertion,
        };
        Ok(match head::commit(&*self.store, &compared).await? {
            Ok(support) => {
                support.mark_persisted(ctx);
                Asserted::Written(compared.assertion.id)
            }
            Err(duplicates) => Asserted::NearDuplicates(duplicates),
        })
    }

    /// `assert` after its check 1, with `edges` in the batch.
    pub(crate) async fn assert_carrying(
        &self,
        ctx: &RunContext,
        draft: Draft,
        edges: NewEdges<'_>,
    ) -> Result<MemId> {
        let assertion = self.assertion(ctx, draft, edges).await?;
        let support = head::commit(&*self.store, &assertion).await?;
        support.mark_persisted(ctx);
        Ok(assertion.id)
    }

    /// The assertion of `draft`, embedded once the graph as it is now would let it through.
    async fn assertion<'a>(
        &self,
        ctx: &'a RunContext,
        draft: Draft,
        edges: NewEdges<'a>,
    ) -> Result<Assertion<'a>> {
        let checked = draft::check(ctx, draft, ctx.occurred_at)?;
        let pending = ctx.observations();
        if self.embedder.is_some() {
            // A refused call must not pay for an embedding.
            let snapshot = self.store.snapshot().await?;
            checked.support(&*snapshot, ctx, &pending).await?;
            edges.check(&*snapshot).await?;
        }
        Ok(Assertion {
            ctx,
            id: mint("mem/bel"),
            embedding: embed(self.embedder.as_ref(), &checked.draft.text).await,
            checked,
            pending,
            edges,
        })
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

/// An assertion that is written only when the snapshot it is checked against has no near
/// duplicate of it.
struct Compared<'a> {
    ledger: &'a Ledger,
    assertion: Assertion<'a>,
}

#[async_trait]
impl Attempt for Compared<'_> {
    type Reply = std::result::Result<Support, NearDuplicates>;

    async fn prepare(&self, snapshot: &dyn GraphReader) -> Result<Batch<Self::Reply>> {
        let Self { ledger, assertion } = self;
        let Batch { ops, reply } = assertion.prepare(snapshot).await?;
        if let Some(embedding) = &assertion.embedding
            && let Some(duplicates) = ledger
                .near_duplicates(snapshot, assertion.ctx, embedding)
                .await?
        {
            return Ok(Batch {
                ops: Vec::new(),
                reply: Err(duplicates),
            });
        }
        Ok(Batch {
            ops,
            reply: Ok(reply),
        })
    }
}
