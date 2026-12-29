//! The write operations, one file each, as methods of [`Ledger`]; the trait forwards to
//! them.

use async_trait::async_trait;
use gecko_extension_api::ledger::{
    AssertRequest, Asserted, Contested, Draft, EndRequest, Ended, IngestRequest, Ingested,
    LedgerWriter, Withdrawn,
};
use gecko_extension_api::{DateTime, EdgeId, MemId, RunContext};

use crate::{Ledger, Result};

mod assert;
mod contest;
mod end;
mod host_observe;
mod ingest;
mod observe;
mod rests_on;
mod undermined;
mod withdraw;

#[async_trait]
impl LedgerWriter for Ledger {
    async fn observe(
        &self,
        ctx: &RunContext,
        text: &str,
        event_time: Option<DateTime>,
    ) -> Result<MemId> {
        self.observe(ctx, text, event_time).await
    }

    async fn ingest(&self, ctx: &RunContext, req: IngestRequest) -> Result<Ingested> {
        self.ingest(ctx, req).await
    }

    async fn assert(&self, ctx: &RunContext, draft: Draft) -> Result<MemId> {
        self.assert(ctx, draft).await
    }

    async fn assert_request(&self, ctx: &RunContext, req: AssertRequest) -> Result<Asserted> {
        self.assert_request(ctx, req).await
    }

    async fn end(&self, ctx: &RunContext, req: EndRequest) -> Result<Ended> {
        self.end(ctx, req).await
    }

    async fn withdraw(
        &self,
        ctx: &RunContext,
        id: &str,
        reason: Option<&str>,
    ) -> Result<Withdrawn> {
        self.withdraw(ctx, id, reason).await
    }

    async fn contest(&self, ctx: &RunContext, claims: &[MemId]) -> Result<Contested> {
        self.contest(ctx, claims).await
    }

    async fn rests_on(
        &self,
        ctx: &RunContext,
        resting: &MemId,
        assumptions: &[MemId],
    ) -> Result<Vec<(MemId, EdgeId)>> {
        self.rests_on(ctx, resting, assumptions).await
    }
}
