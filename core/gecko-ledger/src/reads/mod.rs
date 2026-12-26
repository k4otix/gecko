//! The reads (SPEC 5), each answering from one snapshot.

use async_trait::async_trait;
use gecko_extension_api::ledger::LedgerReader;
use gecko_extension_api::{DateTime, GraphReader, MemId, RunContext};

use crate::tql::Read;
use crate::{Ledger, Result, row};

mod believed;
mod blast;

#[async_trait]
impl LedgerReader for Ledger {
    async fn believed_at(&self, ctx: &RunContext, t: DateTime) -> Result<Vec<MemId>> {
        Ledger::believed_at(self, ctx, t).await
    }

    async fn believed_as_of(
        &self,
        ctx: &RunContext,
        t: DateTime,
        c: DateTime,
    ) -> Result<Vec<MemId>> {
        Ledger::believed_as_of(self, ctx, t, c).await
    }

    async fn blast_radius(&self, ctx: &RunContext, id: &MemId) -> Result<Vec<MemId>> {
        Ledger::blast_radius(self, ctx, id).await
    }
}

/// The `id` of each document of `read`, in its order.
async fn ids(reader: &(impl GraphReader + ?Sized), read: Read) -> Result<Vec<MemId>> {
    read.run(reader)
        .await?
        .iter()
        .map(|doc| row::string(doc, "id").map(MemId::from))
        .collect()
}
