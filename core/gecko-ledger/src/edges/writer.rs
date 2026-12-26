//! The [`LedgerEdgeWriter`] of one extension.

use std::sync::Arc;

use async_trait::async_trait;
use gecko_extension_api::ledger::{Draft, EdgedEnd, Ended, LedgerEdgeWriter};
use gecko_extension_api::{BeliefEdge, EpistemicError, MemId, RunContext};

use super::{Handover, NewEdges};
use crate::draft::{invalid, require_writer};
use crate::{Ledger, Result};

/// A [`LedgerEdgeWriter`] bound to one extension, named by the host.
struct BoundEdgeWriter {
    ledger: Arc<Ledger>,
    extension: String,
}

impl Ledger {
    /// The writer of the edges `extension` declares, and of no others. Fails when it
    /// declares none.
    pub fn edge_writer_for(self: &Arc<Self>, extension: &str) -> Result<Arc<dyn LedgerEdgeWriter>> {
        if !self.edges.registry.declares_any(extension) {
            return Err(EpistemicError::InvalidInput(format!(
                "extension `{extension}` declares no belief edges"
            )));
        }
        Ok(Arc::new(BoundEdgeWriter {
            ledger: Arc::clone(self),
            extension: extension.to_owned(),
        }))
    }
}

#[async_trait]
impl LedgerEdgeWriter for BoundEdgeWriter {
    async fn assert_with_edges(
        &self,
        ctx: &RunContext,
        draft: Draft,
        edges: &[BeliefEdge],
    ) -> Result<MemId> {
        require_writer(ctx)?;
        let edges = NewEdges::new(&self.ledger.edges, &self.extension, edges)?;
        if edges.is_empty() {
            return invalid("a belief with edges needs at least one; a plain assert takes none");
        }
        self.ledger.assert_carrying(ctx, draft, edges).await
    }

    async fn end_with_edges(&self, ctx: &RunContext, req: EdgedEnd) -> Result<Ended> {
        require_writer(ctx)?;
        let handover = Handover::new(&self.ledger.edges, &self.extension, &req)?;
        self.ledger
            .end_carrying(ctx, req.end.clone(), Some(handover))
            .await
    }
}
