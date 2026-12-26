//! `rests_on` (SPEC 4.9).

use std::collections::HashMap;

use async_trait::async_trait;
use gecko_extension_api::ledger::Method;
use gecko_extension_api::validation::rests_on_refusal;
use gecko_extension_api::{
    EdgeId, EpistemicError, GraphReader, MemId, PendingObservation, RunContext,
};

use crate::head::{self, Attempt, Batch};
use crate::items::{self, Kind};
use crate::{Ledger, Result, draft, mint, row, tql};

impl Ledger {
    /// Declares that belief `resting` assumes each of `assumptions`, and with that writes the
    /// pending observations among them. Returns each assumption with its edge in force, new
    /// or existing, in the order given.
    pub async fn rests_on(
        &self,
        ctx: &RunContext,
        resting: &MemId,
        assumptions: &[MemId],
    ) -> Result<Vec<(MemId, EdgeId)>> {
        draft::require_writer(ctx)?;
        if let Some(refusal) = rests_on_refusal(resting, assumptions) {
            return Err(EpistemicError::InvalidInput(refusal));
        }
        let declaration = Declaration {
            ctx,
            resting,
            assumptions: assumptions
                .iter()
                .map(|assumption| (assumption.clone(), EdgeId(mint("mem/edge").0)))
                .collect(),
            pending: ctx.observations(),
        };
        let declared = head::commit(&*self.store, &declaration).await?;
        ctx.mark_persisted(&declared.observations);
        Ok(declared.edges)
    }
}

/// One call of `rests_on`.
struct Declaration<'a> {
    ctx: &'a RunContext,
    resting: &'a MemId,
    /// Each assumption with the id its edge gets if the pair has none yet.
    assumptions: Vec<(MemId, EdgeId)>,
    pending: Vec<PendingObservation>,
}

/// What a declaration comes to.
struct Declared {
    edges: Vec<(MemId, EdgeId)>,
    /// The pending observations written with the edges.
    observations: Vec<MemId>,
}

#[async_trait]
impl Attempt for Declaration<'_> {
    type Reply = Declared;

    async fn prepare(&self, snapshot: &dyn GraphReader) -> Result<Batch<Declared>> {
        let Self { ctx, resting, .. } = self;
        let method = method_of(snapshot, ctx, resting).await?;
        let ids: Vec<MemId> = self.assumptions.iter().map(|(id, _)| id.clone()).collect();
        let unwritten =
            items::support(snapshot, &ctx.actor, "assumptions", &ids, &self.pending).await?;
        if ctx.class.cap().is_some_and(|cap| method.tier() > cap) {
            return Err(EpistemicError::EntrenchmentViolation(format!(
                "`{resting}` is {}, above what an agent may act on, so it cannot declare what \
                 it rests on; use contest to dispute it",
                method.tier().as_str()
            )));
        }

        let in_force = edges_of(snapshot, resting).await?;
        let mut ops = Vec::new();
        let edges = self
            .assumptions
            .iter()
            .map(|(assumption, new)| {
                let edge = in_force.get(assumption).cloned().unwrap_or_else(|| {
                    ops.push(tql::links::rests_on_op(ctx, new, resting, assumption));
                    new.clone()
                });
                (assumption.clone(), edge)
            })
            .collect();
        if !ops.is_empty() {
            // An observation not stored yet has no edge, so its pair is among the new ones.
            let observations = unwritten
                .iter()
                .map(|observation| tql::items::observation_op(ctx, observation));
            ops = tql::run::ensure_ops(ctx)
                .into_iter()
                .chain(observations)
                .chain(ops)
                .collect();
        }
        Ok(Batch {
            ops,
            reply: Declared {
                edges,
                observations: unwritten.into_iter().map(|o| o.id).collect(),
            },
        })
    }
}

/// The method of belief `resting`, which the caller has to see.
async fn method_of(
    snapshot: &dyn GraphReader,
    ctx: &RunContext,
    resting: &MemId,
) -> Result<Method> {
    let docs = tql::links::resting_read(&ctx.actor, resting)
        .run(snapshot)
        .await?;
    items::require(
        "resting",
        Kind::BELIEF,
        std::slice::from_ref(resting),
        |_| !docs.is_empty(),
    )?;
    let method = row::string(&docs[0], "method")?;
    Method::from_str(method)
        .ok_or_else(|| EpistemicError::Storage(format!("`{resting}` has the method `{method}`")))
}

/// The edge in force for each assumption of belief `resting`.
async fn edges_of(snapshot: &dyn GraphReader, resting: &MemId) -> Result<HashMap<MemId, EdgeId>> {
    tql::links::assumed_read(resting)
        .run(snapshot)
        .await?
        .iter()
        .map(|doc| {
            Ok((
                MemId::from(row::string(doc, "assumption")?),
                EdgeId::new(row::string(doc, "edge")?),
            ))
        })
        .collect()
}
