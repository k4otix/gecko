//! `end` (SPEC 4.6).

use std::collections::BTreeSet;

use async_trait::async_trait;
use gecko_extension_api::ledger::{
    ActorClass, Audience, Draft, EndRequest, Ended, Tier, UnderminedBeliefs,
};
use gecko_extension_api::validation::{restatement_refusal, successor_start_refusal};
use gecko_extension_api::{
    DateTime, EdgeId, EndedBelief, EndedState, EpistemicError, GraphReader, GraphWrite, MemId,
    MissingIds, PendingObservation, RunContext,
};

use crate::draft::{self, Checked, NewBelief, Support, Window, invalid};
use crate::edges::{self, Handover};
use crate::embed::{Embedding, embed};
use crate::head::{self, Attempt, Batch};
use crate::items::{self, Kind};
use crate::stored::{self, EndingInForce, StoredBelief, denied, refused, require_within_cap};
use crate::tql::end::NewEnding;
use crate::{Ledger, Result, mint, row, tql};

impl Ledger {
    /// Ends a belief, with or without a successor.
    pub async fn end(&self, ctx: &RunContext, req: EndRequest) -> Result<Ended> {
        draft::require_writer(ctx)?;
        self.end_carrying(ctx, req, None).await
    }

    /// `end` after its check 1. `handover` is what the owning extension's form adds.
    pub(crate) async fn end_carrying(
        &self,
        ctx: &RunContext,
        req: EndRequest,
        handover: Option<Handover<'_>>,
    ) -> Result<Ended> {
        if let Some(refusal) =
            restatement_refusal(req.same_claim, req.successor.is_some(), req.effective_at)
        {
            return invalid(refusal);
        }
        let successor = req
            .successor
            .map(|draft| Successor::check(ctx, draft, req.effective_at))
            .transpose()?;
        let mut call = End {
            ctx,
            id: req.id,
            edge: mint("mem/edge").0.into(),
            successor,
            effective_at: req.effective_at,
            same_claim: req.same_claim,
            reason: req.reason,
            max_tier: req.max_tier,
            handover,
        };
        if self.embedder.is_some() && call.successor.is_some() {
            // A refused call must not pay for an embedding.
            let snapshot = self.store.snapshot().await?;
            call.prepare(&*snapshot).await?;
        }
        if let Some(successor) = &mut call.successor {
            let text = &successor.checked.draft.text;
            successor.embedding = embed(self.embedder.as_ref(), text).await;
        }
        let (mut ended, support) = head::commit(&*self.store, &call).await?;
        if let Some(support) = support {
            support.mark_persisted(ctx);
        }
        ended.undermined = self.undermined_by(ctx, &ended.id).await;
        Ok(ended)
    }
}

/// The belief that takes over.
struct Successor {
    id: MemId,
    checked: Checked,
    pending: Vec<PendingObservation>,
    embedding: Option<Embedding>,
}

impl Successor {
    /// Checks 3 and 4, which read nothing.
    fn check(ctx: &RunContext, draft: Draft, effective_at: Option<DateTime>) -> Result<Self> {
        if let Some(refusal) = successor_start_refusal(draft.valid_from, effective_at) {
            return invalid(refusal);
        }
        Ok(Self {
            id: mint("mem/bel"),
            checked: draft::check(ctx, draft, effective_at.unwrap_or(ctx.occurred_at))?,
            pending: ctx.observations(),
            embedding: None,
        })
    }

    /// Checks 10 to 12, for the successor of `old`.
    async fn support(
        &self,
        snapshot: &dyn GraphReader,
        ctx: &RunContext,
        old: &StoredBelief,
    ) -> Result<Support> {
        let support = self.checked.support(snapshot, ctx, &self.pending).await?;
        let (tier, old_tier) = (support.method.tier(), old.method.tier());
        if tier < old_tier {
            return denied(format!(
                "`{}` is {}, and a successor that is {} cannot replace it",
                old.id,
                old_tier.as_str(),
                tier.as_str()
            ));
        }
        if self.visibility(old) == Audience::Private && old.visibility != Audience::Private {
            return Err(refused(
                "visibility",
                format!(
                    "`{}` is visible to the team, so its successor cannot be private",
                    old.id
                ),
            ));
        }
        Ok(support)
    }

    fn visibility(&self, old: &StoredBelief) -> Audience {
        self.checked.draft.visibility.unwrap_or(old.visibility)
    }

    fn window(&self, old: &StoredBelief, effective_at: Option<DateTime>) -> Window {
        self.checked.window.unwrap_or(match effective_at {
            Some(from) => Window { from, to: None },
            None => old.window,
        })
    }
}

/// One call of `end`.
struct End<'a> {
    ctx: &'a RunContext,
    id: MemId,
    edge: EdgeId,
    successor: Option<Successor>,
    effective_at: Option<DateTime>,
    same_claim: bool,
    reason: Option<String>,
    max_tier: Option<Tier>,
    handover: Option<Handover<'a>>,
}

impl End<'_> {
    /// Checks 5 to 9, and returns the belief to end.
    async fn target(&self, snapshot: &dyn GraphReader) -> Result<StoredBelief> {
        let ids = std::slice::from_ref(&self.id);
        let found = stored::read(snapshot, &self.ctx.actor, ids).await?.pop();
        let belief = found.ok_or_else(|| {
            items::not_found("id", Kind::BELIEF, MissingIds::one(self.id.clone()))
        })?;
        require_within_cap(self.ctx, &belief.id, belief.method)?;
        let tier = belief.method.tier();
        if let Some(max) = self.max_tier.filter(|max| tier > *max) {
            return denied(format!(
                "`{}` is {}, above the caller's limit of {}",
                self.id,
                tier.as_str(),
                max.as_str()
            ));
        }
        if let Some(ending) = &belief.ending {
            return Err(already_ended(&self.id, ending, self.ctx.occurred_at));
        }
        if let Some(at) = self.effective_at.filter(|at| !belief.window.contains(*at)) {
            return Err(refused(
                "effective_at",
                format!(
                    "the window of `{}` does not contain the effective time {}",
                    self.id,
                    at.to_rfc3339()
                ),
            ));
        }
        Ok(belief)
    }

    /// Check 13, and the ops that give `successor` its extension edges.
    async fn edge_ops(
        &self,
        snapshot: &dyn GraphReader,
        old: &StoredBelief,
        successor: &MemId,
    ) -> Result<Vec<GraphWrite>> {
        match &self.handover {
            Some(handover) => handover.ops(snapshot, old, successor).await,
            None => {
                edges::require_none_lost(old, old.extension_relations.iter())?;
                Ok(Vec::new())
            }
        }
    }

    /// The assumptions of the ended belief that pass to the successor.
    async fn passed_on(&self, snapshot: &dyn GraphReader) -> Result<BTreeSet<String>> {
        let kept = self.handover.as_ref().is_some_and(|h| h.keep_assumptions);
        if !self.same_claim && !kept {
            return Ok(BTreeSet::new());
        }
        tql::end::assumptions_read(&self.ctx.actor, &self.id)
            .run(snapshot)
            .await?
            .iter()
            .map(|doc| row::string(doc, "id").map(str::to_owned))
            .collect()
    }
}

#[async_trait]
impl Attempt for End<'_> {
    type Reply = (Ended, Option<Support>);

    async fn prepare(&self, snapshot: &dyn GraphReader) -> Result<Batch<Self::Reply>> {
        let ctx = self.ctx;
        let old = self.target(snapshot).await?;
        let mut ops = tql::run::ensure_ops(ctx);
        let mut support = None;
        if let Some(successor) = &self.successor {
            let supported = successor.support(snapshot, ctx, &old).await?;
            let belief = NewBelief {
                id: &successor.id,
                checked: &successor.checked,
                window: successor.window(&old, self.effective_at),
                visibility: successor.visibility(&old),
                support: &supported,
                embedding: successor.embedding.as_ref(),
            };
            ops.extend(draft::belief_ops(ctx, &belief));
            ops.extend(self.edge_ops(snapshot, &old, &successor.id).await?);
            for (i, assumption) in self.passed_on(snapshot).await?.into_iter().enumerate() {
                // Derived from an id minted once, so that a retry mints nothing.
                let edge = EdgeId(format!("{}/{i}", self.edge));
                ops.push(tql::links::rests_on_op(
                    ctx,
                    &edge,
                    &successor.id,
                    &assumption.into(),
                ));
            }
            support = Some(supported);
        }
        // An ending at the very start leaves nothing of the window: the belief never held.
        let effective_at = self.effective_at.filter(|at| *at != old.window.from);
        let successor = self.successor.as_ref().map(|successor| &successor.id);
        ops.push(tql::end::ending_op(
            ctx,
            &NewEnding {
                edge: &self.edge,
                ended: &self.id,
                successor,
                effective_at,
                same_claim: self.same_claim,
                reason: self.reason.as_deref(),
            },
        ));
        // One that held until some time keeps its pair: a run that began before then still
        // recalls it, whenever the ending is written. So does one that a person retracted, and
        // did not only reword: an agent that says it again is told.
        let retracted = ctx.class == ActorClass::Human && !self.same_claim;
        if effective_at.is_none() && !retracted {
            ops.push(tql::end::remove_embedding_op(&self.id));
        }
        let ended = Ended {
            id: self.id.clone(),
            edge: self.edge.clone(),
            successor: successor.cloned(),
            effective_at,
            undermined: Ok(UnderminedBeliefs::default()),
        };
        Ok(Batch {
            ops,
            reply: (ended, support),
        })
    }
}

/// The refusal at `now` to end belief `id` a second time. A successor the caller cannot see
/// is not mentioned.
fn already_ended(id: &MemId, ending: &EndingInForce, now: DateTime) -> EpistemicError {
    let superseded = match &ending.successor {
        Some(successor) => format!("superseded by `{successor}`"),
        None => "superseded".to_string(),
    };
    let how = match (ending.effective_at.filter(|at| *at > now), ending.replaced) {
        (None, false) => "was retracted".to_string(),
        (None, true) => format!("was {superseded}"),
        (Some(at), false) => format!("is already set to end at {}", at.to_rfc3339()),
        (Some(at), true) => format!("is already set to be {superseded} at {}", at.to_rfc3339()),
    };
    let state = if ending.replaced {
        let successor = ending.successor.clone();
        EndedState::Superseded { successor }
    } else {
        EndedState::Retracted
    };
    EpistemicError::Refused {
        field: "id",
        message: format!(
            "`{id}` {how}, by the ending `{}`; nothing was written",
            ending.edge
        ),
        ended: Some(Box::new(EndedBelief {
            id: id.clone(),
            state,
            edge: Some(ending.edge.clone()),
            effective_at: ending.effective_at,
        })),
    }
}
