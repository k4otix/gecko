//! The subset of SPEC 7.1: which generated steps both stores can take, and as what.
//!
//! The generator is wider than the subset. [`confine`] is the only place where a step is
//! left out or cut down, always by a numbered rule of 7.1, and the comparison counts each
//! use. The rules it does not name hold for every generated step, or by the mapping:
//! windows are single (2), visibilities are the ledger's two (4), one clock serves both
//! stores (5), there are no predictions (9), and `same_claim` stands for both flags of a
//! shipped `Carry` (11).

use gecko_extension_api::ledger::{ActorClass, CallOutcome, Draft, EdgedEnd, EndRequest, Method};
use gecko_extension_api::{DerivationMethod, MemId};

use crate::coverage::{self, Goal, OpKind};
use crate::model::{Link, Model, Op, Rule, Run, Step};
use crate::shipped::shipped_method;
use crate::situations::Situation;

/// A rule of SPEC 7.1, by its number there, and what broke it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Breach {
    /// 1: the shipped store withdraws nothing.
    Withdrawal,
    /// 1: a retraction there has no date and marks no claim.
    EndWithoutSuccessor,
    /// 1: a plain supersede there cites nothing.
    SuccessorEvidence,
    /// 1: a supersede there takes no tier cap.
    SuccessorCap,
    /// 1: a world change there has one time, not a start beside an effective time.
    SecondStart,
    /// 1: observations do not exist there, so nothing rests on one.
    AssumedObservation,
    /// 1: a form with extension edges writes at least one with a new belief, and has a
    /// successor to carry them.
    NothingToCarry,
    /// 3: a human's belief names no method.
    MissingMethod,
    /// 6: the host's class has no shipped policy.
    HostClass,
    /// 7: an agent names a method instead of citing for it.
    AgentsMethod,
    /// 7: an observation is cited that gives no agent `external-tool`.
    IdleObservation,
    /// 8: the resting side is no belief.
    RestingItem,
    /// 8: an agent's resting side is above the cap.
    RestingAboveCap,
    /// 10: an anomaly is cited or assumed.
    Anomaly,
}

impl Breach {
    /// Those for which the whole step is left out.
    pub const DROPS: [Self; 10] = [
        Self::Withdrawal,
        Self::EndWithoutSuccessor,
        Self::AssumedObservation,
        Self::NothingToCarry,
        Self::MissingMethod,
        Self::HostClass,
        Self::AgentsMethod,
        Self::RestingItem,
        Self::RestingAboveCap,
        Self::Anomaly,
    ];

    /// Those for which the step stays without the part that breaks the rule.
    pub const CUTS: [Self; 5] = [
        Self::SuccessorEvidence,
        Self::SuccessorCap,
        Self::SecondStart,
        Self::AssumedObservation,
        Self::IdleObservation,
    ];
}

/// `step` as a step of the subset, with the rules by which it was cut down, or the rule
/// that leaves it out.
pub fn confine(mut step: Step, model: &Model) -> Result<(Step, Vec<Breach>), Breach> {
    let run = step.run;
    if run.class == ActorClass::Host {
        return Err(Breach::HostClass);
    }
    let mut cuts = Vec::new();
    match &mut step.op {
        Op::HostCall(_) | Op::Observe | Op::Contest(_) => {}
        Op::Withdraw(_) => return Err(Breach::Withdrawal),
        Op::AssertWithEdges(_, edges) if edges.is_empty() => return Err(Breach::NothingToCarry),
        Op::EndWithEdges(EdgedEnd { end, .. }) if end.successor.is_none() => {
            return Err(Breach::NothingToCarry);
        }
        Op::Assert(draft) | Op::AssertWithEdges(draft, _) => {
            cuts.extend(confine_draft(run, draft, model)?);
        }
        Op::End(EndRequest {
            successor: None,
            effective_at,
            same_claim,
            ..
        }) => {
            if effective_at.is_some() || *same_claim {
                return Err(Breach::EndWithoutSuccessor);
            }
        }
        Op::End(request) => {
            if let Some(draft) = &mut request.successor {
                confine_method(run, draft)?;
                if cut(&mut draft.evidence, |id| !receipt(model, run, id)) {
                    cuts.push(Breach::SuccessorEvidence);
                }
                cuts.extend(cut_repeated_receipts(model, draft));
            }
            cuts.extend(confine_supersede(request));
        }
        Op::EndWithEdges(EdgedEnd { end, .. }) => {
            if let Some(draft) = &mut end.successor {
                cuts.extend(confine_draft(run, draft, model)?);
            }
            cuts.extend(confine_supersede(end));
        }
        Op::RestsOn {
            resting,
            assumptions,
        } => {
            let resting = &*resting;
            let item = model.episodes.contains_key(resting)
                || model.observations.contains_key(resting)
                || is_anomaly(model, resting);
            if item {
                return Err(Breach::RestingItem);
            }
            let tier = model.beliefs.get(resting).map(|b| b.method.tier());
            if tier.is_some_and(|tier| run.class.cap().is_some_and(|cap| tier > cap)) {
                return Err(Breach::RestingAboveCap);
            }
            refuse_anomalies(model, assumptions)?;
            if cut(assumptions, |id| model.observations.contains_key(id)) {
                if assumptions.is_empty() {
                    return Err(Breach::AssumedObservation);
                }
                cuts.push(Breach::AssumedObservation);
            }
        }
    }
    Ok((step, cuts))
}

/// Confines a draft whose evidence the shipped store takes too.
fn confine_draft(run: Run, draft: &mut Draft, model: &Model) -> Result<Vec<Breach>, Breach> {
    confine_method(run, draft)?;
    refuse_anomalies(model, &draft.evidence)?;
    let idle = cut(&mut draft.evidence, |id| idle(model, run, id));
    let idle = idle.then_some(Breach::IdleObservation).into_iter();
    Ok(idle.chain(cut_repeated_receipts(model, draft)).collect())
}

/// Cuts from an end with a successor what no supersede can say.
fn confine_supersede(request: &mut EndRequest) -> Vec<Breach> {
    let mut cuts = Vec::new();
    if request.max_tier.take().is_some() {
        cuts.push(Breach::SuccessorCap);
    }
    if let (Some(at), Some(draft)) = (request.effective_at, &mut request.successor)
        && draft.valid_from.is_some_and(|from| from != at)
    {
        draft.valid_from = None;
        cuts.push(Breach::SecondStart);
    }
    cuts
}

fn confine_method(run: Run, draft: &Draft) -> Result<(), Breach> {
    match (run.class, draft.method) {
        (ActorClass::Human, None) => Err(Breach::MissingMethod),
        (ActorClass::Agent, Some(_)) => Err(Breach::AgentsMethod),
        _ => Ok(()),
    }
}

fn refuse_anomalies(model: &Model, ids: &[MemId]) -> Result<(), Breach> {
    if ids.iter().any(|id| is_anomaly(model, id)) {
        return Err(Breach::Anomaly);
    }
    Ok(())
}

fn is_anomaly(model: &Model, id: &MemId) -> bool {
    model.edges.iter().any(|e| {
        matches!(&e.link, Link::Contradiction { anomaly, .. } if anomaly.as_str() == id.as_str())
    })
}

/// Whether `id` is an observation that makes a belief of `run`, an agent's, a tool's.
fn receipt(model: &Model, run: Run, id: &MemId) -> bool {
    let observation = model.observations.get(id);
    run.class == ActorClass::Agent
        && observation.is_some_and(|o| o.outcome == CallOutcome::Ok)
        && model.sees_item(run, id)
}

/// Whether `id` is an observation that is no [`receipt`].
fn idle(model: &Model, run: Run, id: &MemId) -> bool {
    model.observations.contains_key(id) && !receipt(model, run, id)
}

/// Removes from `ids` those that `breaks` a rule, and says whether there were any.
fn cut(ids: &mut Vec<MemId>, breaks: impl Fn(&MemId) -> bool) -> bool {
    let before = ids.len();
    ids.retain(|id| !breaks(id));
    ids.len() < before
}

/// Leaves each observation in `draft` once: the shipped store cannot see one repeated.
fn cut_repeated_receipts(model: &Model, draft: &mut Draft) -> Option<Breach> {
    let mut seen = Vec::new();
    let again = |id: &MemId| {
        let known = seen.contains(id);
        seen.push(id.clone());
        known && model.observations.contains_key(id)
    };
    let before = draft.evidence.len();
    let mut again = again;
    draft.evidence.retain(|id| !again(id));
    (draft.evidence.len() < before).then_some(Breach::IdleObservation)
}

/// The method the shipped store is told for `draft`: a human's own, and an agent's by
/// whether it cites a receipt.
pub fn method(step: &Step, draft: &Draft, model: &Model) -> DerivationMethod {
    let cites = || draft.evidence.iter().any(|id| receipt(model, step.run, id));
    shipped_method(draft.method.unwrap_or_else(|| {
        if cites() {
            Method::ExternalTool
        } else {
            Method::LlmSynthesis
        }
    }))
}

/// What the steps of the subset can meet: the generator's goals without those that need a
/// step [`confine`] leaves out or cuts down.
pub fn goals() -> Vec<Goal> {
    let mut goals = coverage::goals();
    goals.retain(|goal| match goal {
        Goal::Event((class, op, rule)) => {
            *class != ActorClass::Host.as_str() && !outside(*op, *rule)
        }
        Goal::Situation(situation) => !matches!(
            situation,
            Situation::CitesPendingError
                | Situation::CitesAnomaly
                | Situation::DatedEnd
                | Situation::EndingWithdrawn
                | Situation::ScheduledEndingWithdrawn
                | Situation::SuccessorEndedByWithdrawal
                | Situation::WithdrawalUndermines
                | Situation::HiddenClaimWithdrawn
                | Situation::DependentsLost
                | Situation::NoEdgeToWrite
                | Situation::WithdrawalOfEdged
                | Situation::WithdrawnAssumptionLeft
        ),
    });
    goals
}

fn outside(op: OpKind, rule: Option<Rule>) -> bool {
    use Rule::{
        AboveAgentCap, AgentNamesNoMethod, HumanNamesAMethod, SuccessorStartsAtEffectiveTime,
    };
    match (op, rule) {
        (OpKind::Withdraw, _) | (_, Some(HumanNamesAMethod | AgentNamesNoMethod)) => true,
        (OpKind::End, Some(rule)) => matches!(rule, SuccessorStartsAtEffectiveTime),
        (OpKind::RestsOn, Some(rule)) => rule == AboveAgentCap,
        _ => false,
    }
}
