//! What a comparison has to meet beside the outcomes of single calls: the kinds of evidence,
//! the shapes of an end that SPEC 4.6 and 7.2 tell apart, and states whose reads can go
//! wrong in a way of their own.

use std::collections::BTreeSet;

use gecko_extension_api::MemId;
use gecko_extension_api::ledger::{ActorClass, CallOutcome, EdgedEnd, EndRequest, WithdrawnKind};

use crate::cases::Taken;
use crate::model::{Link, Model, Op, RELATIONS, Reply, Rule};
use crate::ops::READERS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Situation {
    CitesPendingOk,
    CitesPendingError,
    CitesStoredObservation,
    CitesEpisode,
    /// A belief cites a message another actor shared.
    CitesAnothersEpisode,
    CitesAnomaly,
    /// An agent's new belief became `external-tool`.
    AgentsReceipt,
    /// A belief ended at a later time, without a successor.
    DatedEnd,
    CappedRetraction,
    /// A retraction refused for the cap the caller gave.
    CapRefused,
    /// A correction without a bound of its own, of a belief whose window ends.
    BoundedWindowInherited,
    /// A correction that gives only an end, so it starts at the run's time.
    CorrectionWithOnlyAnEnd,
    CorrectionWithAStart,
    SameClaim,
    /// A same-claim successor that took over assumptions.
    AssumptionsPassedOn,
    WorldChange,
    /// A world change that gives no end, of a belief whose window ends.
    WorldChangeOfABounded,
    WorldChangeAtTheStart,
    /// A world change at the run's time, with no start named.
    WorldChangeAtTheRunsTime,
    WorldChangeOutsideTheWindow,
    /// A belief whose end is still to come was ended again, and refused.
    SecondEndAfterAScheduled,
    PairDeclaredAgain,
    EndingWithdrawn,
    ScheduledEndingWithdrawn,
    SuccessorEndedByWithdrawal,
    /// So did a person's, who retracted the successor by it.
    SuccessorEndedByAPerson,
    /// A withdrawal ended a successor that other beliefs are left resting on.
    WithdrawalUndermines,
    /// A withdrawn contradiction of which a reader sees two claims, and not all.
    HiddenClaimWithdrawn,
    /// A blast radius with a member.
    Dependents,
    /// Two readers of one blast radius see different members.
    HiddenDependents,
    /// A successor has dependents through the belief whose claim it restates.
    DependentsOfAnEarlierVersion,
    /// A withdrawn rests-on left a blast radius smaller.
    DependentsLost,
    /// A belief is undermined by a support that another reader of it does not see.
    HiddenSupport,
    ReadersDisagree,
    AssertedWithEdges,
    /// Requests refused for what they say of extension edges, each in one way.
    NoEdgeToWrite,
    UndeclaredEdge,
    EdgeDroppedTwice,
    EdgeDroppedAndWritten,
    /// A plain end refused, whose successor would lose an extension edge.
    PlainEndOfEdged,
    /// An end refused for its successor, which would also lose an extension edge.
    EdgeLostBehindAnother,
    /// A withdrawal refused, which would end a successor with an extension edge.
    WithdrawalOfEdged,
    /// A successor without an extension edge that the belief before it had.
    EdgeDropped,
    /// A successor with an extension edge that the belief before it had too.
    EdgeWrittenAgain,
    /// A successor that took over assumptions without restating the claim.
    AssumptionsKept,
    /// A successor with edges that took over none of the assumptions.
    AssumptionsLeft,
    /// A successor that took over the assumptions but for one withdrawn before.
    WithdrawnAssumptionLeft,
}

impl Situation {
    pub const ALL: [Self; 47] = [
        Self::CitesPendingOk,
        Self::CitesPendingError,
        Self::CitesStoredObservation,
        Self::CitesEpisode,
        Self::CitesAnothersEpisode,
        Self::CitesAnomaly,
        Self::AgentsReceipt,
        Self::DatedEnd,
        Self::CappedRetraction,
        Self::CapRefused,
        Self::BoundedWindowInherited,
        Self::CorrectionWithOnlyAnEnd,
        Self::CorrectionWithAStart,
        Self::SameClaim,
        Self::AssumptionsPassedOn,
        Self::WorldChange,
        Self::WorldChangeOfABounded,
        Self::WorldChangeAtTheStart,
        Self::WorldChangeAtTheRunsTime,
        Self::WorldChangeOutsideTheWindow,
        Self::SecondEndAfterAScheduled,
        Self::PairDeclaredAgain,
        Self::EndingWithdrawn,
        Self::ScheduledEndingWithdrawn,
        Self::SuccessorEndedByWithdrawal,
        Self::SuccessorEndedByAPerson,
        Self::WithdrawalUndermines,
        Self::HiddenClaimWithdrawn,
        Self::Dependents,
        Self::HiddenDependents,
        Self::DependentsOfAnEarlierVersion,
        Self::DependentsLost,
        Self::HiddenSupport,
        Self::ReadersDisagree,
        Self::AssertedWithEdges,
        Self::NoEdgeToWrite,
        Self::UndeclaredEdge,
        Self::EdgeDroppedTwice,
        Self::EdgeDroppedAndWritten,
        Self::PlainEndOfEdged,
        Self::EdgeLostBehindAnother,
        Self::WithdrawalOfEdged,
        Self::EdgeDropped,
        Self::EdgeWrittenAgain,
        Self::AssumptionsKept,
        Self::AssumptionsLeft,
        Self::WithdrawnAssumptionLeft,
    ];

    /// Those that `taken`, which led to `after`, is in.
    pub fn of(taken: &Taken, after: &Model) -> BTreeSet<Self> {
        let mut met = BTreeSet::new();
        evidence(taken, &mut met);
        met.extend(match (&taken.outcome, &taken.step.op) {
            (Err(refusal), op) if refusal.rule == Rule::UnfitEdges => unfit(op),
            (Err(refusal), Op::End(_)) if refusal.rule == Rule::ExtensionEdge => {
                Some(Self::PlainEndOfEdged)
            }
            (Err(refusal), Op::Withdraw(_)) if refusal.rule == Rule::ExtensionEdge => {
                Some(Self::WithdrawalOfEdged)
            }
            (Err(refusal), op) if precedes_the_edges(refusal.rule) => {
                loses_an_edge(op, &taken.before).then_some(Self::EdgeLostBehindAnother)
            }
            _ => None,
        });
        match &taken.step.op {
            Op::End(request) => end(taken, request, after, &mut met),
            Op::AssertWithEdges(..) if taken.outcome.is_ok() => {
                met.insert(Self::AssertedWithEdges);
            }
            Op::EndWithEdges(request) => {
                end(taken, &request.end, after, &mut met);
                edged(taken, request, after, &mut met);
            }
            Op::RestsOn { .. } if taken.outcome.is_ok() && taken.before.head == after.head => {
                met.insert(Self::PairDeclaredAgain);
            }
            Op::Withdraw(_) => withdrawal(taken, after, &mut met),
            _ => {}
        }
        readers(taken, after, &mut met);
        met
    }
}

/// What is wrong with the edges of `op`, which was refused for them.
fn unfit(op: &Op) -> Option<Situation> {
    let (written, dropped) = match op {
        Op::AssertWithEdges(_, written) => (written, &[][..]),
        Op::EndWithEdges(request) => (&request.written, &request.dropped[..]),
        _ => return None,
    };
    let mut relations = written.iter().map(|edge| edge.relation.as_str());
    if relations.clone().any(|r| !RELATIONS.contains(&r)) {
        Some(Situation::UndeclaredEdge)
    } else if relations.any(|r| dropped.iter().any(|d| d == r)) {
        Some(Situation::EdgeDroppedAndWritten)
    } else if (1..dropped.len()).any(|i| dropped[..i].contains(&dropped[i])) {
        Some(Situation::EdgeDroppedTwice)
    } else {
        matches!(op, Op::AssertWithEdges(..)).then_some(Situation::NoEdgeToWrite)
    }
}

/// Whether a check of the successor that comes before that of its edges gives `rule`.
fn precedes_the_edges(rule: Rule) -> bool {
    use Rule::{EvidenceNotFound, TierNeverFalls, VisibilityNeverNarrows};
    matches!(
        rule,
        EvidenceNotFound | TierNeverFalls | VisibilityNeverNarrows
    )
}

/// Whether the successor `op` asks for would lose an extension edge.
fn loses_an_edge(op: &Op, before: &Model) -> bool {
    let (id, said) = match op {
        Op::End(end) => (&end.id, BTreeSet::new()),
        Op::EndWithEdges(EdgedEnd {
            end,
            written,
            dropped,
            ..
        }) => {
            let written = written.iter().map(|edge| &edge.relation);
            (&end.id, written.chain(dropped).collect())
        }
        _ => return false,
    };
    let old = before.beliefs.get(id);
    old.is_some_and(|old| old.relations.iter().any(|r| !said.contains(r)))
}

fn edged(taken: &Taken, request: &EdgedEnd, after: &Model, met: &mut BTreeSet<Situation>) {
    let Ok(Reply::Ended(ended)) = &taken.outcome else {
        return;
    };
    let successor = ended.successor.as_ref().expect("a successor");
    let [old, new] = [&ended.id, successor].map(|b| &after.beliefs[b].relations);
    if !old.is_subset(new) {
        met.insert(Situation::EdgeDropped);
    }
    if !old.is_disjoint(new) {
        met.insert(Situation::EdgeWrittenAgain);
    }
    let [assumed, kept] = [&ended.id, successor].map(|b| after.assumptions(b));
    let passed_on = request.end.same_claim || request.keep_assumptions;
    if !request.end.same_claim && !kept.is_empty() {
        met.insert(Situation::AssumptionsKept);
    }
    let caller = taken.step.run.actor;
    if !passed_on && assumed.iter().any(|a| after.sees_stored(caller, a)) {
        met.insert(Situation::AssumptionsLeft);
    }
    let withdrawn = after.edges.iter().filter(|e| e.withdrawn.is_some());
    let mut withdrawn = withdrawn.filter_map(|e| match &e.link {
        Link::RestsOn {
            resting,
            assumption,
        } if *resting == ended.id => Some(assumption),
        _ => None,
    });
    if passed_on && withdrawn.any(|a| !assumed.contains(a)) {
        met.insert(Situation::WithdrawnAssumptionLeft);
    }
}

fn evidence(
    Taken {
        before,
        step,
        outcome,
    }: &Taken,
    met: &mut BTreeSet<Situation>,
) {
    let draft = match &step.op {
        Op::Assert(draft) | Op::AssertWithEdges(draft, _) => Some(draft),
        Op::End(end) | Op::EndWithEdges(EdgedEnd { end, .. }) => end.successor.as_ref(),
        _ => None,
    };
    let Some(draft) = draft else {
        return;
    };
    let is_anomaly = |id: &MemId| {
        before.edges.iter().any(|e| {
            matches!(&e.link, Link::Contradiction { anomaly, .. } if anomaly.as_str() == id.as_str())
        })
    };
    if draft.evidence.iter().any(is_anomaly) {
        met.insert(Situation::CitesAnomaly);
    }
    if outcome.is_err() {
        return;
    }
    for id in &draft.evidence {
        if let Some(episode) = before.episodes.get(id) {
            met.insert(if episode.owner == step.run.actor {
                Situation::CitesEpisode
            } else {
                Situation::CitesAnothersEpisode
            });
        }
        let Some(observation) = before.observations.get(id) else {
            continue;
        };
        met.insert(match (observation.pending_in, observation.outcome) {
            (Some(_), CallOutcome::Ok) => Situation::CitesPendingOk,
            (Some(_), CallOutcome::Error) => Situation::CitesPendingError,
            (None, _) => Situation::CitesStoredObservation,
        });
        if draft.method.is_none() && observation.outcome == CallOutcome::Ok {
            met.insert(Situation::AgentsReceipt);
        }
    }
}

fn end(taken: &Taken, request: &EndRequest, after: &Model, met: &mut BTreeSet<Situation>) {
    use Situation::*;
    let EndRequest {
        id,
        successor,
        effective_at,
        same_claim,
        max_tier,
        ..
    } = request;
    let old = taken.before.beliefs.get(id);
    let bounded = old.is_some_and(|b| b.valid_to.is_some());
    let ended = match &taken.outcome {
        Ok(Reply::Ended(ended)) => ended,
        Ok(_) => unreachable!("an end answers with one"),
        Err(refusal) => {
            met.extend(match refusal.rule {
                Rule::AboveCallersCap if successor.is_none() => Some(CapRefused),
                Rule::EffectiveTimeInsideWindow => Some(WorldChangeOutsideTheWindow),
                Rule::OneEndingInForce if is_scheduled(&taken.before, id) => {
                    Some(SecondEndAfterAScheduled)
                }
                _ => None,
            });
            return;
        }
    };
    let Some(draft) = successor else {
        met.extend(ended.effective_at.map(|_| DatedEnd));
        met.extend(max_tier.map(|_| CappedRetraction));
        return;
    };
    match (effective_at, draft.valid_from, draft.valid_to) {
        (None, None, None) => met.extend(bounded.then_some(BoundedWindowInherited)),
        (None, None, Some(_)) => met.extend([CorrectionWithOnlyAnEnd]),
        (None, Some(_), _) => met.extend([CorrectionWithAStart]),
        (Some(at), from, to) => {
            if ended.effective_at.is_some() {
                met.insert(WorldChange);
                met.extend((bounded && to.is_none()).then_some(WorldChangeOfABounded));
            } else {
                met.insert(WorldChangeAtTheStart);
            }
            let defaulted = *at == taken.step.time && from.is_none();
            met.extend(defaulted.then_some(WorldChangeAtTheRunsTime));
        }
    }
    if *same_claim {
        met.insert(SameClaim);
        let new = ended.successor.as_ref().expect("a successor");
        if !after.assumptions(new).is_empty() {
            met.insert(AssumptionsPassedOn);
        }
        let radii = READERS.map(|reader| after.blast_radius(reader, new, taken.step.time));
        if radii.iter().flatten().any(|radius| !radius.is_empty()) {
            met.insert(DependentsOfAnEarlierVersion);
        }
    }
}

/// Whether the ending of belief `id` in force has an effective time.
fn is_scheduled(model: &Model, id: &MemId) -> bool {
    model.edges.iter().any(|e| {
        e.withdrawn.is_none()
            && matches!(&e.link, Link::Ending { ended, effective: Some(_), .. } if ended == id)
    })
}

fn withdrawal(taken: &Taken, after: &Model, met: &mut BTreeSet<Situation>) {
    let Ok(Reply::Withdrawn(withdrawn)) = &taken.outcome else {
        return;
    };
    if let Some(restored) = &withdrawn.restored {
        met.insert(if is_scheduled(&taken.before, restored) {
            Situation::ScheduledEndingWithdrawn
        } else {
            Situation::EndingWithdrawn
        });
    }
    if withdrawn.ended_successor.is_some() {
        met.insert(Situation::SuccessorEndedByWithdrawal);
        if taken.step.run.class == ActorClass::Human {
            met.insert(Situation::SuccessorEndedByAPerson);
        }
    }
    let undermined = withdrawn.undermined.as_ref();
    if undermined.is_ok_and(|undermined| !undermined.beliefs.is_empty()) {
        met.insert(Situation::WithdrawalUndermines);
    }
    if let Some(claims) = withdrawn_claims(taken, after) {
        let seen = READERS.map(|r| claims.iter().filter(|c| after.sees_belief(r, c)).count());
        if seen.iter().any(|seen| (2..claims.len()).contains(seen)) {
            met.insert(Situation::HiddenClaimWithdrawn);
        }
    }
    if withdrawn.kind == WithdrawnKind::RestsOn
        && radii(&taken.before, taken).ne(radii(after, taken))
    {
        met.insert(Situation::DependentsLost);
    }
}

/// The claims of the contradiction that `taken` withdrew.
fn withdrawn_claims<'a>(taken: &Taken, after: &'a Model) -> Option<&'a [MemId]> {
    let was = taken
        .before
        .edges
        .iter()
        .map(|edge| edge.withdrawn.is_some());
    let mut edges = after.edges.iter().zip(was);
    edges.find_map(|(edge, was)| match &edge.link {
        Link::Contradiction { claims, .. } if edge.withdrawn.is_some() && !was => {
            Some(claims.as_slice())
        }
        _ => None,
    })
}

/// The blast radius of each belief for each reader at the time of `taken`.
fn radii<'a>(
    model: &'a Model,
    taken: &'a Taken,
) -> impl Iterator<Item = [Option<BTreeSet<MemId>>; READERS.len()]> + 'a {
    model
        .beliefs
        .keys()
        .map(|root| READERS.map(|reader| model.blast_radius(reader, root, taken.step.time).ok()))
}

fn readers(taken: &Taken, after: &Model, met: &mut BTreeSet<Situation>) {
    for radii in radii(after, taken) {
        let distinct: BTreeSet<_> = radii.iter().flatten().collect();
        if distinct.iter().any(|radius| !radius.is_empty()) {
            met.insert(Situation::Dependents);
        }
        if distinct.len() > 1 {
            met.insert(Situation::HiddenDependents);
        }
    }
    let disagree = |b: &MemId| {
        let readers = READERS.iter().filter(|reader| after.sees_belief(reader, b));
        let answers: BTreeSet<_> = readers
            .map(|reader| {
                after
                    .undermined(b, reader, taken.step.time)
                    .map(|u| u.as_str())
            })
            .collect();
        answers.len() > 1
    };
    if after.beliefs.keys().any(disagree) {
        met.insert(Situation::HiddenSupport);
    }
    let believed = READERS.map(|reader| after.believed_at(reader, taken.step.time));
    if believed.iter().collect::<BTreeSet<_>>().len() > 1 {
        met.insert(Situation::ReadersDisagree);
    }
}
