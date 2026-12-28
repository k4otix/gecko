//! Counts of the operations accepted and refused, by actor class, and of the situations met,
//! so that a generator which stops reaching one fails its test instead of passing quietly.

use std::collections::BTreeMap;
use std::fmt;

use gecko_extension_api::ledger::ActorClass;

use crate::cases::Taken;
use crate::model::{Model, Op, Rule};
use crate::situations::Situation;

/// An operation. A form with extension edges counts as the plain one, whose checks it shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OpKind {
    HostCall,
    Observe,
    Ingest,
    Assert,
    End,
    Withdraw,
    Contest,
    RestsOn,
}

impl OpKind {
    pub const ALL: [Self; 8] = [
        Self::HostCall,
        Self::Observe,
        Self::Ingest,
        Self::Assert,
        Self::End,
        Self::Withdraw,
        Self::Contest,
        Self::RestsOn,
    ];

    pub fn of(op: &Op) -> Self {
        match op {
            Op::HostCall(_) => Self::HostCall,
            Op::Observe => Self::Observe,
            Op::Ingest(_) => Self::Ingest,
            Op::Assert(_) | Op::AssertWithEdges(..) => Self::Assert,
            Op::End(_) | Op::EndWithEdges(_) => Self::End,
            Op::Withdraw(_) => Self::Withdraw,
            Op::Contest(_) => Self::Contest,
            Op::RestsOn { .. } => Self::RestsOn,
        }
    }
}

/// One thing a run can meet: `rule` refused `op` of `class`, or, with no rule, it was
/// accepted.
pub type Event = (&'static str, OpKind, Option<Rule>);

/// Something a comparison has to meet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Goal {
    Event(Event),
    Situation(Situation),
}

/// The events and situations met, with how often.
#[derive(Clone, Default)]
pub struct Coverage(BTreeMap<Goal, u32>);

/// One line for each goal.
impl fmt::Debug for Coverage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (goal, n) in &self.0 {
            match goal {
                Goal::Event((class, op, rule)) => {
                    let outcome = rule.map_or("accepted".into(), |rule| format!("{rule:?}"));
                    map.entry(&format_args!("{class} {op:?} {outcome}"), n)
                }
                Goal::Situation(situation) => map.entry(situation, n),
            };
        }
        map.finish()
    }
}

impl Coverage {
    pub fn record(&mut self, taken: &Taken, after: &Model) {
        let Taken { step, outcome, .. } = taken;
        let rule = outcome.as_ref().err().map(|refusal| refusal.rule);
        let event = (step.run.class.as_str(), OpKind::of(&step.op), rule);
        let situations = Situation::of(taken, after).into_iter();
        let goals = situations.map(Goal::Situation);
        for goal in goals.chain([Goal::Event(event)]) {
            *self.0.entry(goal).or_default() += 1;
        }
    }

    /// How many recorded steps were accepted, and how many refused.
    pub fn totals(&self) -> (u32, u32) {
        let (mut accepted, mut refused) = (0, 0);
        for (goal, n) in &self.0 {
            match goal {
                Goal::Event((.., None)) => accepted += n,
                Goal::Event((.., Some(_))) => refused += n,
                Goal::Situation(_) => {}
            }
        }
        (accepted, refused)
    }

    pub fn add(&mut self, other: &Coverage) {
        for (goal, n) in &other.0 {
            *self.0.entry(*goal).or_default() += n;
        }
    }

    /// The goals met.
    pub fn met(&self) -> impl Iterator<Item = &Goal> {
        self.0.keys()
    }

    /// Those of `goals` never met.
    pub fn unmet(&self, mut goals: Vec<Goal>) -> Vec<Goal> {
        goals.retain(|goal| !self.0.contains_key(goal));
        goals
    }
}

/// Everything a comparison of all the generator makes has to meet.
pub fn goals() -> Vec<Goal> {
    let events = expected().into_iter().map(Goal::Event);
    let situations = Situation::ALL.into_iter().map(Goal::Situation);
    events.chain(situations).collect()
}

/// Every event the operations can produce: SPEC 4's tables, read per class.
///
/// One row is absent. [`Rule::AboveAgentCap`] cannot refuse a withdrawal, since every
/// edge an agent may touch was written by an agent, within the cap; it guards edges an
/// import brings in.
fn expected() -> Vec<Event> {
    use Rule::*;
    let mut events = vec![(ActorClass::Host.as_str(), OpKind::HostCall, None)];
    for op in OpKind::ALL {
        if op != OpKind::HostCall {
            events.push((
                ActorClass::Host.as_str(),
                op,
                Some(HostWritesObservationsOnly),
            ));
        }
        for class in [ActorClass::Human, ActorClass::Agent] {
            let agent = class == ActorClass::Agent;
            let naming = if agent {
                AgentNamesNoMethod
            } else {
                HumanNamesAMethod
            };
            let draft = [
                naming,
                DistinctEvidence,
                ConfidenceInRange,
                EmptyWindow,
                EvidenceNotFound,
                LlmConfidenceBelowOne,
            ];
            let (both, agents): (Vec<Rule>, &[Rule]) = match op {
                OpKind::HostCall | OpKind::Observe | OpKind::Ingest => (vec![], &[]),
                OpKind::Assert => {
                    let mut rules = draft.to_vec();
                    rules.extend([UnfitEdges, PlayersNotFound]);
                    (rules, &[])
                }
                OpKind::End => {
                    let mut rules = draft.to_vec();
                    rules.extend([
                        SameClaim,
                        SuccessorStartsAtEffectiveTime,
                        IdNotFound,
                        AboveCallersCap,
                        OneEndingInForce,
                        EffectiveTimeInsideWindow,
                        TierNeverFalls,
                        VisibilityNeverNarrows,
                        UnfitEdges,
                        EdgeLost,
                        ExtensionEdge,
                        PlayersNotFound,
                    ]);
                    (rules, &[AboveAgentCap])
                }
                OpKind::Withdraw => (
                    vec![
                        IdNotFound,
                        AlreadyWithdrawn,
                        SuccessorHasEnding,
                        ExtensionEdge,
                    ],
                    &[HumansEdge, DeclarerOrHuman, FilerOrHuman],
                ),
                OpKind::Contest => (vec![TwoDistinctClaims, ClaimsNotFound], &[]),
                OpKind::RestsOn => (
                    vec![
                        DistinctAssumptions,
                        RestsOnItself,
                        RestingNotFound,
                        AssumptionsNotFound,
                    ],
                    &[AboveAgentCap],
                ),
            };
            let agents = if agent { agents } else { &[] };
            events.push((class.as_str(), op, None));
            events.extend(
                both.iter()
                    .chain(agents)
                    .map(|rule| (class.as_str(), op, Some(*rule))),
            );
        }
    }
    events
}
