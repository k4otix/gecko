//! Counts of the operations accepted and refused, by actor class, so that a generator
//! which stops reaching one fails its test instead of passing quietly.

use std::collections::BTreeMap;

use gecko_extension_api::ledger::ActorClass;

use crate::model::{Op, Refusal, Reply, Rule, Step};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OpKind {
    HostCall,
    Observe,
    Assert,
    End,
    Withdraw,
    Contest,
    RestsOn,
}

impl OpKind {
    pub const ALL: [Self; 7] = [
        Self::HostCall,
        Self::Observe,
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
            Op::Assert(_) => Self::Assert,
            Op::End(_) => Self::End,
            Op::Withdraw(_) => Self::Withdraw,
            Op::Contest(_) => Self::Contest,
            Op::RestsOn { .. } => Self::RestsOn,
        }
    }
}

/// One thing a run can meet: `rule` refused `op` of `class`, or, with no rule, it was
/// accepted.
pub type Event = (&'static str, OpKind, Option<Rule>);

#[derive(Debug, Clone, Default)]
pub struct Coverage(BTreeMap<Event, u32>);

impl Coverage {
    pub fn record(&mut self, step: &Step, outcome: &Result<Reply, Refusal>) {
        let rule = outcome.as_ref().err().map(|refusal| refusal.rule);
        let event = (step.run.class.as_str(), OpKind::of(&step.op), rule);
        *self.0.entry(event).or_default() += 1;
    }

    /// How many recorded steps were accepted, and how many refused.
    pub fn totals(&self) -> (u32, u32) {
        let accepted = self.0.iter().filter(|((.., rule), _)| rule.is_none());
        let accepted = accepted.map(|(_, n)| n).sum();
        (accepted, self.0.values().sum::<u32>() - accepted)
    }

    /// The [`expected`] events never recorded.
    pub fn unreached(&self) -> Vec<Event> {
        let mut missing = expected();
        missing.retain(|event| !self.0.contains_key(event));
        missing
    }
}

/// Every event the operations can produce: SPEC 4's tables, read per class.
///
/// One row is absent. [`Rule::AboveAgentCap`] cannot refuse a withdrawal, since every
/// edge an agent may touch was written by an agent, within the cap; it guards edges an
/// import brings in.
pub fn expected() -> Vec<Event> {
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
                OpKind::HostCall | OpKind::Observe => (vec![], &[]),
                OpKind::Assert => (draft.to_vec(), &[]),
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
                    ]);
                    (rules, &[AboveAgentCap])
                }
                OpKind::Withdraw => (
                    vec![IdNotFound, AlreadyWithdrawn, SuccessorHasEnding],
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
