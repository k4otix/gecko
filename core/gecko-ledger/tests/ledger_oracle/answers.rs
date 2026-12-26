//! What the views answer, by the reference model: a plain transcription of SPEC 5.5 to 5.8
//! and 5.12, beside the reads of `model`.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::ledger::{CallOutcome, Method, Undermined, UnderminedBeliefs};
use gecko_extension_api::{AnomalyId, BeliefState, MemId};

use crate::model::{Direction, Edge, Link, Model, Step, T};

/// Why a belief holds at one point and not at another (SPEC 5.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Change {
    Learned,
    Restored,
    BecameEffective,
    Superseded,
    Retracted,
    Expired,
}

/// The status of an anomaly (SPEC 5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Active,
    Resolved,
    Dismissed,
}

/// An anomaly as one reader sees it.
pub struct Anomaly<'a> {
    pub edge: &'a Edge,
    pub status: Status,
    /// The claims the reader sees.
    pub claims: BTreeSet<MemId>,
}

/// An event of the timeline: an edge written or withdrawn.
pub enum Event<'a> {
    End(&'a Edge),
    /// With the items the edge links that the reader sees.
    Withdrawal(&'a Edge, BTreeSet<MemId>),
}

impl Model {
    /// SPEC 2.4.
    pub fn state(&self, b: &MemId) -> BeliefState {
        match self.ending(b, None) {
            None => BeliefState::Asserted,
            Some((_, ending)) if ending.successor.is_some() => BeliefState::Superseded,
            Some(_) => BeliefState::Retracted,
        }
    }

    /// SPEC 5.5.
    pub fn supported(&self, b: &MemId) -> Option<bool> {
        let belief = &self.beliefs[b];
        (belief.method == Method::ExternalTool).then(|| {
            belief.evidence.iter().any(|id| {
                let cited = self.observations.get(id);
                cited.is_some_and(|o| o.outcome == CallOutcome::Ok)
            })
        })
    }

    /// SPEC 5.6.
    pub fn undermined(&self, b: &MemId, reader: &str, now: T) -> Option<Undermined> {
        let mut supports = self.assumptions(b);
        supports.extend(self.beliefs[b].evidence.iter().cloned());
        let mut worst = None;
        for s in supports {
            // What is no belief is no belief that the reader sees.
            if !self.sees_belief(reader, &s) {
                continue;
            }
            let last = self.last(&s);
            if self.holds(&last, now.max(self.beliefs[&last].valid_from)) {
                continue;
            }
            let ending = self.ending(&last, None);
            if ending.is_some_and(|(_, ending)| ending.effective.is_none()) {
                return Some(Undermined::Refuted);
            }
            worst = Some(Undermined::Expired);
        }
        worst
    }

    /// The end of the chain of version steps from `s`.
    fn last(&self, s: &MemId) -> MemId {
        let mut last = s.clone();
        while let Some((_, ending)) = self.ending(&last, None)
            && let (true, Some(successor)) = (ending.same_claim, ending.successor)
        {
            last = successor.clone();
        }
        last
    }

    /// What the reply of `step`, which ended `b`, says it undermined (SPEC 4.6).
    pub fn left_undermined(&self, step: &Step, b: &MemId) -> UnderminedBeliefs {
        let reader = step.run.actor;
        let versions = self.versions(b, Direction::Earlier);
        let dependents: BTreeSet<MemId> = versions.iter().flat_map(|x| self.depends(x)).collect();
        let named = dependents
            .into_iter()
            .filter(|d| self.sees_belief(reader, d))
            .filter_map(|d| Some((d.clone(), self.undermined(&d, reader, step.time)?)));
        // No generated sequence has as many beliefs as a reply can name.
        UnderminedBeliefs {
            beliefs: named.collect(),
            more: false,
        }
    }

    /// SPEC 5.7, by the edges in force at `c`, or by all that is recorded.
    pub fn contested(&self, b: &MemId, reader: &str, c: Option<T>) -> bool {
        self.edges.iter().any(|e| {
            e.in_force(c)
                && matches!(&e.link, Link::Contradiction { claims, .. } if claims.contains(b)
                    && claims.iter().any(|o| o != b && self.sees_belief(reader, o)))
        })
    }

    /// The anomalies `reader` sees at `now`, or those recorded by `c` as they were then
    /// (SPEC 5.7).
    pub fn anomalies(
        &self,
        reader: &str,
        now: T,
        c: Option<T>,
    ) -> BTreeMap<AnomalyId, Anomaly<'_>> {
        let mut found = BTreeMap::new();
        for edge in &self.edges {
            let Link::Contradiction { anomaly, claims } = &edge.link else {
                continue;
            };
            let seen = claims.iter().filter(|b| self.sees_belief(reader, b));
            let claims: BTreeSet<MemId> = seen.cloned().collect();
            if claims.len() < 2 || c.is_some_and(|c| edge.created > c) {
                continue;
            }
            let holding = claims.iter().filter(|b| match c {
                None => self.holds(b, now),
                Some(c) => self.held(b, c, c),
            });
            let status = if !edge.in_force(c) {
                Status::Dismissed
            } else if holding.count() >= 2 {
                Status::Active
            } else {
                Status::Resolved
            };
            let shown = Anomaly {
                edge,
                status,
                claims,
            };
            found.insert(anomaly.clone(), shown);
        }
        found
    }

    /// The beliefs `reader` sees whose holding differs between world time `t1` by what was
    /// recorded up to `c1`, and `t2` up to `c2`, or by all that is recorded without a `c2`
    /// (SPEC 5.8).
    pub fn diff(
        &self,
        reader: &str,
        (t1, c1): (T, T),
        (t2, c2): (T, Option<T>),
    ) -> BTreeMap<MemId, Change> {
        let mut changes = BTreeMap::new();
        for (b, belief) in &self.beliefs {
            if !self.sees_belief(reader, b) {
                continue;
            }
            let after = c2.map_or_else(|| self.holds(b, t2), |c2| self.held(b, t2, c2));
            let change = match (self.held(b, t1, c1), after) {
                (false, true) if belief.created > c1 => Change::Learned,
                (false, true) if !self.held(b, t2, c1) => Change::Restored,
                (false, true) => Change::BecameEffective,
                (true, false) => match self.ending(b, c2) {
                    Some((_, ending)) if ending.successor.is_some() => Change::Superseded,
                    Some(_) => Change::Retracted,
                    None => Change::Expired,
                },
                _ => continue,
            };
            changes.insert(b.clone(), change);
        }
        changes
    }

    /// The events `reader` sees, in no order (SPEC 5.12).
    pub fn timeline(&self, reader: &str) -> Vec<Event<'_>> {
        let sees = |id: &&MemId| self.sees_stored(reader, id);
        let mut events = Vec::new();
        for edge in &self.edges {
            let (items, needed): (Vec<&MemId>, usize) = match &edge.link {
                Link::Ending {
                    ended, successor, ..
                } => {
                    let items = Vec::from_iter(std::iter::once(ended).chain(successor));
                    if items.iter().all(sees) {
                        events.push(Event::End(edge));
                    }
                    let all = items.len();
                    (items, all)
                }
                Link::RestsOn {
                    resting,
                    assumption,
                } => (vec![resting, assumption], 2),
                Link::Contradiction { claims, .. } => (claims.iter().collect(), 2),
            };
            let seen: BTreeSet<MemId> = items.into_iter().filter(sees).cloned().collect();
            if edge.withdrawn.is_some() && seen.len() >= needed {
                events.push(Event::Withdrawal(edge, seen));
            }
        }
        events
    }

    /// Whether `reader` sees item `id` once it is stored (SPEC 3.3).
    pub fn sees_stored(&self, reader: &str, id: &MemId) -> bool {
        self.sees_belief(reader, id)
            || self.episodes.get(id).is_some_and(|owner| *owner == reader)
            || self.observations.get(id).is_some_and(|o| o.owner == reader)
    }
}
