//! Generated operations. A sequence is symbolic, so it is deterministic and shrinks;
//! [`Plan::resolve`] turns each step into a concrete [`Step`] against the model's state.
//!
//! Most steps are applicable: they pick targets the run may act on, by index among those
//! there are, and a step with no such target asserts a belief instead. About a fifth
//! are refused, on purpose: hidden, missing and wrongly typed ids, repeats, empty
//! windows, a method the class may not name, an operation of the host's class.
//! `the_generator_reaches_every_operation_and_refusal` pins the share.

use std::ops::RangeInclusive;

use chrono::{Duration, TimeZone, Utc};
use gecko_extension_api::ledger::{
    ActorClass, Audience, CallOutcome, Draft, EdgedEnd, EndRequest, Method, Tier,
};
use gecko_extension_api::{BeliefEdge, MemId};
use proptest::prelude::*;

use crate::model::{
    CONCEPT, Ingest, Link, Model, Op, RELATIONS, Refusal, Reply, Rule, Run, Step, T, UNIT,
};

const fn run(id: &'static str, actor: &'static str, class: ActorClass) -> Run {
    Run { id, actor, class }
}

/// The runs that write. The first is a human's, the second that human's own playbook;
/// the next two are runs of one agent.
pub const RUNS: [Run; 6] = [
    run("human", "h", ActorClass::Human),
    run("playbook", "h", ActorClass::Agent),
    run("agent", "a", ActorClass::Agent),
    run("agent-again", "a", ActorClass::Agent),
    run("other-agent", "b", ActorClass::Agent),
    run("other-human", "b", ActorClass::Human),
];

/// The host's own run.
pub const HOST: Run = run("host", "a", ActorClass::Host);

/// Every actor that may read: the writers, and one the ledger has never met.
pub const READERS: [&str; 4] = ["h", "a", "b", "nobody"];

/// An id that names nothing.
pub const MISSING: &str = "missing";

/// The instant `s` whole seconds after a fixed base. The base is in the past, so a read
/// that used the wall clock disagrees with the model.
pub fn at(s: i64) -> T {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap() + Duration::seconds(s)
}

/// An id to name, by index among the candidates in the model.
#[derive(Debug, Clone, Copy)]
pub enum Pick {
    /// One with an extension edge, which the run could otherwise end.
    Edged(usize),
    /// A belief that fits the operation.
    Fit(usize),
    /// Any belief, hidden and ended ones included.
    Belief(usize),
    /// An observation the run may cite, pending or stored.
    Citable(usize),
    /// Any observation, another run's pending ones included.
    Observation(usize),
    Episode(usize),
    /// An anomaly, which no operation but a withdrawal takes.
    Anomaly(usize),
    Missing,
}

/// The edge a withdrawal names.
#[derive(Debug, Clone, Copy)]
pub enum EdgePick {
    /// One the run may withdraw.
    Fit(usize),
    /// One the run sees and may not withdraw.
    Barred(usize),
    Any(usize),
    /// A contradiction, by its anomaly.
    Anomaly(usize),
    /// A belief's id, which names no edge.
    Belief(usize),
    Missing,
}

/// When a belief is asked to end, relative to its window.
#[derive(Debug, Clone, Copy)]
pub enum When {
    /// The run's own time, which may lie outside.
    Now,
    AtStart,
    /// Seconds after the start, when that is inside the window.
    Inside(i64),
    /// The window's end, or just before its start when it is unbounded: outside both ways.
    Outside,
}

#[derive(Debug, Clone)]
pub struct DraftPlan {
    pub method: Method,
    /// Names a method exactly when the class may not.
    pub misnamed: bool,
    /// Raises a successor's method, or adds a citation, to reach the ended belief's tier.
    pub lifted: bool,
    pub confidence: Option<f64>,
    pub evidence: Vec<Pick>,
    pub repeated: bool,
    /// Seconds from the default start.
    pub from: Option<i64>,
    /// Seconds from the start; zero or less is an empty window.
    pub width: Option<i64>,
    pub visibility: Option<Audience>,
}

/// What is wrong with the edges of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flaw {
    /// None is written.
    Missing,
    /// One is of a relation nobody declares.
    Undeclared,
    /// One links a concept that does not exist.
    UnknownConcept,
    /// A relation is dropped twice.
    DroppedTwice,
    /// A relation is dropped and written.
    DroppedAndWritten,
    /// An edge of the ended belief is neither written nor dropped.
    Lost,
}

/// The extension edges of a request.
#[derive(Debug, Clone)]
pub struct EdgePlan {
    /// Which of [`RELATIONS`] to write. An assert writes at least the first.
    pub written: [bool; RELATIONS.len()],
    pub flaw: Option<Flaw>,
}

#[derive(Debug, Clone)]
pub struct EndPlan {
    pub target: Pick,
    pub successor: Option<DraftPlan>,
    pub when: Option<When>,
    pub same_claim: bool,
    pub max_tier: Option<Tier>,
}

#[derive(Debug, Clone)]
pub enum OpPlan {
    HostCall(CallOutcome),
    Observe,
    Ingest {
        messages: usize,
        confidence: Option<f64>,
        visibility: Option<Audience>,
    },
    Assert(DraftPlan),
    AssertWithEdges(DraftPlan, EdgePlan),
    End(EndPlan),
    /// Every edge of the ended belief that is not written is dropped.
    EndWithEdges {
        end: EndPlan,
        edges: EdgePlan,
        keep_assumptions: bool,
    },
    Withdraw(EdgePick),
    Contest {
        claims: Vec<Pick>,
        repeated: bool,
    },
    RestsOn {
        resting: Pick,
        assumptions: Vec<Pick>,
        repeated: bool,
        on_itself: bool,
    },
}

/// One symbolic step.
#[derive(Debug, Clone)]
pub struct Plan {
    /// Index into [`RUNS`]; `None` is [`HOST`].
    pub run: Option<usize>,
    /// Microseconds from the previous step's stamp.
    pub advance: i64,
    /// Seconds from the stamp to the run's own time, either way.
    pub lag: i64,
    pub op: OpPlan,
}

impl Plan {
    /// This step against `model`, stamped after `previous`.
    pub fn resolve(&self, model: &Model, previous: T) -> Step {
        let stamp = previous + Duration::microseconds(self.advance);
        let resolver = Resolver {
            model,
            run: self.run.map_or(HOST, |i| RUNS[i % RUNS.len()]),
            time: stamp + Duration::seconds(self.lag),
        };
        Step {
            run: resolver.run,
            time: resolver.time,
            stamp,
            op: resolver.op(&self.op).unwrap_or_else(|| resolver.stand_in()),
        }
    }
}

struct Resolver<'a> {
    model: &'a Model,
    run: Run,
    time: T,
}

fn edge(relation: &str, concept: &str) -> BeliefEdge {
    BeliefEdge {
        relation: relation.into(),
        players: vec![("about".into(), concept.into())],
        attrs: vec![],
    }
}

fn nth<X: Clone>(candidates: &[X], i: usize) -> Option<X> {
    (!candidates.is_empty()).then(|| candidates[i % candidates.len()].clone())
}

impl Resolver<'_> {
    /// `None` when the model holds nothing the plan could act on.
    fn op(&self, plan: &OpPlan) -> Option<Op> {
        Some(match plan {
            OpPlan::HostCall(outcome) => Op::HostCall(*outcome),
            OpPlan::Observe => Op::Observe,
            OpPlan::Ingest {
                messages,
                confidence,
                visibility,
            } => Op::Ingest(Ingest {
                text: format!("claim {}", self.model.beliefs.len()),
                messages: *messages,
                confidence: *confidence,
                visibility: *visibility,
            }),
            OpPlan::Assert(draft) => Op::Assert(self.draft(draft, self.time, None)),
            OpPlan::AssertWithEdges(draft, edges) => {
                let mut written = self.edges(edges);
                if written.is_empty() && edges.flaw != Some(Flaw::Missing) {
                    written.push(edge(RELATIONS[0], CONCEPT));
                }
                Op::AssertWithEdges(self.draft(draft, self.time, None), written)
            }
            OpPlan::End(end) => {
                // Only the owning extension may replace a belief with edges.
                let plain = |b: &MemId| {
                    end.successor.is_none() || self.model.beliefs[b].relations.is_empty()
                };
                Op::End(self.end(end, plain)?)
            }
            OpPlan::EndWithEdges {
                end,
                edges,
                keep_assumptions,
            } => {
                let carries = |b: &MemId| {
                    edges.flaw != Some(Flaw::Lost) || !self.model.beliefs[b].relations.is_empty()
                };
                let end = self.end(end, carries)?;
                let mut written = self.edges(edges);
                let old = self.model.beliefs.get(&end.id);
                let mut dropped = Vec::from_iter(old.into_iter().flat_map(|b| b.relations.clone()));
                dropped.retain(|r| written.iter().all(|e| e.relation != *r));
                match edges.flaw {
                    Some(Flaw::DroppedTwice) => {
                        written.retain(|e| e.relation != RELATIONS[0]);
                        dropped = vec![RELATIONS[0].to_string(); 2];
                    }
                    Some(Flaw::DroppedAndWritten) => {
                        written.push(edge(RELATIONS[0], CONCEPT));
                        dropped.push(RELATIONS[0].to_string());
                    }
                    Some(Flaw::Lost) => {
                        dropped.clear();
                        let carried = |r: &str| old.is_some_and(|b| b.relations.contains(r));
                        written.retain(|e| !carried(&e.relation));
                    }
                    _ => {}
                }
                Op::EndWithEdges(EdgedEnd {
                    end,
                    written,
                    dropped,
                    // It writes edges the caller could also name.
                    keep_others: false,
                    keep_assumptions: *keep_assumptions,
                })
            }
            OpPlan::Withdraw(pick) => Op::Withdraw(self.edge(*pick)?),
            OpPlan::Contest { claims, repeated } => {
                let named = self.ids(claims, *repeated, |_| true);
                if named.len() < claims.len().min(2) {
                    return None;
                }
                Op::Contest(named)
            }
            OpPlan::RestsOn {
                resting,
                assumptions,
                repeated,
                on_itself,
            } => {
                let resting = self.find(*resting, |b| self.within_cap(b), &[])?;
                let mut named = self.ids(assumptions, *repeated, |b| *b != resting);
                named.retain(|a| *a != resting);
                if *on_itself {
                    named.push(resting.clone());
                }
                if named.is_empty() && !assumptions.is_empty() {
                    return None;
                }
                Op::RestsOn {
                    resting,
                    assumptions: named,
                }
            }
        })
    }

    /// The request of `plan` for a belief that also `fits`, if the plan asks for one that does.
    fn end(&self, plan: &EndPlan, fits: impl Fn(&MemId) -> bool) -> Option<EndRequest> {
        let fits = |b: &MemId| self.within_cap(b) && self.unended(b) && fits(b);
        let id = self.find(plan.target, fits, &[])?;
        let old = self.model.beliefs.get(&id);
        let effective_at = plan.when.map(|when| {
            let (start, end) = old.map_or((self.time, None), |b| (b.valid_from, b.valid_to));
            match when {
                When::Now => self.time,
                When::AtStart => start,
                When::Inside(s) => {
                    let t = start + Duration::seconds(s);
                    if end.is_none_or(|end| t < end) {
                        t
                    } else {
                        start
                    }
                }
                When::Outside => end.unwrap_or(start - UNIT),
            }
        });
        let start = effective_at.unwrap_or(self.time);
        let tier = old.map(|b| b.method.tier());
        let successor = plan.successor.as_ref();
        Some(EndRequest {
            id,
            successor: successor.map(|d| self.draft(d, start, tier)),
            effective_at,
            same_claim: plan.same_claim,
            reason: Some(format!("reason {}", self.model.edges.len())),
            max_tier: plan.max_tier,
        })
    }

    /// The edges `plan` writes, with its flaw when that is one of theirs.
    fn edges(&self, plan: &EdgePlan) -> Vec<BeliefEdge> {
        let written = RELATIONS.iter().zip(plan.written).filter(|(_, w)| *w);
        let mut edges: Vec<BeliefEdge> = written.map(|(r, _)| edge(r, CONCEPT)).collect();
        match plan.flaw {
            Some(Flaw::Missing) => edges.clear(),
            Some(Flaw::Undeclared) => edges.push(edge("undeclared", CONCEPT)),
            Some(Flaw::UnknownConcept) => edges.push(edge(RELATIONS[1], MISSING)),
            _ => {}
        }
        edges
    }

    /// A shared belief, on a receipt when the run has one.
    fn stand_in(&self) -> Op {
        let plan = DraftPlan {
            method: Method::HumanAssertion,
            misnamed: false,
            lifted: false,
            confidence: None,
            evidence: vec![Pick::Citable(0)],
            repeated: false,
            from: None,
            width: None,
            visibility: Some(Audience::Team),
        };
        Op::Assert(self.draft(&plan, self.time, None))
    }

    /// `tier` is that of the belief the draft replaces.
    fn draft(&self, plan: &DraftPlan, default_start: T, tier: Option<Tier>) -> Draft {
        let mut evidence = self.ids(&plan.evidence, plan.repeated, |_| true);
        let human = self.run.class == ActorClass::Human;
        let mut method = plan.method;
        if let (true, Some(tier)) = (plan.lifted, tier) {
            if method.tier() < tier {
                method = Method::ALL
                    .into_iter()
                    .find(|m| m.tier() == tier)
                    .expect("each tier has a method");
            }
            let ok: Vec<MemId> = self
                .citable()
                .into_iter()
                .filter(|o| self.model.observations[o].outcome == CallOutcome::Ok)
                .collect();
            if let (false, Tier::ToolDerived, Some(ok)) = (human, tier, nth(&ok, 0))
                && !evidence.contains(&ok)
            {
                evidence.push(ok);
            }
        }
        let valid_from = plan.from.map(|s| default_start + Duration::seconds(s));
        let start = valid_from.unwrap_or(default_start);
        Draft {
            text: format!("claim {}", self.model.beliefs.len()),
            method: (human != plan.misnamed).then_some(method),
            confidence: plan.confidence,
            evidence,
            valid_from,
            valid_to: plan.width.map(|s| start + Duration::seconds(s)),
            visibility: plan.visibility,
        }
    }

    fn within_cap(&self, b: &MemId) -> bool {
        let cap = self.run.class.cap();
        cap.is_none_or(|cap| self.model.beliefs[b].method.tier() <= cap)
    }

    fn unended(&self, b: &MemId) -> bool {
        !self.model.edges.iter().any(|e| {
            e.withdrawn.is_none() && matches!(&e.link, Link::Ending { ended, .. } if ended == b)
        })
    }

    fn citable(&self) -> Vec<MemId> {
        let ids = self.model.observations.keys();
        ids.filter(|o| self.model.sees_item(self.run, o))
            .cloned()
            .collect()
    }

    /// The id `pick` names, or `None` when the model has no such candidate.
    fn find(&self, pick: Pick, fits: impl Fn(&MemId) -> bool, taken: &[MemId]) -> Option<MemId> {
        let (candidates, i): (Vec<MemId>, usize) = match pick {
            Pick::Fit(i) => {
                let seen = |b: &&MemId| self.model.sees_belief(self.run.actor, b) && fits(b);
                (self.model.beliefs.keys().filter(seen).cloned().collect(), i)
            }
            Pick::Edged(i) => {
                let edged = |b: &&MemId| {
                    self.model.sees_belief(self.run.actor, b)
                        && !self.model.beliefs[*b].relations.is_empty()
                        && self.within_cap(b)
                        && self.unended(b)
                };
                (
                    self.model.beliefs.keys().filter(edged).cloned().collect(),
                    i,
                )
            }
            Pick::Belief(i) => (self.model.beliefs.keys().cloned().collect(), i),
            Pick::Citable(i) => (self.citable(), i),
            Pick::Observation(i) => (self.model.observations.keys().cloned().collect(), i),
            Pick::Episode(i) => (self.model.episodes.keys().cloned().collect(), i),
            Pick::Anomaly(i) => (self.anomalies(), i),
            Pick::Missing => (vec![MemId::new(MISSING)], 0),
        };
        let free: Vec<MemId> = candidates
            .into_iter()
            .filter(|id| !taken.contains(id))
            .collect();
        nth(&free, i)
    }

    /// The ids `picks` name, distinct unless `repeated`; a pick with no candidate is left
    /// out.
    fn ids(&self, picks: &[Pick], repeated: bool, fits: impl Fn(&MemId) -> bool) -> Vec<MemId> {
        let mut ids: Vec<MemId> = Vec::new();
        for pick in picks {
            ids.extend(self.find(*pick, &fits, &ids));
        }
        if repeated {
            ids.extend(ids.first().cloned());
        }
        ids
    }

    fn anomalies(&self) -> Vec<MemId> {
        let edges = self.model.edges.iter();
        edges
            .filter_map(|e| match &e.link {
                Link::Contradiction { anomaly, .. } => Some(MemId::new(anomaly.as_str())),
                _ => None,
            })
            .collect()
    }

    fn edge(&self, pick: EdgePick) -> Option<String> {
        let edges = self.model.edges.iter().map(|e| e.id.to_string());
        match pick {
            EdgePick::Fit(i) => {
                let fits = |id: &String| self.withdrawal(id).is_ok();
                nth(&edges.filter(fits).collect::<Vec<_>>(), i)
            }
            EdgePick::Barred(i) => {
                let barred = |id: &String| {
                    let refusal = self.withdrawal(id).err();
                    refusal.is_some_and(|r| r.rule != Rule::IdNotFound)
                };
                nth(&edges.filter(barred).collect::<Vec<_>>(), i)
            }
            EdgePick::Any(i) => nth(&edges.collect::<Vec<_>>(), i),
            EdgePick::Anomaly(i) => nth(&self.anomalies(), i).map(|a| a.to_string()),
            EdgePick::Belief(i) => {
                let beliefs: Vec<&MemId> = self.model.beliefs.keys().collect();
                nth(&beliefs, i).map(|b| b.to_string())
            }
            EdgePick::Missing => Some(MISSING.to_string()),
        }
    }

    /// What withdrawing `id` would answer, tried on a copy.
    fn withdrawal(&self, id: &str) -> Result<Reply, Refusal> {
        self.model.clone().apply(&Step {
            run: self.run,
            time: self.time,
            stamp: self.model.head.unwrap_or(self.time) + UNIT,
            op: Op::Withdraw(id.to_string()),
        })
    }
}

// ── strategies ───────────────────────────────────────────────────────────────

/// A small index into the candidates; later beliefs are reached as often as early ones.
fn index() -> impl Strategy<Value = usize> {
    0usize..24
}

fn target() -> impl Strategy<Value = Pick> {
    prop_oneof![
        24 => index().prop_map(Pick::Fit),
        4 => index().prop_map(Pick::Belief),
        1 => prop_oneof![
            index().prop_map(Pick::Observation),
            index().prop_map(Pick::Episode),
            index().prop_map(Pick::Anomaly),
            Just(Pick::Missing),
        ],
    ]
}

fn cited() -> impl Strategy<Value = Pick> {
    prop_oneof![
        24 => index().prop_map(Pick::Fit),
        20 => index().prop_map(Pick::Citable),
        2 => index().prop_map(Pick::Episode),
        1 => index().prop_map(Pick::Belief),
        1 => index().prop_map(Pick::Observation),
        1 => index().prop_map(Pick::Anomaly),
        1 => Just(Pick::Missing),
    ]
}

fn withdrawable() -> impl Strategy<Value = EdgePick> {
    prop_oneof![
        12 => index().prop_map(EdgePick::Fit),
        5 => index().prop_map(EdgePick::Barred),
        2 => index().prop_map(EdgePick::Any),
        3 => index().prop_map(EdgePick::Anomaly),
        1 => index().prop_map(EdgePick::Belief),
        1 => Just(EdgePick::Missing),
    ]
}

fn outcome() -> impl Strategy<Value = CallOutcome> {
    prop_oneof![3 => Just(CallOutcome::Ok), 1 => Just(CallOutcome::Error)]
}

fn confidence() -> impl Strategy<Value = Option<f64>> {
    prop_oneof![
        12 => Just(None),
        12 => Just(Some(0.5)),
        1 => Just(Some(0.0)),
        3 => Just(Some(1.0)),
        1 => proptest::sample::select(vec![Some(-0.1), Some(1.1)]),
    ]
}

fn draft() -> impl Strategy<Value = DraftPlan> {
    (
        proptest::sample::select(Method::ALL.to_vec()),
        prop::bool::weighted(0.03),
        prop::bool::weighted(0.85),
        confidence(),
        prop::collection::vec(cited(), 0..=3),
        prop::bool::weighted(0.05),
        prop::option::weighted(0.3, -8i64..=8),
        prop::option::weighted(0.3, prop_oneof![10 => 1i64..=12, 1 => -1i64..=0]),
        prop::option::weighted(
            0.6,
            prop_oneof![1 => Just(Audience::Private), 3 => Just(Audience::Team)],
        ),
    )
        .prop_map(
            |(
                method,
                misnamed,
                lifted,
                confidence,
                evidence,
                repeated,
                from,
                width,
                visibility,
            )| {
                DraftPlan {
                    method,
                    misnamed,
                    lifted,
                    confidence,
                    evidence,
                    repeated,
                    from,
                    width,
                    visibility,
                }
            },
        )
}

fn when() -> impl Strategy<Value = When> {
    prop_oneof![
        4 => Just(When::Now),
        2 => Just(When::AtStart),
        12 => (1i64..=10).prop_map(When::Inside),
        1 => Just(When::Outside),
    ]
}

/// An end that has a successor with probability `replacing`.
fn end(replacing: f64) -> impl Strategy<Value = EndPlan> {
    (
        prop_oneof![2 => index().prop_map(Pick::Edged), 28 => target()],
        prop::option::weighted(replacing, draft()),
        prop::option::weighted(0.4, when()),
        prop::bool::weighted(0.5),
        // Asks for the mark even where it is not allowed.
        prop::bool::weighted(0.03),
        // Leaves the draft a start of its own beside an effective time.
        prop::bool::weighted(0.3),
        prop::option::weighted(
            0.25,
            // The low ones refuse; the highest never does.
            prop_oneof![
                4 => Just(Tier::Llm),
                2 => Just(Tier::ToolDerived),
                1 => Just(Tier::UserStated),
            ],
        ),
    )
        .prop_map(
            |(target, mut successor, when, same_claim, forced, own_start, max_tier)| {
                if let (Some(draft), Some(_), false) = (&mut successor, when, own_start) {
                    draft.from = draft.from.map(|_| 0);
                }
                let allowed = successor.is_some() && when.is_none();
                EndPlan {
                    target,
                    successor,
                    when,
                    same_claim: forced || (same_claim && allowed),
                    max_tier,
                }
            },
        )
}

fn edges() -> impl Strategy<Value = EdgePlan> {
    let flaw = proptest::sample::select(vec![
        Flaw::Missing,
        Flaw::Undeclared,
        Flaw::UnknownConcept,
        Flaw::DroppedTwice,
        Flaw::DroppedAndWritten,
        Flaw::Lost,
        Flaw::Lost,
    ]);
    (any::<[bool; 2]>(), prop::option::weighted(0.3, flaw))
        .prop_map(|(written, flaw)| EdgePlan { written, flaw })
}

fn contest() -> impl Strategy<Value = OpPlan> {
    (
        prop_oneof![
            16 => prop::collection::vec(target(), 2..=3),
            1 => prop::collection::vec(target(), 1),
        ],
        prop::bool::weighted(0.04),
    )
        .prop_map(|(claims, repeated)| OpPlan::Contest { claims, repeated })
}

fn rests_on() -> impl Strategy<Value = OpPlan> {
    (
        target(),
        prop_oneof![
            24 => prop::collection::vec(cited(), 1..=3),
            1 => Just(Vec::new()),
        ],
        prop::bool::weighted(0.04),
        prop::bool::weighted(0.04),
    )
        .prop_map(
            |(resting, assumptions, repeated, on_itself)| OpPlan::RestsOn {
                resting,
                assumptions,
                repeated,
                on_itself,
            },
        )
}

fn ingest() -> impl Strategy<Value = OpPlan> {
    let visibility = vec![None, Some(Audience::Private), Some(Audience::Team)];
    (
        1usize..=2,
        proptest::sample::select(vec![None, Some(0.0), Some(0.5)]),
        proptest::sample::select(visibility),
    )
        .prop_map(|(messages, confidence, visibility)| OpPlan::Ingest {
            messages,
            confidence,
            visibility,
        })
}

fn plan(op: impl Strategy<Value = OpPlan>) -> impl Strategy<Value = Plan> {
    (
        prop_oneof![40 => (0..RUNS.len()).prop_map(Some), 1 => Just(None)],
        prop_oneof![1 => Just(1i64), 4 => (1i64..=5).prop_map(|s| s * 1_000_000)],
        prop_oneof![3 => Just(0i64), 2 => -6i64..=6],
        op,
    )
        .prop_map(|(run, advance, lag, op)| Plan {
            run,
            advance,
            lag,
            op,
        })
}

/// A sequence of `len` steps after a few that give it something to act on.
pub fn sequence(len: RangeInclusive<usize>) -> impl Strategy<Value = Vec<Plan>> {
    let opening = prop_oneof![
        3 => draft().prop_map(OpPlan::Assert),
        2 => outcome().prop_map(OpPlan::HostCall),
    ];
    let step = prop_oneof![
        4 => draft().prop_map(OpPlan::Assert),
        2 => outcome().prop_map(OpPlan::HostCall),
        1 => Just(OpPlan::Observe),
        2 => ingest(),
        6 => end(0.6).prop_map(OpPlan::End),
        2 => (draft(), edges()).prop_map(|(draft, edges)| OpPlan::AssertWithEdges(draft, edges)),
        4 => (end(0.97), edges(), any::<bool>()).prop_map(|(end, edges, keep_assumptions)| {
            OpPlan::EndWithEdges {
                end,
                edges,
                keep_assumptions,
            }
        }),
        5 => withdrawable().prop_map(OpPlan::Withdraw),
        2 => contest(),
        5 => rests_on(),
    ];
    (
        prop::collection::vec(plan(opening), 3..=5),
        prop::collection::vec(plan(step), len),
    )
        .prop_map(|(mut opening, rest)| {
            opening.extend(rest);
            opening
        })
}
