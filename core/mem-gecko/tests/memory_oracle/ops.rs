//! Symbolic operations: generated without live ids, so a sequence is deterministic and
//! shrinks, and resolved against the model into [`ResolvedOp`]s at apply time.

use std::ops::RangeInclusive;

use proptest::prelude::*;

use crate::model::{
    DerivationMethod, Entrenchment, ItemRef, Model, ResolvedOp, SupersedeMode, T, Visibility,
    WritePolicy, at,
};

/// The writing actors' ids; `ActorSlot::Fresh` is [`crate::model::FRESH`].
pub const WRITERS: [&str; 3] = ["oracle-w0", "oracle-w1", "oracle-w2"];

/// Seconds after the base at which a sequence's first op is stamped.
const START: i64 = 1_000;

/// The stamp of a sequence's first op, and the floor of every stamp.
pub fn start() -> T {
    at(START)
}

#[derive(Debug, Clone, Copy)]
pub enum ActorSlot {
    Writer(u8),
    Fresh,
}

impl ActorSlot {
    pub fn id(self) -> &'static str {
        match self {
            Self::Writer(i) => WRITERS[i as usize % WRITERS.len()],
            Self::Fresh => crate::model::FRESH,
        }
    }
}

/// A belief: the i-th the model holds (modulo their count), or one never written.
#[derive(Debug, Clone, Copy)]
pub enum Target {
    Live(usize),
    Missing,
}

#[derive(Debug, Clone, Copy)]
pub enum ItemTarget {
    Belief(Target),
    Episode(usize),
}

#[derive(Debug, Clone, Copy)]
pub enum ClockStep {
    Advance(u32),
    SameStamp,
    StepBack(u32),
}

/// A supersede's `valid_from`, chosen relative to the old belief's rows.
#[derive(Debug, Clone, Copy)]
pub enum FromChoice {
    /// No bound: the run's time.
    Unset,
    /// The start of the old belief's earliest current row.
    EarliestRowStart,
    /// The start of a later current row of a multi-interval belief.
    LaterRowStart(usize),
    /// Seconds from the op's stamp (negative is earlier; positive is future-effective).
    Offset(i64),
}

#[derive(Debug, Clone)]
pub enum Op {
    Assert {
        actor: ActorSlot,
        visibility: Visibility,
        method: DerivationMethod,
        tier: Option<Entrenchment>,
        confidence: Option<f64>,
        valid_from: Option<i64>,
        /// Seconds after the resolved `valid_from`.
        valid_to: Option<i64>,
        evidence: Vec<ItemTarget>,
        policy: WritePolicy,
    },
    Supersede {
        actor: ActorSlot,
        old: Target,
        mode: SupersedeMode,
        visibility: Visibility,
        confidence: Option<f64>,
        valid_from: FromChoice,
        /// Seconds after the resolved `valid_from`.
        valid_to: Option<i64>,
        tier: Option<Entrenchment>,
        method: Option<DerivationMethod>,
        policy: WritePolicy,
    },
    Retract {
        actor: ActorSlot,
        target: Target,
        policy: WritePolicy,
    },
    Contest {
        actor: ActorSlot,
        claims: Vec<Target>,
    },
    RestsOn {
        actor: ActorSlot,
        resting: Target,
        assumptions: Vec<ItemTarget>,
    },
    Observe {
        actor: ActorSlot,
    },
    SeedMultiInterval {
        owner: u8,
        visibility: Visibility,
        /// (gap before, width) per row, in seconds; a width of 0 leaves the last row
        /// open. Rows start at the op's stamp minus 100 s.
        rows: Vec<(i64, i64)>,
    },
    SeedResolution {
        owner: u8,
        records: (usize, usize),
        methods: Vec<DerivationMethod>,
    },
}

#[derive(Debug, Clone)]
pub struct Step {
    pub clock: ClockStep,
    pub op: Op,
}

pub fn resolve_stamp(step: &ClockStep, prev: Option<T>) -> T {
    let Some(prev) = prev else {
        return start();
    };
    let t = match *step {
        ClockStep::Advance(s) => prev + chrono::Duration::seconds(s.into()),
        ClockStep::SameStamp => prev,
        ClockStep::StepBack(s) => prev - chrono::Duration::seconds(s.into()),
    };
    t.max(start())
}

pub fn resolve_target(target: &Target, model: &Model) -> Option<usize> {
    match *target {
        Target::Live(i) if !model.beliefs.is_empty() => Some(i % model.beliefs.len()),
        _ => None,
    }
}

fn resolve_item(item: &ItemTarget, model: &Model) -> Option<ItemRef> {
    match *item {
        ItemTarget::Belief(t) => resolve_target(&t, model).map(ItemRef::Belief),
        ItemTarget::Episode(i) if !model.episodes.is_empty() => {
            Some(ItemRef::Episode(i % model.episodes.len()))
        }
        ItemTarget::Episode(_) => None,
    }
}

fn secs(t: T, s: i64) -> T {
    t + chrono::Duration::seconds(s)
}

/// `step` resolved against `model`, with its stamp.
pub fn resolve(step: &Step, model: &Model, prev: Option<T>) -> (ResolvedOp, T) {
    let t = resolve_stamp(&step.clock, prev);
    let op = match &step.op {
        Op::Assert {
            actor,
            visibility,
            method,
            tier,
            confidence,
            valid_from,
            valid_to,
            evidence,
            policy,
        } => {
            let vf = valid_from.map(|s| secs(t, s));
            ResolvedOp::Assert {
                actor: actor.id().into(),
                visibility: *visibility,
                method: *method,
                tier: *tier,
                confidence: *confidence,
                valid_from: vf,
                valid_to: valid_to.map(|s| secs(vf.unwrap_or(t), s)),
                evidence: evidence.iter().map(|e| resolve_item(e, model)).collect(),
                policy: *policy,
            }
        }
        Op::Supersede {
            actor,
            old,
            mode,
            visibility,
            confidence,
            valid_from,
            valid_to,
            tier,
            method,
            policy,
        } => {
            let old = resolve_target(old, model);
            let mut starts: Vec<T> = old
                .map(|b| {
                    model.beliefs[b]
                        .rows
                        .iter()
                        .filter(|r| r.recorded_to.is_none())
                        .map(|r| r.valid_from)
                        .collect()
                })
                .unwrap_or_default();
            starts.sort();
            let vf = match *valid_from {
                FromChoice::Unset => None,
                FromChoice::EarliestRowStart => starts.first().copied().or(Some(t)),
                FromChoice::LaterRowStart(i) if starts.len() > 1 => {
                    Some(starts[1 + i % (starts.len() - 1)])
                }
                FromChoice::LaterRowStart(_) => starts.first().copied().or(Some(t)),
                FromChoice::Offset(s) => Some(secs(t, s)),
            };
            ResolvedOp::Supersede {
                actor: actor.id().into(),
                old,
                mode: *mode,
                visibility: *visibility,
                confidence: *confidence,
                valid_from: vf,
                valid_to: valid_to.map(|s| secs(vf.unwrap_or(t), s)),
                tier: *tier,
                method: *method,
                policy: *policy,
            }
        }
        Op::Retract {
            actor,
            target,
            policy,
        } => ResolvedOp::Retract {
            actor: actor.id().into(),
            target: resolve_target(target, model),
            policy: *policy,
        },
        Op::Contest { actor, claims } => ResolvedOp::Contest {
            actor: actor.id().into(),
            claims: claims.iter().map(|c| resolve_target(c, model)).collect(),
        },
        Op::RestsOn {
            actor,
            resting,
            assumptions,
        } => ResolvedOp::RestsOn {
            actor: actor.id().into(),
            resting: resolve_target(resting, model),
            assumptions: assumptions.iter().map(|a| resolve_item(a, model)).collect(),
        },
        Op::Observe { actor } => ResolvedOp::Observe {
            actor: actor.id().into(),
        },
        Op::SeedMultiInterval {
            owner,
            visibility,
            rows,
        } => {
            let mut from = secs(t, -100);
            let mut out = Vec::new();
            for (i, &(gap, width)) in rows.iter().enumerate() {
                let vf = secs(from, gap);
                let last = i + 1 == rows.len();
                let vt = if last && width == 0 {
                    None
                } else {
                    Some(secs(vf, width.max(1)))
                };
                out.push((vf, vt));
                from = vt.unwrap_or(vf);
            }
            ResolvedOp::SeedMultiInterval {
                owner: ActorSlot::Writer(*owner).id().into(),
                visibility: *visibility,
                rows: out,
            }
        }
        Op::SeedResolution {
            owner,
            records,
            methods,
        } => ResolvedOp::SeedResolution {
            owner: ActorSlot::Writer(*owner).id().into(),
            records: *records,
            methods: methods.clone(),
        },
    };
    (op, t)
}

// ── strategies ───────────────────────────────────────────────────────────────

fn actor() -> impl Strategy<Value = ActorSlot> {
    prop_oneof![5 => (0u8..3).prop_map(ActorSlot::Writer), 1 => Just(ActorSlot::Fresh)]
}

fn writer() -> impl Strategy<Value = u8> {
    0u8..3
}

fn visibility() -> impl Strategy<Value = Visibility> {
    prop_oneof![
        Just(Visibility::Private),
        Just(Visibility::Team),
        Just(Visibility::Shared)
    ]
}

fn method() -> impl Strategy<Value = DerivationMethod> {
    proptest::sample::select(DerivationMethod::ALL.to_vec())
}

fn tier() -> impl Strategy<Value = Option<Entrenchment>> {
    proptest::option::weighted(
        0.4,
        proptest::sample::select(vec![
            Entrenchment::Axiom,
            Entrenchment::UserStated,
            Entrenchment::ToolDerived,
            Entrenchment::Inferred,
            Entrenchment::Llm,
        ]),
    )
}

fn confidence() -> impl Strategy<Value = Option<f64>> {
    proptest::option::weighted(0.8, proptest::sample::select(vec![0.3, 0.5, 0.9, 1.0]))
}

fn policy() -> impl Strategy<Value = WritePolicy> {
    prop_oneof![3 => Just(WritePolicy::Unrestricted), 1 => Just(WritePolicy::Agent)]
}

fn target() -> impl Strategy<Value = Target> {
    prop_oneof![12 => (0usize..8).prop_map(Target::Live), 1 => Just(Target::Missing)]
}

fn item() -> impl Strategy<Value = ItemTarget> {
    prop_oneof![
        3 => target().prop_map(ItemTarget::Belief),
        1 => (0usize..4).prop_map(ItemTarget::Episode)
    ]
}

fn clock() -> impl Strategy<Value = ClockStep> {
    prop_oneof![
        8 => (1u32..=5).prop_map(ClockStep::Advance),
        2 => Just(ClockStep::SameStamp),
        1 => (1u32..=5).prop_map(ClockStep::StepBack)
    ]
}

fn from_choice() -> impl Strategy<Value = FromChoice> {
    prop_oneof![
        3 => Just(FromChoice::Unset),
        3 => Just(FromChoice::EarliestRowStart),
        3 => (0usize..3).prop_map(FromChoice::LaterRowStart),
        4 => (-120i64..=60).prop_map(FromChoice::Offset)
    ]
}

fn window_end() -> impl Strategy<Value = Option<i64>> {
    proptest::option::weighted(0.4, prop_oneof![10 => 1i64..=90, 1 => -2i64..=0])
}

fn op() -> impl Strategy<Value = Op> {
    let assert = (
        actor(),
        visibility(),
        method(),
        tier(),
        confidence(),
        proptest::option::weighted(0.4, -60i64..=20),
        window_end(),
        proptest::collection::vec(item(), 0..=2),
        policy(),
    )
        .prop_map(
            |(
                actor,
                visibility,
                method,
                tier,
                confidence,
                valid_from,
                valid_to,
                evidence,
                policy,
            )| {
                Op::Assert {
                    actor,
                    visibility,
                    method,
                    tier,
                    confidence,
                    valid_from,
                    valid_to,
                    evidence,
                    policy,
                }
            },
        );
    let supersede = (
        (
            actor(),
            target(),
            prop_oneof![
                Just(SupersedeMode::WorldChange),
                Just(SupersedeMode::Correction)
            ],
        ),
        (visibility(), confidence(), from_choice(), window_end()),
        (tier(), proptest::option::weighted(0.3, method()), policy()),
    )
        .prop_map(
            |(
                (actor, old, mode),
                (visibility, confidence, valid_from, valid_to),
                (tier, method, policy),
            )| Op::Supersede {
                actor,
                old,
                mode,
                visibility,
                confidence,
                valid_from,
                valid_to,
                tier,
                method,
                policy,
            },
        );
    let retract = (actor(), target(), policy()).prop_map(|(actor, target, policy)| Op::Retract {
        actor,
        target,
        policy,
    });
    let contest = (actor(), proptest::collection::vec(target(), 1..=3))
        .prop_map(|(actor, claims)| Op::Contest { actor, claims });
    let rests_on = (actor(), target(), proptest::collection::vec(item(), 0..=2)).prop_map(
        |(actor, resting, assumptions)| Op::RestsOn {
            actor,
            resting,
            assumptions,
        },
    );
    let observe = actor().prop_map(|actor| Op::Observe { actor });
    let multi = (
        writer(),
        visibility(),
        proptest::collection::vec((0i64..=10, 0i64..=40), 2..=3),
    )
        .prop_map(|(owner, visibility, rows)| Op::SeedMultiInterval {
            owner,
            visibility,
            rows,
        });
    let resolution = (
        writer(),
        (0usize..4, 0usize..4),
        proptest::collection::vec(method(), 1..=2),
    )
        .prop_map(|(owner, records, methods)| Op::SeedResolution {
            owner,
            records,
            methods,
        });
    prop_oneof![
        5 => assert,
        5 => supersede,
        2 => retract,
        1 => contest,
        2 => rests_on,
        2 => observe,
        2 => multi,
        2 => resolution
    ]
}

/// A sequence of `len` steps.
pub fn sequence(len: RangeInclusive<usize>) -> impl Strategy<Value = Vec<Step>> {
    proptest::collection::vec(
        (clock(), op()).prop_map(|(clock, op)| Step { clock, op }),
        len,
    )
}
