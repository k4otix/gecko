//! Symbolic operations: generated without live ids, so a sequence is deterministic and
//! shrinks, and resolved against the model into [`ResolvedOp`]s at apply time.

use std::ops::RangeInclusive;

use proptest::prelude::*;

use crate::model::{
    DerivationMethod, Entrenchment, ItemRef, Lineage, Model, ResolvedOp, SupersedeMode, T,
    Visibility, WritePolicy, at,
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

/// A belief: the i-th the model holds (modulo their count), the i-th still asserted
/// (any belief when none is), or one never written.
#[derive(Debug, Clone, Copy)]
pub enum Target {
    Live(usize),
    Current(usize),
    /// The k-th most recently written belief.
    Latest(usize),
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
        /// `None` keeps the replaced belief's visibility.
        visibility: Option<Visibility>,
        confidence: Option<f64>,
        valid_from: FromChoice,
        /// Seconds after the resolved `valid_from`.
        valid_to: Option<i64>,
        tier: Option<Entrenchment>,
        method: Option<DerivationMethod>,
        same_claim: bool,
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
    let current: Vec<usize> = (0..model.beliefs.len())
        .filter(|&b| model.beliefs[b].lineage == Lineage::Asserted)
        .collect();
    let n = model.beliefs.len();
    match *target {
        Target::Latest(k) if k < n => Some(n - 1 - k),
        Target::Current(i) if !current.is_empty() => Some(current[i % current.len()]),
        Target::Live(i) | Target::Current(i) | Target::Latest(i) if n > 0 => {
            Some(i % model.beliefs.len())
        }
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
            same_claim,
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
                same_claim: *same_claim,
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

/// An explicit tier with probability `p`.
fn tier(p: f64) -> impl Strategy<Value = Option<Entrenchment>> {
    proptest::option::weighted(
        p,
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
    prop_oneof![
        6 => (0usize..8).prop_map(Target::Live),
        6 => (0usize..8).prop_map(Target::Current),
        1 => Just(Target::Missing)
    ]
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
        5 => (0usize..3).prop_map(FromChoice::LaterRowStart),
        2 => (-120i64..=0).prop_map(FromChoice::Offset),
        4 => (1i64..=60).prop_map(FromChoice::Offset)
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
        tier(0.4),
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
            // The mode and the same-claim mark, which is refused on a world change.
            prop_oneof![
                9 => Just((SupersedeMode::WorldChange, false)),
                1 => Just((SupersedeMode::WorldChange, true)),
                5 => Just((SupersedeMode::Correction, false)),
                5 => Just((SupersedeMode::Correction, true)),
            ],
        ),
        (
            prop_oneof![Just(None), visibility().prop_map(Some)],
            confidence(),
            from_choice(),
            window_end(),
        ),
        (
            tier(0.2),
            proptest::option::weighted(0.3, method()),
            prop_oneof![5 => Just(WritePolicy::Unrestricted), 1 => Just(WritePolicy::Agent)],
        ),
    )
        .prop_map(
            |(
                (actor, old, (mode, same_claim)),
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
                same_claim,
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
        4 => assert,
        8 => supersede,
        2 => retract,
        1 => contest,
        2 => rests_on,
        1 => observe,
        3 => multi,
        2 => resolution
    ]
}

fn step(clock: ClockStep, op: Op) -> Step {
    Step { clock, op }
}

fn shared() -> impl Strategy<Value = Visibility> {
    prop_oneof![Just(Visibility::Team), Just(Visibility::Shared)]
}

fn plain_assert(actor: ActorSlot, visibility: Visibility, valid_to: Option<i64>) -> Op {
    Op::Assert {
        actor,
        visibility,
        method: DerivationMethod::HumanAssertion,
        tier: None,
        confidence: Some(0.5),
        valid_from: None,
        valid_to,
        evidence: vec![],
        policy: WritePolicy::Unrestricted,
    }
}

fn plain_supersede(
    actor: ActorSlot,
    old: Target,
    mode: SupersedeMode,
    visibility: Option<Visibility>,
    valid_from: FromChoice,
) -> Op {
    Op::Supersede {
        actor,
        old,
        mode,
        visibility,
        confidence: Some(0.5),
        valid_from,
        valid_to: None,
        tier: None,
        method: None,
        same_claim: false,
        policy: WritePolicy::Unrestricted,
    }
}

/// Short setups for the trigger classes random steps rarely line up, random in their
/// parameters: a bounded belief corrected at its own stamp; a superseded belief
/// another actor then supersedes, its successor inheriting, shared, or refused as
/// private; and a
/// resolution superseded by a future-effective world change; a world change at a later
/// row of a multi-interval belief; two beliefs equal in every rank input; and a
/// retract stamped before the belief's own row; a world change at a belief's own start,
/// applied as a correction; a write by the fresh actor, which is skipped; and a belief
/// with an assumption and a dependent, promoted by its owner or by a writer who may not
/// see the assumption.
fn motif() -> impl Strategy<Value = Vec<Step>> {
    let same_stamp = (writer(), visibility(), 10i64..=60).prop_map(|(w, vis, end)| {
        let a = ActorSlot::Writer(w);
        vec![
            step(ClockStep::Advance(1), plain_assert(a, vis, Some(end))),
            step(
                ClockStep::SameStamp,
                plain_supersede(
                    a,
                    Target::Latest(0),
                    SupersedeMode::Correction,
                    Some(vis),
                    FromChoice::Unset,
                ),
            ),
        ]
    });
    let successor = (
        writer(),
        shared(),
        prop_oneof![
            Just(None),
            Just(Some(Visibility::Private)),
            shared().prop_map(Some)
        ],
        0u8..2,
    )
        .prop_map(|(w, vis, next_vis, by)| {
            let a = ActorSlot::Writer(w);
            let late = if by == 1 {
                ActorSlot::Fresh
            } else {
                ActorSlot::Writer((w + 1) % 3)
            };
            vec![
                step(ClockStep::Advance(1), plain_assert(a, vis, None)),
                step(
                    ClockStep::Advance(1),
                    plain_supersede(
                        a,
                        Target::Latest(0),
                        SupersedeMode::Correction,
                        next_vis,
                        FromChoice::Unset,
                    ),
                ),
                step(
                    ClockStep::Advance(1),
                    plain_supersede(
                        late,
                        Target::Latest(1),
                        SupersedeMode::Correction,
                        Some(vis),
                        FromChoice::Unset,
                    ),
                ),
            ]
        });
    let resolution = (writer(), (0usize..4, 0usize..4), 1i64..=60).prop_map(|(w, records, eff)| {
        vec![
            step(
                ClockStep::Advance(1),
                Op::SeedResolution {
                    owner: w,
                    records,
                    methods: vec![DerivationMethod::TypeJoin],
                },
            ),
            step(
                ClockStep::Advance(1),
                plain_supersede(
                    ActorSlot::Writer(w),
                    Target::Latest(0),
                    SupersedeMode::WorldChange,
                    Some(Visibility::Team),
                    FromChoice::Offset(eff),
                ),
            ),
        ]
    });
    let multi = (writer(), visibility(), 0usize..3).prop_map(|(w, vis, later)| {
        vec![
            step(
                ClockStep::Advance(1),
                Op::SeedMultiInterval {
                    owner: w,
                    visibility: vis,
                    rows: vec![(0, 20), (5, 20), (5, 0)],
                },
            ),
            step(
                ClockStep::Advance(1),
                plain_supersede(
                    ActorSlot::Writer(w),
                    Target::Latest(0),
                    SupersedeMode::WorldChange,
                    Some(vis),
                    FromChoice::LaterRowStart(later),
                ),
            ),
        ]
    });
    let tie = (writer(), writer(), shared()).prop_map(|(a, b, vis)| {
        vec![
            step(
                ClockStep::Advance(1),
                plain_assert(ActorSlot::Writer(a), vis, None),
            ),
            step(
                ClockStep::SameStamp,
                plain_assert(ActorSlot::Writer(b), vis, None),
            ),
        ]
    });
    let skew = (writer(), visibility(), 1u32..=4).prop_map(|(w, vis, back)| {
        let a = ActorSlot::Writer(w);
        vec![
            step(ClockStep::Advance(5), plain_assert(a, vis, None)),
            step(
                ClockStep::StepBack(back),
                Op::Retract {
                    actor: a,
                    target: Target::Latest(0),
                    policy: WritePolicy::Unrestricted,
                },
            ),
        ]
    });
    let downgrade = (writer(), visibility()).prop_map(|(w, vis)| {
        let a = ActorSlot::Writer(w);
        vec![
            step(ClockStep::Advance(1), plain_assert(a, vis, None)),
            step(
                ClockStep::Advance(1),
                plain_supersede(
                    a,
                    Target::Latest(0),
                    SupersedeMode::WorldChange,
                    Some(vis),
                    FromChoice::EarliestRowStart,
                ),
            ),
        ]
    });
    let fresh_write = Just(vec![step(
        ClockStep::Advance(1),
        Op::Observe {
            actor: ActorSlot::Fresh,
        },
    )]);
    let promotion = (writer(), 0u8..2, visibility(), shared()).prop_map(|(w, by, hidden, vis)| {
        let a = ActorSlot::Writer(w);
        let rest = |resting, assumption| Op::RestsOn {
            actor: a,
            resting: Target::Latest(resting),
            assumptions: vec![ItemTarget::Belief(Target::Latest(assumption))],
        };
        let mut promote = plain_supersede(
            ActorSlot::Writer((w + by) % 3),
            Target::Latest(1),
            SupersedeMode::Correction,
            None,
            FromChoice::Unset,
        );
        if let Op::Supersede { same_claim, .. } = &mut promote {
            *same_claim = true;
        }
        // The assumption, the claim and its dependent, from oldest to newest.
        [
            plain_assert(a, hidden, None),
            plain_assert(a, vis, None),
            plain_assert(a, vis, None),
            rest(1, 2),
            rest(0, 1),
            promote,
        ]
        .map(|op| step(ClockStep::Advance(1), op))
        .into()
    });
    prop_oneof![
        1 => same_stamp,
        3 => successor,
        1 => resolution,
        1 => multi,
        1 => tie,
        2 => skew,
        1 => downgrade,
        1 => fresh_write,
        2 => promotion
    ]
}

/// A sequence of `len` chunks, each a random step or (one time in five) a motif.
pub fn sequence(len: RangeInclusive<usize>) -> impl Strategy<Value = Vec<Step>> {
    let chunk = prop_oneof![
        4 => (clock(), op()).prop_map(|(clock, op)| vec![Step { clock, op }]),
        1 => motif()
    ];
    proptest::collection::vec(chunk, len).prop_map(|chunks| chunks.concat())
}
