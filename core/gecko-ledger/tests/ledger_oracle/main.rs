//! A reference model of the ledger, written from `verification/ledger/SPEC.md`, and the
//! generator of the operation sequences it is compared over. Nothing here needs a
//! database.

mod coverage;
mod model;
mod ops;
mod witness;

use std::collections::BTreeSet;

use gecko_extension_api::MemId;
use gecko_extension_api::ledger::{ActorClass, CallOutcome, EndRequest};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngSeed, TestRunner};

use coverage::{Coverage, expected};
use model::{Link, Model, Op, Reply, Step};
use ops::{Plan, READERS, at, sequence};

/// The seed of every run, so a failure reproduces.
const ORACLE_SEED: u64 = 0x6c65_6467_6572;

/// The sequences within which the generator must reach everything.
const CASES: usize = 400;

fn sequences() -> impl Iterator<Item = Vec<Plan>> {
    let mut runner = TestRunner::new(Config {
        rng_seed: RngSeed::Fixed(ORACLE_SEED),
        failure_persistence: None,
        ..Config::default()
    });
    let strategy = sequence(8..=20);
    (0..CASES).map(move |_| {
        strategy
            .new_tree(&mut runner)
            .expect("a sequence")
            .current()
    })
}

/// Resolves and applies `plans` in order, showing `each` the model before and after.
fn replay(
    plans: &[Plan],
    mut each: impl FnMut(&Model, &Step, &Result<Reply, model::Refusal>, &Model),
) {
    let mut model = Model::default();
    let mut stamp = at(1_000);
    for plan in plans {
        let step = plan.resolve(&model, stamp);
        stamp = step.stamp;
        let before = model.clone();
        let outcome = model.apply(&step);
        each(&before, &step, &outcome, &model);
    }
}

/// The situations a comparison of two stores needs beside the outcomes in [`Coverage`].
const SITUATIONS: [&str; 13] = [
    "evidence: a pending ok observation",
    "evidence: a pending error observation",
    "evidence: a stored observation",
    "evidence: an episode",
    "evidence: an anomaly",
    "a world change",
    "an end without a successor at a later time",
    "a same-claim successor with assumptions",
    "a pair declared again",
    "a withdrawal that ends a successor",
    "a blast radius with a member",
    "a blast radius another reader sees less of",
    "two readers believing different sets",
];

fn situations(
    before: &Model,
    step: &Step,
    outcome: &Result<Reply, model::Refusal>,
    after: &Model,
) -> Vec<&'static str> {
    let mut met = Vec::new();
    let cited: &[MemId] = match &step.op {
        Op::Assert(draft) => &draft.evidence,
        Op::End(EndRequest {
            successor: Some(draft),
            ..
        }) => &draft.evidence,
        _ => &[],
    };
    let is_anomaly = |id: &MemId| {
        before.edges.iter().any(|e| {
            matches!(&e.link, Link::Contradiction { anomaly, .. } if anomaly.as_str() == id.as_str())
        })
    };
    if cited.iter().any(is_anomaly) {
        met.push(SITUATIONS[4]);
    }
    let Ok(reply) = outcome else {
        return met;
    };
    for id in cited {
        if before.episodes.contains_key(id) {
            met.push(SITUATIONS[3]);
        }
        if let Some(o) = before.observations.get(id) {
            met.push(match (o.pending_in, o.outcome) {
                (Some(_), CallOutcome::Ok) => SITUATIONS[0],
                (Some(_), CallOutcome::Error) => SITUATIONS[1],
                (None, _) => SITUATIONS[2],
            });
        }
    }
    match (&step.op, reply) {
        (Op::End(request), Reply::Ended(ended)) => match (&ended.successor, ended.effective_at) {
            (Some(_), Some(_)) => met.push(SITUATIONS[5]),
            (None, Some(_)) => met.push(SITUATIONS[6]),
            (Some(new), None) if request.same_claim && !after.assumptions(new).is_empty() => {
                met.push(SITUATIONS[7]);
            }
            _ => {}
        },
        (Op::RestsOn { .. }, _) if before.head == after.head => met.push(SITUATIONS[8]),
        (_, Reply::Withdrawn(w)) if w.ended_successor.is_some() => met.push(SITUATIONS[9]),
        _ => {}
    }
    for root in after.beliefs.keys() {
        let radius = |reader| after.blast_radius(reader, root, step.time).ok();
        let radii: BTreeSet<_> = READERS.into_iter().filter_map(radius).collect();
        if radii.iter().any(|r| !r.is_empty()) {
            met.push(SITUATIONS[10]);
        }
        if radii.len() > 1 {
            met.push(SITUATIONS[11]);
        }
    }
    let believed = |reader| after.believed_at(reader, step.time);
    if READERS
        .into_iter()
        .map(believed)
        .collect::<BTreeSet<_>>()
        .len()
        > 1
    {
        met.push(SITUATIONS[12]);
    }
    met
}

/// catches: a generator change that stops reaching an operation, a refusal or a
/// situation, or that mostly produces refused steps, so a comparison over its sequences
/// would pass without comparing much.
#[test]
fn the_generator_reaches_every_operation_and_refusal() {
    let mut coverage = Coverage::default();
    let mut met = BTreeSet::new();
    for plans in sequences() {
        replay(&plans, |before, step, outcome, after| {
            coverage.record(step, outcome);
            met.extend(situations(before, step, outcome, after));
        });
    }
    assert_eq!(coverage.unreached(), [], "never met");
    let unmet: Vec<_> = SITUATIONS.iter().filter(|s| !met.contains(*s)).collect();
    assert!(unmet.is_empty(), "never met: {unmet:?}");
    let (accepted, refused) = coverage.totals();
    let share = f64::from(refused) / f64::from(accepted + refused);
    assert!((0.15..=0.30).contains(&share), "refused share {share:.2}");
}

/// catches: a counter that takes a refused step for an accepted one or mixes up the
/// classes, so that a comparison would report a rule as reached when it was not.
#[test]
fn coverage_tells_outcomes_and_classes_apart() {
    let mut coverage = Coverage::default();
    assert_eq!(coverage.unreached(), expected(), "nothing is reached yet");
    let mut model = Model::default();
    let mut step = Step {
        run: ops::RUNS[2],
        time: at(0),
        stamp: at(1),
        op: Op::Withdraw(ops::MISSING.into()),
    };
    let outcome = model.apply(&step);
    coverage.record(&step, &outcome);
    step.op = Op::Observe;
    let outcome = model.apply(&step);
    coverage.record(&step, &outcome);
    assert_eq!(coverage.totals(), (1, 1));
    let agent = ActorClass::Agent.as_str();
    let mut left = expected();
    left.retain(|event| {
        *event != (agent, coverage::OpKind::Observe, None)
            && *event
                != (
                    agent,
                    coverage::OpKind::Withdraw,
                    Some(model::Rule::IdNotFound),
                )
    });
    assert_eq!(coverage.unreached(), left);
}

/// SPEC 6, P3 and N2, over generated sequences.
/// catches: a model that rewrites what was recorded, writes on a refusal, or lets a
/// belief have two endings in force, and so would teach a store the wrong answer.
#[test]
fn a_write_changes_nothing_recorded_before_it() {
    for plans in sequences() {
        replay(&plans, |before, step, outcome, after| {
            if outcome.is_err() {
                assert_eq!(before, after, "a refused {step:?} wrote something");
            }
            let instants = before.boundaries();
            for b in before.beliefs.keys() {
                for t in &instants.world {
                    for c in instants
                        .recorded
                        .iter()
                        .filter(|c| Some(**c) <= before.head)
                    {
                        let answers = [before, after].map(|m| m.held(b, *t, *c));
                        assert_eq!(answers[0], answers[1], "{b} at {t}, {c}, by {step:?}");
                    }
                }
            }
            for b in after.beliefs.keys() {
                let endings = after.edges.iter().filter(|e| {
                    e.withdrawn.is_none()
                        && matches!(&e.link, Link::Ending { ended, .. } if ended == b)
                });
                assert!(endings.count() <= 1, "{b} after {step:?}");
            }
        });
    }
}
