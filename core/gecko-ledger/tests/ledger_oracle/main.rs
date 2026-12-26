//! A reference model of the ledger, written from `verification/ledger/SPEC.md`, the
//! generator of the operation sequences it is compared over, and that comparison with the
//! ledger in a live TypeDB. The model, the generator and their own tests need no database.

mod answers;
mod batched;
mod cases;
mod check;
#[path = "../common/mod.rs"]
mod common;
mod coverage;
mod harness;
mod instants;
mod model;
mod ops;
mod situations;
mod views;
mod witness;

use std::sync::Mutex;

use gecko_extension_api::ledger::ActorClass;

use cases::{Queue, REPLAYED, Taken, Walk, choose, final_pairs, live_cases, steps_of};
use check::Tally;
use coverage::{Coverage, Goal, OpKind, goals};
use model::{Link, Model, Op, Rule, Step};
use ops::{Plan, at};

fn sequences() -> impl Iterator<Item = Vec<Plan>> {
    (0..REPLAYED).map(steps_of)
}

/// Resolves and applies `plans` in order, showing `each` step with the model after it.
fn replay(plans: &[Plan], mut each: impl FnMut(&Taken, &Model)) {
    let mut walk = Walk::new();
    for plan in plans {
        let step = walk.resolve(plan);
        let taken = walk.take(step);
        each(&taken, &walk.model);
    }
}

/// What each case meets.
fn coverage() -> Vec<Coverage> {
    let cover = |plans: Vec<Plan>| {
        let mut coverage = Coverage::default();
        replay(&plans, |taken, after| coverage.record(taken, after));
        coverage
    };
    sequences().map(cover).collect()
}

/// catches: a generator change that stops reaching an operation, a refusal or a
/// situation, or that mostly produces refused steps, so a comparison over its sequences
/// would pass without comparing much.
#[test]
fn the_generator_reaches_every_operation_and_refusal() {
    let mut total = Coverage::default();
    for case in coverage() {
        total.add(&case);
    }
    assert_eq!(total.unmet(goals()), [], "never met");
    let (accepted, refused) = total.totals();
    let share = f64::from(refused) / f64::from(accepted + refused);
    assert!((0.15..=0.30).contains(&share), "refused share {share:.2}");
}

/// catches: a counter that takes a refused step for an accepted one or mixes up the
/// classes, so that a comparison would report a rule as reached when it was not.
#[test]
fn coverage_tells_outcomes_and_classes_apart() {
    let mut coverage = Coverage::default();
    assert_eq!(coverage.unmet(goals()), goals(), "nothing is met yet");
    let mut walk = Walk::new();
    for op in [Op::Withdraw(ops::MISSING.into()), Op::Observe] {
        let taken = walk.take(Step {
            run: ops::RUNS[2],
            time: at(0),
            stamp: at(1),
            op,
        });
        coverage.record(&taken, &walk.model);
    }
    assert_eq!(coverage.totals(), (1, 1));
    let agent = ActorClass::Agent.as_str();
    let met = [
        (agent, OpKind::Observe, None),
        (agent, OpKind::Withdraw, Some(Rule::IdNotFound)),
    ]
    .map(Goal::Event);
    let mut left = goals();
    left.retain(|goal| !met.contains(goal));
    assert_eq!(coverage.unmet(goals()), left);
}

/// SPEC 6, P3 and N2, over generated sequences.
/// catches: a model that rewrites what was recorded, writes on a refusal, or lets a
/// belief have two endings in force, and so would teach a store the wrong answer.
#[test]
fn a_write_changes_nothing_recorded_before_it() {
    for plans in sequences() {
        replay(&plans, |taken, after| {
            let Taken {
                before,
                step,
                outcome,
            } = taken;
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

/// How many databases a live comparison spreads its cases over.
const DATABASES: usize = 4;

/// The cases of the live comparison unless the environment names others.
const LIVE: usize = 20;

/// SPEC 3 to 5, over generated sequences on a live TypeDB.
/// catches: a ledger that accepts, refuses, answers, stores, believes or shows anything else
/// than the specification says.
#[test]
fn the_ledger_does_what_the_model_does() {
    let cases = live_cases(|| choose(LIVE, &coverage()));
    let pairs = final_pairs(&cases);
    let total = Mutex::new(Tally::default());
    Queue::drain(&cases, DATABASES, async |queue| {
        common::with_ledger(async |db| {
            db.define(common::extension::PAIR.schema).await;
            let mut tally = Tally::default();
            queue
                .run(async |plans, trace| check::compare(db, plans, pairs, trace, &mut tally).await)
                .await;
            total.lock().expect("no thread panicked").add(&tally);
        })
        .await;
    });
    let tally = total.into_inner().expect("no thread panicked");
    eprintln!("{tally:#?}");
    let unmet = tally.steps.unmet(goals());
    if cases.len() >= REPLAYED {
        assert_eq!(unmet, [], "never met");
    } else if cases.len() == LIVE {
        // The rarest refusals are left to the long run.
        assert!(unmet.len() <= 12, "never met: {unmet:?}");
        let situation = unmet.iter().find(|goal| matches!(goal, Goal::Situation(_)));
        assert_eq!(situation, None, "never met");
        assert!(
            tally.inhabited > 40_000,
            "{} reads found beliefs",
            tally.inhabited
        );
        assert!(
            tally.dependents > 400,
            "{} radii had members",
            tally.dependents
        );
        assert_eq!(tally.views.unmet(), [""; 0], "never shown");
        assert!(
            tally.kept_retracted > 0 && tally.lost > 0,
            "{} comparisons with a retracted belief's embedding, {} without one",
            tally.kept_retracted,
            tally.lost
        );
    }
}
