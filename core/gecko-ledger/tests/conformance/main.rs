//! The ledger against the shipped store, mem-gecko (SPEC 7, N3): one sequence of the subset
//! of 7.1 runs on both, in two databases of a live TypeDB and by one clock, and after each
//! step both accept or both refuse, and the same beliefs hold and held.

#[allow(dead_code, reason = "the comparison with the model uses the rest")]
#[path = "../ledger_oracle/answers.rs"]
mod answers;
#[allow(dead_code, reason = "the comparison with the model uses the rest")]
#[path = "../ledger_oracle/batched.rs"]
mod batched;
#[path = "../ledger_oracle/cases.rs"]
mod cases;
#[path = "../common/mod.rs"]
mod common;
mod compare;
#[path = "../ledger_oracle/coverage.rs"]
mod coverage;
#[allow(dead_code, reason = "the comparison with the model uses the rest")]
#[path = "../ledger_oracle/harness.rs"]
mod harness;
#[allow(dead_code, reason = "the comparison with the model uses the rest")]
#[path = "../ledger_oracle/instants.rs"]
mod instants;
#[allow(dead_code, reason = "the comparison with the model uses the rest")]
#[path = "../ledger_oracle/model.rs"]
mod model;
#[path = "../ledger_oracle/ops.rs"]
mod ops;
mod shipped;
#[path = "../ledger_oracle/situations.rs"]
mod situations;
mod subset;

use std::collections::BTreeMap;
use std::sync::Mutex;

use gecko_extension_api::GeckoExtension;
use mem_gecko::MemGecko;

use common::extension::PAIR;

use cases::{Queue, REPLAYED, choose, final_pairs, live_cases, steps_of};
use compare::Tally;
use coverage::{Coverage, Goal};
use subset::Breach;

/// How many pairs of databases the comparison spreads its cases over.
const DATABASES: usize = 4;

/// The cases of the comparison unless the environment names others.
const LIVE: usize = 16;

/// The cases within which the subset must reach everything. It keeps only part of what is
/// generated, so it needs more than the model's comparison.
const SUBSET_REPLAYED: usize = 2 * REPLAYED;

/// SPEC 7, N3.
/// catches: a ledger that accepts a step the shipped store refuses, or believes something
/// else after it, which replacing the one by the other would turn into a change of memory.
#[test]
fn the_ledger_believes_what_the_shipped_store_does() {
    let cases = live_cases(|| choose(LIVE, &coverage()));
    let pairs = final_pairs(&cases);
    let total = Mutex::new(Tally::default());
    Queue::drain(&cases, DATABASES, async |queue| {
        common::with_ledger(async |new| {
            new.define(PAIR.schema).await;
            common::with_memory(MemGecko::new().schema(), async |old| {
                old.define(PAIR.schema).await;
                let mut tally = Tally::default();
                queue
                    .run(async |plans, trace| {
                        compare::compare(old, new, plans, pairs, trace, &mut tally).await
                    })
                    .await;
                total.lock().expect("no thread panicked").add(&tally);
            })
            .await;
        })
        .await;
    });
    let tally = total.into_inner().expect("no thread panicked");
    eprintln!("{tally:#?}");
    if cases.len() >= SUBSET_REPLAYED {
        assert_complete(&tally);
    } else if cases.len() == LIVE {
        // The rarest refusals are left to the long run.
        let unmet = tally.steps.unmet(subset::goals());
        assert!(unmet.len() <= 12, "never met: {unmet:?}");
        let situation = unmet.iter().find(|goal| matches!(goal, Goal::Situation(_)));
        assert_eq!(situation, None, "never met");
        assert!(
            tally.inhabited > 10_000,
            "{} reads found beliefs",
            tally.inhabited
        );
    }
}

/// What each case meets, in steps of the subset.
fn coverage() -> Vec<Coverage> {
    let cover = |case| {
        let mut tally = Tally::default();
        compare::replay(&steps_of(case), &mut tally);
        tally.steps
    };
    (0..SUBSET_REPLAYED).map(cover).collect()
}

/// catches: a generator or a subset that stops reaching an operation, a refusal, a rule of
/// 7.1 or a situation of 7.2, so that the comparison would pass without comparing it, or
/// that leaves out steps it has no rule for.
#[test]
fn the_subset_reaches_every_operation_refusal_and_rule() {
    let mut tally = Tally::default();
    for case in 0..SUBSET_REPLAYED {
        compare::replay(&steps_of(case), &mut tally);
    }
    eprintln!("{tally:#?}");
    assert_complete(&tally);
}

/// Requires `tally` to have reached all there is to reach, and to have kept most steps.
fn assert_complete(tally: &Tally) {
    let goals = subset::goals();
    let outside: Vec<_> = tally
        .steps
        .met()
        .filter(|goal| !goals.contains(goal))
        .collect();
    assert!(
        outside.is_empty(),
        "kept, though not in the subset: {outside:?}"
    );
    assert_eq!(tally.steps.unmet(goals), [], "never met");
    let uncounted = |known: &[Breach], met: &BTreeMap<Breach, usize>| -> Vec<Breach> {
        known
            .iter()
            .filter(|b| !met.contains_key(b))
            .copied()
            .collect()
    };
    assert_eq!(
        uncounted(&Breach::DROPS, &tally.dropped),
        [],
        "never dropped for"
    );
    assert_eq!(uncounted(&Breach::CUTS, &tally.cut), [], "never cut for");
    let dropped: usize = tally.dropped.values().sum();
    let (accepted, refused) = tally.steps.totals();
    assert_eq!(
        dropped + (accepted + refused) as usize,
        tally.generated,
        "a step was neither kept nor dropped by a rule"
    );
    let share = dropped as f64 / tally.generated as f64;
    assert!(share <= 0.25, "dropped share {share:.2}");
}
