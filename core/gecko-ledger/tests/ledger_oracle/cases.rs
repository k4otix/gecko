//! The cases of a comparison: which sequences it runs, how several databases share them,
//! and what it reports of one that fails.
//!
//! Case `i` is the same sequence in every run, so the serviceless replays cover exactly
//! what the live comparisons apply, and a short live run can [`choose`] the cases that meet
//! the most. `LEDGER_CASES=<n>` runs the first `n` cases of each live comparison instead of
//! its default, and `LEDGER_CASE=<i>` runs case `i` alone.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngSeed, TestRunner};

use crate::coverage::{Coverage, Goal};
use crate::model::{Model, Refusal, Reply, Step, T};
use crate::ops::{Plan, at, sequence};

/// The seed of case 0; case `i` has the `i`th after it.
pub const SEED: u64 = 0x6c65_6467_6572;

/// The cases within which the generator must reach everything a comparison relies on.
pub const REPLAYED: usize = 400;

/// How long a failing case is made smaller before it is reported.
const SHRINKING: Duration = Duration::from_secs(60);

/// The stack of a thread that runs cases. Unoptimized, one comparison's nested futures take
/// more than the default.
const STACK: usize = 8 << 20;

/// The steps of case `case`.
pub fn steps_of(case: usize) -> Vec<Plan> {
    let mut runner = TestRunner::new(Config {
        rng_seed: RngSeed::Fixed(SEED + case as u64),
        failure_persistence: None,
        ..Config::default()
    });
    let tree = sequence(12..=24).new_tree(&mut runner);
    tree.expect("a sequence").current()
}

/// The model of one sequence, and the stamp its last step was given.
pub struct Walk {
    pub model: Model,
    stamp: T,
}

/// One step taken by the model.
pub struct Taken {
    pub before: Model,
    pub step: Step,
    pub outcome: Result<Reply, Refusal>,
}

impl Walk {
    pub fn new() -> Self {
        Self {
            model: Model::default(),
            stamp: at(1_000),
        }
    }

    /// The concrete step `plan` stands for now. It uses up a stamp, applied or not.
    pub fn resolve(&mut self, plan: &Plan) -> Step {
        let step = plan.resolve(&self.model, self.stamp);
        self.stamp = step.stamp;
        step
    }

    pub fn take(&mut self, step: Step) -> Taken {
        let before = self.model.clone();
        let outcome = self.model.apply(&step);
        Taken {
            before,
            step,
            outcome,
        }
    }
}

/// Why a case stopped.
#[derive(Debug)]
pub enum Failure {
    /// Two answers differ; both are in the text.
    Mismatch(String),
    /// The database could not be reached, which says nothing about the stores.
    Fault(String),
}

/// What one case did, for the report of a mismatch.
#[derive(Default)]
pub struct Trace {
    /// How many plans were begun, those left out included.
    begun: usize,
    steps: Vec<String>,
}

impl Trace {
    /// Notes that the next plan is taken up.
    pub fn begin(&mut self) {
        self.begun += 1;
    }

    pub fn push(&mut self, taken: &Taken) {
        let Step {
            run,
            time,
            stamp,
            op,
        } = &taken.step;
        self.steps.push(format!(
            "run {} ({} as {}) at {time}, stamped {stamp}\n     {op:?}\n     the model: {:?}",
            run.id,
            run.actor,
            run.class.as_str(),
            taken.outcome
        ));
    }

    fn report(&self, case: usize, difference: &str) -> String {
        let mut text = format!(
            "case {case} of seed {SEED:#x}; replay it with LEDGER_CASE={case}. \
             Without the steps it does not need, it is:\n"
        );
        for (i, step) in self.steps.iter().enumerate() {
            let _ = writeln!(text, "{:3}. {step}", i + 1);
        }
        text.push_str("The first difference: ");
        text.push_str(difference);
        text
    }
}

/// The cases a live comparison runs: those of `default`, unless the environment says
/// otherwise.
pub fn live_cases(default: impl FnOnce() -> Vec<usize>) -> Vec<usize> {
    let read = |name: &str| {
        let value = std::env::var(name).ok()?;
        Some(value.parse().unwrap_or_else(|_| panic!("{name}={value}")))
    };
    match (read("LEDGER_CASE"), read("LEDGER_CASES")) {
        (Some(case), _) => vec![case],
        (None, Some(count)) => (0..count).collect(),
        (None, None) => default(),
    }
}

/// What meeting `goal` once more adds to a choice of cases that meets it `met` times. A
/// situation is worth more than any refusal: a wrong read shows only in the right state.
fn value(goal: &Goal, met: Option<usize>) -> usize {
    let first = match goal {
        Goal::Situation(_) => 1_000,
        Goal::Event(_) => 100,
    };
    match met {
        None => first,
        Some(1) => first / 10,
        Some(_) => 0,
    }
}

/// The `count` of `coverage`, one for each case from 0 on, that together meet the most, in
/// ascending order.
pub fn choose(count: usize, coverage: &[Coverage]) -> Vec<usize> {
    let mut chosen = BTreeSet::new();
    let mut met: BTreeMap<Goal, usize> = BTreeMap::new();
    while chosen.len() < count {
        let worth = |case: &usize| -> usize {
            let goals = coverage[*case].met();
            goals.map(|goal| value(goal, met.get(goal).copied())).sum()
        };
        // Of equals the first, so that the choice is the same everywhere.
        let left = (0..coverage.len())
            .rev()
            .filter(|case| !chosen.contains(case));
        let best = left.max_by_key(worth).expect("more cases than are chosen");
        for goal in coverage[best].met() {
            *met.entry(*goal).or_default() += 1;
        }
        chosen.insert(best);
    }
    chosen.into_iter().collect()
}

/// How many pairs of instants the last state of a sequence is read at when `cases` are run,
/// at most and spread evenly.
pub fn final_pairs(cases: &[usize]) -> usize {
    if cases.len() < REPLAYED { 600 } else { 2_400 }
}

/// The cases left to run, shared by the threads that run them.
pub struct Queue<'a> {
    cases: &'a [usize],
    next: AtomicUsize,
    stopped: AtomicBool,
    failure: Mutex<Option<String>>,
}

impl Queue<'_> {
    /// Runs `cases` on `threads` threads, each driving `work` in a runtime of its own, and
    /// panics with the first failure. `work` calls [`Queue::run`] on a database it made.
    pub fn drain(cases: &[usize], threads: usize, work: impl AsyncFn(&Queue<'_>) + Sync) {
        assert!(!cases.is_empty(), "no case to run");
        let threads = threads.min(cases.len());
        let queue = Queue {
            cases,
            next: AtomicUsize::new(0),
            stopped: AtomicBool::new(false),
            failure: Mutex::new(None),
        };
        std::thread::scope(|scope| {
            for _ in 0..threads {
                let run = || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("a runtime")
                        .block_on(work(&queue));
                };
                let thread = std::thread::Builder::new().stack_size(STACK);
                thread.spawn_scoped(scope, run).expect("a thread");
            }
        });
        if let Some(failure) = queue.failure.into_inner().expect("no thread panicked") {
            panic!("{failure}");
        }
        assert!(
            queue.next.into_inner() >= cases.len(),
            "every case was started"
        );
    }

    /// Runs cases until none is left or one has failed. A mismatch is made smaller first.
    pub async fn run(
        &self,
        mut check: impl AsyncFnMut(&[Plan], &mut Trace) -> Result<(), Failure>,
    ) {
        while !self.stopped.load(Ordering::SeqCst) {
            let next = self.next.fetch_add(1, Ordering::SeqCst);
            let Some(&case) = self.cases.get(next) else {
                return;
            };
            let mut plans = steps_of(case);
            let mut trace = Trace::default();
            let mut difference = match check(&plans, &mut trace).await {
                Ok(()) => continue,
                Err(Failure::Fault(fault)) => {
                    return self.fail(format!("case {case} met a database fault: {fault}"));
                }
                Err(Failure::Mismatch(difference)) => difference,
            };
            self.stopped.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + SHRINKING;
            plans.truncate(trace.begun);
            // A step is left out for good when the rest still fails without it; leaving out
            // a later one can make an earlier one needless, so it starts over until none is.
            let mut i = plans.len();
            let mut removed = false;
            while Instant::now() < deadline {
                if i == 0 {
                    if !std::mem::take(&mut removed) {
                        break;
                    }
                    i = plans.len();
                }
                i -= 1;
                let mut fewer = plans.clone();
                fewer.remove(i);
                let mut attempt = Trace::default();
                if let Err(Failure::Mismatch(found)) = check(&fewer, &mut attempt).await {
                    fewer.truncate(attempt.begun);
                    i = i.min(fewer.len());
                    (plans, trace, difference, removed) = (fewer, attempt, found, true);
                }
            }
            return self.fail(trace.report(case, &difference));
        }
    }

    fn fail(&self, failure: String) {
        self.stopped.store(true, Ordering::SeqCst);
        let mut first = self.failure.lock().expect("no thread panicked");
        first.get_or_insert(failure);
    }
}
