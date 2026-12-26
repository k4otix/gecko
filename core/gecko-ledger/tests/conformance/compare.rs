//! Both stores through one sequence.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::{EpistemicError, MemId};

use crate::cases::{Failure, Taken, Trace, Walk};
use crate::common::Db;
use crate::coverage::Coverage;
use crate::harness::{Dial, Live, reading, unexpected};
use crate::instants::Instants;
use crate::model::{Model, Reply};
use crate::ops::{Plan, READERS};
use crate::shipped::Shipped;
use crate::subset::{Breach, confine};

/// What was compared, and what of the generated steps was left out.
#[derive(Debug, Default)]
pub struct Tally {
    pub cases: usize,
    pub generated: usize,
    /// The steps kept.
    pub steps: Coverage,
    /// The steps left out, by rule.
    pub dropped: BTreeMap<Breach, usize>,
    /// The steps kept without a part of them, by rule.
    pub cut: BTreeMap<Breach, usize>,
    pub holds: usize,
    pub held: usize,
    /// Reads that answered at least one belief.
    pub inhabited: usize,
}

impl Tally {
    pub fn add(&mut self, other: &Tally) {
        fn merge<K: Ord + Copy>(into: &mut BTreeMap<K, usize>, from: &BTreeMap<K, usize>) {
            for (key, n) in from {
                *into.entry(*key).or_default() += n;
            }
        }
        self.cases += other.cases;
        self.generated += other.generated;
        self.steps.add(&other.steps);
        merge(&mut self.dropped, &other.dropped);
        merge(&mut self.cut, &other.cut);
        self.holds += other.holds;
        self.held += other.held;
        self.inhabited += other.inhabited;
    }
}

/// Takes `plan` in the model when it is in the subset, and counts it either way.
fn take(walk: &mut Walk, plan: &Plan, tally: &mut Tally) -> Option<Taken> {
    let step = walk.resolve(plan);
    tally.generated += 1;
    match confine(step, &walk.model) {
        Err(breach) => {
            *tally.dropped.entry(breach).or_default() += 1;
            None
        }
        Ok((step, cuts)) => {
            for breach in cuts {
                *tally.cut.entry(breach).or_default() += 1;
            }
            let taken = walk.take(step);
            tally.steps.record(&taken, &walk.model);
            Some(taken)
        }
    }
}

/// Takes `plans` through the model alone, for the counts.
pub fn replay(plans: &[Plan], tally: &mut Tally) {
    let mut walk = Walk::new();
    for plan in plans {
        take(&mut walk, plan, tally);
    }
    tally.cases += 1;
}

/// Runs the steps of `plans` that are in the subset through both stores, each emptied
/// first.
pub async fn compare(
    old: &Db,
    new: &Db,
    plans: &[Plan],
    final_pairs: usize,
    trace: &mut Trace,
    tally: &mut Tally,
) -> Result<(), Failure> {
    let clock = Dial::new();
    let mut shipped = Shipped::start(old, clock.clone()).await;
    let mut ledger = Live::start(new, clock).await;
    let mut walk = Walk::new();
    let mut last = None;
    for plan in plans {
        trace.begin();
        let Some(taken) = take(&mut walk, plan, tally) else {
            continue;
        };
        last = Some(taken.step.time);
        trace.push(&taken);
        let answers = (
            shipped.apply(&taken.step, &taken.before).await,
            ledger.apply(&taken.step).await,
        );
        compare_acceptance(&mut shipped, &mut ledger, &taken, answers)?;
        let times = Instants::after(&taken, &walk.model);
        compare_beliefs(&shipped, &ledger, &walk.model, &times, tally).await?;
    }
    if let Some(time) = last {
        let times = Instants::all(&walk.model, time, final_pairs);
        compare_beliefs(&shipped, &ledger, &walk.model, &times, tally).await?;
    }
    tally.cases += 1;
    Ok(())
}

/// Requires both stores and the model to accept the step, or all to refuse it, and pairs
/// what it wrote.
fn compare_acceptance(
    shipped: &mut Shipped,
    ledger: &mut Live,
    taken: &Taken,
    answers: (
        Result<Option<MemId>, EpistemicError>,
        Result<Reply, EpistemicError>,
    ),
) -> Result<(), Failure> {
    let differ = |answers: &dyn std::fmt::Debug| {
        Failure::Mismatch(format!(
            "whether the last step is accepted\n  the model: {:?}\n  shipped and new: {answers:?}",
            taken.outcome
        ))
    };
    let (old, new) = match (&taken.outcome, answers) {
        (_, (Err(e), _) | (_, Err(e))) if !is_refusal(&e) => {
            return Err(unexpected("the last step", &e));
        }
        (Ok(_), (Ok(old), Ok(new))) => (old, new),
        (Err(_), (Err(_), Err(_))) => return Ok(()),
        (_, answers) => return Err(differ(&answers)),
    };
    // The belief, item or anomaly the step wrote, by the model and by the ledger.
    let named = |reply: &Reply| match reply {
        Reply::Asserted(id) => Some(id.to_string()),
        Reply::Observed(id) => Some(id.to_string()),
        Reply::Ended(ended) => ended.successor.as_ref().map(ToString::to_string),
        Reply::Contested(contested) => Some(contested.anomaly.to_string()),
        Reply::Withdrawn(_) | Reply::RestsOn(_) => None,
    };
    let modelled = taken.outcome.as_ref().ok().and_then(named);
    match (&modelled, named(&new)) {
        (Some(modelled), Some(id)) => ledger.ids.pair(modelled, id)?,
        (None, None) => {}
        _ => return Err(differ(&new)),
    }
    if let (Some(modelled), Some(id)) = (&modelled, old) {
        shipped.ids.pair(modelled, id)?;
    }
    Ok(())
}

/// Whether `err` says that the caller may not do this, not that something broke.
fn is_refusal(err: &EpistemicError) -> bool {
    matches!(
        err,
        EpistemicError::InvalidInput(_)
            | EpistemicError::NotFound { .. }
            | EpistemicError::EntrenchmentViolation(_)
            | EpistemicError::Refused { .. }
    )
}

/// Requires the same beliefs of both stores and the model at each instant, of all there
/// are: the shipped functions apply no visibility, and the ledger's reads are united over
/// every actor that owns one.
async fn compare_beliefs(
    shipped: &Shipped,
    ledger: &Live,
    model: &Model,
    times: &Instants,
    tally: &mut Tally,
) -> Result<(), Failure> {
    let everyone = |answers: Vec<Result<Vec<MemId>, EpistemicError>>, per_reader: usize| {
        let mut united = vec![BTreeSet::new(); per_reader];
        for (i, answer) in answers.into_iter().enumerate() {
            let seen = answer.map_err(|e| unexpected("a read of the ledger", &e))?;
            united[i % per_reader].extend(ledger.ids.models(&seen)?);
        }
        Ok::<_, Failure>(united)
    };
    let mut check = |what: &dyn Fn() -> String,
                     expected: BTreeSet<MemId>,
                     old: BTreeSet<MemId>,
                     new: BTreeSet<MemId>| {
        tally.inhabited += usize::from(!old.is_empty());
        if old == new && new == expected {
            return Ok(());
        }
        Err(Failure::Mismatch(format!(
            "{}\n  the shipped store: {old:?}\n  the ledger: {new:?}\n  the model: {expected:?}",
            what()
        )))
    };
    let all = |keep: &dyn Fn(&MemId) -> bool| -> BTreeSet<MemId> {
        model.beliefs.keys().filter(|b| keep(b)).cloned().collect()
    };

    let world = Vec::from_iter(times.world.iter().copied());
    let calls: Vec<_> = READERS
        .into_iter()
        .flat_map(|r| world.iter().map(move |t| (r, *t)))
        .collect();
    let new = ledger
        .ask(&calls, async |ledger, (reader, t)| {
            ledger.believed_at(&reading(reader, *t), *t).await
        })
        .await?;
    let new = everyone(new, world.len())?;
    let old = shipped.holds(&world).await?;
    for ((t, old), new) in world.iter().zip(old).zip(new) {
        let what = || format!("the beliefs that hold at {t}");
        check(&what, all(&|b| model.holds(b, *t)), old, new)?;
    }
    if !times.pairs.is_empty() {
        let calls: Vec<_> = READERS
            .into_iter()
            .flat_map(|r| times.pairs.iter().map(move |(t, c)| (r, *t, *c)))
            .collect();
        let new = ledger
            .ask(&calls, async |ledger, (reader, t, c)| {
                ledger.believed_as_of(&reading(reader, *t), *t, *c).await
            })
            .await?;
        let new = everyone(new, times.pairs.len())?;
        let old = shipped.held(&times.pairs).await?;
        for (((t, c), old), new) in times.pairs.iter().zip(old).zip(new) {
            let what = || format!("the beliefs that held at {t}, by what was recorded up to {c}");
            check(&what, all(&|b| model.held(b, *t, *c)), old, new)?;
        }
    }
    tally.holds += world.len();
    tally.held += times.pairs.len();
    Ok(())
}
