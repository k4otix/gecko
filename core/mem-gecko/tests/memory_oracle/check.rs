//! Running one case and comparing the live database with the model.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use gecko_extension_api::{EpistemicError, GraphReader, GraphValue, SupersedeMode};
use proptest::test_runner::TestCaseError;

use crate::coverage::{self, Trigger};
use crate::harness::{Applied, Db, IdMap, Snapshot};
use crate::model::{
    DerivationMethod, Entrenchment, Expected, FRESH, Interval, ItemRef, Lineage, Mode, Model,
    Outcome, ResolvedOp, T, WritePolicy,
};
use crate::ops::{self, ClockStep, Step};
use crate::reads::{ReadDigest, ReadError, end_reads};
use crate::recall::recall_checks;

/// A live error, as the oracle tells it apart.
#[derive(Debug)]
pub enum Classified {
    Kind(Expected),
    /// A refusal whose words the oracle does not know.
    Unclassified(String),
    /// TypeDB could not be reached: the run stops.
    Infrastructure(String),
}

/// The refusal kind of `e`, matched by its variant and message stem.
pub fn classify(e: &EpistemicError, ids: &IdMap) -> Classified {
    const SUCCESSOR: &str = "its latest visible successor is ";
    match e {
        EpistemicError::Unreachable(m) => Classified::Infrastructure(m.clone()),
        EpistemicError::EntrenchmentViolation(_) => Classified::Kind(Expected::Entrenchment),
        EpistemicError::InvalidInput(_) => Classified::Kind(Expected::InvalidInput),
        EpistemicError::Storage(m) => {
            if let Some(i) = m.find(SUCCESSOR) {
                let rest = &m[i + SUCCESSOR.len()..];
                let id = rest.split(';').next().unwrap_or_default();
                return match ids.belief_index(id) {
                    Some(b) => Classified::Kind(Expected::Superseded(b)),
                    None => Classified::Unclassified(format!("unknown successor in: {m}")),
                };
            }
            let kind = if m.contains("not a current belief visible to the caller") {
                Expected::NotCurrent
            } else if m.contains("(clock skew)") {
                Expected::ClockSkew
            } else if m.contains("does not hold at the effective time") {
                Expected::Window
            } else if m.contains(" visible to the caller matches one of [") {
                Expected::MissingVisibleItem
            } else {
                return Classified::Unclassified(m.clone());
            };
            Classified::Kind(kind)
        }
        other => Classified::Unclassified(other.to_string()),
    }
}

/// A historical read recorded during a case: `believed-as-of(vt, s)` as it stood.
struct Probe {
    /// The index in `stamps` of the step after which it was read.
    step: usize,
    vt: T,
    s: T,
    seen: BTreeSet<usize>,
}

/// Turns an infrastructure fault into a stop, and any other error into a failure.
fn infra(fault: &OnceLock<String>, e: EpistemicError) -> TestCaseError {
    if let EpistemicError::Unreachable(m) = &e {
        let _ = fault.set(m.clone());
    }
    TestCaseError::fail(format!("TypeDB read failed: {e}"))
}

/// Runs `steps` on a freshly reset database and checks every step and every read
/// against the model.
pub async fn run_case(
    db: &Db,
    steps: &[Step],
    fault: &OnceLock<String>,
) -> Result<(), TestCaseError> {
    run_case_digest(db, steps, fault).await.map(|_| ())
}

/// [`run_case`], returning the end reads' digest; empty after an infrastructure fault.
pub async fn run_case_digest(
    db: &Db,
    steps: &[Step],
    fault: &OnceLock<String>,
) -> Result<ReadDigest, TestCaseError> {
    if fault.get().is_some() {
        return Ok(ReadDigest::new());
    }
    db.reset().await.map_err(|e| infra(fault, e))?;
    db.seed_concepts().await.map_err(|e| infra(fault, e))?;
    let mut model = Model::default();
    let mut ids = IdMap::default();
    let mut stamps: Vec<Later> = Vec::new();
    let mut probes: Vec<Probe> = Vec::new();
    let mut prev = db.snapshot().await.map_err(|e| infra(fault, e))?;
    let mut last: Option<T> = None;
    for (n, step) in steps.iter().enumerate() {
        let (op, t) = ops::resolve(step, &model, last);
        last = Some(t);
        stamps.push(Later {
            t,
            step_back: matches!(step.clock, ClockStep::StepBack(_)),
            committed: false,
        });
        let expected = model.predict(&op, t);
        count_write(&model, &op, t, &expected);
        if expected == Outcome::Skipped {
            continue;
        }
        let live = db.apply(&op, t, &ids).await;
        let ctx = || format!("step {n} at {t}: {op:?}");
        match (&expected, live) {
            (Outcome::Ok(effect), Ok(applied)) => {
                record(&mut ids, &applied);
                if let Some(last) = stamps.last_mut() {
                    last.committed = true;
                }
                compare_effect(&ids, effect, &applied)
                    .map_err(|m| TestCaseError::fail(format!("{}: {m}", ctx())))?;
                model.commit(&op, t, &expected);
            }
            (Outcome::Refused(want), Err(e)) => match classify(&e, &ids) {
                Classified::Kind(got) if &got == want => {}
                Classified::Kind(got) => {
                    return Err(TestCaseError::fail(format!(
                        "{}: refused as {got:?}, the model expected {want:?}: {e}",
                        ctx()
                    )));
                }
                Classified::Infrastructure(m) => {
                    let _ = fault.set(m);
                    return Ok(ReadDigest::new());
                }
                Classified::Unclassified(m) => {
                    return Err(TestCaseError::fail(format!(
                        "{}: unclassified error: {m}",
                        ctx()
                    )));
                }
            },
            (Outcome::Ok(_), Err(e)) => {
                if let Classified::Infrastructure(m) = classify(&e, &ids) {
                    let _ = fault.set(m);
                    return Ok(ReadDigest::new());
                }
                return Err(TestCaseError::fail(format!(
                    "{}: refused, the model expected success: {e}",
                    ctx()
                )));
            }
            (Outcome::Refused(want), Ok(_)) => {
                return Err(TestCaseError::fail(format!(
                    "{}: succeeded, the model expected {want:?}",
                    ctx()
                )));
            }
            (Outcome::Skipped, _) => unreachable!("skipped before applying"),
        }
        let now = db.snapshot().await.map_err(|e| infra(fault, e))?;
        if matches!(expected, Outcome::Refused(_)) && now != prev {
            return Err(TestCaseError::fail(format!(
                "{}: a refused write changed the database",
                ctx()
            )));
        }
        per_step(&model, &ids, &prev, &now)
            .map_err(|m| TestCaseError::fail(format!("{}: {m}", ctx())))?;
        prev = now;
        for vt in probe_sample(&model, t) {
            let seen = believed_as_of(db, &ids, vt, t)
                .await
                .map_err(|e| infra(fault, e))?;
            probes.push(Probe {
                step: stamps.len() - 1,
                vt,
                s: t,
                seen,
            });
        }
    }
    check_history(db, &ids, &stamps, &probes)
        .await
        .map_err(|e| infra(fault, e))?
        .map_err(TestCaseError::fail)?;
    let times: Vec<T> = stamps.iter().map(|l| l.t).collect();
    let now = times.iter().max().copied().unwrap_or_else(ops::start) + chrono::Duration::seconds(1);
    for (b, mb) in model.beliefs.iter().enumerate() {
        let provable = model.derivations.iter().any(|&(_, d, m)| {
            d == b
                && matches!(
                    m,
                    DerivationMethod::TypeJoin
                        | DerivationMethod::Cardinality
                        | DerivationMethod::FunctionalDependency
                )
        });
        if mb.resolves.is_some() && provable && !model.holds_at(b, now) {
            coverage::hit(Trigger::RetractedOrExpiredProvableResolution);
        }
    }
    let reads = async {
        let digest = end_reads(db, &model, &ids, &times, now).await?;
        recall_checks(db, &model, &ids, now).await?;
        Ok(digest)
    };
    match reads.await {
        Ok(digest) => Ok(digest),
        Err(ReadError::Db(e)) => Err(infra(fault, e)),
        Err(ReadError::Mismatch(m)) => Err(TestCaseError::fail(format!("end reads: {m}"))),
    }
}

/// Appends a successful write's new ids in the model's commit order.
fn record(ids: &mut IdMap, applied: &Applied) {
    if let Some(e) = &applied.episode {
        ids.episodes.push(e.clone());
    }
    if let Some(b) = &applied.belief {
        ids.beliefs.push(b.clone());
    }
    if let Some(a) = &applied.anomaly {
        ids.anomalies.push(a.clone());
    }
}

/// A retract's returned radius and a supersede's applied mode equal the model's.
fn compare_effect(
    ids: &IdMap,
    effect: &crate::model::Effect,
    applied: &Applied,
) -> Result<(), String> {
    let radius: BTreeSet<usize> = applied
        .radius
        .iter()
        .map(|id| {
            ids.belief_index(&id.0)
                .ok_or(format!("unknown id {}", id.0))
        })
        .collect::<Result<_, _>>()?;
    if radius != effect.radius {
        return Err(format!(
            "retract radius {radius:?}, the model expected {:?}",
            effect.radius
        ));
    }
    let mode = applied.mode.map(|m| match m {
        SupersedeMode::WorldChange => "world-change",
        SupersedeMode::Correction => "correction",
    });
    let want = effect.mode.map(|m| match m {
        Mode::WorldChange { .. } => "world-change",
        Mode::Correction => "correction",
    });
    if mode != want {
        return Err(format!(
            "applied mode {mode:?}, the model expected {want:?}"
        ));
    }
    Ok(())
}

fn state(l: Lineage) -> &'static str {
    match l {
        Lineage::Asserted => "asserted",
        Lineage::Superseded { .. } => "superseded",
        Lineage::Retracted => "retracted",
    }
}

/// The raw-row invariants, rule 6a against `prev`, and the model's rows and stored
/// attributes against `now`.
pub fn per_step(model: &Model, ids: &IdMap, prev: &Snapshot, now: &Snapshot) -> Result<(), String> {
    let live: BTreeSet<&str> = now.beliefs.keys().map(String::as_str).collect();
    let known: BTreeSet<&str> = ids.beliefs.iter().map(|b| b.0.as_str()).collect();
    if live != known {
        return Err(format!(
            "stored beliefs {live:?}, the model knows {known:?}"
        ));
    }
    for (id, rows) in &now.rows {
        for r in rows {
            if r.valid_to.is_some_and(|vt| vt <= r.valid_from) {
                return Err(format!("{id}: empty world window {r:?}"));
            }
            if r.recorded_to.is_some_and(|rt| rt < r.recorded_from) {
                return Err(format!("{id}: inverted system window {r:?}"));
            }
        }
        let open: Vec<&Interval> = rows.iter().filter(|r| r.recorded_to.is_none()).collect();
        for (i, a) in open.iter().enumerate() {
            for b in &open[i + 1..] {
                let overlap = a.valid_to.is_none_or(|e| b.valid_from < e)
                    && b.valid_to.is_none_or(|e| a.valid_from < e);
                if overlap {
                    return Err(format!("{id}: OP-7, current rows {a:?} and {b:?} overlap"));
                }
            }
        }
    }
    for (id, rows) in &prev.rows {
        let after = now.rows.get(id).map(Vec::as_slice).unwrap_or_default();
        for r in rows {
            let kept = after.iter().any(|a| {
                a.valid_from == r.valid_from
                    && a.valid_to == r.valid_to
                    && a.recorded_from == r.recorded_from
                    && (r.recorded_to.is_none() || a.recorded_to == r.recorded_to)
            });
            if !kept {
                return Err(format!("{id}: rule 6a, row {r:?} was rewritten or removed"));
            }
        }
    }
    for (b, mb) in model.beliefs.iter().enumerate() {
        let id = &ids.beliefs[b].0;
        let mut want = mb.rows.clone();
        want.sort();
        let got = now.rows.get(id).cloned().unwrap_or_default();
        if got != want {
            return Err(format!("{id}: rows {got:?}, the model expected {want:?}"));
        }
        let stored = now
            .beliefs
            .get(id)
            .ok_or(format!("{id}: no stored belief"))?;
        let expect = (
            state(mb.lineage),
            mb.tier.as_str(),
            mb.visibility.as_str(),
            mb.owner.as_str(),
            mb.confidence,
        );
        let got = (
            stored.state.as_str(),
            stored.entrenchment.as_str(),
            stored.visibility.as_str(),
            stored.owner.as_str(),
            stored.confidence,
        );
        if got != expect {
            return Err(format!(
                "{id}: stored (state, tier, visibility, owner, confidence) {got:?}, the model expected {expect:?}"
            ));
        }
    }
    Ok(())
}

/// Up to three world times to probe after a step at `t`: the earliest and latest row
/// bound in the model, and `t`.
fn probe_sample(model: &Model, t: T) -> Vec<T> {
    let mut bounds: BTreeSet<T> = model
        .beliefs
        .iter()
        .flat_map(|b| b.rows.iter())
        .flat_map(|r| [Some(r.valid_from), r.valid_to])
        .flatten()
        .collect();
    bounds.insert(t);
    let mut out: Vec<T> = [bounds.first(), bounds.last()]
        .into_iter()
        .flatten()
        .copied()
        .collect();
    out.push(t);
    out.sort();
    out.dedup();
    out
}

/// The model indices `believed-as-of(vt, tt)` returns.
pub async fn believed_as_of(
    db: &Db,
    ids: &IdMap,
    vt: T,
    tt: T,
) -> Result<BTreeSet<usize>, EpistemicError> {
    let docs = db
        .store()
        .read(
            "given $vt: datetime, $tt: datetime;
             match let $b in believed-as-of($vt, $tt); $b has concept-id $id;
             fetch { \"id\": $id };",
            &["vt".into(), "tt".into()],
            &[GraphValue::Datetime(vt), GraphValue::Datetime(tt)],
        )
        .await?;
    Ok(docs
        .iter()
        .filter_map(|d| d["id"].as_str().and_then(|id| ids.belief_index(id)))
        .collect())
}

/// A step after a probe: its stamp, whether its clock stepped back, and whether it
/// committed a write.
#[derive(Debug, Clone, Copy)]
pub struct Later {
    pub t: T,
    pub step_back: bool,
    pub committed: bool,
}

/// Whether the steps `later` than a probe at system time `s` excuse it (a committed
/// write stamped at or before `s` can record history there), and whether a step-back
/// is among those that do.
pub fn excusal(later: &[Later], s: T) -> (bool, bool) {
    let excusing: Vec<&Later> = later.iter().filter(|l| l.committed && l.t <= s).collect();
    (!excusing.is_empty(), excusing.iter().any(|l| l.step_back))
}

/// Each probe's read is unchanged at the end of the case, unless a later committed
/// step was stamped at or before its system time (a step-back or the same stamp),
/// which can record history at that time.
async fn check_history(
    db: &Db,
    ids: &IdMap,
    stamps: &[Later],
    probes: &[Probe],
) -> Result<Result<(), String>, EpistemicError> {
    for p in probes {
        let (excused, by_step_back) = excusal(&stamps[p.step + 1..], p.s);
        if by_step_back {
            coverage::hit(Trigger::StepBackExcusedProbe);
        }
        if excused {
            continue;
        }
        let now = believed_as_of(db, ids, p.vt, p.s).await?;
        if now != p.seen {
            return Ok(Err(format!(
                "believed-as-of({}, {}) changed from {:?} to {now:?}",
                p.vt, p.s, p.seen
            )));
        }
    }
    Ok(Ok(()))
}

/// Counts the trigger classes one write's predicted outcome reaches.
fn count_write(model: &Model, op: &ResolvedOp, t: T, out: &Outcome) {
    use Trigger::*;
    let actor = op.actor();
    let policy = match op {
        ResolvedOp::Assert { policy, .. }
        | ResolvedOp::Supersede { policy, .. }
        | ResolvedOp::Retract { policy, .. } => *policy,
        _ => WritePolicy::Unrestricted,
    };
    let target = match op {
        ResolvedOp::Supersede { old, .. } => *old,
        ResolvedOp::Retract { target, .. } => *target,
        _ => None,
    };
    match out {
        Outcome::Skipped => coverage::hit(FreshWriteSkipped),
        Outcome::Refused(e) => match e {
            Expected::Superseded(_) if actor == FRESH => coverage::hit(FreshSupersededSuccessor),
            Expected::NotCurrent => {
                if let Some(b) = target
                    && model.visible(ItemRef::Belief(b), actor)
                    && matches!(model.beliefs[b].lineage, Lineage::Superseded { .. })
                {
                    coverage::hit(HiddenSuccessorNotCurrent);
                }
            }
            Expected::Window => coverage::hit(Window),
            Expected::ClockSkew => coverage::hit(ClockSkew),
            Expected::Entrenchment => {
                if refused_by_policy(model, op, t) {
                    coverage::hit(AgentEntrenchmentRefusal);
                }
                if policy == WritePolicy::Unrestricted
                    && let ResolvedOp::Assert { tier: Some(_), .. } = op
                    && !matches!(
                        model.predict(&with_tier(op, None), t),
                        Outcome::Refused(Expected::Entrenchment)
                    )
                {
                    coverage::hit(AssertTierCeiling);
                }
            }
            Expected::InvalidInput if refused_by_full_confidence(model, op, t) => {
                coverage::hit(LlmFullConfidence)
            }
            _ => {}
        },
        Outcome::Ok(effect) => {
            let (ResolvedOp::Supersede { mode, .. }, Some(b)) = (op, target) else {
                return;
            };
            let old = &model.beliefs[b];
            let open: Vec<&Interval> = old
                .rows
                .iter()
                .filter(|r| r.recorded_to.is_none())
                .collect();
            match effect.mode {
                Some(Mode::Correction) => {
                    if *mode == gecko_extension_api::SupersedeMode::WorldChange {
                        coverage::hit(WorldChangeAppliedAsCorrection);
                    }
                    if open
                        .iter()
                        .any(|r| r.valid_to.is_some() && r.recorded_from == t)
                    {
                        coverage::hit(SameStampCorrectionOfBounded);
                    }
                }
                Some(Mode::WorldChange { eff }) => {
                    if open.len() >= 2 {
                        coverage::hit(WorldChangeOverMultiInterval);
                    }
                    if eff > t {
                        coverage::hit(FutureEffectiveWorldChange);
                        let provable = model.derivations.iter().any(|&(_, d, m)| {
                            d == b
                                && matches!(
                                    m,
                                    DerivationMethod::TypeJoin
                                        | DerivationMethod::Cardinality
                                        | DerivationMethod::FunctionalDependency
                                )
                        });
                        if old.resolves.is_some() && provable {
                            coverage::hit(FutureSupersededResolution);
                        }
                    }
                }
                None => {}
            }
        }
    }
}

/// `op` with its write policy replaced.
fn with_policy(op: &ResolvedOp, p: WritePolicy) -> ResolvedOp {
    let mut op = op.clone();
    match &mut op {
        ResolvedOp::Assert { policy, .. }
        | ResolvedOp::Supersede { policy, .. }
        | ResolvedOp::Retract { policy, .. } => *policy = p,
        _ => {}
    }
    op
}

/// `op` with its draft confidence replaced.
fn with_confidence(op: &ResolvedOp, c: Option<f64>) -> ResolvedOp {
    let mut op = op.clone();
    match &mut op {
        ResolvedOp::Assert { confidence, .. } | ResolvedOp::Supersede { confidence, .. } => {
            *confidence = c
        }
        _ => {}
    }
    op
}

/// `op` with its draft tier replaced.
fn with_tier(op: &ResolvedOp, tier: Option<Entrenchment>) -> ResolvedOp {
    let mut op = op.clone();
    match &mut op {
        ResolvedOp::Assert { tier: x, .. } | ResolvedOp::Supersede { tier: x, .. } => *x = tier,
        _ => {}
    }
    op
}

/// Whether the model refuses `op` as an entrenchment violation only because of the
/// agent write policy: the same op under no policy is not refused so.
pub fn refused_by_policy(model: &Model, op: &ResolvedOp, t: T) -> bool {
    let entrenchment =
        |o: &ResolvedOp| model.predict(o, t) == Outcome::Refused(Expected::Entrenchment);
    entrenchment(op) && !entrenchment(&with_policy(op, WritePolicy::Unrestricted))
}

/// Whether the model refuses `op` as invalid input only because of its confidence of
/// 1.0: at 0.5 it is not refused so.
pub fn refused_by_full_confidence(model: &Model, op: &ResolvedOp, t: T) -> bool {
    let invalid = |o: &ResolvedOp| model.predict(o, t) == Outcome::Refused(Expected::InvalidInput);
    let full = match op {
        ResolvedOp::Assert { confidence, .. } | ResolvedOp::Supersede { confidence, .. } => {
            *confidence == Some(1.0)
        }
        _ => false,
    };
    full && invalid(op) && !invalid(&with_confidence(op, Some(0.5)))
}
