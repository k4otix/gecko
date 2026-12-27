//! Counters for the trigger classes the oracle must reach, so a generator change that
//! makes one unreachable fails the run instead of passing quietly.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use gecko_extension_api::ledger::Audience;

use crate::graph::*;
use crate::model::{BeliefModel, Eval, Met, present};

/// One trigger class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trigger {
    StatusCovered,
    StatusBlind,
    StatusUnassessed,
    BlindAndCoveredRows,
    FallbackOnly,
    CollectedAndFallback,
    ZeroRequirementBlind,
    DeadTechniqueChanged,
    DeadStrategyChanged,
    DeadAnalyticChanged,
    DeadComponentChanged,
    DeadSensorChanged,
    DeadEnvironmentChanged,
    DeadTacticChanged,
    LiveTacticNoGaps,
    ClaimHolding,
    ClaimFuture,
    ClaimExpired,
    ClaimRetracted,
    ClaimCorrected,
    ClaimWorldChangePast,
    ClaimWorldChangeFuture,
    PrivateHidden,
    FreshSawTeamOrShared,
    ClaimRetiredAfter,
    TwoBeliefsOneKey,
    ReplacementTwoHopLive,
    ReplacementNone,
    ReplacementCycle,
    ClaimOnRetiredAt,
    StaleComponent,
    MixedCaseFallbackNotStale,
    NoLiveEnvironment,
    NoStrategies,
    OnlyDeadStrategiesJudged,
    MultiStepPlan,
    RatioTie,
    UnfixableNoAnalytic,
    UnfixableNoRequirements,
    DeadSubBesideLive,
    ClaimedSub,
    GapInTwoTactics,
    MotifDeadInputs,
    ExplicitFalseOnLivePair,
    ClockStatuses,
    ClockCoverageGaps,
    ClockBlinded,
    ClockRecommend,
    MissingKeyTwoSpellings,
    ReplacementMalware,
    ClaimRetractionWithdrawn,
    ClaimCorrectionWithdrawn,
    ClaimWorldChangeWithdrawn,
    RestoredClaimCovers,
    VerdictOld,
    VerdictFuture,
    VerdictRetracted,
    VerdictRetractionWithdrawn,
    RestsOnInForce,
    RestsOnWithdrawn,
    RestsOnHidden,
    MapCovered,
    MapBlind,
    MapUndeclared,
    MapBlindUnlisted,
    MapRefused,
}

impl Trigger {
    pub const ALL: [Trigger; 66] = [
        Trigger::StatusCovered,
        Trigger::StatusBlind,
        Trigger::StatusUnassessed,
        Trigger::BlindAndCoveredRows,
        Trigger::FallbackOnly,
        Trigger::CollectedAndFallback,
        Trigger::ZeroRequirementBlind,
        Trigger::DeadTechniqueChanged,
        Trigger::DeadStrategyChanged,
        Trigger::DeadAnalyticChanged,
        Trigger::DeadComponentChanged,
        Trigger::DeadSensorChanged,
        Trigger::DeadEnvironmentChanged,
        Trigger::DeadTacticChanged,
        Trigger::LiveTacticNoGaps,
        Trigger::ClaimHolding,
        Trigger::ClaimFuture,
        Trigger::ClaimExpired,
        Trigger::ClaimRetracted,
        Trigger::ClaimCorrected,
        Trigger::ClaimWorldChangePast,
        Trigger::ClaimWorldChangeFuture,
        Trigger::PrivateHidden,
        Trigger::FreshSawTeamOrShared,
        Trigger::ClaimRetiredAfter,
        Trigger::TwoBeliefsOneKey,
        Trigger::ReplacementTwoHopLive,
        Trigger::ReplacementNone,
        Trigger::ReplacementCycle,
        Trigger::ClaimOnRetiredAt,
        Trigger::StaleComponent,
        Trigger::MixedCaseFallbackNotStale,
        Trigger::NoLiveEnvironment,
        Trigger::NoStrategies,
        Trigger::OnlyDeadStrategiesJudged,
        Trigger::MultiStepPlan,
        Trigger::RatioTie,
        Trigger::UnfixableNoAnalytic,
        Trigger::UnfixableNoRequirements,
        Trigger::DeadSubBesideLive,
        Trigger::ClaimedSub,
        Trigger::GapInTwoTactics,
        Trigger::MotifDeadInputs,
        Trigger::ExplicitFalseOnLivePair,
        Trigger::ClockStatuses,
        Trigger::ClockCoverageGaps,
        Trigger::ClockBlinded,
        Trigger::ClockRecommend,
        Trigger::MissingKeyTwoSpellings,
        Trigger::ReplacementMalware,
        Trigger::ClaimRetractionWithdrawn,
        Trigger::ClaimCorrectionWithdrawn,
        Trigger::ClaimWorldChangeWithdrawn,
        Trigger::RestoredClaimCovers,
        Trigger::VerdictOld,
        Trigger::VerdictFuture,
        Trigger::VerdictRetracted,
        Trigger::VerdictRetractionWithdrawn,
        Trigger::RestsOnInForce,
        Trigger::RestsOnWithdrawn,
        Trigger::RestsOnHidden,
        Trigger::MapCovered,
        Trigger::MapBlind,
        Trigger::MapUndeclared,
        Trigger::MapBlindUnlisted,
        Trigger::MapRefused,
    ];
}

const W0: &str = WRITERS[0];

/// Every actor's `coverage_gaps`.
fn gap_reads(g: &GenGraph) -> String {
    let e = Eval::new(g);
    WRITERS
        .iter()
        .copied()
        .chain([FRESH])
        .map(|actor| format!("{:?}", e.coverage_gaps(actor)))
        .collect()
}

/// The claims' status rows: `claim-platforms` and every actor's statuses.
fn claim_rows(g: &GenGraph) -> String {
    let e = Eval::new(g);
    let mut out = format!("{:?}", e.claim_platform_rows());
    for actor in WRITERS.iter().copied().chain([FRESH]) {
        out.push_str(&format!("{:?}", e.statuses(actor)));
    }
    out
}

/// Whether making one dead item of `g` live, by `revive`, changes what `seen` reads.
fn dead_changes(
    g: &GenGraph,
    n: usize,
    seen: fn(&GenGraph) -> String,
    dead: impl Fn(&GenGraph, usize) -> bool,
    revive: impl Fn(&mut GenGraph, usize),
) -> bool {
    let base = seen(g);
    (0..n).filter(|&i| dead(g, i)).any(|i| {
        let mut h = g.clone();
        revive(&mut h, i);
        seen(&h) != base
    })
}

/// The `revoked-by` chain from `t`: how many objects it visits, whether it ends at a
/// malware, and whether it cycles.
fn chain(g: &GenGraph, t: usize) -> (usize, bool, bool) {
    let mut seen = vec![t];
    let mut cur = t;
    loop {
        match g.techniques[cur].revoked_by {
            None => return (seen.len(), false, false),
            Some(Replacement::Malware(_)) => return (seen.len() + 1, true, false),
            Some(Replacement::Technique(next)) => {
                if seen.contains(&next) {
                    return (seen.len(), false, true);
                }
                seen.push(next);
                cur = next;
            }
        }
    }
}

/// Counts every trigger class `g` reaches, once each, from the graph and the
/// evaluator alone.
pub fn count(g: &GenGraph, cov: &Coverage) {
    let e = Eval::new(g);
    let mut hit = BTreeSet::new();
    let declared: Vec<usize> = e
        .declared()
        .iter()
        .map(|p| Eval::platform_index(p))
        .collect();

    // Pair statuses and requirements, over every holding claim's declared platforms.
    let all = e.claims(None);
    let pairs: BTreeSet<(usize, usize)> = all
        .values()
        .flat_map(|&t| declared.iter().map(move |&p| (t, p)))
        .collect();
    for &(t, p) in &pairs {
        let s = e.pair_statuses(t, p);
        match e.status(t, p) {
            "covered" => hit.insert(Trigger::StatusCovered),
            "blind" => hit.insert(Trigger::StatusBlind),
            _ => hit.insert(Trigger::StatusUnassessed),
        };
        if s.contains("blind") && s.contains("covered") {
            hit.insert(Trigger::BlindAndCoveredRows);
        }
        for a in e.live_analytics(t, p) {
            let met = e.requirement_status(a, p);
            let mut spellings: BTreeSet<(usize, usize)> = BTreeSet::new();
            for (r, m) in e.live_requirements(a).into_iter().zip(&met) {
                if *m == Met::Missing {
                    spellings.insert((r.key, r.spelling));
                }
            }
            if e.status(t, p) == "blind"
                && spellings
                    .iter()
                    .any(|&(k, sp)| sp == 0 && spellings.contains(&(k, 1)))
            {
                hit.insert(Trigger::MissingKeyTwoSpellings);
            }
            if e.status(t, p) == "blind" && met.is_empty() {
                hit.insert(Trigger::ZeroRequirementBlind);
            }
            if e.covered(a, p) && met.contains(&Met::Fallback) {
                hit.insert(Trigger::FallbackOnly);
            }
            for (r, m) in e.live_requirements(a).into_iter().zip(&met) {
                let fallback_too = component_key(g, r.component).is_some_and(|ck| {
                    g.sensors.iter().any(|s| {
                        s.liveness.is_live()
                            && s.platforms.contains(&p)
                            && s.fallbacks
                                .iter()
                                .any(|f| fallback_name(f).trim().to_lowercase() == ck)
                    })
                });
                if *m == Met::Collected && fallback_too {
                    hit.insert(Trigger::CollectedAndFallback);
                }
            }
        }
    }

    // Dead items whose liveness changes a prediction.
    let dead_kinds: [(Trigger, bool); 7] = [
        (
            Trigger::DeadTechniqueChanged,
            dead_changes(
                g,
                g.techniques.len(),
                claim_rows,
                |g, i| !g.techniques[i].lifecycle.is_live(),
                |g, i| {
                    g.techniques[i].lifecycle = match g.techniques[i].lifecycle {
                        Lifecycle::RetiredAt { has_attack_id } => Lifecycle::Live { has_attack_id },
                        _ => Lifecycle::Live {
                            has_attack_id: true,
                        },
                    }
                },
            ),
        ),
        (
            Trigger::DeadStrategyChanged,
            dead_changes(
                g,
                g.strategies.len(),
                claim_rows,
                |g, i| !g.strategies[i].liveness.is_live(),
                |g, i| g.strategies[i].liveness = Liveness::Live,
            ),
        ),
        (
            Trigger::DeadAnalyticChanged,
            dead_changes(
                g,
                g.analytics.len(),
                claim_rows,
                |g, i| !g.analytics[i].liveness.is_live(),
                |g, i| g.analytics[i].liveness = Liveness::Live,
            ),
        ),
        (
            Trigger::DeadComponentChanged,
            dead_changes(
                g,
                g.components.len(),
                claim_rows,
                |g, i| !g.components[i].liveness.is_live(),
                |g, i| g.components[i].liveness = Liveness::Live,
            ),
        ),
        (
            Trigger::DeadSensorChanged,
            dead_changes(
                g,
                g.sensors.len(),
                claim_rows,
                |g, i| !g.sensors[i].liveness.is_live(),
                |g, i| g.sensors[i].liveness = Liveness::Live,
            ),
        ),
        (
            Trigger::DeadEnvironmentChanged,
            dead_changes(
                g,
                g.environments.len(),
                claim_rows,
                |g, i| !g.environments[i].liveness.is_live(),
                |g, i| g.environments[i].liveness = Liveness::Live,
            ),
        ),
        (
            Trigger::DeadTacticChanged,
            dead_changes(
                g,
                g.tactics.len(),
                gap_reads,
                |g, i| !g.tactics[i].liveness.is_live(),
                |g, i| g.tactics[i].liveness = Liveness::Live,
            ),
        ),
    ];
    for (t, changed) in dead_kinds {
        if changed {
            hit.insert(t);
        }
    }

    // Claims.
    // Claimed techniques retired after their claims, whose replacements `blinded` reads.
    let mut retired_claimed = Vec::new();
    for (i, c) in g.claims.iter().enumerate() {
        hit.insert(match c.state {
            ClaimState::Holding { .. } => Trigger::ClaimHolding,
            ClaimState::Future => Trigger::ClaimFuture,
            ClaimState::Expired => Trigger::ClaimExpired,
            ClaimState::Retracted => Trigger::ClaimRetracted,
            ClaimState::Corrected => Trigger::ClaimCorrected,
            ClaimState::WorldChangePast => Trigger::ClaimWorldChangePast,
            ClaimState::WorldChangeFuture => Trigger::ClaimWorldChangeFuture,
            ClaimState::RetractionWithdrawn => Trigger::ClaimRetractionWithdrawn,
            ClaimState::CorrectionWithdrawn => Trigger::ClaimCorrectionWithdrawn,
            ClaimState::WorldChangeWithdrawn => Trigger::ClaimWorldChangeWithdrawn,
        });
        let restored = matches!(
            c.state,
            ClaimState::RetractionWithdrawn
                | ClaimState::CorrectionWithdrawn
                | ClaimState::WorldChangeWithdrawn
        );
        if restored && g.techniques[c.technique].lifecycle.is_live() {
            let mut ended = g.clone();
            ended.claims[i].state = ClaimState::Retracted;
            if Eval::new(&ended).undetected() != e.undetected() {
                hit.insert(Trigger::RestoredClaimCovers);
            }
        }
        let holds = BeliefModel::claim(i, c.state).holds_at(present(crate::now()));
        let key = (
            concept_id("logic", c.logic),
            technique_concept_id(g, c.technique),
        );
        let other = WRITERS[1 - c.writer];
        if holds && c.visibility == Audience::Private && !e.claims(Some(other)).contains_key(&key) {
            hit.insert(Trigger::PrivateHidden);
        }
        if holds {
            match g.techniques[c.technique].lifecycle {
                Lifecycle::RetireAfterClaims { .. } => {
                    hit.insert(Trigger::ClaimRetiredAfter);
                    retired_claimed.push(c.technique);
                }
                Lifecycle::RetiredAt { .. } => {
                    hit.insert(Trigger::ClaimOnRetiredAt);
                }
                _ => {}
            }
        }
        for d in g.claims.iter().skip(i + 1) {
            if (d.logic, d.technique) == (c.logic, c.technique)
                && (d.visibility != c.visibility || d.state != c.state)
            {
                hit.insert(Trigger::TwoBeliefsOneKey);
            }
        }
    }
    if !e.claims(Some(FRESH)).is_empty()
        && g.claims.iter().any(|c| c.visibility != Audience::Private)
    {
        hit.insert(Trigger::FreshSawTeamOrShared);
    }

    // Verdicts, and what they rest on.
    for v in &g.verdicts {
        match v.state {
            VerdictState::Holding => {}
            VerdictState::Old => {
                hit.insert(Trigger::VerdictOld);
            }
            VerdictState::Future => {
                hit.insert(Trigger::VerdictFuture);
            }
            VerdictState::Retracted => {
                hit.insert(Trigger::VerdictRetracted);
            }
            VerdictState::RetractionWithdrawn => {
                hit.insert(Trigger::VerdictRetractionWithdrawn);
            }
        }
        // Only these are listed with what they rest on.
        if !matches!(
            v.state,
            VerdictState::Holding | VerdictState::RetractionWithdrawn
        ) {
            continue;
        }
        for a in &v.assumptions {
            hit.insert(if a.withdrawn {
                Trigger::RestsOnWithdrawn
            } else {
                Trigger::RestsOnInForce
            });
            if v.visibility == Audience::Team
                && !a.withdrawn
                && g.claims[a.claim].visibility == Audience::Private
            {
                hit.insert(Trigger::RestsOnHidden);
            }
        }
    }

    // Judgeability, blinded and recommend, as w0 sees them.
    match e.judge() {
        Err("sensor-file") => {
            hit.insert(Trigger::NoLiveEnvironment);
        }
        Err(_) => {
            hit.insert(Trigger::NoStrategies);
        }
        Ok(()) => {
            if !g
                .strategies
                .iter()
                .any(|s| s.liveness.is_live() && !s.detects.is_empty())
            {
                hit.insert(Trigger::OnlyDeadStrategiesJudged);
            }
            if !e.stale().is_empty() {
                hit.insert(Trigger::StaleComponent);
            }
            for s in g.sensors.iter().filter(|s| s.liveness.is_live()) {
                for f in &s.fallbacks {
                    if let Fallback::Component { component, case } = f
                        && *case != NameCase::Lower
                        && g.components[*component].liveness.is_live()
                        && component_key(g, *component).is_some()
                    {
                        hit.insert(Trigger::MixedCaseFallbackNotStale);
                    }
                }
            }
            for &t in &retired_claimed {
                let (visited, malware, cycles) = chain(g, t);
                let replaced = e.replacement(t).is_some();
                if cycles {
                    hit.insert(Trigger::ReplacementCycle);
                } else if !replaced {
                    hit.insert(Trigger::ReplacementNone);
                } else if malware {
                    hit.insert(Trigger::ReplacementMalware);
                } else if visited >= 3 {
                    hit.insert(Trigger::ReplacementTwoHopLive);
                }
            }
            for actor in WRITERS.iter().copied().chain([FRESH]) {
                let f = e.recommend_facts(actor).expect("judgeable");
                for u in &f.unfixable {
                    hit.insert(match u.reason {
                        cyber_gecko::detect::UnfixableReason::NoAnalytic => {
                            Trigger::UnfixableNoAnalytic
                        }
                        cyber_gecko::detect::UnfixableReason::NoRequirements => {
                            Trigger::UnfixableNoRequirements
                        }
                    });
                }
                // The first step's candidates: each pair's gap sets, by platform.
                let candidates: BTreeSet<(&str, &BTreeSet<String>)> = f
                    .pairs
                    .iter()
                    .flat_map(|p| p.gap_sets.iter().map(move |s| (p.platform.as_str(), s)))
                    .collect();
                let fixes = |platform: &str, keys: &BTreeSet<String>| {
                    f.pairs
                        .iter()
                        .filter(|p| {
                            p.platform == platform && p.gap_sets.iter().any(|s| s.is_subset(keys))
                        })
                        .count()
                };
                if f.pairs.len() >= 2 && candidates.iter().all(|(p, k)| fixes(p, k) < f.pairs.len())
                {
                    hit.insert(Trigger::MultiStepPlan);
                }
                let scores: Vec<(usize, usize)> = candidates
                    .iter()
                    .map(|(p, k)| (fixes(p, k), k.len()))
                    .collect();
                if let Some(&(bf, bk)) = scores.iter().max_by(|a, b| (a.0 * b.1).cmp(&(b.0 * a.1)))
                    && scores.iter().filter(|(f, k)| f * bk == bf * k).count() >= 2
                {
                    hit.insert(Trigger::RatioTie);
                }
            }
        }
    }

    // Coverage gaps.
    let gaps = e.coverage_gaps(W0);
    for t in &gaps.by_tactic {
        if t.undetected == 0 {
            hit.insert(Trigger::LiveTacticNoGaps);
        }
    }
    for row in &gaps.undetected_techniques {
        if row.tactics.len() >= 2 {
            hit.insert(Trigger::GapInTwoTactics);
        }
        if row.sub_techniques.is_some_and(|s| s.claimed > 0) {
            hit.insert(Trigger::ClaimedSub);
        }
    }
    for p in 0..g.techniques.len() {
        let subs: Vec<&GenTechnique> = g
            .techniques
            .iter()
            .filter(|s| s.parent == Some(p))
            .collect();
        if gaps
            .undetected_techniques
            .iter()
            .any(|r| r.concept_id == technique_concept_id(g, p))
            && subs.iter().any(|s| s.lifecycle.is_live())
            && subs.iter().any(|s| !s.lifecycle.is_live())
        {
            hit.insert(Trigger::DeadSubBesideLive);
        }
    }

    if g.explicit_false && pairs.iter().any(|&(t, p)| e.status(t, p) != "unassessed") {
        hit.insert(Trigger::ExplicitFalseOnLivePair);
    }

    // Reads that a year later would differ: a read on the wall clock disagrees.
    let later = Eval::at(g, crate::now() + chrono::Duration::days(365));
    for actor in WRITERS.iter().copied().chain([FRESH]) {
        if e.statuses(actor) != later.statuses(actor) {
            hit.insert(Trigger::ClockStatuses);
        }
        if e.coverage_gaps(actor) != later.coverage_gaps(actor) {
            hit.insert(Trigger::ClockCoverageGaps);
        }
        if e.blinded(actor) != later.blinded(actor) {
            hit.insert(Trigger::ClockBlinded);
        }
        if e.recommend_facts(actor) != later.recommend_facts(actor) {
            hit.insert(Trigger::ClockRecommend);
        }
    }

    if (0..PLATFORMS.len()).any(|p| !is_known_platform(g, p)) {
        hit.insert(Trigger::MapRefused);
    }

    // The telemetry map now, on each platform of a live claimed technique.
    for actor in WRITERS.iter().copied().chain([FRESH]) {
        for t in e.claims(Some(actor)).into_values() {
            if !g.techniques[t].lifecycle.is_live() {
                continue;
            }
            for p in 0..PLATFORMS.len() {
                let listed = technique_platforms(t).contains(&p);
                let status = e.status(t, p);
                if !declared.contains(&p) {
                    // Judged as if `p` were declared, it would be blind or covered.
                    let judged = e.live_analytics(t, p).into_iter();
                    if listed
                        && judged
                            .into_iter()
                            .any(|a| !e.live_requirements(a).is_empty())
                    {
                        hit.insert(Trigger::MapUndeclared);
                    }
                } else if status == "covered" && listed {
                    hit.insert(Trigger::MapCovered);
                } else if status == "blind" && listed {
                    hit.insert(Trigger::MapBlind);
                } else if status == "blind" {
                    hit.insert(Trigger::MapBlindUnlisted);
                }
            }
        }
    }

    if g.motif == Motif::DeadInputs {
        hit.insert(Trigger::MotifDeadInputs);
    }

    for t in hit {
        cov.hit(t);
    }
}

/// Per-test counts of each trigger class reached.
#[derive(Debug, Default)]
pub struct Coverage(Mutex<BTreeMap<Trigger, u32>>);

impl Coverage {
    /// Counts one occurrence of `t`.
    pub fn hit(&self, t: Trigger) {
        *self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(t)
            .or_default() += 1;
    }

    /// Every trigger's count, zeros included.
    pub fn counts(&self) -> BTreeMap<Trigger, u32> {
        let seen = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Trigger::ALL
            .iter()
            .map(|t| (*t, seen.get(t).copied().unwrap_or(0)))
            .collect()
    }
}
