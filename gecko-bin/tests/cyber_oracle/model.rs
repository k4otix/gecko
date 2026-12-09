//! The reference evaluator: what every cyber read should return for a generated
//! graph, written from the rules in the design's "The reference evaluator" section.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use cyber_gecko::detect::{
    BlindAnalytic, Blinded, BlindedDetection, ClaimRef, CoverageGaps, MissingLogSource,
    RetiredTechnique, StaleComponent, SubTechniqueCount, TacticCoverage, UndetectedTechnique,
    UnfixableClaim, UnfixableReason,
};
use gecko_extension_api::Visibility;

use crate::graph::*;
use crate::now;
use crate::plan_check::{BlindPair, RecommendFacts};

/// (logic concept id, technique concept id, platform, status).
pub type Row = (String, String, String, &'static str);

/// A claim key: (logic concept id, technique concept id).
pub type ClaimKey = (String, String);

// ── claim timelines ─────────────────────────────────────────────────────────────

/// One belief-validity row: world time `[valid_from, valid_to)`, currently believed
/// while `recorded_to` is absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interval {
    pub valid_from: DateTime<Utc>,
    pub valid_to: Option<DateTime<Utc>>,
    pub recorded_to: Option<DateTime<Utc>>,
}

/// The write after a claim's assert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowUp {
    Retract,
    Correct,
    WorldChange { eff: DateTime<Utc> },
}

/// The writes that give claim `i` its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimWrites {
    pub stamp: DateTime<Utc>,
    pub valid_from: DateTime<Utc>,
    pub valid_to: Option<DateTime<Utc>>,
    pub follow_up: Option<(DateTime<Utc>, FollowUp)>,
}

/// The writes of claim `i` in `state`: asserted at `NOW − 3h + 20s·i`, followed up
/// 10 s later.
pub fn claim_times(i: usize, state: ClaimState) -> ClaimWrites {
    let h = Duration::hours(1);
    let stamp = now() - h * 3 + Duration::seconds(20 * i as i64);
    let later = stamp + Duration::seconds(10);
    let (valid_from, valid_to) = match state {
        ClaimState::Holding { bounded: true } => (now() - h * 2, Some(now() + h)),
        ClaimState::Future => (now() + h, None),
        ClaimState::Expired => (now() - h * 2, Some(now() - h)),
        _ => (now() - h * 2, None),
    };
    let follow_up = match state {
        ClaimState::Retracted => Some((later, FollowUp::Retract)),
        ClaimState::Corrected => Some((later, FollowUp::Correct)),
        ClaimState::WorldChangePast => Some((later, FollowUp::WorldChange { eff: now() - h })),
        ClaimState::WorldChangeFuture => Some((later, FollowUp::WorldChange { eff: now() + h })),
        _ => None,
    };
    ClaimWrites {
        stamp,
        valid_from,
        valid_to,
        follow_up,
    }
}

/// A claim belief's validity rows after its writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimModel {
    pub rows: Vec<Interval>,
}

impl ClaimModel {
    pub fn new(i: usize, state: ClaimState) -> ClaimModel {
        let w = claim_times(i, state);
        let mut rows = vec![Interval {
            valid_from: w.valid_from,
            valid_to: w.valid_to,
            recorded_to: None,
        }];
        if let Some((t, follow_up)) = w.follow_up {
            let mut added = Vec::new();
            for r in rows.iter_mut().filter(|r| r.recorded_to.is_none()) {
                match follow_up {
                    // A world change keeps the part of each row before `eff`, leaves a
                    // row that ends by `eff`, and closes a row that starts at or after
                    // it.
                    FollowUp::WorldChange { eff } if r.valid_from < eff => {
                        if r.valid_to.is_none_or(|end| end > eff) {
                            r.recorded_to = Some(t);
                            added.push(Interval {
                                valid_from: r.valid_from,
                                valid_to: Some(eff),
                                recorded_to: None,
                            });
                        }
                    }
                    _ => r.recorded_to = Some(t),
                }
            }
            rows.extend(added);
        }
        ClaimModel { rows }
    }

    /// Whether a currently believed row contains `NOW`.
    pub fn holds_at_now(&self) -> bool {
        self.holds_at(now())
    }

    /// Whether a currently believed row contains world time `t`.
    pub fn holds_at(&self, t: DateTime<Utc>) -> bool {
        self.rows.iter().any(|r| {
            r.recorded_to.is_none() && r.valid_from <= t && r.valid_to.is_none_or(|end| end > t)
        })
    }
}

// ── the evaluator ───────────────────────────────────────────────────────────────

/// How a live requirement is met on a platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Met {
    Collected,
    Fallback,
    Missing,
}

pub struct Eval<'g> {
    pub g: &'g GenGraph,
    /// The world time claims are read at.
    pub at: DateTime<Utc>,
}

const COVERED: &str = "covered";
const BLIND: &str = "blind";
const UNASSESSED: &str = "unassessed";

impl<'g> Eval<'g> {
    /// The evaluator at `NOW`.
    pub fn new(g: &'g GenGraph) -> Eval<'g> {
        Eval::at(g, now())
    }

    /// The evaluator with claims read at world time `at`.
    pub fn at(g: &'g GenGraph, at: DateTime<Utc>) -> Eval<'g> {
        Eval { g, at }
    }

    /// The platforms of live environments, as strings, sorted.
    pub fn declared(&self) -> BTreeSet<String> {
        self.g
            .environments
            .iter()
            .filter(|e| e.liveness.is_live())
            .flat_map(|e| e.platforms.iter().map(|&p| PLATFORMS[p].to_string()))
            .collect()
    }

    /// The live analytics on (`t`, `p`): `t` live, a live strategy detecting it, the
    /// analytic live, in that strategy, on `p`.
    pub fn live_analytics(&self, t: usize, p: usize) -> Vec<usize> {
        if !self.g.techniques[t].lifecycle.is_live() {
            return vec![];
        }
        (0..self.g.analytics.len())
            .filter(|&a| {
                let an = &self.g.analytics[a];
                an.liveness.is_live()
                    && an.platforms.contains(&p)
                    && an.strategies.iter().any(|&s| {
                        let st = &self.g.strategies[s];
                        st.liveness.is_live() && st.detects.contains(&t)
                    })
            })
            .collect()
    }

    /// The analytic's requirements on a live data component.
    pub fn live_requirements(&self, a: usize) -> Vec<&GenRequirement> {
        self.g.analytics[a]
            .requirements
            .iter()
            .filter(|r| self.g.components[r.component].liveness.is_live())
            .collect()
    }

    /// How each live requirement of analytic `a` is met on platform `p`, in order.
    pub fn requirement_status(&self, a: usize, p: usize) -> Vec<Met> {
        let sensors: Vec<&GenSensor> = self
            .g
            .sensors
            .iter()
            .filter(|s| s.liveness.is_live() && s.platforms.contains(&p))
            .collect();
        self.live_requirements(a)
            .into_iter()
            .map(|r| {
                if sensors.iter().any(|s| s.keys.iter().any(|k| k.0 == r.key)) {
                    return Met::Collected;
                }
                let Some(ck) = component_key(self.g, r.component) else {
                    return Met::Missing;
                };
                let fallback = sensors.iter().any(|s| {
                    s.fallbacks
                        .iter()
                        .any(|f| fallback_name(f).trim().to_lowercase() == ck)
                });
                if fallback {
                    Met::Fallback
                } else {
                    Met::Missing
                }
            })
            .collect()
    }

    /// Whether analytic `a` can run on `p`: a live requirement, every one met.
    pub fn covered(&self, a: usize, p: usize) -> bool {
        let met = self.requirement_status(a, p);
        !met.is_empty() && met.iter().all(|m| *m != Met::Missing)
    }

    /// The statuses `claim-platforms` yields for (`t`, `p`): `blind` and `covered` for
    /// each live analytic as it is, `unassessed` when there is none.
    pub fn pair_statuses(&self, t: usize, p: usize) -> BTreeSet<&'static str> {
        let analytics = self.live_analytics(t, p);
        if analytics.is_empty() {
            return [UNASSESSED].into();
        }
        analytics
            .into_iter()
            .map(|a| if self.covered(a, p) { COVERED } else { BLIND })
            .collect()
    }

    /// The pair's one status: covered over blind over unassessed.
    pub fn status(&self, t: usize, p: usize) -> &'static str {
        let s = self.pair_statuses(t, p);
        [COVERED, BLIND, UNASSESSED]
            .into_iter()
            .find(|x| s.contains(x))
            .unwrap_or(UNASSESSED)
    }

    /// The analytic's listing key: its attack-id, or its concept id without one.
    fn listing_key(&self, a: usize) -> String {
        if self.g.analytics[a].has_attack_id {
            analytic_attack_id(a)
        } else {
            analytic_concept_id(self.g, a)
        }
    }

    /// The listed analytics of (`t`, `p`): one per listing key, the smallest concept
    /// id, sorted by key as strings.
    pub fn listed(&self, t: usize, p: usize) -> Vec<usize> {
        let mut all: Vec<(String, String, usize)> = self
            .live_analytics(t, p)
            .into_iter()
            .map(|a| (self.listing_key(a), analytic_concept_id(self.g, a), a))
            .collect();
        all.sort();
        all.dedup_by(|later, first| later.0 == first.0);
        all.into_iter().map(|(_, _, a)| a).collect()
    }

    fn visible(&self, c: &GenClaim, actor: &str) -> bool {
        c.visibility != Visibility::Private || WRITERS[c.writer] == actor
    }

    /// The claims holding at `NOW` (visible to `actor` when one is given), keyed by
    /// (logic, technique), each with its technique's index.
    pub fn claims(&self, actor: Option<&str>) -> BTreeMap<ClaimKey, usize> {
        self.g
            .claims
            .iter()
            .enumerate()
            .filter(|(i, c)| ClaimModel::new(*i, c.state).holds_at(self.at))
            .filter(|(_, c)| actor.is_none_or(|a| self.visible(c, a)))
            .map(|(_, c)| {
                (
                    (
                        concept_id("logic", c.logic),
                        technique_concept_id(self.g, c.technique),
                    ),
                    c.technique,
                )
            })
            .collect()
    }

    pub fn platform_index(p: &str) -> usize {
        PLATFORMS
            .iter()
            .position(|x| *x == p)
            .expect("a known platform")
    }

    /// Every row `claim-platforms(NOW)` yields.
    pub fn claim_platform_rows(&self) -> BTreeSet<Row> {
        let mut out = BTreeSet::new();
        for ((logic, tc), t) in self.claims(None) {
            for p in self.declared() {
                for s in self.pair_statuses(t, Self::platform_index(&p)) {
                    out.insert((logic.clone(), tc.clone(), p.clone(), s));
                }
            }
        }
        out
    }

    /// The concept ids `undetected-techniques(NOW)` yields.
    pub fn undetected(&self) -> BTreeSet<String> {
        let claimed: BTreeSet<usize> = self.claims(None).into_values().collect();
        (0..self.g.techniques.len())
            .filter(|t| self.g.techniques[*t].lifecycle.is_live() && !claimed.contains(t))
            .map(|t| technique_concept_id(self.g, t))
            .collect()
    }

    /// `claim_platform_statuses` for `actor`.
    pub fn statuses(&self, actor: &str) -> BTreeSet<Row> {
        let mut out = BTreeSet::new();
        for ((logic, tc), t) in self.claims(Some(actor)) {
            for p in self.declared() {
                let s = self.status(t, Self::platform_index(&p));
                out.insert((logic.clone(), tc.clone(), p, s));
            }
        }
        out
    }

    pub fn technique_attack(&self, t: usize) -> Option<String> {
        self.g.techniques[t]
            .lifecycle
            .final_attack_id()
            .then(|| technique_attack_id(t))
    }

    /// `coverage_gaps` for `actor`.
    pub fn coverage_gaps(&self, actor: &str) -> CoverageGaps {
        let g = self.g;
        let claimed: BTreeSet<usize> = self.claims(Some(actor)).into_values().collect();
        let live = |t: usize| g.techniques[t].lifecycle.is_live();
        let gaps: BTreeSet<usize> = (0..g.techniques.len())
            .filter(|&t| live(t) && !claimed.contains(&t))
            .collect();
        let gap_name = |t: usize| {
            self.technique_attack(t)
                .unwrap_or_else(|| technique_concept_id(g, t))
        };

        let mut rows: Vec<UndetectedTechnique> = gaps
            .iter()
            .map(|&t| {
                let tactics: BTreeSet<String> = g.techniques[t]
                    .tactics
                    .iter()
                    .filter(|&&k| g.tactics[k].liveness.is_live())
                    .map(|&k| tactic_attack_id(k))
                    .collect();
                let subs: Vec<usize> = (0..g.techniques.len())
                    .filter(|&s| g.techniques[s].parent == Some(t) && live(s))
                    .collect();
                UndetectedTechnique {
                    concept_id: technique_concept_id(g, t),
                    attack_id: self.technique_attack(t),
                    sub_techniques: (!subs.is_empty()).then(|| SubTechniqueCount {
                        claimed: subs.iter().filter(|s| !gaps.contains(s)).count() as u64,
                        total: subs.len() as u64,
                    }),
                    tactics: tactics.into_iter().collect(),
                }
            })
            .collect();
        rows.sort_by(|a, b| {
            (a.attack_id.is_none(), &a.attack_id, &a.concept_id).cmp(&(
                b.attack_id.is_none(),
                &b.attack_id,
                &b.concept_id,
            ))
        });

        let mut by_tactic = Vec::new();
        for k in 0..g.tactics.len() {
            if !g.tactics[k].liveness.is_live() {
                continue;
            }
            let techniques: BTreeSet<usize> = (0..g.techniques.len())
                .filter(|&t| live(t) && g.techniques[t].tactics.contains(&k))
                .collect();
            if techniques.is_empty() {
                continue;
            }
            let tactic_gaps: BTreeSet<String> = techniques
                .iter()
                .filter(|t| gaps.contains(t))
                .map(|&t| gap_name(t))
                .collect();
            by_tactic.push(TacticCoverage {
                attack_id: tactic_attack_id(k),
                concept_id: concept_id("tactic", k),
                shortname: Some(tactic_shortname(k)),
                name: g.tactics[k].has_title.then(|| tactic_title(k)),
                live: techniques.len() as u64,
                undetected: tactic_gaps.len() as u64,
                techniques: tactic_gaps.into_iter().collect(),
            });
        }
        by_tactic.sort_by(|a, b| a.attack_id.cmp(&b.attack_id));
        CoverageGaps {
            undetected_techniques: rows,
            by_tactic,
        }
    }

    /// The `NotJudgeable` resource `blinded` and `recommend_sources` refuse with, if
    /// any: no live environment, then no `strategy-detects` at all.
    pub fn judge(&self) -> Result<(), &'static str> {
        if !self.g.environments.iter().any(|e| e.liveness.is_live()) {
            return Err("sensor-file");
        }
        if !self.g.strategies.iter().any(|s| !s.detects.is_empty()) {
            return Err("attack-detection-strategies");
        }
        Ok(())
    }

    /// The live end of `t`'s `revoked-by` chain, by attack-id: none for a cycle, a
    /// dead end, or an end without an attack-id.
    pub fn replacement(&self, t: usize) -> Option<String> {
        // A chain without a cycle visits each technique at most once, so one that has
        // not ended after every technique has been passed cycles.
        let mut end = Replacement::Technique(t);
        for _ in 0..=self.g.techniques.len() {
            match end {
                Replacement::Malware(m) => return Some(malware_attack_id(m)),
                Replacement::Technique(i) => match self.g.techniques[i].revoked_by {
                    Some(next) => end = next,
                    None => {
                        let l = self.g.techniques[i].lifecycle;
                        return (l.is_live() && l.final_attack_id())
                            .then(|| technique_attack_id(i));
                    }
                },
            }
        }
        None
    }

    /// The missing live requirements of analytic `a` on `p`, grouped by key: the
    /// smallest spelling and the sorted component titles, sorted by spelling.
    pub fn missing(&self, a: usize, p: usize) -> Vec<MissingLogSource> {
        let gaps: Vec<(usize, &str, &str)> = self
            .live_requirements(a)
            .into_iter()
            .zip(self.requirement_status(a, p))
            .filter(|(_, met)| *met == Met::Missing)
            .map(|(r, _)| {
                (
                    r.key,
                    KEYS[r.key].1[r.spelling],
                    component_title(r.component),
                )
            })
            .collect();
        let keys: BTreeSet<usize> = gaps.iter().map(|g| g.0).collect();
        let mut out: Vec<MissingLogSource> = keys
            .into_iter()
            .map(|k| {
                let of_key = || gaps.iter().filter(move |g| g.0 == k);
                let spelling = of_key().map(|g| g.1).min().expect("a gap of the key");
                let mut titles: Vec<String> = of_key().map(|g| g.2.to_string()).collect();
                titles.sort();
                titles.dedup();
                MissingLogSource {
                    log_source: spelling.to_string(),
                    data_components: titles,
                }
            })
            .collect();
        out.sort_by(|x, y| x.log_source.cmp(&y.log_source));
        out
    }

    /// Each live sensor's fallback name whose lowercase matches no live component's
    /// key, by (sensor title, name).
    pub fn stale(&self) -> Vec<StaleComponent> {
        let keys: BTreeSet<String> = (0..self.g.components.len())
            .filter(|&c| self.g.components[c].liveness.is_live())
            .filter_map(|c| component_key(self.g, c))
            .collect();
        let mut out = BTreeSet::new();
        for (i, s) in self.g.sensors.iter().enumerate() {
            if !s.liveness.is_live() {
                continue;
            }
            for f in &s.fallbacks {
                let name = fallback_name(f);
                if !keys.contains(&name.to_lowercase()) {
                    out.insert((sensor_title(i), name));
                }
            }
        }
        out.into_iter()
            .map(|(sensor, component)| StaleComponent { sensor, component })
            .collect()
    }

    /// `blinded` for `actor`, or the `NotJudgeable` resource.
    pub fn blinded(&self, actor: &str) -> Result<Blinded, &'static str> {
        self.judge()?;
        let mut detections = Vec::new();
        for ((logic, tc), t) in self.claims(Some(actor)) {
            let mut blind_platforms = Vec::new();
            let mut unassessed = Vec::new();
            for p in self.declared() {
                let pi = Self::platform_index(&p);
                match self.status(t, pi) {
                    COVERED => {}
                    BLIND => {
                        for a in self.listed(t, pi) {
                            blind_platforms.push(BlindAnalytic {
                                platform: p.clone(),
                                analytic: self.g.analytics[a]
                                    .has_attack_id
                                    .then(|| analytic_attack_id(a)),
                                no_log_sources: self.live_requirements(a).is_empty(),
                                missing: self.missing(a, pi),
                            });
                        }
                    }
                    _ => unassessed.push(p.clone()),
                }
            }
            if blind_platforms.is_empty() && unassessed.is_empty() {
                continue;
            }
            let lifecycle = self.g.techniques[t].lifecycle;
            detections.push(BlindedDetection {
                concept_id: logic,
                technique: self.technique_attack(t),
                technique_concept_id: tc,
                blind_platforms,
                unassessed_platforms: unassessed,
                retired: lifecycle.retired_id().then(|| RetiredTechnique {
                    retired_technique: technique_attack_id(t),
                    replaced_by: self.replacement(t),
                }),
            });
        }
        Ok(Blinded {
            blinded_detections: detections,
            stale_sensor_components: self.stale(),
        })
    }

    /// What `recommend_sources` for `actor` is checked against, or the `NotJudgeable`
    /// resource.
    pub fn recommend_facts(&self, actor: &str) -> Result<RecommendFacts, &'static str> {
        self.judge()?;
        let mut pairs = Vec::new();
        let mut sources: BTreeMap<(String, String), (String, BTreeSet<String>)> = BTreeMap::new();
        let mut unfixable = Vec::new();
        for ((logic, tc), t) in self.claims(Some(actor)) {
            let claim = ClaimRef {
                concept_id: logic,
                technique: self.technique_attack(t),
                technique_concept_id: tc,
            };
            for p in self.declared() {
                let pi = Self::platform_index(&p);
                let reason = match self.status(t, pi) {
                    COVERED => continue,
                    BLIND => UnfixableReason::NoRequirements,
                    _ => UnfixableReason::NoAnalytic,
                };
                let mut gap_sets = Vec::new();
                if reason == UnfixableReason::NoRequirements {
                    for a in self.listed(t, pi) {
                        let reqs = self.live_requirements(a);
                        if reqs.is_empty() {
                            continue;
                        }
                        let mut keys = BTreeSet::new();
                        for (r, met) in reqs.into_iter().zip(self.requirement_status(a, pi)) {
                            if met != Met::Missing {
                                continue;
                            }
                            let (key, spellings) = KEYS[r.key];
                            let spelling = spellings[r.spelling].to_string();
                            let entry = sources
                                .entry((p.clone(), key.to_string()))
                                .or_insert_with(|| (spelling.clone(), BTreeSet::new()));
                            if spelling < entry.0 {
                                entry.0 = spelling;
                            }
                            entry
                                .1
                                .extend(r.channels.iter().map(|&c| CHANNELS[c].to_string()));
                            keys.insert(key.to_string());
                        }
                        gap_sets.push(keys);
                    }
                }
                if gap_sets.is_empty() {
                    unfixable.push(UnfixableClaim {
                        claim: claim.clone(),
                        platform: p.clone(),
                        reason,
                    });
                } else {
                    pairs.push(BlindPair {
                        claim: claim.clone(),
                        platform: p.clone(),
                        gap_sets,
                    });
                }
            }
        }
        Ok(RecommendFacts {
            pairs,
            sources,
            unfixable,
        })
    }
}

#[cfg(test)]
mod tests {
    use gecko_extension_api::Visibility;

    use super::*;

    const W0: &str = "oracle-w0";
    const W1: &str = "oracle-w1";

    fn live_t() -> GenTechnique {
        GenTechnique {
            lifecycle: Lifecycle::Live {
                has_attack_id: true,
            },
            parent: None,
            revoked_by: None,
            tactics: vec![],
        }
    }

    fn comp(has_key: bool) -> GenComponent {
        GenComponent {
            liveness: Liveness::Live,
            has_key,
        }
    }

    fn strat(detects: Vec<usize>) -> GenStrategy {
        GenStrategy {
            liveness: Liveness::Live,
            detects,
        }
    }

    fn analytic(platforms: Vec<usize>, reqs: Vec<(usize, usize)>) -> GenAnalytic {
        GenAnalytic {
            liveness: Liveness::Live,
            has_attack_id: true,
            strategies: vec![0],
            platforms,
            requirements: reqs
                .into_iter()
                .map(|(component, key)| GenRequirement {
                    component,
                    key,
                    spelling: 0,
                    channels: vec![],
                })
                .collect(),
        }
    }

    fn sensor(platforms: Vec<usize>, keys: Vec<usize>, fallbacks: Vec<Fallback>) -> GenSensor {
        GenSensor {
            liveness: Liveness::Live,
            platforms,
            keys: keys.into_iter().map(|k| (k, 0)).collect(),
            fallbacks,
        }
    }

    fn env(platforms: Vec<usize>) -> GenEnvironment {
        GenEnvironment {
            liveness: Liveness::Live,
            platforms,
        }
    }

    fn claim(
        writer: usize,
        technique: usize,
        visibility: Visibility,
        state: ClaimState,
    ) -> GenClaim {
        GenClaim {
            writer,
            logic: 0,
            technique,
            visibility,
            state,
        }
    }

    const HOLD: ClaimState = ClaimState::Holding { bounded: false };

    /// One live technique with one strategy, `analytics`, components 0 (keyed) and 1
    /// (unkeyed), a live environment on windows and linux, and a team claim by w0.
    fn base(analytics: Vec<GenAnalytic>, sensors: Vec<GenSensor>) -> GenGraph {
        GenGraph {
            techniques: vec![live_t()],
            components: vec![comp(true), comp(false)],
            strategies: vec![strat(vec![0])],
            analytics,
            sensors,
            environments: vec![env(vec![0, 1])],
            logics: 1,
            claims: vec![claim(0, 0, Visibility::Team, HOLD)],
            ..empty_graph()
        }
    }

    fn rows(e: &Eval, actor: Option<&str>) -> BTreeSet<(String, &'static str)> {
        let all = match actor {
            None => e.claim_platform_rows(),
            Some(a) => e.statuses(a),
        };
        all.into_iter().map(|(_, _, p, s)| (p, s)).collect()
    }

    fn set(v: &[(&str, &'static str)]) -> BTreeSet<(String, &'static str)> {
        v.iter().map(|(p, s)| (p.to_string(), *s)).collect()
    }

    #[test]
    fn collected_beats_fallback() {
        // windows: key 0 collected, and component 0 also covered by fallback.
        let g = base(
            vec![analytic(vec![0], vec![(0, 0)])],
            vec![sensor(
                vec![0],
                vec![0],
                vec![Fallback::Component {
                    component: 0,
                    case: NameCase::Title,
                }],
            )],
        );
        let e = Eval::new(&g);
        assert_eq!(
            rows(&e, Some(W0)),
            set(&[("linux", "unassessed"), ("windows", "covered")])
        );
        let reqs = e.requirement_status(0, 0);
        assert_eq!(reqs, vec![Met::Collected]);
    }

    #[test]
    fn fallback_matches_component_key() {
        let fb = |component| Fallback::Component {
            component,
            case: NameCase::Upper,
        };
        // component 0 is keyed (covered by fallback); component 1 has no key (never).
        let g = base(
            vec![
                analytic(vec![0], vec![(0, 0)]),
                analytic(vec![1], vec![(1, 1)]),
            ],
            vec![sensor(vec![0, 1], vec![], vec![fb(0), fb(1)])],
        );
        let e = Eval::new(&g);
        assert_eq!(e.requirement_status(0, 0), vec![Met::Fallback]);
        assert_eq!(e.requirement_status(1, 1), vec![Met::Missing]);
        assert_eq!(
            rows(&e, None),
            set(&[("linux", "blind"), ("windows", "covered")])
        );
    }

    #[test]
    fn zero_requirement_analytic_is_blind() {
        let g = base(vec![analytic(vec![0], vec![])], vec![]);
        assert_eq!(
            rows(&Eval::new(&g), Some(W0)),
            set(&[("linux", "unassessed"), ("windows", "blind")])
        );
    }

    #[test]
    fn blind_and_covered_rows_both_appear() {
        let g = base(
            vec![
                analytic(vec![0], vec![(0, 0)]),
                analytic(vec![0], vec![(0, 1)]),
            ],
            vec![sensor(vec![0], vec![0], vec![])],
        );
        let e = Eval::new(&g);
        assert_eq!(
            rows(&e, None),
            set(&[
                ("linux", "unassessed"),
                ("windows", "blind"),
                ("windows", "covered")
            ])
        );
        assert_eq!(
            rows(&e, Some(W0)),
            set(&[("linux", "unassessed"), ("windows", "covered")])
        );
    }

    #[test]
    fn dead_technique_is_unassessed_everywhere() {
        let mut g = base(
            vec![analytic(vec![0], vec![(0, 0)])],
            vec![sensor(vec![0], vec![0], vec![])],
        );
        g.techniques[0].lifecycle = Lifecycle::RetireAfterClaims {
            flag: DeadFlag::Deprecated,
        };
        assert_eq!(
            rows(&Eval::new(&g), None),
            set(&[("linux", "unassessed"), ("windows", "unassessed")])
        );
    }

    #[test]
    fn each_dead_kind_drops_out() {
        let covered = || {
            base(
                vec![analytic(vec![0], vec![(0, 0)])],
                vec![sensor(
                    vec![0],
                    vec![],
                    vec![Fallback::Component {
                        component: 0,
                        case: NameCase::Lower,
                    }],
                )],
            )
        };
        let windows = |g: &GenGraph| {
            Eval::new(g)
                .statuses(W0)
                .into_iter()
                .find(|r| r.2 == "windows")
                .map(|r| r.3)
        };
        assert_eq!(windows(&covered()), Some("covered"));
        let mut g = covered();
        g.strategies[0].liveness = Liveness::Revoked;
        assert_eq!(windows(&g), Some("unassessed"), "dead strategy");
        let mut g = covered();
        g.analytics[0].liveness = Liveness::Deprecated;
        assert_eq!(windows(&g), Some("unassessed"), "dead analytic");
        let mut g = covered();
        g.components[0].liveness = Liveness::RetiredAt;
        assert_eq!(
            windows(&g),
            Some("blind"),
            "dead component: no live requirement"
        );
        let mut g = covered();
        g.sensors[0].liveness = Liveness::RetiredAt;
        assert_eq!(windows(&g), Some("blind"), "dead sensor");
        let mut g = covered();
        g.environments[0].liveness = Liveness::Revoked;
        assert_eq!(windows(&g), None, "dead environment: undeclared");

        let mut g = covered();
        g.tactics = vec![
            GenTactic {
                liveness: Liveness::Live,
                has_title: true,
            },
            GenTactic {
                liveness: Liveness::Deprecated,
                has_title: true,
            },
        ];
        g.techniques.push(live_t());
        g.techniques[1].tactics = vec![0, 1];
        let gaps = Eval::new(&g).coverage_gaps(W0);
        assert_eq!(gaps.undetected_techniques[0].tactics, vec!["TA0000"]);
        assert_eq!(gaps.by_tactic.len(), 1, "a dead tactic is not grouped");
    }

    #[test]
    fn claim_states_hold_as_tabled() {
        for (state, holds) in [
            (ClaimState::Holding { bounded: false }, true),
            (ClaimState::Holding { bounded: true }, true),
            (ClaimState::Future, false),
            (ClaimState::Expired, false),
            (ClaimState::Retracted, false),
            (ClaimState::Corrected, false),
            (ClaimState::WorldChangePast, false),
            (ClaimState::WorldChangeFuture, true),
        ] {
            assert_eq!(ClaimModel::new(3, state).holds_at_now(), holds, "{state:?}");
        }
        let wc = ClaimModel::new(0, ClaimState::WorldChangeFuture);
        let open: Vec<_> = wc.rows.iter().filter(|r| r.recorded_to.is_none()).collect();
        assert_eq!(open.len(), 1);
        assert_eq!(
            open[0].valid_to,
            Some(crate::now() + chrono::Duration::hours(1))
        );
    }

    #[test]
    fn private_claim_is_hidden_from_another_actor() {
        let mut g = base(vec![analytic(vec![0], vec![])], vec![]);
        g.claims[0].visibility = Visibility::Private;
        let e = Eval::new(&g);
        assert_eq!(e.statuses(W0).len(), 2);
        assert!(e.statuses(W1).is_empty());
        assert_eq!(
            e.claim_platform_rows().len(),
            2,
            "the function ignores visibility"
        );
        assert!(e.undetected().is_empty());
        assert_eq!(e.coverage_gaps(W1).undetected_techniques.len(), 1);
    }

    #[test]
    fn team_claim_is_seen_by_the_fresh_actor() {
        let g = base(vec![analytic(vec![0], vec![])], vec![]);
        assert_eq!(Eval::new(&g).statuses(FRESH).len(), 2);
    }

    #[test]
    fn gap_rows_put_missing_attack_ids_last() {
        let mut g = base(vec![], vec![]);
        g.claims.clear();
        g.techniques = vec![
            GenTechnique {
                lifecycle: Lifecycle::Live {
                    has_attack_id: false,
                },
                ..live_t()
            },
            live_t(),
            live_t(),
        ];
        let ids: Vec<String> = Eval::new(&g)
            .coverage_gaps(W0)
            .undetected_techniques
            .into_iter()
            .map(|r| r.concept_id)
            .collect();
        assert_eq!(ids, ["oracle/technique/1", "oracle/technique/2", "T0000~c"]);
    }

    #[test]
    fn sub_technique_counts_skip_dead_subs() {
        let mut g = base(vec![], vec![]);
        g.techniques = vec![live_t(), live_t(), live_t(), live_t()];
        g.techniques[3].lifecycle = Lifecycle::RetiredAt {
            has_attack_id: true,
        };
        for sub in g.techniques.iter_mut().skip(1) {
            sub.parent = Some(0);
        }
        g.claims = vec![claim(0, 1, Visibility::Team, HOLD)];
        let gaps = Eval::new(&g).coverage_gaps(W0);
        let parent = &gaps.undetected_techniques[0];
        assert_eq!(parent.concept_id, "oracle/technique/0");
        assert_eq!(
            parent.sub_techniques,
            Some(cyber_gecko::detect::SubTechniqueCount {
                claimed: 1,
                total: 2
            })
        );
        assert_eq!(gaps.undetected_techniques[1].sub_techniques, None);
    }

    #[test]
    fn a_fully_claimed_tactic_keeps_its_row() {
        let mut g = base(vec![], vec![]);
        g.tactics = vec![GenTactic {
            liveness: Liveness::Live,
            has_title: false,
        }];
        g.techniques[0].tactics = vec![0];
        let gaps = Eval::new(&g).coverage_gaps(W0);
        assert!(gaps.undetected_techniques.is_empty());
        assert_eq!(
            gaps.by_tactic,
            vec![cyber_gecko::detect::TacticCoverage {
                attack_id: "TA0000".into(),
                concept_id: "oracle/tactic/0".into(),
                shortname: Some("tactic-0".into()),
                name: None,
                live: 1,
                undetected: 0,
                techniques: vec![],
            }]
        );
    }

    #[test]
    fn replacement_is_the_live_chain_end() {
        let mut g = base(vec![], vec![]);
        let dead = |has_retired_id| GenTechnique {
            lifecycle: Lifecycle::DeadFromStart {
                flag: DeadFlag::Revoked,
                has_retired_id,
            },
            ..live_t()
        };
        g.techniques = vec![
            GenTechnique {
                lifecycle: Lifecycle::RetireAfterClaims {
                    flag: DeadFlag::Revoked,
                },
                revoked_by: Some(Replacement::Technique(1)),
                ..live_t()
            },
            GenTechnique {
                revoked_by: Some(Replacement::Technique(2)),
                ..dead(true)
            },
            live_t(),
        ];
        g.environments = vec![env(vec![0])];
        g.strategies = vec![strat(vec![2])];
        let replaced = |g: &GenGraph| {
            Eval::new(g)
                .blinded(W0)
                .expect("judgeable")
                .blinded_detections[0]
                .retired
                .clone()
        };
        assert_eq!(
            replaced(&g),
            Some(cyber_gecko::detect::RetiredTechnique {
                retired_technique: "T0000".into(),
                replaced_by: Some("T0002".into()),
            })
        );
        g.techniques[1].revoked_by = None;
        assert_eq!(replaced(&g).unwrap().replaced_by, None, "dead end");
        g.techniques[1].revoked_by = Some(Replacement::Technique(0));
        assert_eq!(replaced(&g).unwrap().replaced_by, None, "cycle");
        let b = Eval::new(&g).blinded(W0).unwrap();
        assert_eq!(b.blinded_detections[0].technique, None);
    }

    #[test]
    fn replacement_reaches_a_live_malware() {
        let mut g = base(vec![], vec![]);
        g.techniques = vec![
            GenTechnique {
                lifecycle: Lifecycle::RetireAfterClaims {
                    flag: DeadFlag::Revoked,
                },
                revoked_by: Some(Replacement::Technique(1)),
                ..live_t()
            },
            GenTechnique {
                lifecycle: Lifecycle::DeadFromStart {
                    flag: DeadFlag::Revoked,
                    has_retired_id: true,
                },
                revoked_by: Some(Replacement::Malware(0)),
                ..live_t()
            },
        ];
        g.malware = 1;
        assert_eq!(Eval::new(&g).replacement(0), Some("S0000".to_string()));
    }

    #[test]
    fn retired_at_claim_keeps_its_attack_id() {
        let mut g = base(vec![analytic(vec![0], vec![(0, 0)])], vec![]);
        g.techniques[0].lifecycle = Lifecycle::RetiredAt {
            has_attack_id: true,
        };
        let b = Eval::new(&g).blinded(W0).expect("judgeable");
        let d = &b.blinded_detections[0];
        assert_eq!(d.technique.as_deref(), Some("T0000"));
        assert_eq!(d.retired, None);
        assert_eq!(d.unassessed_platforms, vec!["linux", "windows"]);
        assert!(d.blind_platforms.is_empty());
    }

    #[test]
    fn stale_compares_lowercase() {
        let g = base(
            vec![],
            vec![sensor(
                vec![2],
                vec![],
                vec![
                    Fallback::Component {
                        component: 0,
                        case: NameCase::Upper,
                    },
                    Fallback::Component {
                        component: 1,
                        case: NameCase::Title,
                    },
                    Fallback::Stale(0),
                ],
            )],
        );
        let stale: Vec<(String, String)> = Eval::new(&g)
            .blinded(W0)
            .expect("judgeable")
            .stale_sensor_components
            .into_iter()
            .map(|s| (s.sensor, s.component))
            .collect();
        // Component 1 has no key, so its name matches no live component-key.
        assert_eq!(
            stale,
            [
                ("sensor-0".to_string(), "Command Execution".to_string()),
                ("sensor-0".to_string(), "Registry Key Access".to_string()),
            ]
        );
    }

    #[test]
    fn listing_interleaves_keys_as_strings() {
        let a = |has_attack_id| GenAnalytic {
            has_attack_id,
            ..analytic(vec![0], vec![])
        };
        // Keys AN0000, AN0001~c, AN0002, AN0003~c: one string order, so the rows
        // without an attack-id interleave instead of going last.
        let g = base(vec![a(true), a(false), a(true), a(false)], vec![]);
        assert_eq!(Eval::new(&g).listed(0, 0), vec![0, 1, 2, 3]);
    }

    #[test]
    fn judgeability_order() {
        let mut g = base(vec![], vec![]);
        g.environments[0].liveness = Liveness::RetiredAt;
        g.strategies.clear();
        assert_eq!(Eval::new(&g).blinded(W0).unwrap_err(), "sensor-file");
        g.environments[0].liveness = Liveness::Live;
        assert_eq!(
            Eval::new(&g).blinded(W0).unwrap_err(),
            "attack-detection-strategies"
        );
        g.strategies = vec![GenStrategy {
            liveness: Liveness::Deprecated,
            detects: vec![0],
        }];
        assert!(
            Eval::new(&g).blinded(W0).is_ok(),
            "a dead strategy still counts"
        );
    }
}
