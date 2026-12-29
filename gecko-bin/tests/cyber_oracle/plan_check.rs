//! `recommend_sources` checked by the properties of a greedy plan (four
//! required properties), never by restating the planner.

use std::collections::{BTreeMap, BTreeSet};

use cyber_gecko::detect::{ClaimRef, SourceRecommendation, UnfixableClaim};

/// A visible holding claim's blind declared platform that some log source can fix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindPair {
    pub claim: ClaimRef,
    pub platform: String,
    /// One set per listed analytic with a live requirement: its missing keys.
    pub gap_sets: Vec<BTreeSet<String>>,
}

/// What a plan is checked against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecommendFacts {
    /// In claim-key, then platform order.
    pub pairs: Vec<BlindPair>,
    /// (platform, key) → (smallest spelling, every channel), over the blind pairs'
    /// listed analytics' missing requirements only.
    pub sources: BTreeMap<(String, String), (String, BTreeSet<String>)>,
    pub unfixable: Vec<UnfixableClaim>,
}

/// The unfixed pairs on `platform` that some gap set lets run once `keys` are added.
fn fixes(
    f: &RecommendFacts,
    fixed: &[bool],
    platform: &str,
    keys: &BTreeSet<String>,
) -> Vec<usize> {
    (0..f.pairs.len())
        .filter(|&i| !fixed[i] && f.pairs[i].platform == platform)
        .filter(|&i| f.pairs[i].gap_sets.iter().any(|g| g.is_subset(keys)))
        .collect()
}

/// Checks `got` against the four properties, naming the step and the
/// property that fails.
pub fn check_plan(f: &RecommendFacts, got: &SourceRecommendation) -> Result<(), String> {
    let mut added: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut fixed = vec![false; f.pairs.len()];
    let mut cumulative = 0u64;
    let none = BTreeSet::new();
    for (n, step) in got.steps.iter().enumerate() {
        let fail = |p: u8, m: String| Err(format!("step {n}: property {p}: {m}; plan {got:?}"));
        let here = added.get(&step.platform).unwrap_or(&none);
        // Every candidate: a remaining gap set of an unfixed pair, by platform.
        let mut candidates: BTreeSet<(String, BTreeSet<String>)> = BTreeSet::new();
        for (i, p) in f.pairs.iter().enumerate() {
            if fixed[i] {
                continue;
            }
            let done = added.get(&p.platform).unwrap_or(&none);
            for g in &p.gap_sets {
                let remaining: BTreeSet<String> = g.difference(done).cloned().collect();
                candidates.insert((p.platform.clone(), remaining));
            }
        }

        // 1: one candidate, keys distinct and sorted.
        let keys: Vec<String> = step.add.iter().map(|a| a.key.clone()).collect();
        if keys.is_empty() || keys.windows(2).any(|w| w[0] >= w[1]) {
            return fail(1, format!("keys {keys:?} are empty or not strictly sorted"));
        }
        let key_set: BTreeSet<String> = keys.iter().cloned().collect();
        if !candidates.contains(&(step.platform.clone(), key_set.clone())) {
            return fail(1, format!("{keys:?} is no candidate's remaining set"));
        }

        // 2: exactly the newly runnable pairs, in pair order.
        let with: BTreeSet<String> = here.union(&key_set).cloned().collect();
        let newly = fixes(f, &fixed, &step.platform, &with);
        let want: Vec<ClaimRef> = newly.iter().map(|&i| f.pairs[i].claim.clone()).collect();
        if step.unblinds != want {
            return fail(
                2,
                format!("unblinds {:?}, expected {want:?}", step.unblinds),
            );
        }

        // 3: no candidate fixes more per key, nor as much per key with more pairs.
        let (pairs, cost) = (newly.len() as u64, keys.len() as u64);
        for (platform, cand) in &candidates {
            let done = added.get(platform).unwrap_or(&none);
            let with: BTreeSet<String> = done.union(cand).cloned().collect();
            let (p2, c2) = (
                fixes(f, &fixed, platform, &with).len() as u64,
                cand.len() as u64,
            );
            if p2 * cost > pairs * c2 || (p2 * cost == pairs * c2 && p2 > pairs) {
                return fail(
                    3,
                    format!(
                        "{platform} {cand:?} fixes {p2} for {c2}, better than {pairs} for {cost}"
                    ),
                );
            }
        }

        // 4: metadata and the running total.
        for a in &step.add {
            let Some((spelling, channels)) = f.sources.get(&(step.platform.clone(), a.key.clone()))
            else {
                return fail(4, format!("no source for {}", a.key));
            };
            let channels: Vec<String> = channels.iter().cloned().collect();
            if a.log_source != *spelling || a.channels != channels {
                return fail(4, format!("{a:?}, expected {spelling} {channels:?}"));
            }
        }
        cumulative += pairs;
        if step.cumulative_unblinded != cumulative {
            return fail(
                4,
                format!(
                    "cumulative {}, expected {cumulative}",
                    step.cumulative_unblinded
                ),
            );
        }
        for i in newly {
            fixed[i] = true;
        }
        added
            .entry(step.platform.clone())
            .or_default()
            .extend(key_set);
    }
    if let Some(i) = fixed.iter().position(|f| !f) {
        return Err(format!(
            "property 4: the plan ends with pair {:?} still blind; plan {got:?}",
            f.pairs[i]
        ));
    }
    if got.unfixable != f.unfixable {
        return Err(format!(
            "property 4: unfixable {:?}, expected {:?}",
            got.unfixable, f.unfixable
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use cyber_gecko::detect::{
        ClaimRef, LogSourceToAdd, SourceRecommendation, SourceStep, UnfixableClaim, UnfixableReason,
    };

    use super::*;

    fn claim(i: usize) -> ClaimRef {
        ClaimRef {
            concept_id: format!("oracle/logic/{i}"),
            technique: Some(format!("T{i:04}")),
            technique_concept_id: format!("oracle/technique/{i}"),
        }
    }

    fn pair(i: usize, sets: &[&[&str]]) -> BlindPair {
        BlindPair {
            claim: claim(i),
            platform: "windows".into(),
            gap_sets: sets
                .iter()
                .map(|s| s.iter().map(|k| k.to_string()).collect())
                .collect(),
        }
    }

    fn facts(pairs: Vec<BlindPair>) -> RecommendFacts {
        let mut sources = BTreeMap::new();
        for k in ["a", "b", "c"] {
            sources.insert(
                ("windows".to_string(), k.to_string()),
                (k.to_uppercase(), BTreeSet::from([format!("{k}-ch")])),
            );
        }
        RecommendFacts {
            pairs,
            sources,
            unfixable: vec![UnfixableClaim {
                claim: claim(9),
                platform: "linux".into(),
                reason: UnfixableReason::NoAnalytic,
            }],
        }
    }

    fn step(keys: &[&str], unblinds: &[usize], cumulative: u64) -> SourceStep {
        SourceStep {
            platform: "windows".into(),
            add: keys
                .iter()
                .map(|k| LogSourceToAdd {
                    log_source: k.to_uppercase(),
                    key: k.to_string(),
                    channels: vec![format!("{k}-ch")],
                })
                .collect(),
            unblinds: unblinds.iter().map(|&i| claim(i)).collect(),
            cumulative_unblinded: cumulative,
        }
    }

    fn plan(f: &RecommendFacts, steps: Vec<SourceStep>) -> SourceRecommendation {
        SourceRecommendation {
            steps,
            unfixable: f.unfixable.clone(),
        }
    }

    /// Pairs 0 and 1 need {a}; pair 2 needs {a, b}. {a} fixes two per key, so it goes
    /// first; then {b} fixes pair 2.
    fn three() -> RecommendFacts {
        facts(vec![
            pair(0, &[&["a"]]),
            pair(1, &[&["a"]]),
            pair(2, &[&["a", "b"]]),
        ])
    }

    fn good() -> Vec<SourceStep> {
        vec![step(&["a"], &[0, 1], 2), step(&["b"], &[2], 3)]
    }

    #[test]
    fn a_greedy_plan_is_accepted() {
        let f = three();
        assert_eq!(check_plan(&f, &plan(&f, good())), Ok(()));
    }

    #[test]
    fn a_merged_step_is_rejected() {
        let f = facts(vec![pair(0, &[&["a"]]), pair(1, &[&["b"]])]);
        let e = check_plan(&f, &plan(&f, vec![step(&["a", "b"], &[0, 1], 2)])).unwrap_err();
        assert!(e.contains("property 1"), "{e}");
    }

    #[test]
    fn a_collected_key_is_rejected() {
        let f = facts(vec![pair(0, &[&["a"]])]);
        let e = check_plan(&f, &plan(&f, vec![step(&["c"], &[0], 1)])).unwrap_err();
        assert!(e.contains("property 1"), "{e}");
    }

    #[test]
    fn a_missed_unblind_is_rejected() {
        let f = three();
        let e = check_plan(
            &f,
            &plan(&f, vec![step(&["a"], &[0], 1), step(&["b"], &[2], 2)]),
        )
        .unwrap_err();
        assert!(e.contains("property 2"), "{e}");
    }

    #[test]
    fn a_pair_unblinded_twice_is_rejected() {
        let f = three();
        let e = check_plan(
            &f,
            &plan(&f, vec![step(&["a"], &[0, 1], 2), step(&["b"], &[0, 2], 4)]),
        )
        .unwrap_err();
        assert!(e.contains("property 2"), "{e}");
    }

    #[test]
    fn a_worse_ratio_step_is_rejected() {
        let f = three();
        let e = check_plan(&f, &plan(&f, vec![step(&["a", "b"], &[0, 1, 2], 3)])).unwrap_err();
        assert!(e.contains("property 3"), "{e}");
    }

    #[test]
    fn an_equal_ratio_fixing_fewer_is_rejected() {
        // {a} fixes one per key; {b, c} fixes two for two keys: same ratio, more pairs.
        let f = facts(vec![
            pair(0, &[&["a"]]),
            pair(1, &[&["b", "c"]]),
            pair(2, &[&["b", "c"]]),
        ]);
        let e = check_plan(
            &f,
            &plan(
                &f,
                vec![step(&["a"], &[0], 1), step(&["b", "c"], &[1, 2], 3)],
            ),
        )
        .unwrap_err();
        assert!(e.contains("property 3"), "{e}");
    }

    #[test]
    fn a_wrong_spelling_is_rejected() {
        let f = three();
        let mut steps = good();
        steps[0].add[0].log_source = "a".into();
        let e = check_plan(&f, &plan(&f, steps)).unwrap_err();
        assert!(e.contains("property 4"), "{e}");
    }

    #[test]
    fn a_wrong_channel_union_is_rejected() {
        let f = three();
        let mut steps = good();
        steps[1].add[0].channels.push("extra".into());
        let e = check_plan(&f, &plan(&f, steps)).unwrap_err();
        assert!(e.contains("property 4"), "{e}");
    }

    #[test]
    fn a_wrong_cumulative_is_rejected() {
        let f = three();
        let mut steps = good();
        steps[1].cumulative_unblinded = 2;
        let e = check_plan(&f, &plan(&f, steps)).unwrap_err();
        assert!(e.contains("property 4"), "{e}");
    }

    #[test]
    fn a_plan_ending_early_is_rejected() {
        let f = three();
        let e = check_plan(&f, &plan(&f, vec![step(&["a"], &[0, 1], 2)])).unwrap_err();
        assert!(e.contains("property 4"), "{e}");
    }

    #[test]
    fn a_wrong_unfixable_reason_is_rejected() {
        let f = three();
        let mut got = plan(&f, good());
        got.unfixable[0].reason = UnfixableReason::NoRequirements;
        let e = check_plan(&f, &got).unwrap_err();
        assert!(e.contains("property 4"), "{e}");
    }

    #[test]
    fn covered_pair_contributes_no_metadata() {
        use crate::graph::*;
        use crate::model::Eval;
        // One technique on windows: analytic 0 reads key 0 (collected), analytic 1
        // reads key 1 (missing). The pair is covered, so key 1 is never a source.
        let req = |key| GenRequirement {
            component: 0,
            key,
            spelling: 0,
            channels: vec![0],
        };
        let analytic = |key| GenAnalytic {
            liveness: Liveness::Live,
            has_attack_id: true,
            strategies: vec![0],
            platforms: vec![0],
            requirements: vec![req(key)],
        };
        let g = GenGraph {
            techniques: vec![GenTechnique {
                lifecycle: Lifecycle::Live {
                    has_attack_id: true,
                },
                parent: None,
                revoked_by: None,
                tactics: vec![],
            }],
            components: vec![GenComponent {
                liveness: Liveness::Live,
                has_key: true,
            }],
            strategies: vec![GenStrategy {
                liveness: Liveness::Live,
                detects: vec![0],
            }],
            analytics: vec![analytic(0), analytic(1)],
            sensors: vec![GenSensor {
                liveness: Liveness::Live,
                platforms: vec![0],
                keys: vec![(0, 0)],
                fallbacks: vec![],
            }],
            environments: vec![GenEnvironment {
                liveness: Liveness::Live,
                platforms: vec![0],
            }],
            logics: 1,
            claims: vec![GenClaim {
                writer: 0,
                logic: 0,
                technique: 0,
                procedure: None,
                visibility: gecko_extension_api::ledger::Audience::Team,
                state: ClaimState::Holding { bounded: false },
            }],
            ..empty_graph()
        };
        let f = Eval::new(&g)
            .recommend_facts("oracle-w0")
            .expect("judgeable");
        assert!(f.pairs.is_empty());
        assert!(f.sources.is_empty(), "{:?}", f.sources);
        assert!(f.unfixable.is_empty());
    }
}
