//! Whether the live sensors give a technique's live analytics the telemetry they
//! read, per platform, evaluated host-side from batched graph reads.
//!
//! The rules are those of the persisted `requirement-covered`, `analytic-gaps`,
//! `live-analytic` and `has-live-requirement` functions. A requirement is satisfied
//! on platform `p` when a live sensor on `p` collects its log source or covers its
//! data component as a fallback. An analytic on `p` is covered when it has a live
//! requirement and every one is satisfied, and blind otherwise. A (technique,
//! platform) pair is covered when any of its live analytics is covered, blind when
//! it has live analytics and none is covered, and unassessed when it has none,
//! which includes every pair of a technique that is not live. On a platform that no
//! sensor file declares, a pair and every requirement of its analytics are
//! unassessed, whatever a sensor claims to collect there.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use gecko_extension_api::GraphReader;
use serde_json::Value;

use super::{DetectError, Pair, live, opt_str, read_rows, row_str};

/// A (technique, platform) pair's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlatformStatus {
    Covered,
    Blind,
    Unassessed,
}

/// How a requirement is met on a platform, naming the sensors (by concept id,
/// sorted) that meet it. A sensor that collects the log source wins over one that
/// only covers the component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RequirementStatus {
    CollectedByLogSource {
        sensors: Vec<String>,
    },
    CoveredByFallback {
        sensors: Vec<String>,
    },
    Missing,
    /// No sensor file declares the platform.
    Unassessed,
}

/// One log source an analytic reads, as a sensor-file author would look for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RequirementRow {
    pub(crate) name: String,
    pub(crate) key: String,
    pub(crate) channels: Vec<String>,
    pub(crate) component_concept_id: String,
    /// The data component's trimmed title, if it has one.
    pub(crate) component_title: Option<String>,
    pub(crate) component_key: Option<String>,
}

/// A requirement and how it is met on the pair's platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RequirementCheck {
    pub(crate) name: String,
    pub(crate) key: String,
    pub(crate) channels: Vec<String>,
    pub(crate) component_concept_id: String,
    /// The data component's trimmed title, if it has one.
    pub(crate) component: Option<String>,
    pub(crate) component_key: Option<String>,
    pub(crate) status: RequirementStatus,
}

/// A live analytic on the pair's platform and its requirements' checks, sorted by
/// log-source key, then name, then component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AnalyticCheck {
    pub(crate) analytic: Option<String>,
    pub(crate) concept_id: String,
    pub(crate) requirements: Vec<RequirementCheck>,
}

impl AnalyticCheck {
    /// Whether the analytic can run: it has a live requirement, and sensors meet each.
    pub(crate) fn covered(&self) -> bool {
        !self.requirements.is_empty()
            && self.requirements.iter().all(|r| {
                matches!(
                    r.status,
                    RequirementStatus::CollectedByLogSource { .. }
                        | RequirementStatus::CoveredByFallback { .. }
                )
            })
    }
}

/// A pair's status and its listed analytics. The status counts every live
/// analytic; the list keeps one analytic per attack-id (the smaller concept id) and
/// is sorted by attack-id, or by concept id for one without.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PairTelemetry {
    pub(crate) status: PlatformStatus,
    pub(crate) analytics: Vec<AnalyticCheck>,
}

/// A live sensor from a sensor file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct LiveSensor {
    pub(crate) concept_id: String,
    pub(crate) title: Option<String>,
    pub(crate) platforms: BTreeSet<String>,
    pub(crate) log_source_keys: BTreeSet<String>,
    pub(crate) component_keys: BTreeSet<String>,
}

/// The platforms the live sensor files declare: the union over live
/// `monitored-environment`s.
pub(crate) async fn declared_platforms(
    graph: &dyn GraphReader,
) -> Result<BTreeSet<String>, DetectError> {
    let rows = graph
        .read(
            &format!(
                "match $e isa monitored-environment, has platform $p; {} \
                 fetch {{ \"platform\": $p }};",
                live("e")
            ),
            &[],
            &[],
        )
        .await?;
    rows.iter()
        .map(|row| row_str(row, "platform").map_err(DetectError::Malformed))
        .collect()
}

/// Every pair in `pairs` (technique concept id, platform) evaluated against the
/// live sensors on the `declared` platforms, from three reads: the pairs' live
/// analytics, their requirements on live data components, and the live sensors. A
/// technique that is not live has no live analytics, so its pairs are unassessed; when
/// no pair has a live analytic, only the first read runs.
pub(crate) async fn telemetry(
    graph: &dyn GraphReader,
    pairs: &BTreeSet<Pair>,
    declared: &BTreeSet<String>,
) -> Result<BTreeMap<Pair, PairTelemetry>, DetectError> {
    Ok(telemetry_with_titles(graph, pairs, declared).await?.0)
}

/// [`telemetry`], with the title of every live sensor it read, by concept id (none
/// when no pair has a live analytic, since no sensor is then read).
pub(crate) async fn telemetry_with_titles(
    graph: &dyn GraphReader,
    pairs: &BTreeSet<Pair>,
    declared: &BTreeSet<String>,
) -> Result<SensorTelemetry, DetectError> {
    if pairs.is_empty() {
        return Ok((BTreeMap::new(), BTreeMap::new()));
    }
    let mut wanted_platforms: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    for (technique, platform) in pairs {
        wanted_platforms
            .entry(technique.as_str())
            .or_default()
            .insert(platform.as_str());
    }
    let technique_ids: BTreeSet<&str> = wanted_platforms.keys().copied().collect();
    let technique_rows: Vec<Vec<&str>> = technique_ids.iter().map(|t| vec![*t]).collect();
    let analytic_rows = read_rows(
        graph,
        &format!(
            "given $tid: string; \
             match $tc isa concept-id; $tc == $tid; \
             match $t isa attack-pattern, has $tc; {} \
                   strategy-detects (strategy: $st, technique: $t); {} \
                   strategy-analytic (strategy: $st, analytic: $a); {} \
             fetch {{ \"technique\": $tc, \"platforms\": [ $a.platform ], \
                     \"analytic_concept_id\": $a.concept-id, \"analytic\": $a.attack-id }};",
            live("t"),
            live("st"),
            live("a")
        ),
        &["tid"],
        &technique_rows,
    )
    .await?;
    let mut analytics: BTreeMap<Pair, Vec<(Option<String>, String)>> = BTreeMap::new();
    for row in &analytic_rows {
        let technique = row_str(row, "technique").map_err(DetectError::Malformed)?;
        let Some(requested_platforms) = wanted_platforms.get(technique.as_str()) else {
            return Err(DetectError::Malformed(format!(
                "an analytic row matched no requested technique: {row}"
            )));
        };
        let platforms = strings(row, "platforms").map_err(DetectError::Malformed)?;
        let entry = (
            opt_str(row, "analytic"),
            row_str(row, "analytic_concept_id").map_err(DetectError::Malformed)?,
        );
        for platform in platforms {
            if !requested_platforms.contains(platform.as_str()) {
                continue;
            }
            let listed = analytics.entry((technique.clone(), platform)).or_default();
            if !listed.contains(&entry) {
                listed.push(entry.clone());
            }
        }
    }

    let analytic_ids: BTreeSet<&str> = analytics
        .values()
        .flatten()
        .map(|(_, id)| id.as_str())
        .collect();
    if analytic_ids.is_empty() {
        return Ok((
            evaluate(pairs, declared, &analytics, &BTreeMap::new(), &[]),
            BTreeMap::new(),
        ));
    }
    let id_rows: Vec<Vec<&str>> = analytic_ids.iter().map(|id| vec![*id]).collect();
    let requirement_query = format!(
        "given $aid: string; \
         match $ac isa concept-id; $ac == $aid; \
         match $a isa analytic, has $ac; \
               $r isa analytic-requirement, links (analytic: $a, component: $c); {} \
         fetch {{ \"analytic_concept_id\": $ac, \"name\": $r.log-source-name, \
                 \"key\": $r.log-source-key, \"channels\": [ $r.log-source-channel ], \
                 \"component_concept_id\": $c.concept-id, \"component\": $c.title, \
                 \"component_key\": $c.component-key }};",
        live("c")
    );
    let (requirement_rows, sensors) = tokio::try_join!(
        read_rows(graph, &requirement_query, &["aid"], &id_rows),
        live_sensors(graph),
    )?;
    let mut requirements: BTreeMap<String, Vec<RequirementRow>> = BTreeMap::new();
    for row in &requirement_rows {
        let analytic = row_str(row, "analytic_concept_id").map_err(DetectError::Malformed)?;
        requirements
            .entry(analytic)
            .or_default()
            .push(requirement_row(row).map_err(DetectError::Malformed)?);
    }

    let titles = sensors
        .iter()
        .map(|s| (s.concept_id.clone(), s.title.clone()))
        .collect();
    Ok((
        evaluate(pairs, declared, &analytics, &requirements, &sensors),
        titles,
    ))
}

/// Every live sensor, whatever sensor file declares it.
pub(crate) async fn live_sensors(graph: &dyn GraphReader) -> Result<Vec<LiveSensor>, DetectError> {
    let rows = graph
        .read(
            &format!(
                "match $s isa sensor, has concept-id $sc; {} \
                 fetch {{ \"concept_id\": $sc, \"title\": $s.title, \
                         \"platforms\": [ $s.platform ], \"keys\": [ $s.log-source-key ], \
                         \"components\": [ $s.covered-component-key ] }};",
                live("s")
            ),
            &[],
            &[],
        )
        .await?;
    rows.iter()
        .map(live_sensor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(DetectError::Malformed)
}

/// Each pair's evaluation, and each live sensor's title by concept id.
pub(crate) type SensorTelemetry = (
    BTreeMap<Pair, PairTelemetry>,
    BTreeMap<String, Option<String>>,
);

/// A requirement read's row; the component's title is trimmed.
fn requirement_row(row: &Value) -> Result<RequirementRow, String> {
    Ok(RequirementRow {
        name: row_str(row, "name")?,
        key: row_str(row, "key")?,
        channels: strings(row, "channels")?,
        component_concept_id: row_str(row, "component_concept_id")?,
        component_title: opt_str(row, "component").map(|c| c.trim().to_string()),
        component_key: opt_str(row, "component_key"),
    })
}

/// A sensor read's row.
fn live_sensor(row: &Value) -> Result<LiveSensor, String> {
    Ok(LiveSensor {
        concept_id: row_str(row, "concept_id")?,
        title: opt_str(row, "title"),
        platforms: strings(row, "platforms")?.into_iter().collect(),
        log_source_keys: strings(row, "keys")?.into_iter().collect(),
        component_keys: strings(row, "components")?.into_iter().collect(),
    })
}

/// `row`'s list of strings `field`, or an error naming it.
pub(crate) fn strings(row: &Value, field: &str) -> Result<Vec<String>, String> {
    row.get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("a graph row has no list `{field}`: {row}"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("a graph row has a non-string in `{field}`: {row}"))
        })
        .collect()
}

/// Evaluates every pair in `pairs`, given the `declared` platforms. `analytics` holds
/// each pair's live analytics as (attack-id, concept id); `requirements` each analytic's
/// requirements on live data components, by analytic concept id. Every requested pair is
/// in the result.
pub(crate) fn evaluate(
    pairs: &BTreeSet<Pair>,
    declared: &BTreeSet<String>,
    analytics: &BTreeMap<Pair, Vec<(Option<String>, String)>>,
    requirements: &BTreeMap<String, Vec<RequirementRow>>,
    sensors: &[LiveSensor],
) -> BTreeMap<Pair, PairTelemetry> {
    pairs
        .iter()
        .map(|pair| {
            let platform = &pair.1;
            let is_declared = declared.contains(platform);
            let checks: Vec<AnalyticCheck> = analytics
                .get(pair)
                .into_iter()
                .flatten()
                .map(|(attack_id, concept_id)| AnalyticCheck {
                    analytic: attack_id.clone(),
                    concept_id: concept_id.clone(),
                    requirements: check_requirements(
                        requirements.get(concept_id).map_or(&[][..], Vec::as_slice),
                        is_declared.then_some(platform),
                        sensors,
                    ),
                })
                .collect();
            let status = if checks.iter().any(AnalyticCheck::covered) {
                PlatformStatus::Covered
            } else if checks.is_empty() || !is_declared {
                PlatformStatus::Unassessed
            } else {
                PlatformStatus::Blind
            };
            let telemetry = PairTelemetry {
                status,
                analytics: listed(checks),
            };
            (pair.clone(), telemetry)
        })
        .collect()
}

/// `rows` checked against the live sensors on `platform`, sorted; unassessed without
/// one, for a platform that is not declared.
fn check_requirements(
    rows: &[RequirementRow],
    platform: Option<&String>,
    sensors: &[LiveSensor],
) -> Vec<RequirementCheck> {
    let on_platform: Vec<&LiveSensor> = sensors
        .iter()
        .filter(|s| platform.is_some_and(|p| s.platforms.contains(p)))
        .collect();
    let mut checks: Vec<RequirementCheck> = rows
        .iter()
        .map(|row| {
            let collected = sensor_ids(&on_platform, |s| s.log_source_keys.contains(&row.key));
            let fallback = || match &row.component_key {
                Some(ck) => sensor_ids(&on_platform, |s| s.component_keys.contains(ck)),
                None => vec![],
            };
            let status = if platform.is_none() {
                RequirementStatus::Unassessed
            } else if !collected.is_empty() {
                RequirementStatus::CollectedByLogSource { sensors: collected }
            } else {
                match fallback() {
                    sensors if sensors.is_empty() => RequirementStatus::Missing,
                    sensors => RequirementStatus::CoveredByFallback { sensors },
                }
            };
            RequirementCheck {
                name: row.name.clone(),
                key: row.key.clone(),
                channels: row.channels.clone(),
                component_concept_id: row.component_concept_id.clone(),
                component: row.component_title.clone(),
                component_key: row.component_key.clone(),
                status,
            }
        })
        .collect();
    checks.sort_by(|a, b| {
        (&a.key, &a.name, &a.component_concept_id).cmp(&(&b.key, &b.name, &b.component_concept_id))
    });
    checks
}

/// The concept ids of the sensors in `sensors` that `keep` accepts, sorted and
/// distinct.
fn sensor_ids(sensors: &[&LiveSensor], keep: impl Fn(&LiveSensor) -> bool) -> Vec<String> {
    let ids: BTreeSet<&str> = sensors
        .iter()
        .filter(|s| keep(s))
        .map(|s| s.concept_id.as_str())
        .collect();
    ids.into_iter().map(str::to_string).collect()
}

/// The analytics a report lists: one per attack-id (the smaller concept id), or per
/// concept id for one without, sorted by that key.
fn listed(checks: Vec<AnalyticCheck>) -> Vec<AnalyticCheck> {
    let mut by_key: BTreeMap<String, AnalyticCheck> = BTreeMap::new();
    for check in checks {
        let key = check
            .analytic
            .clone()
            .unwrap_or_else(|| check.concept_id.clone());
        match by_key.get(&key) {
            Some(kept) if kept.concept_id <= check.concept_id => {}
            _ => {
                by_key.insert(key, check);
            }
        }
    }
    by_key.into_values().collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::testing::ScriptedReader;
    use super::*;

    #[tokio::test]
    async fn declared_platforms_unions_every_environment() {
        let graph = ScriptedReader::new(vec![vec![
            json!({ "platform": "windows" }),
            json!({ "platform": "linux" }),
            json!({ "platform": "windows" }),
        ]]);
        let platforms = declared_platforms(&graph).await.expect("platforms");
        assert_eq!(
            platforms,
            BTreeSet::from(["linux".to_string(), "windows".to_string()])
        );
    }

    const WIN: &str = "windows";

    fn pair() -> Pair {
        ("attack-pattern/t".to_string(), WIN.to_string())
    }

    fn req(key: &str, component_key: Option<&str>) -> RequirementRow {
        RequirementRow {
            name: key.to_uppercase(),
            key: key.to_string(),
            channels: vec![],
            component_concept_id: format!("component/{key}"),
            component_title: Some("Process Creation".into()),
            component_key: component_key.map(str::to_string),
        }
    }

    fn sensor(id: &str, platform: &str, keys: &[&str], components: &[&str]) -> LiveSensor {
        LiveSensor {
            concept_id: id.to_string(),
            title: None,
            platforms: [platform.to_string()].into(),
            log_source_keys: keys.iter().map(|k| k.to_string()).collect(),
            component_keys: components.iter().map(|k| k.to_string()).collect(),
        }
    }

    /// [`eval_on`] with the pair's own platform declared.
    fn eval(
        analytics: &[(Option<&str>, &str)],
        reqs: &[(&str, Vec<RequirementRow>)],
        sensors: &[LiveSensor],
    ) -> PairTelemetry {
        eval_on(WIN, analytics, reqs, sensors)
    }

    /// Evaluates the one pair with `analytics` (attack-id, concept id) whose
    /// requirements are `reqs`, by analytic concept id, when only `declared` is.
    fn eval_on(
        declared: &str,
        analytics: &[(Option<&str>, &str)],
        reqs: &[(&str, Vec<RequirementRow>)],
        sensors: &[LiveSensor],
    ) -> PairTelemetry {
        let pairs: BTreeSet<Pair> = [pair()].into();
        let listed: BTreeMap<Pair, Vec<(Option<String>, String)>> = [(
            pair(),
            analytics
                .iter()
                .map(|(a, c)| (a.map(str::to_string), c.to_string()))
                .collect(),
        )]
        .into();
        let reqs: BTreeMap<String, Vec<RequirementRow>> = reqs
            .iter()
            .map(|(a, r)| (a.to_string(), r.clone()))
            .collect();
        evaluate(
            &pairs,
            &[declared.to_string()].into(),
            &listed,
            &reqs,
            sensors,
        )
        .remove(&pair())
        .expect("every requested pair is evaluated")
    }

    #[test]
    fn listing_sorts_by_attack_id_and_keeps_the_smallest_concept_id() {
        let t = eval(
            &[
                (Some("AN2"), "a/z"),
                (Some("AN1"), "a/y"),
                (Some("AN1"), "a/x"),
                (None, "a/w"),
            ],
            &[],
            &[],
        );
        let listed: Vec<(Option<&str>, &str)> = t
            .analytics
            .iter()
            .map(|a| (a.analytic.as_deref(), a.concept_id.as_str()))
            .collect();
        assert_eq!(
            listed,
            [(Some("AN1"), "a/x"), (Some("AN2"), "a/z"), (None, "a/w")]
        );
    }

    #[tokio::test]
    async fn no_pairs_reads_nothing() {
        let graph = ScriptedReader::new(vec![]);
        let t = telemetry(&graph, &BTreeSet::new(), &[pair().1].into())
            .await
            .expect("telemetry");
        assert!(t.is_empty());
    }

    #[tokio::test]
    async fn pairs_without_live_analytics_are_unassessed_without_reading_sensors() {
        let graph = ScriptedReader::new(vec![vec![]]);
        let t = telemetry(&graph, &[pair()].into(), &[pair().1].into())
            .await
            .expect("telemetry");
        assert_eq!(t[&pair()].status, PlatformStatus::Unassessed);
        assert!(t[&pair()].analytics.is_empty());
    }

    #[tokio::test]
    async fn an_analytic_row_for_an_unrequested_technique_is_an_error() {
        let graph = ScriptedReader::new(vec![vec![json!({
            "technique": "attack-pattern/other", "platforms": ["windows"],
            "analytic": "AN1", "analytic_concept_id": "a/x",
        })]]);
        let err = telemetry(&graph, &[pair()].into(), &[pair().1].into())
            .await
            .expect_err("a row for another technique");
        assert!(err.to_string().contains("no requested technique"), "{err}");
    }

    #[tokio::test]
    async fn an_analytic_on_an_unrequested_platform_is_ignored() {
        let graph = ScriptedReader::new(vec![vec![json!({
            "technique": "attack-pattern/t", "platforms": ["linux"],
            "analytic": "AN1", "analytic_concept_id": "a/x",
        })]]);
        let t = telemetry(&graph, &[pair()].into(), &[pair().1].into())
            .await
            .expect("telemetry");
        assert_eq!(t[&pair()].status, PlatformStatus::Unassessed);
        assert!(t[&pair()].analytics.is_empty());
    }

    #[test]
    fn a_requirement_collected_by_a_sensor_covers_the_analytic() {
        let t = eval(
            &[(Some("AN1"), "analytic/1")],
            &[("analytic/1", vec![req("wineventlog:security", None)])],
            &[sensor("sensor/a", WIN, &["wineventlog:security"], &[])],
        );
        assert_eq!(t.status, PlatformStatus::Covered);
        assert_eq!(
            t.analytics[0].requirements[0].status,
            RequirementStatus::CollectedByLogSource {
                sensors: vec!["sensor/a".into()]
            }
        );
    }

    #[test]
    fn a_fallback_component_covers_a_requirement() {
        let t = eval(
            &[(Some("AN1"), "analytic/1")],
            &[(
                "analytic/1",
                vec![req("sysmon:1", Some("process creation"))],
            )],
            &[sensor("sensor/a", WIN, &[], &["process creation"])],
        );
        assert_eq!(t.status, PlatformStatus::Covered);
        assert_eq!(
            t.analytics[0].requirements[0].status,
            RequirementStatus::CoveredByFallback {
                sensors: vec!["sensor/a".into()]
            }
        );
    }

    #[test]
    fn collected_wins_over_fallback() {
        let t = eval(
            &[(Some("AN1"), "analytic/1")],
            &[(
                "analytic/1",
                vec![req("sysmon:1", Some("process creation"))],
            )],
            &[
                sensor("sensor/b", WIN, &[], &["process creation"]),
                sensor("sensor/a", WIN, &["sysmon:1"], &["process creation"]),
            ],
        );
        assert_eq!(
            t.analytics[0].requirements[0].status,
            RequirementStatus::CollectedByLogSource {
                sensors: vec!["sensor/a".into()]
            }
        );
    }

    #[test]
    fn a_sensor_on_another_platform_does_not_count() {
        let t = eval(
            &[(Some("AN1"), "analytic/1")],
            &[(
                "analytic/1",
                vec![req("sysmon:1", Some("process creation"))],
            )],
            &[sensor(
                "sensor/a",
                "linux",
                &["sysmon:1"],
                &["process creation"],
            )],
        );
        assert_eq!(t.status, PlatformStatus::Blind);
        assert_eq!(
            t.analytics[0].requirements[0].status,
            RequirementStatus::Missing
        );
    }

    #[test]
    fn an_analytic_with_no_requirements_is_blind() {
        let t = eval(
            &[(Some("AN1"), "analytic/1")],
            &[],
            &[sensor("sensor/a", WIN, &["sysmon:1"], &[])],
        );
        assert_eq!(t.status, PlatformStatus::Blind);
        assert!(t.analytics[0].requirements.is_empty());
        assert!(!t.analytics[0].covered());
    }

    /// catches: a verdict on a platform nobody describes, from a sensor that says it
    /// collects there.
    #[test]
    fn an_undeclared_platform_is_unassessed_with_its_requirements_listed() {
        let t = eval_on(
            "linux",
            &[(Some("AN1"), "analytic/1")],
            &[("analytic/1", vec![req("sysmon:1", None)])],
            &[sensor("sensor/a", WIN, &["sysmon:1"], &[])],
        );
        assert_eq!(t.status, PlatformStatus::Unassessed);
        assert_eq!(
            t.analytics[0].requirements[0].status,
            RequirementStatus::Unassessed
        );
        assert!(!t.analytics[0].covered());
    }

    /// catches: `blind` from "it has analytics and none is covered".
    #[test]
    fn an_analytic_without_requirements_on_an_undeclared_platform_is_unassessed() {
        let t = eval_on("linux", &[(Some("AN1"), "analytic/1")], &[], &[]);
        assert_eq!(t.status, PlatformStatus::Unassessed);
        assert_eq!(t.analytics.len(), 1);
    }

    #[test]
    fn one_covered_analytic_covers_the_platform() {
        let t = eval(
            &[(Some("AN1"), "analytic/1"), (Some("AN2"), "analytic/2")],
            &[
                ("analytic/1", vec![req("missing:key", None)]),
                ("analytic/2", vec![req("sysmon:1", None)]),
            ],
            &[sensor("sensor/a", WIN, &["sysmon:1"], &[])],
        );
        assert_eq!(t.status, PlatformStatus::Covered);
        assert_eq!(t.analytics.len(), 2);
        assert!(!t.analytics[0].covered());
        assert!(t.analytics[1].covered());
    }

    #[test]
    fn status_counts_an_analytic_the_listing_drops() {
        let t = eval(
            &[(Some("AN1"), "analytic/a"), (Some("AN1"), "analytic/b")],
            &[
                ("analytic/a", vec![req("missing:key", None)]),
                ("analytic/b", vec![req("sysmon:1", None)]),
            ],
            &[sensor("sensor/a", WIN, &["sysmon:1"], &[])],
        );
        assert_eq!(t.status, PlatformStatus::Covered);
        assert_eq!(t.analytics.len(), 1);
        assert_eq!(t.analytics[0].concept_id, "analytic/a");
    }

    #[test]
    fn a_pair_with_no_analytic_is_unassessed() {
        let t = eval(&[], &[], &[sensor("sensor/a", WIN, &["sysmon:1"], &[])]);
        assert_eq!(t.status, PlatformStatus::Unassessed);
        assert!(t.analytics.is_empty());
    }

    #[test]
    fn a_requirement_without_component_key_is_kept() {
        let mut keyless = req("sysmon:1", None);
        keyless.component_title = None;
        let t = eval(
            &[(Some("AN1"), "analytic/1")],
            &[("analytic/1", vec![keyless])],
            &[sensor("sensor/a", WIN, &[], &["process creation"])],
        );
        assert_eq!(t.analytics[0].requirements.len(), 1);
        assert_eq!(
            t.analytics[0].requirements[0].status,
            RequirementStatus::Missing
        );
        assert_eq!(t.analytics[0].requirements[0].component, None);
    }
}
