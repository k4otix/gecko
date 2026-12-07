//! What the detect operations return, in the JSON a playbook reads.

use gecko_extension_api::{ClaimsBasis, Entrenchment};
use serde::{Deserialize, Serialize};

use super::DetectionVerdict;

/// A committed detection claim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ClaimReply {
    pub belief_id: String,
    pub logic_id: String,
    pub technique_id: String,
}

/// A committed verdict on a detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DispositionReply {
    pub belief_id: String,
    pub logic_id: String,
    pub verdict: DetectionVerdict,
}

/// The live techniques no claim holding now detects, and coverage by tactic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CoverageGaps {
    pub undetected_techniques: Vec<UndetectedTechnique>,
    pub by_tactic: Vec<TacticCoverage>,
}

/// A live technique with no claim holding now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UndetectedTechnique {
    pub concept_id: String,
    pub attack_id: Option<String>,
    /// How many of its live sub-techniques are claimed; absent when it has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_techniques: Option<SubTechniqueCount>,
    /// The ATT&CK ids of its live tactics.
    pub tactics: Vec<String>,
}

/// A technique's claimed live sub-techniques, of its live sub-techniques.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SubTechniqueCount {
    pub claimed: u64,
    pub total: u64,
}

/// One live tactic's live techniques and its gaps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TacticCoverage {
    pub attack_id: String,
    pub concept_id: String,
    pub shortname: Option<String>,
    pub name: Option<String>,
    /// How many live techniques it has.
    pub live: u64,
    /// How many of them no claim detects.
    pub undetected: u64,
    /// Those gaps, by ATT&CK id (concept id for a technique without one).
    pub techniques: Vec<String>,
}

/// The claims holding now that are blind or unassessed on a declared platform.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Blinded {
    pub blinded_detections: Vec<BlindedDetection>,
    /// Sensor fallback components that match no live data component.
    pub stale_sensor_components: Vec<StaleComponent>,
}

/// One claim with a blind or unassessed platform.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BlindedDetection {
    pub concept_id: String,
    pub technique: Option<String>,
    pub technique_concept_id: String,
    pub blind_platforms: Vec<BlindAnalytic>,
    pub unassessed_platforms: Vec<String>,
    /// Present only when the claimed technique is retired.
    #[serde(flatten)]
    pub retired: Option<RetiredTechnique>,
}

/// The retired technique a claim names, and its live replacement if it has one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RetiredTechnique {
    pub retired_technique: String,
    pub replaced_by: Option<String>,
}

/// One live analytic on a blind platform that cannot run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BlindAnalytic {
    pub platform: String,
    /// The analytic's ATT&CK id, if it has one.
    pub analytic: Option<String>,
    /// True when the analytic names no live log source.
    pub no_log_sources: bool,
    pub missing: Vec<MissingLogSource>,
}

/// An uncovered log source of a blind analytic and the data components it serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MissingLogSource {
    pub log_source: String,
    pub data_components: Vec<String>,
}

/// The sensors panel: what the synced sensor file declares, and its fallback
/// components that match no live data component. Every list is empty when no
/// sensor file is synced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Sensors {
    /// The platforms the monitored environment declares, sorted.
    pub declared_platforms: Vec<String>,
    /// Every live sensor, by concept id.
    pub sensors: Vec<SensorRow>,
    pub stale_components: Vec<StaleComponent>,
}

/// One live sensor as its sensor file describes it; every list is sorted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SensorRow {
    pub concept_id: String,
    pub title: String,
    pub kind: Option<String>,
    pub platforms: Vec<String>,
    /// The log sources it collects, as the sensor file spells them.
    pub log_sources: Vec<String>,
    /// The data components it covers when no log source matches, as spelled.
    pub fallback_components: Vec<String>,
}

/// A sensor's fallback component that matches no live data component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StaleComponent {
    pub sensor: String,
    pub component: String,
}

/// The log sources to add, in order, and the claims no log source can fix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceRecommendation {
    pub steps: Vec<SourceStep>,
    pub unfixable: Vec<UnfixableClaim>,
}

/// One step: log sources to add on a platform and the claims they unblind there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceStep {
    pub platform: String,
    pub add: Vec<LogSourceToAdd>,
    pub unblinds: Vec<ClaimRef>,
    /// The (claim, platform) pairs unblinded by this step and every step before it.
    pub cumulative_unblinded: u64,
}

/// A log source to collect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LogSourceToAdd {
    pub log_source: String,
    pub key: String,
    pub channels: Vec<String>,
}

/// A claim, named by its logic and technique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ClaimRef {
    pub concept_id: String,
    pub technique: Option<String>,
    pub technique_concept_id: String,
}

/// A claim's platform no log source can unblind, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UnfixableClaim {
    #[serde(flatten)]
    pub claim: ClaimRef,
    pub platform: String,
    pub reason: UnfixableReason,
}

/// Why no log source can unblind a claim on a platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum UnfixableReason {
    /// Every live analytic there names no live log source.
    NoRequirements,
    /// ATT&CK gives no live analytic there.
    NoAnalytic,
}

/// A detection's true-positive precision over a trailing window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Precision {
    pub logic_id: String,
    pub window_seconds: u64,
    pub true_positives: u64,
    pub false_positives: u64,
    /// `None` when the window holds no true or false positive.
    pub precision: Option<f64>,
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn gap(sub: Option<SubTechniqueCount>, attack_id: Option<&str>) -> UndetectedTechnique {
        UndetectedTechnique {
            concept_id: "techniques/t1".into(),
            attack_id: attack_id.map(str::to_string),
            sub_techniques: sub,
            tactics: vec!["TA0002".into()],
        }
    }

    #[test]
    fn a_gap_row_omits_absent_sub_techniques() {
        assert_eq!(
            serde_json::to_value(gap(None, Some("T1"))).unwrap(),
            json!({ "concept_id": "techniques/t1", "attack_id": "T1", "tactics": ["TA0002"] })
        );
    }

    #[test]
    fn a_gap_row_keeps_present_sub_techniques() {
        let sub = SubTechniqueCount {
            claimed: 1,
            total: 3,
        };
        assert_eq!(
            serde_json::to_value(gap(Some(sub), Some("T1"))).unwrap(),
            json!({ "concept_id": "techniques/t1", "attack_id": "T1",
                    "sub_techniques": { "claimed": 1, "total": 3 }, "tactics": ["TA0002"] })
        );
    }

    #[test]
    fn a_gap_row_without_an_attack_id_serializes_null() {
        assert_eq!(
            serde_json::to_value(gap(None, None)).unwrap()["attack_id"],
            Value::Null
        );
    }

    fn blinded_row(retired: Option<RetiredTechnique>) -> BlindedDetection {
        BlindedDetection {
            concept_id: "detections/d".into(),
            technique: Some("T1".into()),
            technique_concept_id: "techniques/t1".into(),
            blind_platforms: vec![BlindAnalytic {
                platform: "Windows".into(),
                analytic: None,
                no_log_sources: false,
                missing: vec![MissingLogSource {
                    log_source: "WinEventLog:Security".into(),
                    data_components: vec!["Process Creation".into()],
                }],
            }],
            unassessed_platforms: vec![],
            retired,
        }
    }

    #[test]
    fn a_live_blinded_row_has_no_retirement_fields() {
        assert_eq!(
            serde_json::to_value(blinded_row(None)).unwrap(),
            json!({ "concept_id": "detections/d", "technique": "T1",
                    "technique_concept_id": "techniques/t1",
                    "blind_platforms": [{ "platform": "Windows", "analytic": null,
                        "no_log_sources": false,
                        "missing": [{ "log_source": "WinEventLog:Security",
                                      "data_components": ["Process Creation"] }] }],
                    "unassessed_platforms": [] })
        );
    }

    #[test]
    fn a_retired_row_without_a_replacement_has_replaced_by_null() {
        let row = serde_json::to_value(blinded_row(Some(RetiredTechnique {
            retired_technique: "T9".into(),
            replaced_by: None,
        })))
        .unwrap();
        assert_eq!(row["retired_technique"], "T9");
        assert_eq!(row.get("replaced_by"), Some(&Value::Null));
    }

    #[test]
    fn a_retired_row_names_its_replacement() {
        let row = blinded_row(Some(RetiredTechnique {
            retired_technique: "T9".into(),
            replaced_by: Some("T1".into()),
        }));
        let value = serde_json::to_value(&row).unwrap();
        assert_eq!(value["replaced_by"], "T1");
        assert_eq!(
            serde_json::from_value::<BlindedDetection>(value).unwrap(),
            row
        );
    }

    #[test]
    fn precision_without_positives_is_null() {
        let p = Precision {
            logic_id: "detections/d".into(),
            window_seconds: 60,
            true_positives: 0,
            false_positives: 0,
            precision: None,
        };
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            json!({ "logic_id": "detections/d", "window_seconds": 60, "true_positives": 0,
                    "false_positives": 0, "precision": null })
        );
    }

    #[test]
    fn an_unfixable_claim_flattens_its_claim() {
        let u = UnfixableClaim {
            claim: ClaimRef {
                concept_id: "detections/d".into(),
                technique: None,
                technique_concept_id: "techniques/t1".into(),
            },
            platform: "Linux".into(),
            reason: UnfixableReason::NoAnalytic,
        };
        assert_eq!(
            serde_json::to_value(&u).unwrap(),
            json!({ "concept_id": "detections/d", "technique": null,
                    "technique_concept_id": "techniques/t1", "platform": "Linux",
                    "reason": "no-analytic" })
        );
    }
}

/// One ATT&CK tactic column of the matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MatrixTactic {
    pub concept_id: String,
    pub attack_id: Option<String>,
    pub shortname: Option<String>,
    pub name: Option<String>,
    /// The column's rows in display order; every cell in the column is in exactly one.
    pub rows: Vec<MatrixRow>,
    /// Over the column's cells, sub-techniques included.
    pub counts: StatusCounts,
}

/// A row of a tactic column: a technique and its sub-techniques in that column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MatrixRow {
    /// The row's technique concept id.
    pub technique: String,
    /// Its live sub-techniques in the same column, by concept id, in display order.
    pub sub_techniques: Vec<String>,
}

/// One live technique or sub-technique of the matrix, listed once.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MatrixCell {
    pub concept_id: String,
    pub attack_id: Option<String>,
    pub name: Option<String>,
    /// The parent technique's concept id, when the parent is a cell.
    pub parent: Option<String>,
    /// The sub-techniques that are cells, by concept id, in display order.
    pub sub_techniques: Vec<String>,
    /// The columns it is in, by tactic attack-id, or concept id without one.
    pub tactics: Vec<String>,
    pub status: CellStatus,
    /// Its status on each evaluation platform; empty when undetected.
    pub platforms: Vec<PlatformCell>,
    /// The number of distinct detection logics claiming it.
    pub rule_count: u32,
    /// Whether any claim is user-stated or an axiom.
    pub human_verified: bool,
    /// The first of `claims`.
    pub strongest: Option<ClaimCell>,
    /// Every visible claim holding at the point, strongest first.
    pub claims: Vec<ClaimCell>,
    pub overlay: Option<OverlayMatch>,
}

/// A cell's detection status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum CellStatus {
    /// Claimed, not blind anywhere, and covered on some evaluation platform.
    Covered,
    /// Claimed and blind on some evaluation platform.
    Blind,
    /// Claimed, with no evaluation platform covered or blind.
    Unassessed,
    /// No visible claim holds on it.
    Undetected,
}

/// Cells by status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StatusCounts {
    pub live: u64,
    pub covered: u64,
    pub blind: u64,
    pub unassessed: u64,
    pub undetected: u64,
}

/// One detection claim on a cell.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ClaimCell {
    pub belief_id: String,
    pub logic_id: String,
    #[serde(default, with = "gecko_extension_api::kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>")
    )]
    pub entrenchment: Option<Entrenchment>,
    pub confidence: Option<f64>,
}

/// A claimed cell's status on one evaluation platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PlatformCell {
    pub platform: String,
    pub status: CellStatus,
}

/// How the overlay's adversary uses a cell's technique; both may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OverlayMatch {
    /// The adversary uses the technique itself.
    pub direct: bool,
    /// The adversary uses live software that uses the technique.
    pub via_software: bool,
}

/// The overlay's adversary and the cells it marks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OverlaySummary {
    pub concept_id: String,
    pub stix_id: Option<String>,
    pub attack_id: Option<String>,
    pub name: Option<String>,
    /// Its STIX type: `intrusion-set`, `campaign`, `threat-actor`, `malware` or `tool`.
    #[serde(rename = "type")]
    pub r#type: String,
    /// The cells it uses directly.
    pub direct: OverlayCounts,
    /// The cells it uses directly or through software.
    pub any: OverlayCounts,
}

/// Marked cells by status, each cell counted once.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OverlayCounts {
    pub techniques: u64,
    pub covered: u64,
    pub blind: u64,
    pub unassessed: u64,
    pub undetected: u64,
}

/// The ATT&CK coverage matrix at a bitemporal point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Matrix {
    pub basis: MatrixBasis,
    /// The platform the cells and the evaluation are narrowed to.
    pub platform: Option<String>,
    /// The platforms the monitored environment declares, sorted.
    pub declared_platforms: Vec<String>,
    /// The stored matrices' external ids, e.g. `enterprise-attack`.
    pub domains: Vec<String>,
    /// The stored ATT&CK collection's version, e.g. `20.1`.
    pub attack_version: Option<String>,
    /// Every live tactic, in the stored matrix order.
    pub tactics: Vec<MatrixTactic>,
    /// Every cell once, by concept id.
    pub techniques: Vec<MatrixCell>,
    pub totals: MatrixTotals,
    pub overlay: Option<OverlaySummary>,
    /// The visible claims holding at the point on a technique that is not live.
    pub retired_claims: Vec<RetiredClaim>,
    pub notes: Vec<String>,
}

/// What each part of a matrix was read at: the claims move in time, while ATT&CK
/// and the sensors are always as currently synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MatrixBasis {
    pub claims: ClaimsBasis,
    pub attack: ReferenceBasis,
    pub sensors: ReferenceBasis,
}

/// The basis of the data a sync overwrites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReferenceBasis {
    /// As currently synced.
    Current,
}

/// Cells by status over the whole matrix, each cell once, and the claims on
/// techniques that are not live.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MatrixTotals {
    #[serde(flatten)]
    pub counts: StatusCounts,
    pub claims_on_retired_techniques: u64,
}

/// A visible claim holding at the point on a revoked, deprecated or retired
/// technique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RetiredClaim {
    pub belief_id: String,
    pub logic_id: String,
    pub technique_concept_id: String,
    pub retired_attack_id: Option<String>,
}
