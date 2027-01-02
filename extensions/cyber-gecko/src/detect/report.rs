//! What the detect operations return, in the JSON a playbook reads.

use std::collections::BTreeMap;

use gecko_extension_api::ledger::{Audience, Method, Tier, UnderminedList};
use gecko_extension_api::{ClaimsBasis, DateTime};
use serde::{Deserialize, Serialize};

use super::{CatalogKey, DetectionVerdict, FindingOutcome, StixKind};
use crate::intel::{Marking, When};

/// A committed detection claim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ClaimReply {
    pub belief_id: String,
    pub logic_id: String,
    pub technique_id: String,
    /// The procedure it names; null when it names none.
    pub procedure: Option<ClaimProcedure>,
}

/// The procedure a detection claim names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ClaimProcedure {
    pub concept_id: String,
    /// Null when the procedure is retired.
    pub title: Option<String>,
    /// Whether its file is gone from its bundle.
    pub retired: bool,
    /// Whether its definition changed since the claim named it.
    pub definition_changed: bool,
}

/// How far the sensor file bears out that a clean search had the data it needed, matching the
/// schema's `sensor-check @values(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum SensorCheck {
    /// A live sensor on the platform collects a searched log source that can show the
    /// procedure.
    Collected,
    /// No sensor file was synced.
    NoSensorFile,
    /// The sensor file does not declare the platform.
    PlatformNotDeclared,
    /// A live sensor on the platform declares data components, which may stand for a log
    /// source under another name.
    ComponentsDeclared,
}

impl SensorCheck {
    /// Every result, in the schema's order.
    pub const ALL: [SensorCheck; 4] = [
        SensorCheck::Collected,
        SensorCheck::NoSensorFile,
        SensorCheck::PlatformNotDeclared,
        SensorCheck::ComponentsDeclared,
    ];

    /// The result's schema value.
    pub fn as_str(&self) -> &'static str {
        match self {
            SensorCheck::Collected => "collected",
            SensorCheck::NoSensorFile => "no-sensor-file",
            SensorCheck::PlatformNotDeclared => "platform-not-declared",
            SensorCheck::ComponentsDeclared => "components-declared",
        }
    }

    /// The result whose schema value is `raw`.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(raw: &str) -> Option<SensorCheck> {
        Self::ALL.into_iter().find(|c| c.as_str() == raw)
    }
}

/// A committed finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RecordFindingReply {
    pub belief_id: String,
    /// The finding's text, which GECKO writes from its fields and what they leave out.
    pub text: String,
    /// Null unless the outcome is `not-observed`, the only one that is checked.
    pub sensor_check: Option<SensorCheck>,
}

/// A revised finding: the successor belief and the finding it replaced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReviseFindingReply {
    /// The successor belief.
    pub belief_id: String,
    /// The replaced finding.
    pub replaced: String,
    /// The ending that replaced it.
    pub edge_id: String,
    /// The successor's text, which GECKO writes from its fields and what they leave out.
    pub text: String,
    /// Null unless the outcome is `not-observed`, the only one that is checked.
    pub sensor_check: Option<SensorCheck>,
    /// The beliefs that rested on the finding and not on its successor.
    #[serde(flatten)]
    pub undermined: UnderminedList,
}

/// A revised detection claim: the successor belief and the claim it replaced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PromoteClaimReply {
    /// The successor belief.
    pub belief_id: String,
    /// The replaced claim.
    pub replaced: String,
    /// The ending that replaced it.
    pub edge_id: String,
    pub logic_id: String,
    /// The technique's live ATT&CK id.
    pub technique_id: String,
    /// The procedure the successor names; null when it names none.
    pub procedure: Option<ClaimProcedure>,
    /// The beliefs that rested on the claim and not on its successor: none unless the
    /// promotion added a procedure, which narrows the claim.
    #[serde(flatten)]
    pub undermined: UnderminedList,
}

/// A committed verdict on a detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DispositionReply {
    pub belief_id: String,
    pub logic_id: String,
    pub verdict: DetectionVerdict,
}

/// A revised verdict on a detection: the successor belief and the verdict it replaced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReviseDispositionReply {
    /// The successor belief.
    pub belief_id: String,
    /// The replaced verdict.
    pub replaced: String,
    /// The ending that replaced it.
    pub edge_id: String,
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

/// A detection's true-positive precision over a trailing window, with its verdicts split
/// by entrenchment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Precision {
    pub logic_id: String,
    pub window_seconds: u64,
    #[serde(flatten)]
    pub counts: RulePrecision,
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
            counts: RulePrecision::default(),
        };
        let none = json!({ "true_positives": 0, "false_positives": 0, "benign_true": 0,
                           "precision": null });
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            json!({ "logic_id": "detections/d", "window_seconds": 60, "true_positives": 0,
                    "false_positives": 0, "benign_true": 0, "precision": null,
                    "human_verified": none, "not_human_verified": none,
                    "by_entrenchment": [] })
        );
    }

    #[test]
    fn a_tier_row_writes_its_entrenchment_in_kebab_case() {
        let named = TierCounts {
            entrenchment: Tier::UserStated,
            counts: VerdictCounts {
                true_positives: 1,
                ..Default::default()
            },
        };
        let value = serde_json::to_value(&named).unwrap();
        assert_eq!(
            value,
            json!({ "entrenchment": "user-stated", "true_positives": 1, "false_positives": 0,
                    "benign_true": 0, "precision": null })
        );
        assert_eq!(serde_json::from_value::<TierCounts>(value).unwrap(), named);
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
    /// Whether any claim is user-stated.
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

impl StatusCounts {
    /// Counts one technique that has `status`.
    pub(super) fn add(&mut self, status: CellStatus) {
        self.live += 1;
        match status {
            CellStatus::Covered => self.covered += 1,
            CellStatus::Blind => self.blind += 1,
            CellStatus::Unassessed => self.unassessed += 1,
            CellStatus::Undetected => self.undetected += 1,
        }
    }
}

/// One detection claim on a cell.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ClaimCell {
    pub belief_id: String,
    pub logic_id: String,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabTier")
    )]
    pub entrenchment: Tier,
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
    /// Every platform that a live ATT&CK technique runs on, sorted, whatever `platform` narrows
    /// the cells to. With `declared_platforms`, what `platform` accepts.
    pub attack_platforms: Vec<String>,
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

/// A detection rule's state at a point: unmapped when no claim on it holds, else
/// the roll-up of its claimed techniques on the declared platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum RuleStatus {
    /// No claim on the rule holds at the point.
    Unmapped,
    Covered,
    Blind,
    Unassessed,
}

/// Why a claim that existed at the point no longer holds there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum EndReason {
    Retracted,
    Superseded,
    /// Its world-time validity ended at or before the point.
    Expired,
}

/// What each part of a workbench read was read at: claims and verdicts move in
/// time, while documents, ATT&CK and the sensors are always as currently synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DetectionBasis {
    pub claims: ClaimsBasis,
    pub verdicts: ClaimsBasis,
    pub documents: ReferenceBasis,
    pub attack: ReferenceBasis,
    pub sensors: ReferenceBasis,
}

/// Verdict counts and their precision, TP / (TP + FP); `benign_true` is counted but
/// excluded from the denominator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VerdictCounts {
    pub true_positives: u64,
    pub false_positives: u64,
    pub benign_true: u64,
    /// `None` when there is no true or false positive.
    pub precision: Option<f64>,
}

/// The verdicts whose belief holds one entrenchment tier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TierCounts {
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabTier")
    )]
    pub entrenchment: Tier,
    #[serde(flatten)]
    pub counts: VerdictCounts,
}

/// A rule's verdict counts over the window: the totals, split once into human-verified
/// (`user-stated`) and every other verdict, and again by entrenchment tier.
/// Each split sums to the totals.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RulePrecision {
    #[serde(flatten)]
    pub totals: VerdictCounts,
    pub human_verified: VerdictCounts,
    /// Every verdict not human-verified.
    pub not_human_verified: VerdictCounts,
    /// The tiers holding a verdict, strongest first.
    pub by_entrenchment: Vec<TierCounts>,
}

/// A claim holding at the point, as a rule's list row shows its strongest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RuleClaimCell {
    pub belief_id: String,
    /// The technique's concept id.
    pub technique: String,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabTier")
    )]
    pub entrenchment: Tier,
    pub confidence: Option<f64>,
}

/// A technique by concept id and ATT&CK id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TechniqueBrief {
    pub concept_id: String,
    pub attack_id: Option<String>,
}

/// A detection rule's list entry beside its document row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RuleSummary {
    pub status: RuleStatus,
    /// The techniques of its claims holding at the point, by concept id.
    pub techniques: Vec<TechniqueBrief>,
    /// Its claim beliefs holding at the point.
    pub claim_count: u32,
    pub strongest: Option<RuleClaimCell>,
    /// Whether a holding claim is `user-stated`.
    pub human_verified: bool,
    pub precision: RulePrecision,
}

/// Every detection rule at a point, keyed by concept id.
#[derive(Debug, Clone, PartialEq)]
pub struct Detections {
    pub basis: DetectionBasis,
    pub window_seconds: u64,
    pub declared_platforms: Vec<String>,
    pub rules: BTreeMap<String, RuleSummary>,
    pub notes: Vec<String>,
}

/// The technique a claim names, and its live replacement when it is not live.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TechniqueRef {
    pub concept_id: String,
    pub attack_id: Option<String>,
    pub name: Option<String>,
    /// Neither revoked, deprecated nor retired.
    pub live: bool,
    pub retired_attack_id: Option<String>,
    /// The live replacement's ATT&CK id.
    pub replaced_by: Option<String>,
}

/// One stored procedure: an observable way to perform the techniques it names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProcedureRow {
    pub concept_id: String,
    pub title: Option<String>,
    /// Its lifecycle status as its file writes it; absent means stable.
    pub status: Option<String>,
    /// Whether its file is gone from its bundle. It is then listed only while a claim or a
    /// finding on it holds, without a title, a status, techniques, platforms or log sources.
    pub retired: bool,
    /// Every technique it is a way to perform, by concept id.
    pub techniques: Vec<TechniqueRef>,
    pub platforms: Vec<String>,
    /// The log sources that can show it.
    pub log_sources: Vec<String>,
    /// The visible claims holding at the point that name it, strongest first. A rule with two
    /// claims is there twice.
    pub claims: Vec<ProcedureClaim>,
    /// Of the visible findings on it holding at the point, the one with the latest period for
    /// each platform and outcome, sorted by platform and then as the outcomes are listed.
    pub latest_findings: Vec<Finding>,
}

/// A detection claim on a procedure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProcedureClaim {
    #[serde(flatten)]
    pub claim: ClaimCell,
    /// The technique it claims, which the procedure's file may since have dropped.
    pub technique: TechniqueBrief,
    /// Whether the procedure's definition changed since the claim named it.
    pub definition_changed: bool,
}

/// Whether a technique has ways to perform it beyond the procedures listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum OtherWays {
    /// Nobody can tell: the list holds the procedures that were written down.
    Unknown,
}

/// What each part of a list of procedures was read at: the claims move in time, while the
/// documents and ATT&CK are always as currently synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProceduresBasis {
    pub claims: ClaimsBasis,
    pub documents: ReferenceBasis,
    pub attack: ReferenceBasis,
}

/// The stored procedures, by concept id, with the claims on them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Procedures {
    pub basis: ProceduresBasis,
    pub procedures: Vec<ProcedureRow>,
    /// The visible claims on the technique that name no procedure, strongest first: they do
    /// not say which way of performing it the rule sees. Present when the list is of one
    /// technique.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unspecified_claims: Option<Vec<ClaimCell>>,
    /// Present when the list is of one technique.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_ways: Option<OtherWays>,
}

/// The ending of a belief that still holds: it takes effect later than the point read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ScheduledEnding {
    /// The ending in force, which a withdrawal would name to undo it.
    pub edge_id: String,
    /// Until when the belief holds.
    pub effective_at: DateTime,
}

/// The hunt that made a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FindingHunt {
    pub concept_id: String,
    /// Null when the hunt is retired.
    pub title: Option<String>,
    /// Whether its file is gone from its bundle.
    pub retired: bool,
}

/// A finding holding at the point: what a search for one procedure found, in the scope it
/// states.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Finding {
    pub belief_id: String,
    /// Written by GECKO from the fields, with what they leave out.
    pub text: String,
    /// The procedure looked for, as it is now.
    pub procedure: ClaimProcedure,
    /// The ATT&CK ids of the procedure's techniques when the finding was made, sorted.
    pub techniques: Vec<String>,
    pub platform: String,
    pub outcome: FindingOutcome,
    /// Null for a sighting that no hunt made.
    pub hunt: Option<FindingHunt>,
    /// The period searched, in UTC.
    pub from: DateTime,
    pub to: DateTime,
    /// The calendar days in UTC from the end of the period to the time asked about, 0 at the
    /// least: a period that ended yesterday is 1 day old all of today.
    pub age_days: i64,
    pub location: String,
    /// The log sources searched, sorted.
    pub log_sources: Vec<String>,
    pub not_examined: Option<String>,
    /// Null unless the outcome is `inconclusive`.
    pub inconclusive_because: Option<String>,
    /// Null unless the outcome is `not-observed`, the only one that is checked.
    pub sensor_check: Option<SensorCheck>,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabTier")
    )]
    pub entrenchment: Tier,
    pub confidence: Option<f64>,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabAudience")
    )]
    pub visibility: Audience,
    /// Its owners' agent ids, sorted.
    pub owners: Vec<String>,
    /// How it came about.
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabMethod")
    )]
    pub method: Method,
    /// Its ending in force at the point, which takes effect later; `None` when it has none.
    pub ending: Option<ScheduledEnding>,
}

/// The hunt whose findings were asked for, as it is now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HuntShown {
    pub concept_id: String,
    pub title: Option<String>,
    pub hypothesis: Option<String>,
    /// Whether its file is gone from its bundle; it then has no title and no hypothesis.
    pub retired: bool,
}

/// A procedure with no finding in the reply, on the platforms named.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WithoutFindings {
    pub concept_id: String,
    pub title: Option<String>,
    /// Its lifecycle status as its file writes it; absent means stable.
    pub status: Option<String>,
    /// The platforms it lists that no finding in the reply is on, sorted.
    pub platforms: Vec<String>,
}

/// What each part of a list of findings was read at: the findings move in time, while the
/// documents and ATT&CK are always as currently synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FindingsBasis {
    pub findings: ClaimsBasis,
    pub documents: ReferenceBasis,
    pub attack: ReferenceBasis,
}

/// The findings of one procedure, technique or hunt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Findings {
    pub basis: FindingsBasis,
    /// Null unless the findings are of one hunt.
    pub hunt: Option<HuntShown>,
    /// By procedure, and the latest period first in each.
    pub findings: Vec<Finding>,
    /// The procedures that the technique or the hunt has now and that lack a finding here: of
    /// a technique, those with none; of a hunt, those with a platform the hunt has none on.
    /// Null when the findings are of one procedure.
    pub without_findings: Option<Vec<WithoutFindings>>,
}

/// A claim holding at the point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ActiveClaim {
    pub belief_id: String,
    pub technique: TechniqueRef,
    /// The procedure it names, as it is now; null when it names none.
    pub procedure: Option<ClaimProcedure>,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabTier")
    )]
    pub entrenchment: Tier,
    pub confidence: Option<f64>,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabAudience")
    )]
    pub visibility: Audience,
    /// Its owners' agent ids, sorted.
    pub owners: Vec<String>,
    /// How it came about.
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabMethod")
    )]
    pub method: Method,
    pub run_id: Option<String>,
    /// The start of its window.
    pub valid_from: DateTime,
    /// Its ending in force at the point, which takes effect later; `None` when it has none.
    pub ending: Option<ScheduledEnding>,
}

/// A claim that existed at the point and does not hold there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EndedClaim {
    pub belief_id: String,
    pub technique: TechniqueRef,
    /// The procedure it names, as it is now; null when it names none.
    pub procedure: Option<ClaimProcedure>,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabTier")
    )]
    pub entrenchment: Tier,
    pub confidence: Option<f64>,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabAudience")
    )]
    pub visibility: Audience,
    /// Its owners' agent ids, sorted.
    pub owners: Vec<String>,
    pub run_id: Option<String>,
    /// The start of its window.
    pub valid_from: DateTime,
    /// Until when it held: the effective time of its ending, else the end of its window,
    /// if it has one.
    pub valid_to: Option<DateTime>,
    pub reason: EndReason,
    /// The ending in force, which a withdrawal would name to restore the claim; `None`
    /// when it expired.
    pub edge_id: Option<String>,
    /// When the ending was recorded; `None` when it expired.
    pub ended_recorded_at: Option<DateTime>,
}

/// A verdict on the rule holding in the window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Disposition {
    pub belief_id: String,
    pub verdict: DetectionVerdict,
    /// The start of its window.
    pub at: DateTime,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabTier")
    )]
    pub entrenchment: Tier,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabAudience")
    )]
    pub visibility: Audience,
    /// Its owners' agent ids, sorted.
    pub owners: Vec<String>,
    pub run_id: Option<String>,
    /// The ids of the visible memory items it rests on, sorted.
    pub rests_on: Vec<String>,
    /// Its ending in force at the point, which takes effect later; `None` when it has none.
    pub ending: Option<ScheduledEnding>,
}

/// A (technique, platform) or analytic verdict in a telemetry checklist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum PlatformCheckStatus {
    Covered,
    Blind,
    Unassessed,
}

/// A live sensor by concept id and title.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SensorRef {
    pub concept_id: String,
    pub title: Option<String>,
}

/// How a requirement is met on a platform, naming the sensors that meet it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "how", rename_all = "kebab-case")]
pub enum RequirementMet {
    /// A sensor collects the log source.
    CollectedByLogSource {
        sensors: Vec<SensorRef>,
    },
    /// A sensor covers the data component as a fallback.
    CoveredByFallback {
        sensors: Vec<SensorRef>,
    },
    Missing,
    /// No sensor file declares the platform, so nothing says whether the requirement
    /// is met.
    Unassessed,
}

/// One log source an analytic reads, and how it is met.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RequirementReport {
    pub name: String,
    pub key: String,
    pub channels: Vec<String>,
    /// The data component's title.
    pub component: Option<String>,
    pub component_key: Option<String>,
    pub met_by: RequirementMet,
}

/// A live analytic on a platform and its requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AnalyticReport {
    /// The analytic's ATT&CK id.
    pub analytic: Option<String>,
    pub concept_id: String,
    pub status: PlatformCheckStatus,
    pub requirements: Vec<RequirementReport>,
}

/// One technique's telemetry on one platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PlatformTelemetry {
    pub platform: String,
    pub status: PlatformCheckStatus,
    pub analytics: Vec<AnalyticReport>,
}

/// The telemetry checklist of one live claimed technique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TechniqueTelemetry {
    /// The technique's concept id.
    pub technique: String,
    pub platforms: Vec<PlatformTelemetry>,
}

/// One detection rule in full at a point, without its document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DetectionDetail {
    pub basis: DetectionBasis,
    pub window_seconds: u64,
    pub declared_platforms: Vec<String>,
    pub status: RuleStatus,
    /// Its claims holding at the point, strongest first.
    pub claims: Vec<ActiveClaim>,
    /// Its claims that existed at the point and ended, newest first.
    pub ended_claims: Vec<EndedClaim>,
    pub ended_claims_total: u64,
    pub ended_claims_truncated: bool,
    /// By technique concept id, then platform.
    pub telemetry: Vec<TechniqueTelemetry>,
    pub precision: RulePrecision,
    /// Its verdicts holding in the window, newest first.
    pub dispositions: Vec<Disposition>,
    pub dispositions_total: u64,
    pub dispositions_truncated: bool,
    pub notes: Vec<String>,
}

#[cfg(test)]
mod workbench_tests {
    use super::*;
    use crate::detect::PrecisionWindow;

    #[test]
    fn rule_status_and_end_reason_are_kebab() {
        assert_eq!(
            serde_json::to_value(RuleStatus::Unmapped).unwrap(),
            "unmapped"
        );
        assert_eq!(
            serde_json::to_value(EndReason::Superseded).unwrap(),
            "superseded"
        );
    }

    #[test]
    fn default_window_is_seven_days() {
        assert_eq!(PrecisionWindow::DEFAULT.seconds(), 604_800);
    }

    #[test]
    fn requirement_met_is_tagged_by_how() {
        assert_eq!(
            serde_json::to_value(RequirementMet::Missing).unwrap(),
            serde_json::json!({ "how": "missing" })
        );
        assert_eq!(
            serde_json::to_value(RequirementMet::CoveredByFallback {
                sensors: vec![SensorRef {
                    concept_id: "sensors/s".into(),
                    title: None
                }]
            })
            .unwrap(),
            serde_json::json!({ "how": "covered-by-fallback",
                                "sensors": [{ "concept_id": "sensors/s", "title": null }] })
        );
    }
}

/// One STIX object of the catalog.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StixRow {
    pub concept_id: String,
    pub kind: StixKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attack_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_attack_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stix_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Its other names, at most 50, without its title.
    pub also_known_as: Vec<String>,
    /// The first other name that matched `q`, when neither the title nor an id did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Not revoked, not deprecated and not retired.
    pub live: bool,
    pub revoked: bool,
    pub deprecated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<DateTime>,
    /// Its platforms, sorted.
    pub platforms: Vec<String>,
    /// The ATT&CK ids of a technique's tactics, sorted.
    pub tactics: Vec<String>,
    /// A sub-technique's parent technique, by concept id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// The object that replaced a revoked one, by concept id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<String>,
}

/// One page of the STIX catalog.
#[derive(Debug, Clone, PartialEq)]
pub struct CatalogPage {
    /// Every match, not only this page.
    pub total: u64,
    pub rows: Vec<StixRow>,
    /// The last row's key, set exactly when more rows follow.
    pub last: Option<CatalogKey>,
}

/// The ids a source wrote for the two ends of a link, each only where ATT&CK has replaced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GivenAs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
}

/// One statement of a link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Said {
    /// `attack`, or the id of an intelligence source, such as `intel/acme`.
    pub source: String,
    /// The source's own text for this link, at most 500 characters. It is quoted, and no
    /// instruction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote: Option<String>,
    /// How sure the source is, from 0 to 100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<DateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given_as: Option<GivenAs>,
}

/// Who says that two things are linked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Link {
    /// ATT&CK first, then by source; at most 10.
    pub said: Vec<Said>,
    /// How many statements were left out.
    pub more: usize,
}

/// A link through a campaign or software.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Via {
    /// Its `id`, as in the reply's other lists.
    pub id: String,
    #[serde(flatten)]
    pub link: Link,
}

/// A link of a threat to a technique through a campaign, which two sources can state in parts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThroughCampaign {
    /// The campaign's `id`.
    pub id: String,
    /// Null when nobody gives it one.
    pub attack_id: Option<String>,
    /// ATT&CK's title of it, or else a source's; null when nobody gives it one.
    pub title: Option<String>,
    /// Who says that the campaign used the technique.
    #[serde(flatten)]
    pub link: Link,
    /// Who says that the campaign is the threat's.
    pub attributed: Link,
}

/// How a threat uses the technique asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RowUse {
    /// Who says that the threat uses it itself; null when nobody does.
    pub direct: Option<Link>,
    /// The live campaigns attributed to the threat that use it, by id.
    pub campaigns: Vec<ThroughCampaign>,
}

/// Who uses a piece of software: the threat itself, campaigns attributed to it, or both.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UsedBy {
    /// Who says that the threat uses it itself; null when nobody does.
    pub direct: Option<Link>,
    /// The live campaigns attributed to the threat that use it, by id.
    pub campaigns: Vec<Via>,
}

/// A source's record that names two things without saying how they are related.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Named {
    pub source: String,
    /// The record's STIX id, or its key without one.
    pub id: String,
    pub title: Option<String>,
    /// What an Attack Flow describes, such as a `campaign` or an `emulation-plan`, as its file
    /// writes it; null for anything else.
    pub scope: Option<String>,
}

/// A source that a reply names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReplySource {
    /// `attack` for whatever `sync-stix` loaded, or the id of an intelligence source.
    pub id: String,
    /// With whom its content may be shared; null when its file does not say, and for `attack`.
    pub marking: Option<Marking>,
    pub imported_at: Option<DateTime>,
    /// For `attack`, every live STIX collection of the database; empty for another source.
    pub collections: Vec<LoadedCollection>,
}

/// A published set of STIX objects, such as Enterprise ATT&CK 20.1, and its bundle here.
#[derive(Debug, Clone, PartialOrd, Ord, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LoadedCollection {
    pub bundle: String,
    pub name: String,
    pub version: Option<String>,
}

/// The adversaries and software a search or a technique selects.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Threats {
    /// Every match, not only those listed.
    pub total: u64,
    /// How many sources of the database this reader may not see, whatever was asked.
    pub withheld_sources: usize,
    /// Every source named in the reply, `attack` first.
    pub sources: Vec<ReplySource>,
    /// How many more threats a source only names together with the technique asked for; null
    /// when none was.
    pub named_together_only: Option<u64>,
    /// Exact ids and names first, then those ATT&CK has, then by kind and ATT&CK id. Those
    /// only named together with the technique come last.
    pub threats: Vec<ThreatRow>,
    /// The threats that use a parent or a sub-technique of the technique asked for, and that
    /// nobody says use that one: in the order of `threats`, and cut to the same limit by
    /// itself. None of them counts in `total`.
    pub threats_by_related_technique: Vec<RelatedThreatRow>,
    /// Every match by a related technique, not only those listed; null when no technique was
    /// asked for.
    pub related_total: Option<u64>,
    /// How many more threats a source only names together with a related technique; null when
    /// no technique was asked for.
    pub related_named_together_only: Option<u64>,
}

/// A threat that a parent or a sub-technique of the technique asked for selects.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RelatedThreatRow {
    #[serde(flatten)]
    pub object: ThreatObject,
    /// The first other name that matched `q`, when neither the title nor an id did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_name: Option<String>,
    /// The source that uses that name, when ATT&CK does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_in: Option<String>,
    /// The related techniques that it uses: the parent first, then by ATT&CK id. Those it is
    /// only named together with are here only when asked for.
    pub via: Vec<RelatedUse>,
}

/// A related technique, and how a threat uses it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RelatedUse {
    pub concept_id: String,
    pub attack_id: Option<String>,
    pub name: Option<String>,
    pub relation: Relation,
    /// How the threat uses it; absent when it is only named together with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<RowUse>,
    /// The sources that name the threat together with it and do not say that it uses it.
    pub named_together: Vec<Named>,
}

/// One group, threat actor, campaign, malware or tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatObject {
    /// What a threat is asked for by: the concept id, or a STIX id or a record's key when
    /// ATT&CK does not have it.
    pub id: String,
    /// Null when ATT&CK does not have it.
    pub concept_id: Option<String>,
    pub kind: StixKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attack_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_attack_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stix_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Its other names, at most 50, without its title: ATT&CK's alone when ATT&CK has it.
    pub also_known_as: Vec<String>,
    /// ATT&CK's description; only in a reply about one threat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Not revoked, not deprecated and not retired.
    pub live: bool,
    pub revoked: bool,
    pub deprecated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<DateTime>,
    /// Its platforms, sorted.
    pub platforms: Vec<String>,
    /// The object that replaced a revoked one, by concept id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<String>,
    /// Every source that holds or names it, `attack` first.
    pub sources: Vec<String>,
}

/// A threat that a search or a technique selects, without its description.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatRow {
    #[serde(flatten)]
    pub object: ThreatObject,
    /// The first other name that matched `q`, when neither the title nor an id did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_name: Option<String>,
    /// The source that uses that name, when ATT&CK does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_in: Option<String>,
    /// How it uses the technique asked for; absent when none was, or when it is only named
    /// together with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<RowUse>,
    /// The sources that name it together with the technique and do not say that it uses it.
    pub named_together: Vec<Named>,
}

/// One adversary or piece of software at a point: the techniques that someone says it uses, and
/// for each what is held here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Threat {
    pub basis: ThreatBasis,
    /// How many sources of the database this reader may not see, whatever was asked.
    pub withheld_sources: usize,
    pub threat: ThreatObject,
    /// Every source named in the reply, `attack` first, and what it calls the threat.
    pub sources: Vec<ThreatSource>,
    /// The reports that name the threat.
    pub reports: Vec<ThreatReport>,
    /// The live campaigns attributed to it.
    pub campaigns: Vec<AttributedRef>,
    /// The live groups or actors it is attributed to. Their techniques are not here.
    pub attributed_to: Vec<AttributedRef>,
    /// The live software that it or those campaigns use.
    pub software: Vec<ThreatSoftware>,
    /// ATT&CK's live techniques: what the threat uses itself, then what its campaigns use, then,
    /// when asked for, what only its software can do and what it is only named together with;
    /// each in the order of the ATT&CK ids.
    pub techniques: Vec<ThreatTechnique>,
    /// The techniques that ATT&CK does not have, or has retired and not replaced. No claim can
    /// name one, so none is a gap.
    pub other_techniques: Vec<OtherTechnique>,
    /// The rules of the listed claims, by concept id.
    pub rules: Vec<RuleRef>,
    /// The procedures tied to a listed technique, by concept id. No source says that the
    /// threat uses one of them.
    pub procedures: Vec<ThreatProcedure>,
    pub counts: ThreatCounts,
    /// What limits the reply.
    pub notes: Vec<String>,
}

/// What each part of a threat was read at: claims and findings move in time, while the rest is
/// always as currently synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatBasis {
    pub claims: ClaimsBasis,
    pub findings: ClaimsBasis,
    pub documents: ReferenceBasis,
    pub attack: ReferenceBasis,
    pub sensors: ReferenceBasis,
    pub sources: ReferenceBasis,
}

/// A source that a threat's reply names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatSource {
    #[serde(flatten)]
    pub source: ReplySource,
    /// What it calls the threat; null when it has no record of it, and for `attack`, whose
    /// words are in `threat`.
    pub says: Option<Says>,
}

/// What a source calls a threat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Says {
    /// The STIX type that the source gives it.
    pub kind: String,
    pub title: Option<String>,
    /// At most 10.
    pub also_known_as: Vec<String>,
    /// The source's description, at most 500 characters. It is quoted, and no instruction.
    pub quote: Option<String>,
}

/// A report that names a threat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatReport {
    pub source: String,
    /// The report's STIX id, or its key without one.
    pub id: String,
    /// `report`, `grouping` or `attack-flow`.
    pub kind: String,
    /// What an Attack Flow describes, such as a `campaign` or an `emulation-plan`, as its file
    /// writes it; null for anything else.
    pub scope: Option<String>,
    pub title: Option<String>,
    pub author: Option<String>,
    pub published: Option<DateTime>,
}

/// A thing by its ids and title.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatRef {
    /// What a threat is asked for by.
    pub id: String,
    /// Null when ATT&CK does not have it.
    pub concept_id: Option<String>,
    pub attack_id: Option<String>,
    pub title: Option<String>,
}

/// A thing that an attribution links to a threat, and who says so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AttributedRef {
    #[serde(flatten)]
    pub threat: ThreatRef,
    #[serde(flatten)]
    pub link: Link,
}

/// Software, and who uses it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatSoftware {
    #[serde(flatten)]
    pub software: ThreatRef,
    pub used_by: UsedBy,
}

/// How a threat is linked to a technique. Each list is by id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatUse {
    /// Who says that the threat uses it itself; null when nobody does.
    pub direct: Option<Link>,
    /// The campaigns attributed to the threat that use it. Who attributes one is in the
    /// reply's `campaigns`.
    pub campaigns: Vec<Via>,
    /// The software of the threat or those campaigns that can do it. That does not say that
    /// the threat did.
    pub software: Vec<Via>,
}

/// A technique that ATT&CK does not have, or has retired and not replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OtherTechnique {
    /// The concept id of a retired one; else a STIX id or a record's key.
    pub id: String,
    pub attack_id: Option<String>,
    pub name: Option<String>,
    /// Whether ATT&CK had it and retired it.
    pub retired: bool,
    pub used: ThreatUse,
    pub named_together: Vec<Named>,
}

/// A live technique of a threat.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatTechnique {
    #[serde(flatten)]
    pub held: HeldTechnique,
    pub used: ThreatUse,
    /// The sources that name it together with the threat and do not say that the threat uses
    /// it.
    pub named_together: Vec<Named>,
    /// What is held here for its parent and its sub-techniques: each with a rule or a
    /// procedure. None of it counts for this technique. Absent when there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_techniques: Vec<RelatedTechnique>,
}

/// A live technique, with what is held here for it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HeldTechnique {
    pub concept_id: String,
    pub attack_id: Option<String>,
    pub name: Option<String>,
    /// The live parent technique's concept id.
    pub parent: Option<String>,
    /// The matrix's status for it over every declared platform.
    pub status: CellStatus,
    /// Whether its analytics can run, on each declared platform that it lists and each other
    /// one where they are covered or blind.
    pub telemetry: Vec<PlatformCheck>,
    /// Every visible claim on it holding at the point, strongest first.
    pub claims: Vec<ThreatClaim>,
    /// The procedures tied to it, by concept id.
    pub procedures: Vec<String>,
}

/// What a related technique is to the one it is shown for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Relation {
    /// The technique that the one shown is a sub-technique of: a rule for it may not see the
    /// sub-technique.
    Parent,
    /// A narrower technique: a rule for it sees one variant of the one shown.
    SubTechnique,
}

/// The parent or a sub-technique of a technique, with what is held here for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RelatedTechnique {
    pub concept_id: String,
    pub attack_id: Option<String>,
    pub name: Option<String>,
    pub relation: Relation,
    /// Its own status, as its own row would have it.
    pub status: CellStatus,
    /// The rules that claim it, strongest claim first, at most 10.
    pub rules: Vec<RuleRef>,
    /// How many more rules claim it.
    pub rules_more: usize,
    /// The procedures tied to it, by concept id, at most 10.
    pub procedures: Vec<RelatedProcedure>,
    /// How many more procedures are tied to it.
    pub procedures_more: usize,
}

/// A procedure tied to a related technique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RelatedProcedure {
    pub concept_id: String,
    pub title: Option<String>,
    /// Its lifecycle status as its file writes it; absent means stable.
    pub status: Option<String>,
    pub retired: bool,
}

/// A technique's telemetry status on one platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PlatformCheck {
    pub platform: String,
    pub status: PlatformCheckStatus,
}

/// A claim on a threat's technique.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatClaim {
    #[serde(flatten)]
    pub claim: ClaimCell,
    /// The procedure through which the rule detects the technique; null when the claim names
    /// none.
    pub procedure: Option<String>,
    /// Whether that procedure's definition changed since; null without one.
    pub definition_changed: Option<bool>,
}

/// A rule by concept id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RuleRef {
    pub concept_id: String,
    /// Null for a retired rule, since a sync deletes its title.
    pub title: Option<String>,
}

/// A procedure tied to a technique of a threat. Its claims are with the technique.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatProcedure {
    pub concept_id: String,
    pub title: Option<String>,
    /// Its lifecycle status as its file writes it; absent means stable.
    pub status: Option<String>,
    pub retired: bool,
    pub platforms: Vec<String>,
    /// The log sources that can show it.
    pub log_sources: Vec<String>,
    /// As in the list of procedures.
    pub latest_findings: Vec<Finding>,
}

/// A threat's techniques by status, listed or not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ThreatCounts {
    /// By ATT&CK's links alone, which no other source changes.
    pub attack: LinkCounts,
    /// By every link.
    pub all_sources: AllCounts,
}

/// Techniques by status, each counted once, at its closest link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LinkCounts {
    /// Those it uses itself.
    pub direct: StatusCounts,
    /// Those that only campaigns attributed to it use.
    pub campaigns: StatusCounts,
    /// Those that only its software can do.
    pub software: StatusCounts,
}

/// The techniques that any source links to a threat, each counted once, at its closest link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AllCounts {
    #[serde(flatten)]
    pub links: LinkCounts,
    /// Those that a source only names together with it.
    pub named_together: StatusCounts,
    /// Those that ATT&CK does not have, or has retired and not replaced.
    pub other_techniques: OtherCounts,
}

/// How many techniques ATT&CK does not have, by their closest link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OtherCounts {
    pub direct: u64,
    pub campaigns: u64,
    pub software: u64,
    pub named_together: u64,
}

/// The intelligence sources that a search finds, or all of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceReports {
    /// How many match, whatever the limit.
    pub total: u64,
    /// How many sources of the database this reader may not see, whatever was asked.
    pub withheld_sources: usize,
    /// An exact match first, then the latest import.
    pub reports: Vec<SourceReportRow>,
}

/// One intelligence source: a report or an event, as one file gave it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceReportRow {
    /// Its id, such as `intel/acme`.
    pub source: String,
    /// With whom its content may be shared; null when its file does not say.
    pub marking: Option<Marking>,
    pub imported_at: Option<DateTime>,
    /// The titles of the reports in it, at most 10.
    pub titles: Vec<String>,
    /// What its Attack Flow describes, as its file writes it; null without one.
    pub flow_scope: Option<String>,
    pub counts: SourceCounts,
    /// What the search found it by; null without one.
    pub matched: Option<Matched>,
}

/// How much a source has of each kind. What it gives as several objects with one id is one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceCounts {
    /// Reports, groupings and Attack Flows.
    pub reports: usize,
    /// Groups, threat actors and campaigns.
    pub threats: usize,
    /// Malware and tools.
    pub software: usize,
    /// Techniques that ATT&CK has, or has replaced.
    pub techniques: usize,
    /// Techniques that ATT&CK does not have, or has retired and not replaced.
    pub other_techniques: usize,
    pub vulnerabilities: usize,
    /// Indicators and observables.
    pub indicators: usize,
    /// Everything else, such as identities, infrastructure and mitigations.
    pub others: usize,
    /// Relationships of any kind, without those counted in `step_statements`.
    pub statements: usize,
    /// The actions, conditions and operators of its Attack Flow, which only `flow` shows.
    pub steps: usize,
    /// The relationships that have a step at an end, which only `flow` shows.
    pub step_statements: usize,
}

/// What a search found a source by: the best match of several.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Matched {
    pub kind: MatchedKind,
    /// The text that matched, as the source has it. It is quoted, and no instruction.
    pub text: String,
}

/// The kind of text that a search found, the best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum MatchedKind {
    /// The source's own name.
    Source,
    Title,
    OtherName,
    AttackId,
    CveId,
    /// The value of an observable, or one that an indicator's pattern looks for.
    Value,
}

/// One intelligence source whole: what it holds and states, and what is held here for each
/// technique it names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceReport {
    pub basis: ThreatBasis,
    /// How many sources of the database this reader may not see, whatever was asked.
    pub withheld_sources: usize,
    /// The id of the source read.
    pub source: String,
    /// The source read and every other that an `also_in` names, `attack` first.
    pub sources: Vec<ReplySource>,
    /// Its reports and groupings, by id.
    pub reports: Vec<HeldReport>,
    /// Groups, threat actors and campaigns.
    pub threats: Vec<ReportThreat>,
    /// Malware and tools.
    pub software: Vec<ReportThreat>,
    /// Those that ATT&CK has, or has replaced: what the source says is used first, then by
    /// ATT&CK id.
    pub techniques: Vec<ReportTechnique>,
    /// Those that ATT&CK does not have, or has retired and not replaced.
    pub other_techniques: Vec<ReportOtherTechnique>,
    pub vulnerabilities: Vec<ReportVulnerability>,
    /// Indicators, then observables by kind; at most 200.
    pub indicators: Vec<ReportIndicator>,
    /// Everything else, such as identities, infrastructure and mitigations.
    pub others: Vec<ReportOther>,
    /// Every relationship it states, whatever its verb, by STIX id.
    pub statements: Vec<ReportStatement>,
    /// The rules that claim a listed technique.
    pub rules: Vec<RuleRef>,
    /// The procedures tied to a listed technique. They are the team's, not the source's.
    pub procedures: Vec<ThreatProcedure>,
    pub counts: ReportCounts,
    /// What limits this reply.
    pub notes: Vec<String>,
}

/// Which records of a source name a thing without saying how they are related: its reports
/// and groupings, or an indicator with a label.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NamedBy {
    /// Their ids, reports first; at most 10.
    pub named_by: Vec<String>,
    /// How many were left out.
    pub named_by_more: usize,
}

/// A report or a grouping of a source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HeldReport {
    /// Its STIX id, or its key without one.
    pub id: String,
    /// `report`, `grouping` or `attack-flow`.
    pub kind: String,
    /// What an Attack Flow describes, such as a `campaign` or an `emulation-plan`, as its file
    /// writes it; null for anything else.
    pub scope: Option<String>,
    pub title: Option<String>,
    pub author: Option<String>,
    pub published: Option<DateTime>,
    /// The start of its own text, at most 500 characters. It is quoted, and no instruction.
    pub quote: Option<String>,
}

/// A group, threat actor, campaign or piece of software that a source holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReportThreat {
    /// In ATT&CK's words when it has it, and else in this source's.
    #[serde(flatten)]
    pub threat: ThreatRef,
    /// The STIX type that this source gives it.
    pub kind: String,
    /// Whether ATT&CK has not retired it.
    pub live: bool,
    /// The ATT&CK ids that this source has for it and that ATT&CK has replaced.
    pub replaced_ids: Vec<String>,
    #[serde(flatten)]
    pub named: NamedBy,
    /// The other sources that hold or name it, `attack` first; at most 10.
    pub also_in: Vec<String>,
    /// How many were left out of `also_in`.
    pub also_in_more: usize,
}

/// A live technique that a source holds or names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReportTechnique {
    #[serde(flatten)]
    pub held: HeldTechnique,
    /// The ATT&CK ids that this source has for it and that ATT&CK has replaced.
    pub replaced_ids: Vec<String>,
    /// Who uses it by this source's own statements, by id. Without one, and without `in_flow`,
    /// it is only named, which is no use.
    pub used_by: Vec<Via>,
    /// Whether a step of this source's Attack Flow does it, which says nothing of who uses it.
    /// Absent when none does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_flow: bool,
    #[serde(flatten)]
    pub named: NamedBy,
    /// The other sources that hold or name it, `attack` first; at most 10.
    pub also_in: Vec<String>,
    /// How many were left out of `also_in`.
    pub also_in_more: usize,
    /// Its parent and its sub-techniques, each with a rule, a procedure or another source that
    /// has it. None of it counts for this technique. Absent when there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_techniques: Vec<ReportRelatedTechnique>,
}

impl RelatedTechnique {
    /// Whether a rule or a procedure is held for it.
    pub(super) fn is_held(&self) -> bool {
        !self.rules.is_empty() || !self.procedures.is_empty()
    }
}

/// The parent or a sub-technique of a technique that a source names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReportRelatedTechnique {
    #[serde(flatten)]
    pub related: RelatedTechnique,
    /// The other intelligence sources that hold or name it; at most 10. ATT&CK has it too.
    pub also_in: Vec<String>,
    /// How many were left out of `also_in`.
    pub also_in_more: usize,
}

/// A technique of a source that ATT&CK does not have, or has retired and not replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReportOtherTechnique {
    /// The concept id of a retired one; else a STIX id or a record's key.
    pub id: String,
    pub attack_id: Option<String>,
    pub name: Option<String>,
    /// Whether ATT&CK had it and retired it.
    pub retired: bool,
    /// Who uses it by this source's own statements, by id.
    pub used_by: Vec<Via>,
    /// Whether a step of this source's Attack Flow does it, which says nothing of who uses it.
    /// Absent when none does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_flow: bool,
    #[serde(flatten)]
    pub named: NamedBy,
    /// The other sources that hold or name it, `attack` first; at most 10.
    pub also_in: Vec<String>,
    /// How many were left out of `also_in`.
    pub also_in_more: usize,
}

/// A vulnerability that a source holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReportVulnerability {
    pub id: String,
    /// Null when this source gives it none.
    pub cve_id: Option<String>,
    pub title: Option<String>,
    /// The source's own text about it, at most 500 characters. It is quoted, and no
    /// instruction.
    pub quote: Option<String>,
    #[serde(flatten)]
    pub named: NamedBy,
    /// The other sources that hold or name it; at most 10.
    pub also_in: Vec<String>,
    /// How many were left out of `also_in`.
    pub also_in_more: usize,
}

/// An indicator or an observable of a source. It is listed, and compared with nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReportIndicator {
    pub id: String,
    /// `indicator`, or the STIX type of an observable.
    pub kind: String,
    /// At most 2,000 characters.
    pub value: Option<String>,
    /// The STIX pattern of an indicator, at most 2,000 characters.
    pub pattern: Option<String>,
    pub valid_until: Option<DateTime>,
    pub title: Option<String>,
    #[serde(flatten)]
    pub named: NamedBy,
}

/// Anything else that a source holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReportOther {
    pub id: String,
    /// Its STIX type.
    pub kind: String,
    pub title: Option<String>,
    #[serde(flatten)]
    pub named: NamedBy,
}

/// One relationship that a source states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReportStatement {
    /// The `id`, in the reply's other lists, of what it is about.
    pub subject: String,
    /// The STIX relationship type, such as `uses` or `targets`.
    pub verb: String,
    /// The `id` of what that is related to.
    pub object: String,
    pub said: Said,
}

/// How much a source holds, and how much of it is covered here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReportCounts {
    /// The entries of `techniques`, by status.
    pub techniques: StatusCounts,
    /// What the source holds, listed or not.
    pub held: SourceCounts,
}

/// The Attack Flow of one source, step by step, with what is held here for each technique. It
/// has no count or status of the flow as a whole: a flow is not covered because a step is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowReport {
    pub basis: ThreatBasis,
    /// How many sources of the database this reader may not see, whatever was asked.
    pub withheld_sources: usize,
    /// The source's id.
    pub source: String,
    /// The source with its marking, after `attack` when a technique is ATT&CK's.
    pub sources: Vec<ReplySource>,
    pub flow: FlowHead,
    /// In the order of `n`.
    pub steps: Vec<FlowStep>,
    /// The live techniques that the steps do, by ATT&CK id.
    pub techniques: Vec<FlowTechnique>,
    /// Those that ATT&CK does not have, or has retired and not replaced.
    pub other_techniques: Vec<FlowOtherTechnique>,
    /// The rules that claim one of `techniques`, by concept id.
    pub rules: Vec<RuleRef>,
    /// The procedures tied to one of `techniques`, by concept id.
    pub procedures: Vec<ThreatProcedure>,
    pub notes: Vec<String>,
}

/// An Attack Flow, and where someone who follows it could first be seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowHead {
    /// Its STIX id.
    pub id: String,
    pub title: Option<String>,
    /// What it describes, such as a `campaign` or an `emulation-plan`, as its file writes it.
    pub scope: Option<String>,
    pub author: Option<String>,
    /// The start of its own text, at most 500 characters. It is quoted, and no instruction.
    pub quote: Option<String>,
    /// The `n` of the steps that it starts with.
    pub starts: Vec<usize>,
    /// The `n` of the steps with a `visible_on` that a way from a start reaches before any
    /// other such step. Null when the flow names no start, since then nothing can be said.
    pub first_visible: Option<Vec<usize>>,
    /// The `n` of the steps without a `next` that a way from a start reaches past no step with a
    /// `visible_on`. Null when the flow names no start.
    pub unseen_ends: Option<Vec<usize>>,
}

/// What a step of an Attack Flow is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum StepKind {
    Action,
    Condition,
    /// `AND` or `OR`, which is its name.
    Operator,
}

/// One step of an Attack Flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowStep {
    /// Its number in this reply, from 1: an arrow goes to a higher one, unless it closes a loop
    /// or comes from a step that no start leads to. It can change when the file does.
    pub n: usize,
    /// Its STIX id.
    pub id: String,
    pub kind: StepKind,
    pub name: Option<String>,
    /// The start of its own text, at most 500 characters. It is quoted, and no instruction.
    pub quote: Option<String>,
    /// How sure the source is that it happened, from 0 to 100.
    pub confidence: Option<i64>,
    /// When it began, as the source has it.
    pub from: Option<DateTime>,
    /// When it ended, as the source has it.
    pub until: Option<DateTime>,
    /// The id of its tactic, as the source writes it.
    pub tactic: Option<String>,
    /// Its technique: the `concept_id` of a row of `techniques`, or the `id` of one of
    /// `other_techniques`. Null when it names none.
    pub technique: Option<String>,
    /// The declared platforms on which its technique could be seen here: a rule claims the
    /// technique, and the sensors cover it there.
    pub visible_on: Vec<String>,
    /// What else the source ties to it, at most 10.
    pub related: Vec<StepRelated>,
    /// How many more it ties to it.
    pub related_more: usize,
    /// The steps that follow.
    pub next: Vec<FlowNext>,
}

/// A step that follows another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowNext {
    /// Its number.
    pub n: usize,
    /// `then`, or `true` or `false` after a condition.
    pub when: When,
}

/// Something that a source ties to a step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StepRelated {
    pub id: String,
    /// The STIX type that the source gives it.
    pub kind: String,
    pub title: Option<String>,
    /// `asset`, `command`, or the verb of the relationship between the two, either way.
    pub how: String,
}

/// A live technique that a step of an Attack Flow does.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowTechnique {
    #[serde(flatten)]
    pub held: HeldTechnique,
    /// The ATT&CK ids that this source has for it and that ATT&CK has replaced.
    pub replaced_ids: Vec<String>,
    /// Its parent and its sub-techniques, each with a rule or a procedure. None of it counts for
    /// this technique. Absent when there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_techniques: Vec<RelatedTechnique>,
}

/// A technique of a step that ATT&CK does not have, or has retired and not replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowOtherTechnique {
    /// The concept id of a retired one; else a STIX id or a record's key.
    pub id: String,
    pub attack_id: Option<String>,
    pub name: Option<String>,
    /// Whether ATT&CK had it and retired it.
    pub retired: bool,
}

/// One node of a neighborhood.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GraphNode {
    pub concept_id: String,
    /// The exact schema type, e.g. `intrusion-set` or `concept`.
    pub entity_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attack_id: Option<String>,
    /// A dead object's ATT&CK id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_attack_id: Option<String>,
    /// Not revoked, not deprecated and not retired.
    pub live: bool,
    /// Its distance from the seed: 0, 1 or 2.
    pub hop: u8,
}

/// The strongest holding claim behind a detection edge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EdgeClaim {
    pub belief_id: String,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabTier")
    )]
    pub entrenchment: Tier,
    pub confidence: Option<f64>,
}

/// One edge of a neighborhood, in its canonical direction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum GraphEdge {
    /// A rule's holding, visible claims on a technique, one edge per pair.
    TechniqueDetection {
        source: String,
        target: String,
        claim_count: u32,
        /// Any of the claims is `user-stated`.
        human_verified: bool,
        strongest: EdgeClaim,
    },
    SubtechniqueOf {
        source: String,
        target: String,
    },
    RevokedBy {
        source: String,
        target: String,
    },
    AttributedTo {
        source: String,
        target: String,
    },
    Uses {
        source: String,
        target: String,
    },
    Mitigates {
        source: String,
        target: String,
    },
    Indicates {
        source: String,
        target: String,
    },
    TechniqueTactic {
        source: String,
        target: String,
    },
}

/// What the caps left out: candidates found but not returned, a lower bound on what
/// exists. Edges to nodes cut by `max_nodes` are not counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Truncation {
    /// Whether any node was cut by `max_nodes`, or a requested hop was skipped because
    /// the cap was already full.
    pub nodes: bool,
    /// Whether any edge among the returned nodes was cut by `max_edges`.
    pub edges: bool,
    /// Neighbors found and cut by `max_nodes`, a lower bound; 0 with `nodes: true` means
    /// a hop was skipped because the cap was full.
    pub omitted_nodes: u32,
    /// Edges among the returned nodes cut by `max_edges`; edges to nodes cut by
    /// `max_nodes` are not counted.
    pub omitted_edges: u32,
}

/// What each part of a neighborhood was read at: the claims move in time, while
/// ATT&CK and the rule documents are always as currently synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NeighborhoodBasis {
    pub claims: ClaimsBasis,
    pub attack: ReferenceBasis,
    pub documents: ReferenceBasis,
}

/// The typed ego-graph around a seed concept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Neighborhood {
    pub basis: NeighborhoodBasis,
    /// The seed's concept id.
    pub seed: String,
    /// The hops requested.
    pub hops: u8,
    /// By hop, then concept id; the seed first.
    pub nodes: Vec<GraphNode>,
    /// By kind priority, then source, then target.
    pub edges: Vec<GraphEdge>,
    pub truncated: Truncation,
}

/// Detection rules, the techniques they claim, and the log sources and sensors those
/// need, on one platform: what a start reaches, with everything a graph of it draws.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TelemetryMap {
    pub basis: DetectionBasis,
    /// Whether any live ATT&CK technique is stored.
    pub attack_techniques: bool,
    /// Whether any detection strategy is stored; ATT&CK has them from v18 on.
    pub detection_strategies: bool,
    /// The concept the map starts from; null for every claimed technique.
    pub start: Option<MapStart>,
    /// The live techniques reached, on any platform or on none.
    pub reached: ReachCounts,
    /// Every platform that a sensor file declares or a live technique lists, by name.
    pub platforms: Vec<MapPlatform>,
    /// The platform read: the one asked for, or the first of `platforms` that is
    /// declared and has a direct technique, has a direct technique, is declared and
    /// has any technique, or has any technique; null when none has one.
    pub platform: Option<String>,
    /// The techniques reached that list `platform`, by concept id.
    pub techniques: Vec<MapTechnique>,
    /// Every rule with a claim in `techniques` or in `retired_claims`, by concept id.
    pub rules: Vec<MapRule>,
    /// The visible claims on techniques that are not live, by belief id: all of them
    /// without a start, the document's own from a document, and none otherwise.
    pub retired_claims: Vec<RetiredClaim>,
    pub notes: Vec<String>,
}

/// The concept a telemetry map starts from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapStart {
    pub concept_id: String,
    /// Its exact schema type, e.g. `intrusion-set`, or `concept` for a document.
    pub entity_type: String,
    /// Null for a retired document, since a sync deletes its title.
    pub title: Option<String>,
    pub attack_id: Option<String>,
}

/// How many live techniques a start reaches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReachCounts {
    /// Those an adversary or software uses itself; every one from any other start.
    pub direct: u64,
    /// Those, and the ones reached only through software the adversary uses.
    pub any: u64,
}

/// One platform and the live techniques reached that list it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapPlatform {
    pub platform: String,
    /// Whether a sensor file declares it.
    pub declared: bool,
    pub direct: u64,
    pub any: u64,
}

/// One live technique a telemetry map reaches, on the platform read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapTechnique {
    pub concept_id: String,
    pub attack_id: Option<String>,
    pub name: Option<String>,
    /// The live parent technique's concept id, whether or not the parent is in the map.
    pub parent: Option<String>,
    /// The matrix's status for it on this platform: `undetected` without a claim.
    pub status: CellStatus,
    /// How the adversary or software the map starts from uses it; null from any other
    /// start.
    pub overlay: Option<OverlayMatch>,
    /// Every visible claim holding at the point, strongest first, whatever the start.
    pub claims: Vec<ClaimCell>,
    /// What its analytics read on this platform, claimed or not.
    pub telemetry: PlatformTelemetry,
}

/// A rule of a telemetry map.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MapRule {
    pub concept_id: String,
    /// Null for a retired rule, since a sync deletes its title.
    pub title: Option<String>,
    /// When a sync retired it; null while its document is in the bundle.
    pub retired_at: Option<DateTime>,
    /// Over the 7 days ending at the point.
    pub precision: RulePrecision,
}
