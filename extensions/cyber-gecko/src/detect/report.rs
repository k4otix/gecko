//! What the detect operations return, in the JSON a playbook reads.

use std::collections::BTreeMap;

use gecko_extension_api::{
    ClaimsBasis, DateTime, DerivationMethod, Entrenchment, SupersedeMode, Visibility,
};
use serde::{Deserialize, Serialize};

use super::{CatalogKey, DetectionVerdict, StixKind};

/// A committed detection claim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ClaimReply {
    pub belief_id: String,
    pub logic_id: String,
    pub technique_id: String,
}

/// A detection claim revised in one supersede: the successor belief and the claim
/// it replaced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PromoteClaimReply {
    /// The successor belief.
    pub belief_id: String,
    /// The replaced claim.
    pub superseded: String,
    pub logic_id: String,
    /// The technique's live ATT&CK id.
    pub technique_id: String,
    pub mode: SupersedeMode,
}

/// A committed verdict on a detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DispositionReply {
    pub belief_id: String,
    pub logic_id: String,
    pub verdict: DetectionVerdict,
}

/// A verdict on a detection revised in one supersede: the successor belief and the
/// verdict it replaced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReviseDispositionReply {
    /// The successor belief.
    pub belief_id: String,
    /// The replaced verdict.
    pub superseded: String,
    pub logic_id: String,
    pub verdict: DetectionVerdict,
    pub mode: SupersedeMode,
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
            entrenchment: Some(Entrenchment::UserStated),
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
        let untiered = TierCounts {
            entrenchment: None,
            counts: VerdictCounts::default(),
        };
        let value = serde_json::to_value(&untiered).unwrap();
        assert_eq!(value["entrenchment"], Value::Null);
        assert_eq!(
            serde_json::from_value::<TierCounts>(value).unwrap(),
            untiered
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
    /// `None` for a verdict belief with no entrenchment.
    #[serde(default, with = "gecko_extension_api::kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>")
    )]
    pub entrenchment: Option<Entrenchment>,
    #[serde(flatten)]
    pub counts: VerdictCounts,
}

/// A rule's verdict counts over the window: the totals, split once into human-verified
/// (`user-stated` or `axiom`) and every other verdict, and again by entrenchment tier.
/// Each split sums to the totals.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RulePrecision {
    #[serde(flatten)]
    pub totals: VerdictCounts,
    pub human_verified: VerdictCounts,
    /// Every verdict not human-verified, untiered ones included.
    pub not_human_verified: VerdictCounts,
    /// The tiers holding a verdict, strongest first, untiered (`null`) last.
    pub by_entrenchment: Vec<TierCounts>,
}

/// A claim holding at the point, as a rule's list row shows its strongest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RuleClaimCell {
    pub belief_id: String,
    /// The technique's concept id.
    pub technique: String,
    #[serde(default, with = "gecko_extension_api::kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>")
    )]
    pub entrenchment: Option<Entrenchment>,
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
    /// Whether a holding claim is `user-stated` or `axiom`.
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

/// A claim holding at the point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ActiveClaim {
    pub belief_id: String,
    pub technique: TechniqueRef,
    #[serde(default, with = "gecko_extension_api::kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>")
    )]
    pub entrenchment: Option<Entrenchment>,
    pub confidence: Option<f64>,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabVisibility")
    )]
    pub visibility: Visibility,
    /// Its owners' agent ids, sorted.
    pub owners: Vec<String>,
    /// How it was derived; `None` for a claim with no evidence.
    #[serde(default, with = "gecko_extension_api::kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabDerivationMethod>")
    )]
    pub method: Option<DerivationMethod>,
    pub run_id: Option<String>,
    /// The start of its interval holding at the point.
    pub valid_from: DateTime,
}

/// A claim that existed at the point and does not hold there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EndedClaim {
    pub belief_id: String,
    pub technique: TechniqueRef,
    #[serde(default, with = "gecko_extension_api::kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>")
    )]
    pub entrenchment: Option<Entrenchment>,
    pub confidence: Option<f64>,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabVisibility")
    )]
    pub visibility: Visibility,
    /// Its owners' agent ids, sorted.
    pub owners: Vec<String>,
    pub run_id: Option<String>,
    /// The world-time start of its reference interval.
    pub valid_from: DateTime,
    /// The world-time end of its reference interval, if it has one.
    pub valid_to: Option<DateTime>,
    pub reason: EndReason,
    /// When the retraction or supersession was recorded; `None` when it expired.
    pub ended_recorded_at: Option<DateTime>,
}

/// A verdict on the rule holding in the window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Disposition {
    pub belief_id: String,
    pub verdict: DetectionVerdict,
    /// The start of its holding interval: when it was recorded.
    pub at: DateTime,
    #[serde(default, with = "gecko_extension_api::kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>")
    )]
    pub entrenchment: Option<Entrenchment>,
    #[serde(with = "gecko_extension_api::kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabVisibility")
    )]
    pub visibility: Visibility,
    /// Its owners' agent ids, sorted.
    pub owners: Vec<String>,
    pub run_id: Option<String>,
    /// The ids of the visible memory items it rests on, sorted.
    pub rests_on: Vec<String>,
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

/// A claimed technique on one declared platform.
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
    #[serde(default, with = "gecko_extension_api::kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>")
    )]
    pub entrenchment: Option<Entrenchment>,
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
        /// Any of the claims is `user-stated` or `axiom`.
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
