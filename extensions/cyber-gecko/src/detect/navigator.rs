//! The matrix as an ATT&CK Navigator layer (format 4.5, Navigator 5.3.2): a pure
//! rendering of a [`Matrix`] that imports into MITRE's Navigator as it stands.

use std::collections::BTreeSet;

use chrono::{DateTime, SecondsFormat, Utc};
use gecko_extension_api::ClaimsBasis;
use serde::{Deserialize, Serialize};

use super::{CellStatus, Matrix, MatrixCell, OverlayMatch};
#[cfg(test)]
use super::{ClaimCell, MatrixBasis, MatrixTotals, OverlayCounts, OverlaySummary, ReferenceBasis};

/// The Navigator release the layer targets.
pub const NAVIGATOR_VERSION: &str = "5.3.2";
/// The layer format version.
pub const LAYER_VERSION: &str = "4.5";
/// The domain a layer names when the matrix has no single known one.
const DEFAULT_DOMAIN: &str = "enterprise-attack";
const DOMAINS: [&str; 3] = ["enterprise-attack", "mobile-attack", "ics-attack"];

const COVERED: &str = "#2ECC81";
const BLIND: &str = "#E89B25";
const UNASSESSED: &str = "#8A94A6";
const UNDETECTED_AND_USED: &str = "#5B6270";

/// An ATT&CK Navigator layer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct NavigatorLayer {
    pub name: String,
    pub versions: NavigatorVersions,
    /// `enterprise-attack`, `mobile-attack` or `ics-attack`.
    pub domain: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filters: Option<NavigatorFilters>,
    pub techniques: Vec<NavigatorTechnique>,
    pub legend_items: Vec<NavigatorLegendItem>,
    pub metadata: Vec<NavigatorMetadata>,
}

/// The versions a layer is written for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct NavigatorVersions {
    /// The ATT&CK version of the stored collection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attack: Option<String>,
    pub navigator: String,
    pub layer: String,
}

/// The platforms a layer shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct NavigatorFilters {
    pub platforms: Vec<String>,
}

/// One technique's annotation, by its ATT&CK id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct NavigatorTechnique {
    #[serde(rename = "techniqueID")]
    pub technique_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    pub enabled: bool,
    pub show_subtechniques: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metadata: Vec<NavigatorMetadata>,
}

/// A legend entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct NavigatorLegendItem {
    pub label: String,
    pub color: String,
}

/// A name and value shown with a layer or a technique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct NavigatorMetadata {
    pub name: String,
    pub value: String,
}

/// Whether `id` is an ATT&CK technique id, `T` and four digits, optionally `.` and
/// three: the only `techniqueID` Navigator matches.
pub(crate) fn is_attack_id(id: &str) -> bool {
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    match id.strip_prefix('T') {
        Some(rest) => match rest.split_once('.') {
            Some((main, sub)) => digits(main, 4) && digits(sub, 3),
            None => digits(rest, 4),
        },
        None => false,
    }
}

/// The ATT&CK major version, as Navigator keys its datasets: `20` for `20.1`.
fn major_version(version: &str) -> String {
    version.split('.').next().unwrap_or(version).to_string()
}

fn item(name: &str, value: impl Into<String>) -> NavigatorMetadata {
    NavigatorMetadata {
        name: name.into(),
        value: value.into(),
    }
}

fn stamp(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

fn basis_label(claims: ClaimsBasis) -> &'static str {
    match claims {
        ClaimsBasis::Current => "current",
        ClaimsBasis::AsOf => "as-of",
        ClaimsBasis::AsRecorded => "as-recorded",
    }
}

/// How the overlay uses a cell: `direct`, `via-software` or `both`.
fn scope(m: OverlayMatch) -> Option<&'static str> {
    match (m.direct, m.via_software) {
        (true, true) => Some("both"),
        (true, false) => Some("direct"),
        (false, true) => Some("via-software"),
        (false, false) => None,
    }
}

fn scope_phrase(m: OverlayMatch) -> Option<&'static str> {
    match (m.direct, m.via_software) {
        (true, true) => Some("used directly and via software"),
        (true, false) => Some("used directly"),
        (false, true) => Some("used via software"),
        (false, false) => None,
    }
}

fn status_label(status: CellStatus) -> &'static str {
    match status {
        CellStatus::Covered => "covered",
        CellStatus::Blind => "blind",
        CellStatus::Unassessed => "unassessed",
        CellStatus::Undetected => "undetected",
    }
}

fn color(status: CellStatus) -> &'static str {
    match status {
        CellStatus::Covered => COVERED,
        CellStatus::Blind => BLIND,
        CellStatus::Unassessed => UNASSESSED,
        CellStatus::Undetected => UNDETECTED_AND_USED,
    }
}

/// Whether the overlay uses the cell at all.
fn used(cell: &MatrixCell) -> bool {
    cell.overlay.is_some_and(|m| m.direct || m.via_software)
}

/// A cell's comment: its status, its strongest claim and rule count, and how the
/// overlay uses it.
fn comment(cell: &MatrixCell) -> String {
    let mut parts = vec![status_label(cell.status).to_string()];
    if let Some(strongest) = &cell.strongest {
        let tier = strongest.entrenchment.as_str();
        parts.push(match strongest.confidence {
            Some(c) => format!("{tier} {c:.2}"),
            None => tier.to_string(),
        });
        let rules = cell.rule_count;
        parts.push(format!("{rules} rule{}", if rules == 1 { "" } else { "s" }));
    }
    if let Some(phrase) = cell.overlay.and_then(scope_phrase) {
        parts.push(phrase.to_string());
    }
    parts.join(" · ")
}

/// The layer of `matrix`, read in `database` as `actor` at the requested `as_of`
/// and `known_at`. A cell is listed when it has an attack-id and is claimed or
/// used by the overlay; a parent of a listed sub-technique is listed too, so
/// Navigator opens it.
pub fn layer(
    database: &str,
    actor: &str,
    as_of: Option<DateTime<Utc>>,
    known_at: Option<DateTime<Utc>>,
    matrix: &Matrix,
) -> NavigatorLayer {
    let wanted = |c: &MatrixCell| c.status != CellStatus::Undetected || used(c);
    let valid_id = |c: &MatrixCell| c.attack_id.as_deref().is_some_and(is_attack_id);
    let listed: BTreeSet<&str> = matrix
        .techniques
        .iter()
        .filter(|c| valid_id(c) && wanted(c))
        .map(|c| c.concept_id.as_str())
        .collect();
    let skipped = matrix
        .techniques
        .iter()
        .filter(|c| !valid_id(c) && wanted(c))
        .count();

    let mut techniques = Vec::new();
    for cell in &matrix.techniques {
        let Some(technique_id) = cell.attack_id.clone().filter(|id| is_attack_id(id)) else {
            continue;
        };
        let shows = cell
            .sub_techniques
            .iter()
            .any(|s| listed.contains(s.as_str()));
        if listed.contains(cell.concept_id.as_str()) {
            techniques.push(NavigatorTechnique {
                technique_id,
                color: Some(color(cell.status).to_string()),
                comment: Some(comment(cell)),
                enabled: true,
                show_subtechniques: shows,
                metadata: cell
                    .overlay
                    .and_then(scope)
                    .map(|s| vec![item("overlay", s)])
                    .unwrap_or_default(),
            });
        } else if shows {
            techniques.push(NavigatorTechnique {
                technique_id,
                color: None,
                comment: None,
                enabled: true,
                show_subtechniques: true,
                metadata: Vec::new(),
            });
        }
    }
    techniques.sort_by(|a, b| a.technique_id.cmp(&b.technique_id));

    let mut metadata = vec![item("database", database), item("actor", actor)];
    if let Some(t) = as_of {
        metadata.push(item("as_of", stamp(t)));
    }
    if let Some(t) = known_at {
        metadata.push(item("known_at", stamp(t)));
    }
    if let Some(version) = &matrix.attack_version {
        metadata.push(item("attack_version", version.clone()));
    }
    metadata.push(item(
        "basis",
        format!(
            "claims: {}, attack: current, sensors: current",
            basis_label(matrix.basis.claims)
        ),
    ));
    let domain = match matrix.domains.as_slice() {
        [one] if DOMAINS.contains(&one.as_str()) => one.clone(),
        domains => {
            metadata.push(item(
                "note",
                format!(
                    "the matrix holds {} domain(s) ({}); the layer names {DEFAULT_DOMAIN}",
                    domains.len(),
                    domains.join(", ")
                ),
            ));
            DEFAULT_DOMAIN.to_string()
        }
    };
    let mut name = format!("GECKO coverage — {database}");
    let mut legend_items = vec![
        NavigatorLegendItem {
            label: "Covered".into(),
            color: COVERED.into(),
        },
        NavigatorLegendItem {
            label: "Blind".into(),
            color: BLIND.into(),
        },
        NavigatorLegendItem {
            label: "Unassessed".into(),
            color: UNASSESSED.into(),
        },
    ];
    if let Some(overlay) = &matrix.overlay {
        let shown = overlay
            .name
            .clone()
            .or_else(|| overlay.attack_id.clone())
            .unwrap_or_else(|| overlay.concept_id.clone());
        name.push_str(&format!(" · {shown}"));
        let id = overlay
            .attack_id
            .clone()
            .or_else(|| overlay.stix_id.clone())
            .unwrap_or_else(|| overlay.concept_id.clone());
        metadata.push(item("overlay", id));
        metadata.push(item("overlay scope", "direct and via software"));
        legend_items.push(NavigatorLegendItem {
            label: format!("Undetected, used by {shown}"),
            color: UNDETECTED_AND_USED.into(),
        });
    }
    metadata.push(item(
        "cells skipped without a valid attack-id",
        skipped.to_string(),
    ));

    let point = match (matrix.basis.claims, as_of, known_at) {
        (ClaimsBasis::Current, _, _) => "holding now".to_string(),
        (ClaimsBasis::AsOf, Some(vt), _) => format!("holding at {}", stamp(vt)),
        (ClaimsBasis::AsRecorded, vt, Some(kt)) => format!(
            "holding at {} as recorded at {}",
            stamp(vt.unwrap_or(kt)),
            stamp(kt)
        ),
        (basis, _, _) => basis_label(basis).to_string(),
    };
    NavigatorLayer {
        name,
        versions: NavigatorVersions {
            attack: matrix.attack_version.as_deref().map(major_version),
            navigator: NAVIGATOR_VERSION.into(),
            layer: LAYER_VERSION.into(),
        },
        domain,
        description: format!(
            "Detection claims {point} visible to {actor}, judged against ATT&CK and the \
             sensors as currently synced."
        ),
        filters: matrix.platform.as_ref().map(|p| NavigatorFilters {
            platforms: vec![p.clone()],
        }),
        techniques,
        legend_items,
        metadata,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gecko_extension_api::ClaimsBasis;
    use gecko_extension_api::ledger::Tier;
    use serde_json::{Value, json};

    fn cell(id: &str, attack_id: Option<&str>, status: CellStatus) -> MatrixCell {
        MatrixCell {
            concept_id: id.into(),
            attack_id: attack_id.map(String::from),
            name: None,
            parent: None,
            sub_techniques: vec![],
            tactics: vec![],
            status,
            platforms: vec![],
            rule_count: 0,
            human_verified: false,
            strongest: None,
            claims: vec![],
            overlay: None,
        }
    }

    fn claimed(id: &str, attack_id: &str, status: CellStatus) -> MatrixCell {
        let strongest = ClaimCell {
            belief_id: "b".into(),
            logic_id: "l".into(),
            entrenchment: Tier::UserStated,
            confidence: Some(0.9),
        };
        MatrixCell {
            rule_count: 2,
            strongest: Some(strongest.clone()),
            claims: vec![strongest],
            ..cell(id, Some(attack_id), status)
        }
    }

    fn matrix(cells: Vec<MatrixCell>) -> Matrix {
        Matrix {
            basis: MatrixBasis {
                claims: ClaimsBasis::Current,
                attack: ReferenceBasis::Current,
                sensors: ReferenceBasis::Current,
            },
            platform: None,
            declared_platforms: vec!["Windows".into()],
            attack_platforms: vec!["Linux".into(), "Windows".into()],
            domains: vec!["enterprise-attack".into()],
            attack_version: Some("20.1".into()),
            tactics: vec![],
            techniques: cells,
            totals: MatrixTotals::default(),
            overlay: None,
            retired_claims: vec![],
            notes: vec![],
        }
    }

    fn render(m: &Matrix) -> NavigatorLayer {
        layer("db", "alice", None, None, m)
    }

    fn ids(l: &NavigatorLayer) -> Vec<&str> {
        l.techniques
            .iter()
            .map(|t| t.technique_id.as_str())
            .collect()
    }

    fn entry<'a>(l: &'a NavigatorLayer, id: &str) -> &'a NavigatorTechnique {
        l.techniques
            .iter()
            .find(|t| t.technique_id == id)
            .expect("entry")
    }

    fn meta<'a>(items: &'a [NavigatorMetadata], name: &str) -> Option<&'a str> {
        items
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.value.as_str())
    }

    fn with_overlay(mut m: Matrix) -> Matrix {
        m.overlay = Some(OverlaySummary {
            concept_id: "g".into(),
            stix_id: Some("intrusion-set--g".into()),
            attack_id: Some("G0016".into()),
            name: Some("APT32".into()),
            r#type: "intrusion-set".into(),
            direct: OverlayCounts::default(),
            any: OverlayCounts::default(),
        });
        m
    }

    #[test]
    fn versions_are_pinned() {
        let l = render(&matrix(vec![]));
        assert_eq!(l.versions.navigator, "5.3.2");
        assert_eq!(l.versions.layer, "4.5");
        // Navigator keys its ATT&CK datasets by major version; the full one is metadata.
        assert_eq!(l.versions.attack.as_deref(), Some("20"));
        assert_eq!(meta(&l.metadata, "attack_version"), Some("20.1"));
        assert_eq!(l.domain, "enterprise-attack");
        let mut major = matrix(vec![]);
        major.attack_version = Some("18".into());
        assert_eq!(render(&major).versions.attack.as_deref(), Some("18"));
        let mut m = matrix(vec![]);
        m.attack_version = None;
        let json = serde_json::to_value(render(&m)).unwrap();
        assert!(json["versions"].get("attack").is_none(), "{json}");
    }

    #[test]
    fn undetected_cells_are_omitted_without_an_overlay() {
        let l = render(&matrix(vec![
            claimed("a", "T1000", CellStatus::Covered),
            cell("b", Some("T2000"), CellStatus::Undetected),
        ]));
        assert_eq!(ids(&l), ["T1000"]);
    }

    #[test]
    fn an_unclaimed_parent_of_a_listed_sub_technique_gets_a_minimal_entry() {
        let mut parent = cell("p", Some("T1059"), CellStatus::Undetected);
        parent.sub_techniques = vec!["s".into()];
        let mut sub = claimed("s", "T1059.001", CellStatus::Covered);
        sub.parent = Some("p".into());
        let l = render(&matrix(vec![parent, sub]));
        assert_eq!(ids(&l), ["T1059", "T1059.001"]);
        let json = serde_json::to_value(entry(&l, "T1059")).unwrap();
        assert_eq!(
            json,
            json!({ "techniqueID": "T1059", "enabled": true, "showSubtechniques": true })
        );
        assert!(!entry(&l, "T1059.001").show_subtechniques);
    }

    #[test]
    fn a_listed_parent_shows_its_listed_sub_techniques() {
        let mut parent = claimed("p", "T1059", CellStatus::Blind);
        parent.sub_techniques = vec!["s".into(), "u".into()];
        let mut sub = claimed("s", "T1059.001", CellStatus::Covered);
        sub.parent = Some("p".into());
        let mut other = claimed("q", "T1053", CellStatus::Covered);
        other.sub_techniques = vec!["u2".into()];
        let l = render(&matrix(vec![parent, sub, other]));
        assert!(entry(&l, "T1059").show_subtechniques);
        assert!(entry(&l, "T1059").color.is_some());
        assert!(!entry(&l, "T1053").show_subtechniques);
    }

    #[test]
    fn cells_without_an_attack_id_are_skipped_and_counted() {
        let mut no_id = claimed("x", "T0000", CellStatus::Covered);
        no_id.attack_id = None;
        let l = render(&matrix(vec![
            no_id,
            claimed("a", "T1000", CellStatus::Covered),
        ]));
        assert_eq!(ids(&l), ["T1000"]);
        assert_eq!(
            meta(&l.metadata, "cells skipped without a valid attack-id"),
            Some("1")
        );
    }

    #[test]
    fn overlay_scope_is_in_comment_and_metadata() {
        let mut both = claimed("a", "T1000", CellStatus::Covered);
        both.overlay = Some(OverlayMatch {
            direct: true,
            via_software: true,
        });
        let mut via = claimed("b", "T2000", CellStatus::Blind);
        via.overlay = Some(OverlayMatch {
            direct: false,
            via_software: true,
        });
        let l = render(&with_overlay(matrix(vec![both, via])));
        let a = entry(&l, "T1000");
        assert_eq!(
            a.comment.as_deref(),
            Some("covered · user-stated 0.90 · 2 rules · used directly and via software")
        );
        assert_eq!(meta(&a.metadata, "overlay"), Some("both"));
        assert_eq!(
            meta(&entry(&l, "T2000").metadata, "overlay"),
            Some("via-software")
        );
        assert_eq!(meta(&l.metadata, "overlay"), Some("G0016"));
        assert!(l.name.ends_with(" · APT32"), "{}", l.name);
    }

    #[test]
    fn every_technique_id_matches_the_attack_pattern() {
        let mut parent = cell("p", Some("T1059"), CellStatus::Undetected);
        parent.sub_techniques = vec!["s".into()];
        let mut sub = claimed("s", "T1059.001", CellStatus::Covered);
        sub.parent = Some("p".into());
        let l = render(&matrix(vec![
            parent,
            sub,
            claimed("a", "T1000", CellStatus::Blind),
            claimed("c", "CUSTOM-1", CellStatus::Covered),
            claimed("d", "T10000", CellStatus::Covered),
        ]));
        assert_eq!(ids(&l), ["T1000", "T1059", "T1059.001"]);
        assert_eq!(
            meta(&l.metadata, "cells skipped without a valid attack-id"),
            Some("2")
        );
        for id in ["T1059", "T1059.001"] {
            assert!(is_attack_id(id), "{id}");
        }
        for id in ["CUSTOM-1", "T10000", "T1059.01", "t1059", "T1059.", ""] {
            assert!(!is_attack_id(id), "{id}");
        }
    }

    #[test]
    fn domain_falls_back_to_enterprise_with_a_note() {
        for domains in [
            vec![],
            vec!["enterprise-attack".to_string(), "mobile-attack".to_string()],
        ] {
            let mut m = matrix(vec![]);
            m.domains = domains;
            let l = render(&m);
            assert_eq!(l.domain, "enterprise-attack");
            assert!(meta(&l.metadata, "note").is_some(), "{:?}", l.metadata);
        }
        let mut m = matrix(vec![]);
        m.domains = vec!["mobile-attack".into()];
        let l = render(&m);
        assert_eq!(l.domain, "mobile-attack");
        assert!(meta(&l.metadata, "note").is_none());
    }

    #[test]
    fn colors_and_legend_follow_status() {
        let l = render(&matrix(vec![
            claimed("a", "T1000", CellStatus::Covered),
            claimed("b", "T2000", CellStatus::Blind),
            claimed("c", "T3000", CellStatus::Unassessed),
        ]));
        let color = |id| entry(&l, id).color.as_deref();
        assert_eq!(color("T1000"), Some("#2ECC81"));
        assert_eq!(color("T2000"), Some("#E89B25"));
        assert_eq!(color("T3000"), Some("#8A94A6"));
        let legend: Vec<&str> = l.legend_items.iter().map(|i| i.color.as_str()).collect();
        assert_eq!(legend, ["#2ECC81", "#E89B25", "#8A94A6"]);
        assert!(l.techniques.iter().all(|t| t.enabled));
    }

    #[test]
    fn platform_sets_filters() {
        assert!(render(&matrix(vec![])).filters.is_none());
        let mut m = matrix(vec![]);
        m.platform = Some("Linux".into());
        let l = render(&m);
        assert_eq!(l.filters.expect("filters").platforms, ["Linux"]);
    }

    #[test]
    fn an_overlay_matched_undetected_cell_is_listed_in_gap_color() {
        let mut gap = cell("g", Some("T1000"), CellStatus::Undetected);
        gap.overlay = Some(OverlayMatch {
            direct: true,
            via_software: false,
        });
        let l = render(&with_overlay(matrix(vec![
            gap,
            cell("u", Some("T2000"), CellStatus::Undetected),
        ])));
        assert_eq!(ids(&l), ["T1000"]);
        assert_eq!(entry(&l, "T1000").color.as_deref(), Some("#5B6270"));
        assert_eq!(
            entry(&l, "T1000").comment.as_deref(),
            Some("undetected · used directly")
        );
        let legend: Vec<&str> = l.legend_items.iter().map(|i| i.color.as_str()).collect();
        assert_eq!(legend, ["#2ECC81", "#E89B25", "#8A94A6", "#5B6270"]);
    }

    #[test]
    fn the_json_uses_navigator_keys() {
        let mut m = matrix(vec![claimed("a", "T1000", CellStatus::Covered)]);
        m.platform = Some("Windows".into());
        let json = serde_json::to_value(render(&m)).unwrap();
        for key in [
            "name",
            "versions",
            "domain",
            "description",
            "filters",
            "techniques",
            "legendItems",
            "metadata",
        ] {
            assert!(json.get(key).is_some(), "{key}: {json}");
        }
        let t = &json["techniques"][0];
        for key in [
            "techniqueID",
            "color",
            "comment",
            "enabled",
            "showSubtechniques",
        ] {
            assert!(t.get(key).is_some(), "{key}: {t}");
        }
        fn snake(v: &Value) -> bool {
            match v {
                Value::Object(o) => o.iter().any(|(k, v)| k.contains('_') || snake(v)),
                Value::Array(a) => a.iter().any(snake),
                _ => false,
            }
        }
        assert!(!snake(&json), "{json}");
    }

    #[test]
    fn description_and_metadata_state_the_point() {
        let t = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mut m = matrix(vec![]);
        m.basis.claims = ClaimsBasis::AsRecorded;
        let l = layer("db", "alice", Some(t), Some(t), &m);
        assert!(l.description.contains("alice"), "{}", l.description);
        assert!(
            l.description.contains("2026-01-01T00:00:00Z"),
            "{}",
            l.description
        );
        assert_eq!(meta(&l.metadata, "database"), Some("db"));
        assert_eq!(meta(&l.metadata, "as_of"), Some("2026-01-01T00:00:00Z"));
        assert_eq!(meta(&l.metadata, "known_at"), Some("2026-01-01T00:00:00Z"));
        assert!(meta(&l.metadata, "basis").unwrap().contains("as-recorded"));
        assert!(l.name.starts_with("GECKO coverage — db"), "{}", l.name);
    }
}
