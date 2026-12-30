//! The matrix's threat overlay: an adversary named by STIX id or ATT&CK id, and the
//! live techniques it uses directly or through live software.

use std::collections::BTreeMap;

use gecko_extension_api::GraphReader;
use serde_json::Value;

use super::{
    CellStatus, DetectError, MatrixCell, OverlayCounts, OverlayMatch, OverlaySummary,
    field as text, live, opt_str, read,
};

/// The STIX types that play `uses:user`, the only ones an overlay may name.
pub(super) const USER_TYPES: [&str; 5] = [
    "intrusion-set",
    "campaign",
    "threat-actor",
    "malware",
    "tool",
];
/// The user types that reach techniques through the software they use.
pub(super) const SOFTWARE_USERS: [&str; 3] = ["intrusion-set", "campaign", "threat-actor"];

/// The adversary an overlay names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OverlayTarget {
    pub(crate) concept_id: String,
    pub(crate) stix_id: Option<String>,
    pub(crate) attack_id: Option<String>,
    pub(crate) name: Option<String>,
    /// Its STIX type, one of [`USER_TYPES`].
    pub(crate) stix_type: String,
}

/// The stored objects whose `attr` equals `$id`, with what decides whether an
/// overlay may name them. `attr` is one of this module's fixed labels.
pub(super) fn lookup_query(attr: &str) -> String {
    format!(
        "given $id: string; \
         match $o isa cyber-object, has {attr} $v; $v == $id; \
         fetch {{ \"concept_id\": $o.concept-id, \"stix_id\": $o.stix-id, \
                 \"attack_id\": $o.attack-id, \"name\": $o.title, \"type\": $o.concept-type, \
                 \"revoked\": $o.revoked, \"deprecated\": $o.deprecated, \
                 \"retired_at\": $o.retired-at, \
                 \"replaced_by\": [ match revoked-by (revoked: $o, replacement: $r); \
                                     $r has attack-id $ra; fetch {{ \"id\": $ra }}; ] }};"
    )
}

/// The live techniques the object `$o` uses itself.
fn direct_query() -> String {
    format!(
        "given $o: string; \
         match $u has concept-id $uc; $uc == $o; \
               uses (user: $u, used: $t); $t isa attack-pattern, has concept-id $tc; {} \
         fetch {{ \"technique\": $tc }};",
        live("t")
    )
}

/// The live techniques the live software that `$o` uses uses.
fn via_software_query() -> String {
    format!(
        "given $o: string; \
         match $u has concept-id $uc; $uc == $o; \
               uses (user: $u, used: $sw); {{ $sw isa malware; }} or {{ $sw isa tool; }}; {} \
               uses (user: $sw, used: $t); $t isa attack-pattern, has concept-id $tc; {} \
         fetch {{ \"technique\": $tc }};",
        live("sw"),
        live("t")
    )
}

/// Why a stored object is not live, if it is not.
fn retired_reason(row: &Value) -> Option<&'static str> {
    let flag = |name: &str| row.get(name).and_then(Value::as_bool) == Some(true);
    if flag("revoked") {
        Some("revoked")
    } else if flag("deprecated") {
        Some("deprecated")
    } else if row.get("retired_at").is_some_and(|v| !v.is_null()) {
        Some("retired")
    } else {
        None
    }
}

/// How a retired object is named in a refusal: its STIX id, why it is retired and
/// what replaced it.
fn retired_description(row: &Value, why: &str) -> String {
    let name = opt_str(row, "stix_id")
        .or_else(|| opt_str(row, "concept_id"))
        .unwrap_or_default();
    let replacements: Vec<&str> = row
        .get("replaced_by")
        .and_then(Value::as_array)
        .map(|r| {
            r.iter()
                .filter_map(|x| x.get("id").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    if replacements.is_empty() {
        format!("{name} ({why})")
    } else {
        format!("{name} ({why}, replaced by {})", replacements.join(", "))
    }
}

/// The refusal of the object `row`, named by the input `field` as `id`, when it is
/// not live.
pub(super) fn not_live(field: &str, id: &str, row: &Value) -> Option<DetectError> {
    let why = retired_reason(row)?;
    Some(DetectError::invalid(
        field,
        format!(
            "{field} '{id}' is not live: {}",
            retired_description(row, why)
        ),
    ))
}

/// The adversary that the overlay `id` names, as a STIX id or an ATT&CK id. Refuses a blank or
/// padded id, and what [`resolve_user`] refuses.
pub(crate) async fn resolve_overlay(
    graph: &dyn GraphReader,
    id: &str,
) -> Result<OverlayTarget, DetectError> {
    if id.trim().is_empty() || id.trim() != id {
        return Err(DetectError::invalid(
            "overlay",
            format!("overlay '{id}' is blank or has surrounding whitespace"),
        ));
    }
    resolve_user(graph, "overlay", id_attribute(id), id).await
}

/// The attribute that holds `id`: `stix-id` for a STIX id, which has a `--`, or `attack-id`.
pub(super) fn id_attribute(id: &str) -> &'static str {
    if id.contains("--") {
        "stix-id"
    } else {
        "attack-id"
    }
}

/// The adversary or software whose `attr`, one of this module's fixed labels, is `id`, the
/// input `field`. An ATT&CK id that no object has now is looked for among the retired ones.
/// Refuses an object that is not live or cannot use techniques, and an id naming only retired
/// objects; an id naming nothing is not found.
pub(super) async fn resolve_user(
    graph: &dyn GraphReader,
    field: &str,
    attr: &str,
    id: &str,
) -> Result<OverlayTarget, DetectError> {
    let invalid = |message: String| DetectError::invalid(field, message);
    let rows = read(graph, &lookup_query(attr), &["id"], &[id]).await?;
    let Some(row) = rows.first() else {
        let retired = if attr == "attack-id" {
            read(graph, &lookup_query("retired-attack-id"), &["id"], &[id]).await?
        } else {
            Vec::new()
        };
        if retired.is_empty() {
            return Err(DetectError::NotFound {
                resource: field.into(),
                id: id.into(),
                message: format!("no ATT&CK object has the id '{id}'"),
            });
        }
        let named: Vec<String> = retired
            .iter()
            .map(|row| retired_description(row, retired_reason(row).unwrap_or("retired")))
            .collect();
        return Err(invalid(format!(
            "{field} '{id}' names only retired objects: {}",
            named.join("; ")
        )));
    };
    let stix_type = text(row, "type")?;
    if let Some(refusal) = not_live(field, id, row) {
        return Err(refusal);
    }
    if !USER_TYPES.contains(&stix_type.as_str()) {
        return Err(invalid(format!(
            "{field} '{id}' is a {stix_type}; {field} names one of {}",
            USER_TYPES.join(", ")
        )));
    }
    Ok(OverlayTarget {
        concept_id: text(row, "concept_id")?,
        stix_id: opt_str(row, "stix_id"),
        attack_id: opt_str(row, "attack_id"),
        name: opt_str(row, "name"),
        stix_type,
    })
}

/// The live techniques `target` uses, by concept id: directly, and, for an
/// intrusion set, campaign or threat actor, through live software it uses.
pub(crate) async fn overlay_matches(
    graph: &dyn GraphReader,
    target: &OverlayTarget,
) -> Result<BTreeMap<String, OverlayMatch>, DetectError> {
    let mut matches: BTreeMap<String, OverlayMatch> = BTreeMap::new();
    let none = OverlayMatch {
        direct: false,
        via_software: false,
    };
    let id = [target.concept_id.as_str()];
    for row in read(graph, &direct_query(), &["o"], &id).await? {
        matches
            .entry(text(&row, "technique")?)
            .or_insert(none)
            .direct = true;
    }
    if SOFTWARE_USERS.contains(&target.stix_type.as_str()) {
        for row in read(graph, &via_software_query(), &["o"], &id).await? {
            matches
                .entry(text(&row, "technique")?)
                .or_insert(none)
                .via_software = true;
        }
    }
    Ok(matches)
}

/// The overlay's summary over the marked `cells`, each counted once.
pub(crate) fn summary<'a>(
    target: &OverlayTarget,
    cells: impl Iterator<Item = &'a MatrixCell>,
) -> OverlaySummary {
    let mut direct = OverlayCounts::default();
    let mut any = OverlayCounts::default();
    let add = |counts: &mut OverlayCounts, status: CellStatus| {
        counts.techniques += 1;
        match status {
            CellStatus::Covered => counts.covered += 1,
            CellStatus::Blind => counts.blind += 1,
            CellStatus::Unassessed => counts.unassessed += 1,
            CellStatus::Undetected => counts.undetected += 1,
        }
    };
    for cell in cells {
        let Some(m) = cell.overlay else { continue };
        if m.direct {
            add(&mut direct, cell.status);
        }
        if m.direct || m.via_software {
            add(&mut any, cell.status);
        }
    }
    OverlaySummary {
        concept_id: target.concept_id.clone(),
        stix_id: target.stix_id.clone(),
        attack_id: target.attack_id.clone(),
        name: target.name.clone(),
        r#type: target.stix_type.clone(),
        direct,
        any,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::testing::ScriptedReader;
    use serde_json::{Value, json};

    fn object(cid: &str, ty: &str, flags: Value) -> Value {
        let mut o = json!({ "concept_id": cid, "stix_id": format!("{ty}--{cid}"),
                            "attack_id": "G0016", "name": "APT32", "type": ty,
                            "revoked": null, "deprecated": null, "retired_at": null,
                            "replaced_by": [] });
        if let Value::Object(f) = flags {
            for (k, v) in f {
                o[k] = v;
            }
        }
        o
    }

    fn target(ty: &str) -> OverlayTarget {
        OverlayTarget {
            concept_id: "g".into(),
            stix_id: None,
            attack_id: Some("G0016".into()),
            name: None,
            stix_type: ty.into(),
        }
    }

    fn uses(technique: &str) -> Value {
        json!({ "technique": technique })
    }

    fn invalid(r: Result<OverlayTarget, DetectError>) -> String {
        match r {
            Err(DetectError::InvalidInput { field, message }) => {
                assert_eq!(field, "overlay");
                message
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn direct_and_via_software_can_both_hold() {
        let graph = ScriptedReader::new(vec![
            vec![uses("t1")],
            vec![uses("t1"), uses("t2"), uses("t2")],
        ]);
        let m = overlay_matches(&graph, &target("intrusion-set"))
            .await
            .expect("matches");
        assert_eq!(
            m["t1"],
            OverlayMatch {
                direct: true,
                via_software: true
            }
        );
        assert_eq!(
            m["t2"],
            OverlayMatch {
                direct: false,
                via_software: true
            }
        );
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn via_software_needs_live_software_and_live_techniques() {
        let (direct, via) = (direct_query(), via_software_query());
        assert!(via.contains(&live("sw")), "{via}");
        assert!(via.contains(&live("t")), "{via}");
        assert!(direct.contains(&live("t")), "{direct}");
    }

    #[tokio::test]
    async fn a_malware_overlay_matches_direct_only() {
        // One scripted read: a second (software) read would panic.
        let graph = ScriptedReader::new(vec![vec![uses("t1")]]);
        let m = overlay_matches(&graph, &target("malware"))
            .await
            .expect("matches");
        assert_eq!(
            m["t1"],
            OverlayMatch {
                direct: true,
                via_software: false
            }
        );
    }

    fn cell(id: &str, status: CellStatus, overlay: Option<OverlayMatch>) -> MatrixCell {
        MatrixCell {
            concept_id: id.into(),
            attack_id: None,
            name: None,
            parent: None,
            sub_techniques: vec![],
            tactics: vec!["TA0001".into(), "TA0002".into()],
            status,
            platforms: vec![],
            rule_count: 0,
            human_verified: false,
            strongest: None,
            claims: vec![],
            overlay,
        }
    }

    #[test]
    fn counts_split_direct_and_any_and_dedupe() {
        let both = Some(OverlayMatch {
            direct: true,
            via_software: true,
        });
        let via = Some(OverlayMatch {
            direct: false,
            via_software: true,
        });
        let cells = [
            cell("a", CellStatus::Covered, both),
            cell("b", CellStatus::Undetected, via),
            cell("c", CellStatus::Blind, None),
        ];
        let s = summary(&target("intrusion-set"), cells.iter());
        assert_eq!(
            s.direct,
            OverlayCounts {
                techniques: 1,
                covered: 1,
                ..OverlayCounts::default()
            }
        );
        assert_eq!(
            s.any,
            OverlayCounts {
                techniques: 2,
                covered: 1,
                undetected: 1,
                ..OverlayCounts::default()
            }
        );
        assert_eq!(s.r#type, "intrusion-set");
        assert_eq!(serde_json::to_value(&s).unwrap()["type"], "intrusion-set");
    }

    #[tokio::test]
    async fn a_stix_id_and_an_attack_id_resolve_the_same_target() {
        let row = object("g", "intrusion-set", json!({}));
        let by_stix = resolve_overlay(
            &ScriptedReader::new(vec![vec![row.clone()]]),
            "intrusion-set--g",
        )
        .await
        .expect("by stix id");
        let by_attack = resolve_overlay(&ScriptedReader::new(vec![vec![row]]), "G0016")
            .await
            .expect("by attack id");
        assert_eq!(by_stix, by_attack);
        assert_eq!(by_stix.stix_type, "intrusion-set");
        assert_eq!(by_stix.concept_id, "g");
    }

    #[tokio::test]
    async fn an_unknown_overlay_is_not_found() {
        let graph = ScriptedReader::new(vec![vec![], vec![]]);
        match resolve_overlay(&graph, "G9999").await {
            Err(DetectError::NotFound { resource, id, .. }) => {
                assert_eq!(resource, "overlay");
                assert_eq!(id, "G9999");
            }
            other => panic!("expected NotFound, got {other:?}"),
        }
        // A STIX id is not looked up among retired ATT&CK ids.
        let graph = ScriptedReader::new(vec![vec![]]);
        assert!(matches!(
            resolve_overlay(&graph, "intrusion-set--nope").await,
            Err(DetectError::NotFound { .. })
        ));
    }

    #[tokio::test]
    async fn a_blank_overlay_is_invalid() {
        for id in ["", " ", " G0016"] {
            invalid(resolve_overlay(&ScriptedReader::new(vec![]), id).await);
        }
    }

    #[tokio::test]
    async fn an_attack_pattern_overlay_is_invalid() {
        let graph = ScriptedReader::new(vec![vec![object("t", "attack-pattern", json!({}))]]);
        let message = invalid(resolve_overlay(&graph, "T1059").await);
        assert!(message.contains("attack-pattern"), "{message}");
    }

    #[tokio::test]
    async fn a_revoked_overlay_names_its_replacement() {
        let graph = ScriptedReader::new(vec![vec![object(
            "g",
            "intrusion-set",
            json!({ "revoked": true, "replaced_by": [{ "id": "G0050" }] }),
        )]]);
        let message = invalid(resolve_overlay(&graph, "intrusion-set--g").await);
        assert!(
            message.contains("revoked") && message.contains("G0050"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_retired_attack_id_names_its_replacement() {
        let graph = ScriptedReader::new(vec![
            vec![],
            vec![
                object(
                    "old1",
                    "intrusion-set",
                    json!({ "attack_id": null, "revoked": true,
                                                        "replaced_by": [{ "id": "G0050" }] }),
                ),
                object(
                    "old2",
                    "intrusion-set",
                    json!({ "attack_id": null, "deprecated": true }),
                ),
            ],
        ]);
        let message = invalid(resolve_overlay(&graph, "G0016").await);
        assert!(message.contains("intrusion-set--old1"), "{message}");
        assert!(message.contains("G0050"), "{message}");
        assert!(message.contains("intrusion-set--old2"), "{message}");
        assert!(message.contains("deprecated"), "{message}");
    }
}
