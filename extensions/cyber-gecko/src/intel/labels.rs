//! The industry's own ids, and what a MISP galaxy label names.

use serde_json::Value;

use crate::stix::get_str;

/// What an ATT&CK id of an object of `stix_kind` is compared within, or `None` when ATT&CK
/// has no such objects. ATT&CK gives one id to a technique and to its old mitigation, so an
/// id alone names no object.
pub(crate) fn id_kind(stix_kind: &str) -> Option<&'static str> {
    Some(match stix_kind {
        "attack-pattern" => "attack-pattern",
        "intrusion-set" | "threat-actor" => "actor",
        "malware" | "tool" => "software",
        "campaign" => "campaign",
        "course-of-action" => "course-of-action",
        _ => return None,
    })
}

/// The ATT&CK id of `obj`: that of a `mitre-attack` reference, in the form its kind has. A
/// report or an indicator only cites such an id, so it has none.
pub(crate) fn attack_id(obj: &Value) -> Option<String> {
    let kind = id_kind(get_str(obj, "type")?)?;
    reference(obj, "mitre-attack", |id| fits(kind, id))
}

/// The CVE id of a vulnerability, in upper case: that of a `cve` reference, or its name when
/// that is a CVE id and nothing more.
pub(crate) fn cve_id(obj: &Value) -> Option<String> {
    if get_str(obj, "type") != Some("vulnerability") {
        return None;
    }
    reference(obj, "cve", is_cve)
        .or_else(|| get_str(obj, "name").filter(|n| is_cve(n)).map(String::from))
        .map(|id| id.to_ascii_uppercase())
}

/// The first `external_id` of `source` in `obj`'s references that is `wanted`.
fn reference(obj: &Value, source: &str, wanted: impl Fn(&str) -> bool) -> Option<String> {
    obj.get("external_references")?
        .as_array()?
        .iter()
        .filter(|r| get_str(r, "source_name") == Some(source))
        .filter_map(|r| get_str(r, "external_id"))
        .find(|id| wanted(id))
        .map(String::from)
}

/// Whether `id` has the form of an ATT&CK id of `kind`, one of [`id_kind`]'s.
fn fits(kind: &str, id: &str) -> bool {
    let numbered = |letter: char| {
        id.strip_prefix(letter)
            .is_some_and(|rest| rest.len() == 4 && all_digits(rest))
    };
    let technique = || {
        let (main, sub) = id.split_once('.').unwrap_or((id, "000"));
        main.strip_prefix('T')
            .is_some_and(|rest| rest.len() == 4 && all_digits(rest))
            && sub.len() == 3
            && all_digits(sub)
    };
    match kind {
        "attack-pattern" => technique(),
        "actor" => numbered('G'),
        "software" => numbered('S'),
        "campaign" => numbered('C'),
        "course-of-action" => numbered('M') || technique(),
        _ => false,
    }
}

/// Whether `id` has the form of a technique's ATT&CK id.
pub(crate) fn is_technique_id(id: &str) -> bool {
    fits("attack-pattern", id)
}

fn is_cve(id: &str) -> bool {
    let parts: Vec<&str> = id.split('-').collect();
    matches!(parts[..], [cve, year, number]
        if cve.eq_ignore_ascii_case("cve")
            && year.len() == 4
            && all_digits(year)
            && number.len() >= 4
            && all_digits(number))
}

fn all_digits(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_digit())
}

/// What a MISP galaxy label names.
#[derive(Debug, PartialEq)]
pub(crate) enum Named {
    /// An object of ATT&CK's, by its id. `name` is what the label says before the id.
    Id {
        kind: &'static str,
        galaxy: String,
        attack_id: String,
        name: String,
    },
    /// Something known only by a name in one galaxy.
    Name {
        kind: &'static str,
        galaxy: String,
        name: String,
    },
    /// A galaxy that is not read, or an id that does not have its form.
    LeftOut { galaxy: String },
}

impl Named {
    pub(crate) fn galaxy(&self) -> &str {
        match self {
            Named::Id { galaxy, .. } | Named::Name { galaxy, .. } | Named::LeftOut { galaxy } => {
                galaxy
            }
        }
    }
}

/// Reads `misp-galaxy:<galaxy>="<value>"`, or `None` when `label` is not a galaxy label.
pub(crate) fn galaxy_label(label: &str) -> Option<Named> {
    let rest = label.strip_prefix("misp-galaxy:")?;
    let (galaxy, value) = rest.split_once('=').unwrap_or((rest, ""));
    let left_out = || Named::LeftOut {
        galaxy: galaxy.to_string(),
    };
    let Some(value) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
        return Some(left_out());
    };
    if let Some(kind) = attack_galaxy(galaxy) {
        let named = value.rsplit_once(" - ").and_then(|(name, id)| {
            fits(id_kind(kind)?, id).then(|| Named::Id {
                kind,
                galaxy: galaxy.to_string(),
                attack_id: id.to_string(),
                name: name.to_string(),
            })
        });
        return Some(named.unwrap_or_else(left_out));
    }
    let kind = match galaxy {
        "threat-actor" | "microsoft-activity-group" => "threat-actor",
        "malpedia" | "rat" | "backdoor" => "malware",
        "tool" => "tool",
        _ => return Some(left_out()),
    };
    if value.is_empty() {
        return Some(left_out());
    }
    Some(Named::Name {
        kind,
        galaxy: galaxy.to_string(),
        name: value.to_string(),
    })
}

/// The STIX type of the objects in one of MISP's galaxies of ATT&CK, whose names have the
/// domain in the middle or not: `mitre-malware`, `mitre-enterprise-attack-malware`.
fn attack_galaxy(galaxy: &str) -> Option<&'static str> {
    let rest = galaxy.strip_prefix("mitre-")?;
    let rest = [
        "enterprise-attack-",
        "mobile-attack-",
        "pre-attack-",
        "ics-attack-",
    ]
    .iter()
    .find_map(|domain| rest.strip_prefix(domain))
    .unwrap_or(rest);
    [
        "attack-pattern",
        "intrusion-set",
        "malware",
        "tool",
        "course-of-action",
        "campaign",
    ]
    .into_iter()
    .find(|kind| *kind == rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn galaxy(text: &str) -> Option<Named> {
        galaxy_label(&format!("misp-galaxy:{text}"))
    }

    /// catches: a real label not read because of its prefix; a producer read as an actor;
    /// text stored as an ATT&CK id.
    #[test]
    fn galaxy_labels() {
        for (label, kind, name, id) in [
            (
                r#"mitre-attack-pattern="Phishing - T1566""#,
                "attack-pattern",
                "Phishing",
                "T1566",
            ),
            (
                r#"mitre-attack-pattern="Malicious File - T1204.002""#,
                "attack-pattern",
                "Malicious File",
                "T1204.002",
            ),
            (
                r#"mitre-enterprise-attack-intrusion-set="DragonOK - G0017""#,
                "intrusion-set",
                "DragonOK",
                "G0017",
            ),
            (
                r#"mitre-intrusion-set="DragonOK - G0017""#,
                "intrusion-set",
                "DragonOK",
                "G0017",
            ),
            (
                r#"mitre-mobile-attack-malware="A - B - S0001""#,
                "malware",
                "A - B",
                "S0001",
            ),
            (
                r#"mitre-tool="Mimikatz - S0002""#,
                "tool",
                "Mimikatz",
                "S0002",
            ),
            (
                r#"mitre-course-of-action="Old - T1060""#,
                "course-of-action",
                "Old",
                "T1060",
            ),
            (
                r#"mitre-campaign="RedDelta - C0047""#,
                "campaign",
                "RedDelta",
                "C0047",
            ),
        ] {
            let galaxy_name = label.split_once('=').unwrap().0;
            let want = Named::Id {
                kind,
                galaxy: galaxy_name.into(),
                attack_id: id.into(),
                name: name.into(),
            };
            assert_eq!(galaxy(label), Some(want), "{label}");
        }
        for (label, kind, in_galaxy, name) in [
            (
                r#"threat-actor="Axiom""#,
                "threat-actor",
                "threat-actor",
                "Axiom",
            ),
            (
                r#"microsoft-activity-group="GALLIUM""#,
                "threat-actor",
                "microsoft-activity-group",
                "GALLIUM",
            ),
            (
                r#"malpedia="Gh0st = RAT""#,
                "malware",
                "malpedia",
                "Gh0st = RAT",
            ),
            (r#"rat="QuasarRAT""#, "malware", "rat", "QuasarRAT"),
            (r#"backdoor="X "Y"""#, "malware", "backdoor", r#"X "Y""#),
            (r#"tool="S0002""#, "tool", "tool", "S0002"),
        ] {
            let want = Named::Name {
                kind,
                galaxy: in_galaxy.into(),
                name: name.into(),
            };
            assert_eq!(galaxy(label), Some(want), "{label}");
        }
        for (label, in_galaxy) in [
            (r#"producer="Microsoft""#, "producer"),
            (r#"mitre-attack-pattern="No id""#, "mitre-attack-pattern"),
            (
                r#"mitre-attack-pattern="Foo - Bar""#,
                "mitre-attack-pattern",
            ),
            (
                r#"mitre-attack-pattern="APT29 - G0016""#,
                "mitre-attack-pattern",
            ),
            (
                r#"mitre-atlas-attack-pattern="Search - AML.T0000""#,
                "mitre-atlas-attack-pattern",
            ),
            (r#"threat-actor="""#, "threat-actor"),
            ("threat-actor=Axiom", "threat-actor"),
            ("threat-actor", "threat-actor"),
        ] {
            let want = Named::LeftOut {
                galaxy: in_galaxy.into(),
            };
            assert_eq!(galaxy(label), Some(want), "{label}");
        }
        for label in [
            r#"misp:type="url""#,
            r#"osint:certainty="50""#,
            "tlp:amber",
            r#"mitre-malware="Amadey - S1025""#,
            "Threat-Report",
        ] {
            assert_eq!(galaxy_label(label), None, "{label}");
        }
    }
}
