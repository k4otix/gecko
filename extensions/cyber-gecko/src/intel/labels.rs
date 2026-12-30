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
