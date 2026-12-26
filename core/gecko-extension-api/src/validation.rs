//! The input rules every belief-write path applies, each returning the refusal's
//! words, so a write refused before any I/O reads the same as one the writer refuses.

use std::collections::HashSet;

use crate::epistemic::{DerivationMethod, SupersedeMode};
use crate::ids::{DateTime, MemId};

/// Why `confidence` is refused: outside `[0.0, 1.0]`, or 1.0 for a probabilistic
/// `method` (invariant 7).
pub fn confidence_refusal(
    confidence: Option<f64>,
    method: Option<DerivationMethod>,
) -> Option<String> {
    let c = confidence?;
    if !(0.0..=1.0).contains(&c) {
        return Some(format!(
            "confidence must be a number in [0.0, 1.0], got {c}"
        ));
    }
    match method {
        Some(m) if m.probabilistic() && c >= 1.0 => Some(format!(
            "a '{}' belief must carry confidence below 1.0 (invariant 7)",
            m.as_str()
        )),
        _ => None,
    }
}

/// Why the world-time window `[valid_from, valid_to)` is refused: it is empty or
/// inverted.
pub fn window_refusal(valid_from: DateTime, valid_to: Option<DateTime>) -> Option<String> {
    match valid_to {
        Some(vt) if vt <= valid_from => Some(format!(
            "valid_to {} must be after valid_from {}: the window [valid_from, valid_to) would be empty",
            vt.to_rfc3339(),
            valid_from.to_rfc3339()
        )),
        _ => None,
    }
}

/// Why a supersede marked `same_claim` is refused under `mode`: a world change replaces the
/// claim itself.
pub fn same_claim_refusal(same_claim: bool, mode: SupersedeMode) -> Option<String> {
    (same_claim && mode == SupersedeMode::WorldChange).then(|| {
        "same_claim requires mode 'correction': a 'world-change' replaces the claim itself"
            .to_string()
    })
}

/// Why `ids`, given in `field`, is refused: one of them is blank.
pub fn blank_id_refusal(field: &str, ids: &[MemId]) -> Option<String> {
    ids.iter()
        .any(|id| id.0.trim().is_empty())
        .then(|| format!("{field} must not hold a blank id"))
}

/// Why `ids` is refused: it names one id more than once. `op` and `noun` word it, as
/// in "derive names evidence X more than once".
pub fn duplicate_refusal(ids: &[MemId], op: &str, noun: &str) -> Option<String> {
    let mut seen = HashSet::new();
    ids.iter()
        .find(|id| !seen.insert(&id.0))
        .map(|dup| format!("{op} names {noun} {} more than once", dup.0))
}

/// Why a contest over `claims` is refused: fewer than two, or one named twice.
pub fn contest_refusal(claims: &[MemId]) -> Option<String> {
    if claims.len() < 2 {
        return Some("contest requires at least two claims".to_string());
    }
    duplicate_refusal(claims, "contest", "claim")
}

/// Why `resting` resting on `assumptions` is refused: none, one named twice, or
/// `resting` itself among them.
pub fn rests_on_refusal(resting: &MemId, assumptions: &[MemId]) -> Option<String> {
    if assumptions.is_empty() {
        return Some("rests_on requires at least one assumption".to_string());
    }
    if let Some(dup) = duplicate_refusal(assumptions, "rests_on", "assumption") {
        return Some(dup);
    }
    assumptions
        .contains(resting)
        .then(|| format!("rests_on: {} cannot rest on itself", resting.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_rule_words_its_refusal() {
        let id = |s: &str| MemId::new(s);
        assert_eq!(
            confidence_refusal(Some(2.0), None).as_deref(),
            Some("confidence must be a number in [0.0, 1.0], got 2")
        );
        assert!(confidence_refusal(Some(1.0), Some(DerivationMethod::LlmSynthesis)).is_some());
        assert!(confidence_refusal(Some(1.0), Some(DerivationMethod::TypeJoin)).is_none());
        let t = chrono::Utc::now();
        assert!(window_refusal(t, Some(t)).is_some());
        assert!(window_refusal(t, None).is_none());
        assert_eq!(
            duplicate_refusal(&[id("a"), id("a")], "derive", "evidence").as_deref(),
            Some("derive names evidence a more than once")
        );
        assert!(contest_refusal(&[id("a")]).is_some());
        assert_eq!(
            rests_on_refusal(&id("r"), &[id("r")]).as_deref(),
            Some("rests_on: r cannot rest on itself")
        );
    }

    /// catches: a rule that refuses every mark, or none.
    #[test]
    fn same_claim_refuses_a_world_change() {
        use SupersedeMode::*;
        assert_eq!(same_claim_refusal(false, Correction), None);
        assert_eq!(same_claim_refusal(false, WorldChange), None);
        assert_eq!(same_claim_refusal(true, Correction), None);
        let refusal = same_claim_refusal(true, WorldChange).unwrap_or_default();
        assert!(
            refusal.contains("same_claim") && refusal.contains("world-change"),
            "{refusal:?}"
        );
    }
}
