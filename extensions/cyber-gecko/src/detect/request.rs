//! The detect writes' and `precision`'s inputs, each checked before any I/O so a
//! bad argument is refused by name without touching the graph.

use std::num::NonZeroU64;

use gecko_extension_api::{DerivationMethod, MemId, Visibility, validation};
use serde::{Deserialize, Serialize};

use super::DetectError;

/// The longest `precision` window: 100 Julian years (`100 * 365.25 * 86_400` seconds).
pub const MAX_WINDOW_SECONDS: u64 = 3_155_760_000;

/// The workbench's trailing window when a caller names none: 7 days.
pub const DEFAULT_WINDOW_SECONDS: u64 = 604_800;

/// An analyst's verdict on a detection, matching the schema's
/// `detection-verdict @values(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum DetectionVerdict {
    TruePositive,
    FalsePositive,
    BenignTrue,
}

impl DetectionVerdict {
    /// Every verdict, in the schema's order.
    pub const ALL: [DetectionVerdict; 3] = [
        DetectionVerdict::TruePositive,
        DetectionVerdict::FalsePositive,
        DetectionVerdict::BenignTrue,
    ];

    /// The verdict's schema value.
    pub fn as_str(&self) -> &'static str {
        match self {
            DetectionVerdict::TruePositive => "true-positive",
            DetectionVerdict::FalsePositive => "false-positive",
            DetectionVerdict::BenignTrue => "benign-true",
        }
    }

    /// The verdict whose schema value is `raw`.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(raw: &str) -> Option<DetectionVerdict> {
        Self::ALL.into_iter().find(|v| v.as_str() == raw)
    }
}

/// A trailing `precision` window of 1 to [`MAX_WINDOW_SECONDS`] seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecisionWindow(NonZeroU64);

impl PrecisionWindow {
    /// The [`DEFAULT_WINDOW_SECONDS`] window.
    pub const DEFAULT: PrecisionWindow = match NonZeroU64::new(DEFAULT_WINDOW_SECONDS) {
        Some(w) => PrecisionWindow(w),
        None => panic!("the default window is not zero"),
    };

    /// The window of `seconds`, refused outside `1..=MAX_WINDOW_SECONDS`.
    pub fn new(seconds: u64) -> Result<PrecisionWindow, DetectError> {
        NonZeroU64::new(seconds)
            .filter(|w| w.get() <= MAX_WINDOW_SECONDS)
            .map(PrecisionWindow)
            .ok_or_else(|| DetectError::invalid("window", window_refusal(seconds)))
    }

    /// The window a caller wrote as JSON: a whole number of seconds, written as an
    /// integer or a whole float, refused with the value as written.
    pub fn from_json(value: &serde_json::Value) -> Result<PrecisionWindow, DetectError> {
        gecko_extension_api::whole_number(value)
            .and_then(|seconds| PrecisionWindow::new(seconds).ok())
            .ok_or_else(|| {
                DetectError::invalid("window", window_refusal(gecko_extension_api::shown(value)))
            })
    }

    /// The window's length in seconds.
    pub fn seconds(&self) -> u64 {
        self.0.get()
    }

    /// The start of this window when it ends at `end`, refused when chrono cannot
    /// represent it.
    pub fn cutoff(
        &self,
        end: chrono::DateTime<chrono::Utc>,
    ) -> Result<chrono::DateTime<chrono::Utc>, DetectError> {
        super::window_cutoff(end, self.seconds())
    }
}

/// The refusal of the `window` written as `shown`.
pub(crate) fn window_refusal(shown: impl std::fmt::Display) -> String {
    format!(
        "precision 'window' must be an integer number of seconds from 1 to \
         {MAX_WINDOW_SECONDS} (100 years), got {shown}"
    )
}

/// A claim that a detection logic detects a technique.
#[derive(Debug, Clone)]
pub struct ClaimRequest {
    pub(crate) logic_id: String,
    pub(crate) technique_id: String,
    pub(crate) method: DerivationMethod,
    pub(crate) confidence: f64,
    pub(crate) evidence: Vec<MemId>,
    /// Who may see the claim.
    pub(crate) visibility: Visibility,
}

impl ClaimRequest {
    /// A claim, refused on a blank id, a blank or repeated evidence id, or a
    /// confidence `method` cannot carry.
    pub fn new(
        logic_id: String,
        technique_id: String,
        method: DerivationMethod,
        confidence: f64,
        evidence: Vec<MemId>,
        visibility: Visibility,
    ) -> Result<ClaimRequest, DetectError> {
        non_blank("logic_id", &logic_id)?;
        non_blank("technique_id", &technique_id)?;
        if let Some(message) = validation::confidence_refusal(Some(confidence), Some(method)) {
            return Err(DetectError::invalid("confidence", message));
        }
        checked_evidence(&evidence, "claim")?;
        Ok(ClaimRequest {
            logic_id,
            technique_id,
            method,
            confidence,
            evidence,
            visibility,
        })
    }
}

/// An analyst's verdict on a detection.
#[derive(Debug, Clone)]
pub struct DispositionRequest {
    pub(crate) logic_id: String,
    pub(crate) verdict: DetectionVerdict,
    pub(crate) method: DerivationMethod,
    pub(crate) evidence: Vec<MemId>,
    /// Who may see the verdict.
    pub(crate) visibility: Visibility,
}

impl DispositionRequest {
    /// A verdict, refused on a blank `logic_id` or a blank or repeated evidence id.
    pub fn new(
        logic_id: String,
        verdict: DetectionVerdict,
        method: DerivationMethod,
        evidence: Vec<MemId>,
        visibility: Visibility,
    ) -> Result<DispositionRequest, DetectError> {
        non_blank("logic_id", &logic_id)?;
        checked_evidence(&evidence, "disposition")?;
        Ok(DispositionRequest {
            logic_id,
            verdict,
            method,
            evidence,
            visibility,
        })
    }
}

/// A detection's precision over a trailing window.
#[derive(Debug, Clone)]
pub struct PrecisionRequest {
    pub(crate) logic_id: String,
    pub(crate) window: PrecisionWindow,
}

impl PrecisionRequest {
    /// A precision request, refused on a blank `logic_id`.
    pub fn new(logic_id: String, window: PrecisionWindow) -> Result<PrecisionRequest, DetectError> {
        non_blank("logic_id", &logic_id)?;
        Ok(PrecisionRequest { logic_id, window })
    }
}

pub(crate) fn non_blank(field: &str, value: &str) -> Result<(), DetectError> {
    if value.trim().is_empty() {
        return Err(DetectError::invalid(
            field,
            format!("{field} must not be blank"),
        ));
    }
    Ok(())
}

fn checked_evidence(evidence: &[MemId], op: &str) -> Result<(), DetectError> {
    if evidence.iter().any(|id| id.0.trim().is_empty()) {
        return Err(DetectError::invalid(
            "evidence",
            "evidence must not hold a blank id",
        ));
    }
    if let Some(message) = validation::duplicate_refusal(evidence, op, "evidence") {
        return Err(DetectError::invalid("evidence", message));
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::detect::DetectError;

    fn ids(raw: &[&str]) -> Vec<MemId> {
        raw.iter().map(|s| MemId::new(*s)).collect()
    }

    fn claim(logic: &str, technique: &str, confidence: f64, evidence: &[&str]) -> DetectError {
        ClaimRequest::new(
            logic.into(),
            technique.into(),
            DerivationMethod::HumanAssertion,
            confidence,
            ids(evidence),
            Visibility::Private,
        )
        .expect_err("refused")
    }

    fn field_of(err: DetectError) -> (String, String) {
        match err {
            DetectError::InvalidInput { field, message } => (field, message),
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[test]
    fn a_blank_logic_id_is_refused() {
        let (field, message) = field_of(claim("  ", "T1059", 0.5, &[]));
        assert_eq!(field, "logic_id");
        assert_eq!(message, "logic_id must not be blank");
        let err = DispositionRequest::new(
            "".into(),
            DetectionVerdict::TruePositive,
            DerivationMethod::HumanAssertion,
            vec![],
            Visibility::Private,
        )
        .expect_err("refused");
        assert_eq!(field_of(err).0, "logic_id");
        let err = PrecisionRequest::new(" ".into(), PrecisionWindow::new(60).unwrap())
            .expect_err("refused");
        assert_eq!(field_of(err).0, "logic_id");
    }

    #[test]
    fn a_blank_technique_id_is_refused() {
        assert_eq!(
            field_of(claim("detections/x", "\t", 0.5, &[])).0,
            "technique_id"
        );
    }

    #[test]
    fn a_blank_evidence_id_is_refused() {
        let (field, message) = field_of(claim("detections/x", "T1059", 0.5, &["ev1", " "]));
        assert_eq!(field, "evidence");
        assert_eq!(message, "evidence must not hold a blank id");
        let err = DispositionRequest::new(
            "detections/x".into(),
            DetectionVerdict::TruePositive,
            DerivationMethod::HumanAssertion,
            ids(&[""]),
            Visibility::Private,
        )
        .expect_err("refused");
        assert_eq!(field_of(err).0, "evidence");
    }

    #[test]
    fn duplicate_evidence_is_refused() {
        let (field, message) = field_of(claim("detections/x", "T1059", 0.5, &["ev1", "ev1"]));
        assert_eq!(field, "evidence");
        assert_eq!(message, "claim names evidence ev1 more than once");
        let err = DispositionRequest::new(
            "detections/x".into(),
            DetectionVerdict::FalsePositive,
            DerivationMethod::HumanAssertion,
            ids(&["ev1", "ev1"]),
            Visibility::Private,
        )
        .expect_err("refused");
        assert_eq!(
            field_of(err).1,
            "disposition names evidence ev1 more than once"
        );
    }

    #[test]
    fn full_confidence_from_an_llm_is_refused() {
        let err = ClaimRequest::new(
            "detections/x".into(),
            "T1059".into(),
            DerivationMethod::LlmSynthesis,
            1.0,
            vec![],
            Visibility::Private,
        )
        .expect_err("refused");
        let (field, message) = field_of(err);
        assert_eq!(field, "confidence");
        assert_eq!(
            Some(message),
            validation::confidence_refusal(Some(1.0), Some(DerivationMethod::LlmSynthesis))
        );
    }

    #[test]
    fn confidence_outside_the_range_is_refused() {
        let (field, message) = field_of(claim("detections/x", "T1059", 1.5, &[]));
        assert_eq!(field, "confidence");
        assert_eq!(
            message,
            "confidence must be a number in [0.0, 1.0], got 1.5"
        );
        assert_eq!(
            field_of(claim("detections/x", "T1059", f64::NAN, &[])).0,
            "confidence"
        );
    }

    #[test]
    fn a_valid_claim_is_built() {
        let req = ClaimRequest::new(
            "detections/x".into(),
            "T1059".into(),
            DerivationMethod::HumanAssertion,
            1.0,
            ids(&["ev1"]),
            Visibility::Private,
        )
        .expect("valid");
        assert_eq!(req.logic_id, "detections/x");
        assert_eq!(req.technique_id, "T1059");
        assert_eq!(req.confidence, 1.0);
        assert_eq!(req.evidence, ids(&["ev1"]));
    }

    #[test]
    fn a_zero_window_is_refused() {
        let (field, message) = field_of(PrecisionWindow::new(0).expect_err("refused"));
        assert_eq!(field, "window");
        assert!(message.contains("from 1 to 3155760000"), "{message}");
    }

    #[test]
    fn a_window_over_a_century_is_refused() {
        let err = PrecisionWindow::new(MAX_WINDOW_SECONDS + 1).expect_err("refused");
        assert_eq!(field_of(err).0, "window");
        assert_eq!(
            PrecisionWindow::new(MAX_WINDOW_SECONDS).unwrap().seconds(),
            MAX_WINDOW_SECONDS
        );
    }

    #[test]
    fn a_json_window_accepts_a_whole_float_and_refuses_the_rest() {
        assert_eq!(
            PrecisionWindow::from_json(&serde_json::json!(3600.0))
                .unwrap()
                .seconds(),
            3600
        );
        for bad in [
            serde_json::json!("60"),
            serde_json::json!(-1),
            serde_json::json!(5.5),
            serde_json::Value::Null,
        ] {
            let (field, message) = field_of(PrecisionWindow::from_json(&bad).expect_err("refused"));
            assert_eq!(field, "window");
            assert!(
                message.ends_with(&gecko_extension_api::shown(&bad)),
                "{message}"
            );
        }
    }

    #[test]
    fn verdicts_round_trip() {
        for v in [
            DetectionVerdict::TruePositive,
            DetectionVerdict::FalsePositive,
            DetectionVerdict::BenignTrue,
        ] {
            assert_eq!(DetectionVerdict::from_str(v.as_str()), Some(v));
            assert_eq!(serde_json::to_value(v).unwrap(), v.as_str());
            assert_eq!(
                serde_json::from_value::<DetectionVerdict>(serde_json::json!(v.as_str())).unwrap(),
                v
            );
        }
        assert_eq!(DetectionVerdict::from_str("maybe"), None);
        assert_eq!(
            serde_json::to_value(DetectionVerdict::TruePositive).unwrap(),
            "true-positive"
        );
    }
}
