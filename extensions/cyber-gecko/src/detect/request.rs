//! The detect writes' and `precision`'s inputs, each checked before any I/O so a
//! bad argument is refused by name without touching the graph.

use std::collections::BTreeSet;
use std::num::{NonZeroU64, NonZeroUsize};

use gecko_extension_api::ledger::{Audience, Method};
use gecko_extension_api::{DerivationMethod, MemId, validation};
use serde::{Deserialize, Serialize};

use super::DetectError;
use super::finding::{own_sentence, quoted};
use crate::intel::{is_valid_source_name, source_id};

/// The longest rejected token an error message repeats, in chars.
const MAX_ECHOED_TOKEN: usize = 64;

/// `token` cut to [`MAX_ECHOED_TOKEN`] chars, with an ellipsis when it was cut.
fn echo(token: &str) -> String {
    match token.char_indices().nth(MAX_ECHOED_TOKEN) {
        Some((end, _)) => format!("{}...", &token[..end]),
        None => token.to_string(),
    }
}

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
    /// The procedure it detects the technique through.
    pub(crate) procedure_id: Option<String>,
    /// How it came about; only a human's run may name it.
    pub(crate) method: Option<Method>,
    pub(crate) confidence: f64,
    pub(crate) evidence: Vec<MemId>,
    /// Who may see the claim.
    pub(crate) visibility: Audience,
}

impl ClaimRequest {
    /// A claim, refused on a blank id, a blank or repeated evidence id, or a
    /// confidence `method` cannot carry.
    pub fn new(
        logic_id: String,
        technique_id: String,
        procedure_id: Option<String>,
        method: Option<Method>,
        confidence: f64,
        evidence: Vec<MemId>,
        visibility: Audience,
    ) -> Result<ClaimRequest, DetectError> {
        non_blank("logic_id", &logic_id)?;
        non_blank("technique_id", &technique_id)?;
        if let Some(id) = &procedure_id {
            non_blank("procedure_id", id)?;
        }
        checked_confidence(confidence, method)?;
        checked_evidence(&evidence, "claim")?;
        Ok(ClaimRequest {
            logic_id,
            technique_id,
            procedure_id,
            method,
            confidence,
            evidence,
            visibility,
        })
    }
}

/// A revision of a current detection claim: the same logic and technique,
/// re-asserted with a new confidence.
#[derive(Debug, Clone)]
pub struct PromoteClaimRequest {
    pub(crate) belief_id: String,
    /// The procedure the revised claim names; `None` keeps the one it has, if any.
    pub(crate) procedure_id: Option<String>,
    /// How it came about; only a human's run may name it.
    pub(crate) method: Option<Method>,
    pub(crate) confidence: f64,
    pub(crate) evidence: Vec<MemId>,
    /// Who may see the revised claim; `None` keeps the replaced claim's visibility.
    pub(crate) visibility: Option<Audience>,
    /// Why the claim is revised, recorded on the ending.
    pub(crate) reason: String,
}

impl PromoteClaimRequest {
    /// A revision, refused on a blank `belief_id`, `procedure_id` or `reason`, a confidence `method`
    /// cannot carry, or a blank or repeated evidence id.
    pub fn new(
        belief_id: String,
        procedure_id: Option<String>,
        method: Option<Method>,
        confidence: f64,
        evidence: Vec<MemId>,
        visibility: Option<Audience>,
        reason: String,
    ) -> Result<PromoteClaimRequest, DetectError> {
        non_blank("belief_id", &belief_id)?;
        if let Some(id) = &procedure_id {
            non_blank("procedure_id", id)?;
        }
        non_blank("reason", &reason)?;
        checked_confidence(confidence, method)?;
        checked_evidence(&evidence, "promote_claim")?;
        Ok(PromoteClaimRequest {
            belief_id,
            procedure_id,
            method,
            confidence,
            evidence,
            visibility,
            reason,
        })
    }
}

/// An analyst's verdict on a detection.
#[derive(Debug, Clone)]
pub struct DispositionRequest {
    pub(crate) logic_id: String,
    pub(crate) verdict: DetectionVerdict,
    /// How it came about; only a human's run may name it.
    pub(crate) method: Option<Method>,
    pub(crate) evidence: Vec<MemId>,
    /// Who may see the verdict.
    pub(crate) visibility: Audience,
}

impl DispositionRequest {
    /// A verdict, refused on a blank `logic_id` or a blank or repeated evidence id.
    pub fn new(
        logic_id: String,
        verdict: DetectionVerdict,
        method: Option<Method>,
        evidence: Vec<MemId>,
        visibility: Audience,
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

/// A revision of a current verdict on a detection: the same logic, re-recorded with
/// a new verdict.
#[derive(Debug, Clone)]
pub struct ReviseDispositionRequest {
    pub(crate) belief_id: String,
    pub(crate) verdict: DetectionVerdict,
    /// How it came about; only a human's run may name it.
    pub(crate) method: Option<Method>,
    pub(crate) evidence: Vec<MemId>,
    /// Who may see the revised verdict; `None` keeps the replaced verdict's visibility.
    pub(crate) visibility: Option<Audience>,
    /// Why the verdict is revised, recorded on the ending.
    pub(crate) reason: String,
}

impl ReviseDispositionRequest {
    /// A revision, refused on a blank `belief_id` or `reason`, or a blank or repeated
    /// evidence id.
    pub fn new(
        belief_id: String,
        verdict: DetectionVerdict,
        method: Option<Method>,
        evidence: Vec<MemId>,
        visibility: Option<Audience>,
        reason: String,
    ) -> Result<ReviseDispositionRequest, DetectError> {
        non_blank("belief_id", &belief_id)?;
        non_blank("reason", &reason)?;
        checked_evidence(&evidence, "revise_disposition")?;
        Ok(ReviseDispositionRequest {
            belief_id,
            verdict,
            method,
            evidence,
            visibility,
            reason,
        })
    }
}

/// What a search for a procedure found, matching the schema's `finding-outcome
/// @values(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum FindingOutcome {
    /// The behavior was seen.
    Observed,
    /// It was not seen in the stated scope.
    NotObserved,
    /// Nothing can be said either way.
    Inconclusive,
}

impl FindingOutcome {
    /// Every outcome, in the schema's order.
    pub const ALL: [FindingOutcome; 3] = [
        FindingOutcome::Observed,
        FindingOutcome::NotObserved,
        FindingOutcome::Inconclusive,
    ];

    /// The outcome's schema value.
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingOutcome::Observed => "observed",
            FindingOutcome::NotObserved => "not-observed",
            FindingOutcome::Inconclusive => "inconclusive",
        }
    }

    /// The outcome whose schema value is `raw`.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(raw: &str) -> Option<FindingOutcome> {
        Self::ALL.into_iter().find(|o| o.as_str() == raw)
    }
}

/// What a finding says about a search: its outcome and its scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingFields {
    /// One of the platforms the procedure lists.
    pub platform: String,
    pub outcome: FindingOutcome,
    /// The start of the period searched: `YYYY-MM-DD`, or an RFC 3339 time.
    pub from: String,
    /// The end of the period searched, in the same forms; a date means the end of that day.
    pub to: String,
    /// Which part of the estate, in words.
    pub location: String,
    /// What was searched, at least one.
    pub log_sources: Vec<String>,
    /// What was left out, in words; required for `NotObserved`.
    pub not_examined: Option<String>,
    /// Why nothing can be said; required for `Inconclusive`, and for it alone.
    pub inconclusive_because: Option<String>,
}

impl FindingFields {
    /// The fields trimmed, each log source once as first spelled. Refuses a blank one, one
    /// that the outcome requires and lacks, a reason with an outcome that needs none, and
    /// words that a finding's text keeps for what GECKO says itself.
    fn checked(self) -> Result<FindingFields, DetectError> {
        let own_words = |field: &str, value: &str| match own_sentence(value) {
            Some(own) => Err(DetectError::invalid(
                field,
                format!("{field} holds '{own}', which only GECKO writes in a finding's text"),
            )),
            None => Ok(()),
        };
        let required = |field: &str, value: &str| {
            non_blank(field, value)?;
            Ok::<_, DetectError>(value.trim().to_string())
        };
        let words = |field: &str, value: &str| {
            non_blank(field, &quoted(value))?;
            own_words(field, value)?;
            required(field, value)
        };
        let optional = |field: &str, value: Option<String>| {
            value.map(|value| words(field, &value)).transpose()
        };
        let platform = required("platform", &self.platform)?;
        let from = required("from", &self.from)?;
        let to = required("to", &self.to)?;
        let location = words("location", &self.location)?;
        let mut log_sources: Vec<String> = Vec::new();
        for source in &self.log_sources {
            let source = words("log_sources", source)?;
            let key = source.to_lowercase();
            if !log_sources.iter().any(|s| s.to_lowercase() == key) {
                log_sources.push(source);
            }
        }
        if log_sources.is_empty() {
            return Err(DetectError::invalid(
                "log_sources",
                "log_sources is empty; name at least one log source that was searched",
            ));
        }
        // The text joins them, and two harmless ones can spell an opening together.
        own_words("log_sources", &log_sources.join(", "))?;
        let not_examined = optional("not_examined", self.not_examined)?;
        let inconclusive_because = optional("inconclusive_because", self.inconclusive_because)?;
        if self.outcome == FindingOutcome::NotObserved && not_examined.is_none() {
            return Err(DetectError::invalid(
                "not_examined",
                "a finding that is not-observed says what was left out, in not_examined",
            ));
        }
        let unclear = self.outcome == FindingOutcome::Inconclusive;
        if unclear != inconclusive_because.is_some() {
            return Err(DetectError::invalid(
                "inconclusive_because",
                "inconclusive_because says why nothing can be said: a finding that is \
                 inconclusive needs it, and no other takes it",
            ));
        }
        Ok(FindingFields {
            platform,
            outcome: self.outcome,
            from,
            to,
            location,
            log_sources,
            not_examined,
            inconclusive_because,
        })
    }
}

/// How a belief came about, as its writer gives it.
#[derive(Debug, Clone)]
pub struct Derived {
    /// Only a human's run may name it.
    pub method: Option<Method>,
    pub confidence: f64,
    /// The beliefs or episodes it is derived from.
    pub evidence: Vec<MemId>,
}

impl Derived {
    fn check(&self, op: &str) -> Result<(), DetectError> {
        checked_confidence(self.confidence, self.method)?;
        checked_evidence(&self.evidence, op)
    }
}

/// What a search for one procedure found.
#[derive(Debug, Clone)]
pub struct RecordFindingRequest {
    pub(crate) procedure_id: String,
    /// The hunt that made the search.
    pub(crate) hunt_id: Option<String>,
    pub(crate) fields: FindingFields,
    pub(crate) derived: Derived,
    /// Who may see the finding.
    pub(crate) visibility: Audience,
}

impl RecordFindingRequest {
    /// A finding, refused on a blank id, fields that do not go together, a confidence the
    /// method cannot carry, or a blank or repeated evidence id.
    pub fn new(
        procedure_id: String,
        hunt_id: Option<String>,
        fields: FindingFields,
        derived: Derived,
        visibility: Audience,
    ) -> Result<RecordFindingRequest, DetectError> {
        non_blank("procedure_id", &procedure_id)?;
        if let Some(id) = &hunt_id {
            non_blank("hunt_id", id)?;
        }
        derived.check("record_finding")?;
        Ok(RecordFindingRequest {
            procedure_id,
            hunt_id,
            fields: fields.checked()?,
            derived,
            visibility,
        })
    }
}

/// A revision of a current finding: the same procedure and search, with what it says given
/// again.
#[derive(Debug, Clone)]
pub struct ReviseFindingRequest {
    pub(crate) belief_id: String,
    /// The hunt the revised finding names; `None` keeps the one it has, if any.
    pub(crate) hunt_id: Option<String>,
    pub(crate) fields: FindingFields,
    pub(crate) derived: Derived,
    /// Who may see the revised finding; `None` keeps the replaced finding's visibility.
    pub(crate) visibility: Option<Audience>,
    /// Why the finding is revised, recorded on the ending.
    pub(crate) reason: String,
}

impl ReviseFindingRequest {
    /// A revision, refused on a blank `reason` and as [`RecordFindingRequest::new`] refuses.
    pub fn new(
        belief_id: String,
        hunt_id: Option<String>,
        fields: FindingFields,
        derived: Derived,
        visibility: Option<Audience>,
        reason: String,
    ) -> Result<ReviseFindingRequest, DetectError> {
        non_blank("belief_id", &belief_id)?;
        if let Some(id) = &hunt_id {
            non_blank("hunt_id", id)?;
        }
        non_blank("reason", &reason)?;
        derived.check("revise_finding")?;
        Ok(ReviseFindingRequest {
            belief_id,
            hunt_id,
            fields: fields.checked()?,
            derived,
            visibility,
            reason,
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

/// Refuses a `value` that is blank or has surrounding whitespace, naming `field`.
pub(crate) fn unpadded(field: &str, value: &str) -> Result<(), DetectError> {
    if value.trim().is_empty() || value.trim() != value {
        return Err(DetectError::invalid(
            field,
            format!(
                "{field} '{}' is blank or has surrounding whitespace",
                echo(value)
            ),
        ));
    }
    Ok(())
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

/// Refuses a `confidence` outside its range, or one a belief that came about by `method`
/// cannot carry. The ledger judges a method that is not named, once it has decided it.
pub(crate) fn checked_confidence(
    confidence: f64,
    method: Option<Method>,
) -> Result<(), DetectError> {
    let probabilistic =
        (method == Some(Method::LlmSynthesis)).then_some(DerivationMethod::LlmSynthesis);
    match validation::confidence_refusal(Some(confidence), probabilistic) {
        Some(message) => Err(DetectError::invalid("confidence", message)),
        None => Ok(()),
    }
}

fn checked_evidence(evidence: &[MemId], op: &str) -> Result<(), DetectError> {
    let refusal = validation::blank_id_refusal("evidence", evidence)
        .or_else(|| validation::duplicate_refusal(evidence, op, "evidence"));
    if let Some(message) = refusal {
        return Err(DetectError::invalid("evidence", message));
    }
    Ok(())
}

/// The longest `q`, `platform` or `tactic` of a catalog request, in characters.
pub const MAX_STIX_TEXT: usize = 200;

/// The largest catalog page.
pub const MAX_STIX_PAGE: usize = 200;

/// The catalog page when a caller names no limit.
pub const DEFAULT_STIX_PAGE: usize = 50;

/// A kind of STIX object the catalog lists, declared in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum StixKind {
    IntrusionSet,
    ThreatActor,
    Campaign,
    Malware,
    Tool,
    AttackPattern,
    CourseOfAction,
    Tactic,
}

impl StixKind {
    /// Every kind, in display order.
    pub const ALL: [StixKind; 8] = [
        StixKind::IntrusionSet,
        StixKind::ThreatActor,
        StixKind::Campaign,
        StixKind::Malware,
        StixKind::Tool,
        StixKind::AttackPattern,
        StixKind::CourseOfAction,
        StixKind::Tactic,
    ];

    /// The kind's schema label.
    pub fn as_str(self) -> &'static str {
        match self {
            StixKind::IntrusionSet => "intrusion-set",
            StixKind::ThreatActor => "threat-actor",
            StixKind::Campaign => "campaign",
            StixKind::Malware => "malware",
            StixKind::Tool => "tool",
            StixKind::AttackPattern => "attack-pattern",
            StixKind::CourseOfAction => "course-of-action",
            StixKind::Tactic => "tactic",
        }
    }

    /// Whether the kind's objects carry `platform` values.
    pub fn owns_platform(self) -> bool {
        matches!(
            self,
            StixKind::AttackPattern | StixKind::Malware | StixKind::Tool
        )
    }

    /// Whether the kind's objects use techniques, and can carry other names.
    pub fn uses_techniques(self) -> bool {
        matches!(
            self,
            StixKind::IntrusionSet
                | StixKind::ThreatActor
                | StixKind::Campaign
                | StixKind::Malware
                | StixKind::Tool
        )
    }

    /// The kind whose schema label is `raw`.
    pub(super) fn parse(raw: &str) -> Option<StixKind> {
        Self::ALL.into_iter().find(|k| k.as_str() == raw)
    }

    /// The kind's position in [`StixKind::ALL`].
    fn index(self) -> u8 {
        Self::ALL
            .iter()
            .position(|k| *k == self)
            .map_or(0, |i| i as u8)
    }
}

/// The most other names a [`StixRow`](super::StixRow) shows. A search sees every one.
pub const MAX_OTHER_NAMES: usize = 50;

/// The longest other name, and in a threat the longest title, that is shown, in characters.
pub(super) const MAX_NAME_CHARS: usize = 200;

/// What a catalog request selects, each part checked before any I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogFilter {
    pub kinds: BTreeSet<StixKind>,
    /// Trimmed and lowercased.
    pub q: Option<String>,
    /// Trimmed and lowercased.
    pub platform: Option<String>,
    /// Trimmed and uppercased.
    pub tactic: Option<String>,
    pub include_retired: bool,
}

impl CatalogFilter {
    /// A filter, refused on a blank, unknown or repeated `kinds` token, or a `q`,
    /// `platform` or `tactic` that is blank after trimming or over
    /// [`MAX_STIX_TEXT`] characters. No `kinds` selects every kind.
    pub fn new(
        kinds: Option<&str>,
        q: Option<&str>,
        platform: Option<&str>,
        tactic: Option<&str>,
        include_retired: bool,
    ) -> Result<CatalogFilter, DetectError> {
        let kinds = match kinds {
            None => StixKind::ALL.into_iter().collect(),
            Some(list) => {
                let mut kinds = BTreeSet::new();
                for token in list.split(',').map(str::trim) {
                    let kind = StixKind::parse(token).ok_or_else(|| {
                        DetectError::invalid(
                            "type",
                            format!(
                                "'type' must be a comma-separated list of {}, got `{}`",
                                StixKind::ALL.map(StixKind::as_str).join(", "),
                                echo(token)
                            ),
                        )
                    })?;
                    if !kinds.insert(kind) {
                        return Err(DetectError::invalid(
                            "type",
                            format!("'type' names `{}` more than once", echo(token)),
                        ));
                    }
                }
                kinds
            }
        };
        let text = |field: &str, raw: Option<&str>| -> Result<Option<String>, DetectError> {
            let Some(raw) = raw else { return Ok(None) };
            let raw = raw.trim();
            if raw.is_empty() || raw.chars().count() > MAX_STIX_TEXT {
                return Err(DetectError::invalid(
                    field,
                    format!("'{field}' must be 1 to {MAX_STIX_TEXT} characters after trimming"),
                ));
            }
            Ok(Some(raw.to_string()))
        };
        Ok(CatalogFilter {
            kinds,
            q: text("q", q)?.map(|v| v.to_lowercase()),
            platform: text("platform", platform)?.map(|v| v.to_lowercase()),
            tactic: text("tactic", tactic)?.map(|v| v.to_uppercase()),
            include_retired,
        })
    }

    /// The canonical filters a cursor binds, in order: the kinds in display order
    /// joined by `,`, `q`, `platform`, `tactic`, and `include_retired`.
    pub fn cursor_filters(&self) -> Vec<Option<String>> {
        let kinds = self
            .kinds
            .iter()
            .map(|k| k.as_str())
            .collect::<Vec<_>>()
            .join(",");
        vec![
            Some(kinds),
            self.q.clone(),
            self.platform.clone(),
            self.tactic.clone(),
            Some(self.include_retired.to_string()),
        ]
    }
}

/// A catalog row's place in the order: the position a cursor resumes after.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CatalogKey {
    pub(super) rank: u8,
    pub(super) kind: StixKind,
    pub(super) no_attack: bool,
    pub(super) attack_key: String,
    pub(super) no_title: bool,
    pub(super) title_key: String,
    pub(super) concept_id: String,
}

impl CatalogKey {
    /// The key as bytes: `rank`, the kind's index, a flags byte, then each string as
    /// a big-endian `u16` length and its UTF-8 bytes. A string past `u16::MAX` bytes
    /// is cut there, which sealing it into a cursor refuses by size anyway.
    pub fn to_bytes(&self) -> Vec<u8> {
        let flags = u8::from(self.no_attack) | (u8::from(self.no_title) << 1);
        let mut out = vec![self.rank, self.kind.index(), flags];
        for s in [&self.attack_key, &self.title_key, &self.concept_id] {
            let bytes = &s.as_bytes()[..s.len().min(usize::from(u16::MAX))];
            out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        out
    }

    /// The key `bytes` encode, or `None` for any malformed or trailing byte.
    pub fn from_bytes(bytes: &[u8]) -> Option<CatalogKey> {
        let (&rank, rest) = bytes.split_first()?;
        let (&kind, rest) = rest.split_first()?;
        let (&flags, mut rest) = rest.split_first()?;
        if rank > 2 || flags > 0b11 {
            return None;
        }
        let kind = *StixKind::ALL.get(usize::from(kind))?;
        let mut strings = Vec::with_capacity(3);
        for _ in 0..3 {
            let (len, tail) = rest.split_first_chunk::<2>()?;
            let len = usize::from(u16::from_be_bytes(*len));
            let text = tail.get(..len)?;
            strings.push(String::from_utf8(text.to_vec()).ok()?);
            rest = &tail[len..];
        }
        if !rest.is_empty() {
            return None;
        }
        let concept_id = strings.pop()?;
        let title_key = strings.pop()?;
        let attack_key = strings.pop()?;
        Some(CatalogKey {
            rank,
            kind,
            no_attack: flags & 1 != 0,
            attack_key,
            no_title: flags & 2 != 0,
            title_key,
            concept_id,
        })
    }
}

/// A catalog read: what to select and which page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogRequest {
    pub filter: CatalogFilter,
    pub limit: NonZeroUsize,
    pub after: Option<CatalogKey>,
}

impl CatalogRequest {
    /// A request for `limit` rows (default [`DEFAULT_STIX_PAGE`]) after `after`,
    /// refused when `limit` is 0 or over [`MAX_STIX_PAGE`].
    pub fn new(
        filter: CatalogFilter,
        limit: Option<usize>,
        after: Option<CatalogKey>,
    ) -> Result<CatalogRequest, DetectError> {
        let limit = NonZeroUsize::new(limit.unwrap_or(DEFAULT_STIX_PAGE))
            .filter(|n| n.get() <= MAX_STIX_PAGE)
            .ok_or_else(|| {
                DetectError::invalid(
                    "limit",
                    format!("'limit' must be from 1 to {MAX_STIX_PAGE}"),
                )
            })?;
        Ok(CatalogRequest {
            filter,
            limit,
            after,
        })
    }
}

/// The page of `threats` when a caller names no limit.
pub const DEFAULT_THREATS: usize = 50;

/// The most rows `threats` lists.
pub const MAX_THREATS: usize = 1000;

/// Which adversaries and software to list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatsRequest {
    pub(super) filter: CatalogFilter,
    pub(super) technique: Option<String>,
    pub(super) include_named_together: bool,
    pub(super) limit: NonZeroUsize,
}

impl ThreatsRequest {
    /// Those that `q` finds by a name or an id, those that use `technique`, or those that
    /// both select. `kinds` narrows them to some of the kinds that use techniques.
    /// `include_named_together` adds those that a source only names together with `technique`,
    /// and needs one. Refuses neither, a blank one, a kind that is unknown, repeated or uses no technique, and a
    /// `limit` outside 1 to [`MAX_THREATS`].
    pub fn new(
        q: Option<&str>,
        technique: Option<String>,
        kinds: Option<&[String]>,
        include_retired: bool,
        include_named_together: bool,
        limit: Option<usize>,
    ) -> Result<ThreatsRequest, DetectError> {
        if q.is_none() && technique.is_none() {
            return Err(DetectError::invalid(
                "q",
                "threats are found by q, by technique or by both",
            ));
        }
        if let Some(id) = &technique {
            non_blank("technique", id)?;
        } else if include_named_together {
            return Err(DetectError::invalid(
                "include_named_together",
                "'include_named_together' needs a technique to be named together with",
            ));
        }
        let limit = NonZeroUsize::new(limit.unwrap_or(DEFAULT_THREATS))
            .filter(|n| n.get() <= MAX_THREATS)
            .ok_or_else(|| {
                DetectError::invalid("limit", format!("'limit' must be from 1 to {MAX_THREATS}"))
            })?;
        Ok(ThreatsRequest {
            filter: CatalogFilter {
                kinds: threat_kinds(kinds)?,
                ..CatalogFilter::new(None, q, None, None, include_retired)?
            },
            technique,
            include_named_together,
            limit,
        })
    }
}

/// How many sources `reports` lists when the call names no limit.
pub const DEFAULT_REPORTS: usize = 50;

/// The most sources `reports` lists.
pub const MAX_REPORTS: usize = 1000;

/// The longest text `reports` searches for, in characters: a URL can be long.
pub const MAX_REPORTS_TEXT: usize = 2000;

/// Which intelligence sources to list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportsRequest {
    /// As the caller wrote it, without the space around it.
    pub(super) q: Option<String>,
    pub(super) limit: NonZeroUsize,
}

impl ReportsRequest {
    /// The sources that `q` finds, or every one without it. Refuses a `q` that is blank or over
    /// [`MAX_REPORTS_TEXT`] characters, and a `limit` outside 1 to [`MAX_REPORTS`].
    pub fn new(q: Option<&str>, limit: Option<usize>) -> Result<ReportsRequest, DetectError> {
        let q = q.map(str::trim);
        if q.is_some_and(|q| q.is_empty() || q.chars().count() > MAX_REPORTS_TEXT) {
            return Err(DetectError::invalid(
                "q",
                format!("'q' must be 1 to {MAX_REPORTS_TEXT} characters after trimming"),
            ));
        }
        let limit = NonZeroUsize::new(limit.unwrap_or(DEFAULT_REPORTS))
            .filter(|n| n.get() <= MAX_REPORTS)
            .ok_or_else(|| {
                DetectError::invalid("limit", format!("'limit' must be from 1 to {MAX_REPORTS}"))
            })?;
        Ok(ReportsRequest {
            q: q.map(String::from),
            limit,
        })
    }
}

/// Which intelligence source to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportRequest {
    /// The source's id.
    pub(super) source: String,
}

impl ReportRequest {
    /// The source with the id or the name `source`: `intel/acme` or `acme`. Refuses what no
    /// source can be called.
    pub fn new(source: String) -> Result<ReportRequest, DetectError> {
        let name = source.strip_prefix("intel/").unwrap_or(&source);
        if source.len() > MAX_SEED_ID_LEN || !is_valid_source_name(name) {
            return Err(DetectError::invalid(
                "source",
                "an intelligence source is asked for by its id, such as intel/acme, or by its \
                 name alone",
            ));
        }
        Ok(ReportRequest {
            source: source_id(name),
        })
    }
}

/// Which adversary or software to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatRequest {
    pub(super) id: String,
    pub(super) include_software_techniques: bool,
    pub(super) include_named_together: bool,
}

impl ThreatRequest {
    /// The threat with the concept id, STIX id, ATT&CK id or record key `id`. Refuses one that is blank,
    /// padded or over [`MAX_SEED_ID_LEN`] bytes.
    pub fn new(
        id: String,
        include_software_techniques: bool,
        include_named_together: bool,
    ) -> Result<Self, DetectError> {
        unpadded("id", &id)?;
        if id.len() > MAX_SEED_ID_LEN {
            return Err(DetectError::invalid(
                "id",
                format!("id must be at most {MAX_SEED_ID_LEN} bytes"),
            ));
        }
        Ok(ThreatRequest {
            id,
            include_software_techniques,
            include_named_together,
        })
    }
}

/// The kinds `named`, or every kind that uses techniques without them.
fn threat_kinds(named: Option<&[String]>) -> Result<BTreeSet<StixKind>, DetectError> {
    let users = || StixKind::ALL.into_iter().filter(|k| k.uses_techniques());
    let Some(named) = named else {
        return Ok(users().collect());
    };
    let refused = |why: String| {
        let all: Vec<&str> = users().map(StixKind::as_str).collect();
        DetectError::invalid(
            "kinds",
            format!("{why}; 'kinds' lists some of {}", all.join(", ")),
        )
    };
    if named.is_empty() {
        return Err(refused("'kinds' is empty".into()));
    }
    let mut kinds = BTreeSet::new();
    for name in named {
        let kind = StixKind::parse(name)
            .filter(|k| k.uses_techniques())
            .ok_or_else(|| refused(format!("'{}' is not such a kind", echo(name))))?;
        if !kinds.insert(kind) {
            return Err(refused(format!("'{name}' is named more than once")));
        }
    }
    Ok(kinds)
}

/// Which procedures to list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProceduresRequest {
    pub(super) technique: Option<String>,
}

impl ProceduresRequest {
    /// The procedures of `technique`, an ATT&CK id that a live or a retired technique has,
    /// or every procedure without one. Refused on a blank id.
    pub fn new(technique: Option<String>) -> Result<ProceduresRequest, DetectError> {
        if let Some(id) = &technique {
            non_blank("technique", id)?;
        }
        Ok(ProceduresRequest { technique })
    }
}

/// Which findings to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingsBy {
    /// Those on the procedure of this concept id.
    Procedure(String),
    /// Those that carry this ATT&CK id.
    Technique(String),
    /// Those of the hunt of this concept id.
    Hunt(String),
}

impl FindingsBy {
    /// The one filter that is given. Refuses none, several and a blank one.
    pub fn one_of(
        procedure: Option<String>,
        technique: Option<String>,
        hunt: Option<String>,
    ) -> Result<FindingsBy, DetectError> {
        let (field, id, by): (_, _, fn(String) -> FindingsBy) = match (procedure, technique, hunt) {
            (Some(id), None, None) => ("procedure", id, FindingsBy::Procedure),
            (None, Some(id), None) => ("technique", id, FindingsBy::Technique),
            (None, None, Some(id)) => ("hunt", id, FindingsBy::Hunt),
            _ => {
                return Err(DetectError::invalid(
                    "procedure",
                    "findings are read by exactly one of procedure, technique and hunt",
                ));
            }
        };
        non_blank(field, &id)?;
        Ok(by(id))
    }
}

/// The longest concept id a neighborhood or a telemetry map starts from, in bytes.
pub const MAX_SEED_ID_LEN: usize = 1024;

/// The neighborhood node cap when a caller names none, the seed included.
pub const DEFAULT_MAX_NODES: usize = 150;

/// The largest neighborhood node cap.
pub const MAX_MAX_NODES: usize = 500;

/// The smallest neighborhood node cap: the seed and one neighbor.
pub const MIN_MAX_NODES: usize = 2;

/// The neighborhood edge cap when a caller names none.
pub const DEFAULT_MAX_EDGES: usize = 600;

/// The largest neighborhood edge cap.
pub const MAX_MAX_EDGES: usize = 2000;

/// A kind of edge the neighborhood walks, declared in priority order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum EdgeKind {
    /// A detection claim: rule → technique.
    TechniqueDetection,
    /// Sub-technique → parent.
    SubtechniqueOf,
    /// Revoked object → replacement.
    RevokedBy,
    /// Attributee → actor.
    AttributedTo,
    /// User → used.
    Uses,
    /// Mitigation → mitigated.
    Mitigates,
    /// Indicator → indicated.
    Indicates,
    /// Technique → tactic.
    TechniqueTactic,
}

impl EdgeKind {
    /// Every kind, in priority order.
    pub const ALL: [EdgeKind; 8] = [
        EdgeKind::TechniqueDetection,
        EdgeKind::SubtechniqueOf,
        EdgeKind::RevokedBy,
        EdgeKind::AttributedTo,
        EdgeKind::Uses,
        EdgeKind::Mitigates,
        EdgeKind::Indicates,
        EdgeKind::TechniqueTactic,
    ];

    /// The kinds walked when a caller names none: all but `technique-tactic`.
    pub const DEFAULTS: [EdgeKind; 7] = [
        EdgeKind::TechniqueDetection,
        EdgeKind::SubtechniqueOf,
        EdgeKind::RevokedBy,
        EdgeKind::AttributedTo,
        EdgeKind::Uses,
        EdgeKind::Mitigates,
        EdgeKind::Indicates,
    ];

    /// The kind's name in requests and replies.
    pub fn as_str(self) -> &'static str {
        match self {
            EdgeKind::TechniqueDetection => "technique-detection",
            EdgeKind::SubtechniqueOf => "subtechnique-of",
            EdgeKind::RevokedBy => "revoked-by",
            EdgeKind::AttributedTo => "attributed-to",
            EdgeKind::Uses => "uses",
            EdgeKind::Mitigates => "mitigates",
            EdgeKind::Indicates => "indicates",
            EdgeKind::TechniqueTactic => "technique-tactic",
        }
    }

    /// The schema label of the relation the kind reads.
    pub fn relation(self) -> &'static str {
        self.as_str()
    }

    /// The kind named `raw`.
    fn parse(raw: &str) -> Option<EdgeKind> {
        Self::ALL.into_iter().find(|k| k.as_str() == raw)
    }
}

/// How far a neighborhood walks from its seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum Hops {
    One,
    Two,
}

impl Hops {
    /// The hop count as a number.
    pub fn get(self) -> u8 {
        match self {
            Hops::One => 1,
            Hops::Two => 2,
        }
    }
}

impl From<Hops> for u8 {
    fn from(hops: Hops) -> u8 {
        hops.get()
    }
}

impl TryFrom<u8> for Hops {
    type Error = DetectError;

    fn try_from(n: u8) -> Result<Hops, DetectError> {
        match n {
            1 => Ok(Hops::One),
            2 => Ok(Hops::Two),
            _ => Err(DetectError::invalid(
                "hops",
                format!("'hops' must be 1 or 2, got {n}"),
            )),
        }
    }
}

/// A neighborhood read: the seed, how far to walk, over which edges, and the caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborhoodRequest {
    pub seed: String,
    pub hops: Hops,
    pub edges: BTreeSet<EdgeKind>,
    /// Admit revoked, deprecated and retired neighbors over any edge.
    pub include_retired: bool,
    /// The node cap, the seed included.
    pub max_nodes: usize,
    pub max_edges: usize,
}

impl NeighborhoodRequest {
    /// A request, refused on a blank `seed` or one over [`MAX_SEED_ID_LEN`] bytes,
    /// `hops` other than 1 or 2, a blank, unknown or repeated `edges` token, a
    /// `max_nodes` outside `2..=500` or a `max_edges` outside `1..=2000`. Each
    /// absent value takes its default.
    pub fn new(
        seed: &str,
        hops: Option<u8>,
        edges: Option<&str>,
        include_retired: Option<bool>,
        max_nodes: Option<usize>,
        max_edges: Option<usize>,
    ) -> Result<NeighborhoodRequest, DetectError> {
        non_blank("id", seed)?;
        if seed.len() > MAX_SEED_ID_LEN {
            return Err(DetectError::invalid(
                "id",
                format!("'id' must be at most {MAX_SEED_ID_LEN} bytes"),
            ));
        }
        let hops = hops.map_or(Ok(Hops::One), Hops::try_from)?;
        let edges = match edges {
            None => EdgeKind::DEFAULTS.into_iter().collect(),
            Some(list) => {
                let mut kinds = BTreeSet::new();
                for token in list.split(',').map(str::trim) {
                    let kind = EdgeKind::parse(token).ok_or_else(|| {
                        DetectError::invalid(
                            "edges",
                            format!(
                                "'edges' must be a comma-separated list of {}, got `{}`",
                                EdgeKind::ALL.map(EdgeKind::as_str).join(", "),
                                echo(token)
                            ),
                        )
                    })?;
                    if !kinds.insert(kind) {
                        return Err(DetectError::invalid(
                            "edges",
                            format!("'edges' names `{}` more than once", echo(token)),
                        ));
                    }
                }
                kinds
            }
        };
        let max_nodes = max_nodes.unwrap_or(DEFAULT_MAX_NODES);
        if !(MIN_MAX_NODES..=MAX_MAX_NODES).contains(&max_nodes) {
            return Err(DetectError::invalid(
                "max_nodes",
                format!("'max_nodes' must be from {MIN_MAX_NODES} to {MAX_MAX_NODES}"),
            ));
        }
        let max_edges = max_edges.unwrap_or(DEFAULT_MAX_EDGES);
        if !(1..=MAX_MAX_EDGES).contains(&max_edges) {
            return Err(DetectError::invalid(
                "max_edges",
                format!("'max_edges' must be from 1 to {MAX_MAX_EDGES}"),
            ));
        }
        Ok(NeighborhoodRequest {
            seed: seed.to_string(),
            hops,
            edges,
            include_retired: include_retired.unwrap_or(false),
            max_nodes,
            max_edges,
        })
    }
}

/// A telemetry map read: the platform read and the concept it starts from, each
/// chosen by the read when absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TelemetryMapRequest {
    platform: Option<String>,
    start: Option<String>,
}

impl TelemetryMapRequest {
    /// A request, refused on a blank or padded `platform`, then on a `start` that is
    /// blank, padded or over [`MAX_SEED_ID_LEN`] bytes.
    pub fn new(
        platform: Option<String>,
        start: Option<String>,
    ) -> Result<TelemetryMapRequest, DetectError> {
        if let Some(p) = &platform {
            unpadded("platform", p)?;
        }
        if let Some(id) = &start {
            unpadded("start", id)?;
            if id.len() > MAX_SEED_ID_LEN {
                return Err(DetectError::invalid(
                    "start",
                    format!("'start' must be at most {MAX_SEED_ID_LEN} bytes"),
                ));
            }
        }
        Ok(TelemetryMapRequest { platform, start })
    }

    pub fn platform(&self) -> Option<&str> {
        self.platform.as_deref()
    }

    /// The concept id the map starts from.
    pub fn start(&self) -> Option<&str> {
        self.start.as_deref()
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::detect::DetectError;

    #[test]
    fn a_bad_type_or_edges_token_is_echoed_bounded() {
        let huge = "x".repeat(10_000);
        let err = CatalogFilter::new(Some(&huge), None, None, None, false).expect_err("bad type");
        let (field, message) = field_of(err);
        assert_eq!(field, "type");
        assert!(message.len() < 400, "{}", message.len());
        assert!(message.contains("..."));

        let err = NeighborhoodRequest::new("seed", None, Some(&huge), None, None, None)
            .expect_err("bad edges");
        let (field, message) = field_of(err);
        assert_eq!(field, "edges");
        assert!(message.len() < 400, "{}", message.len());
    }

    /// catches: a request that would answer with every threat, or with none for a typing error.
    #[test]
    fn threats_request_refuses_bad_input() {
        /// The refused field, `q`, the technique, the kinds and the limit.
        type Case = (
            &'static str,
            Option<&'static str>,
            Option<&'static str>,
            &'static [&'static str],
            usize,
        );
        let cases: [Case; 9] = [
            ("q", None, None, &["tool"], 1),
            ("q", Some("  "), Some("T1059"), &["tool"], 1),
            ("technique", Some("a"), Some(" "), &["tool"], 1),
            ("kinds", Some("a"), None, &[], 1),
            ("kinds", Some("a"), None, &["actor"], 1),
            ("kinds", Some("a"), None, &["tool", "tool"], 1),
            ("kinds", Some("a"), None, &["attack-pattern"], 1),
            ("limit", Some("a"), None, &["tool"], 0),
            ("limit", Some("a"), None, &["tool"], 1001),
        ];
        for (field, q, technique, kinds, limit) in cases {
            let kinds: Vec<String> = kinds.iter().map(|k| k.to_string()).collect();
            let request = ThreatsRequest::new(
                q,
                technique.map(str::to_string),
                Some(&kinds),
                false,
                false,
                Some(limit),
            );
            let what = format!("{field}: {q:?} {technique:?} {kinds:?} {limit}");
            assert_eq!(field_of(request.expect_err(&what)).0, field, "{what}");
        }
        for limit in [1, 1000] {
            ThreatsRequest::new(Some("a"), None, None, false, false, Some(limit)).expect("limit");
        }
        let without = ThreatsRequest::new(Some("a"), None, None, false, true, None);
        let refused = field_of(without.expect_err("no technique to be named with"));
        assert_eq!(refused.0, "include_named_together");
    }

    /// catches: a search for nothing that lists everything, or a page without a bound.
    #[test]
    fn a_search_of_reports_is_bounded() {
        let long = "é".repeat(2001);
        for (field, q, limit) in [
            ("q", Some(" "), None),
            ("q", Some(long.as_str()), None),
            ("limit", None, Some(0)),
            ("limit", None, Some(1001)),
        ] {
            let refused = ReportsRequest::new(q, limit).expect_err(field);
            assert_eq!(field_of(refused).0, field, "{limit:?}");
        }
        let most = ReportsRequest::new(Some(&long[2..]), Some(1000)).expect("the most");
        assert_eq!(most.limit.get(), 1000);
    }

    /// catches: a path or a blank taken for a source's name.
    #[test]
    fn a_source_is_named_with_or_without_its_prefix() {
        for source in ["acme", "intel/acme"] {
            let req = ReportRequest::new(source.into()).expect(source);
            assert_eq!(req.source, "intel/acme");
        }
        for source in ["", " acme", "../x", "intel/", "intel/intel/acme", "a/b"] {
            let refused = ReportRequest::new(source.into()).expect_err(source);
            assert_eq!(field_of(refused).0, "source", "{source}");
        }
    }

    fn ids(raw: &[&str]) -> Vec<MemId> {
        raw.iter().map(|s| MemId::new(*s)).collect()
    }

    fn claim(logic: &str, technique: &str, confidence: f64, evidence: &[&str]) -> DetectError {
        ClaimRequest::new(
            logic.into(),
            technique.into(),
            None,
            Some(Method::HumanAssertion),
            confidence,
            ids(evidence),
            Audience::Private,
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
            Some(Method::HumanAssertion),
            vec![],
            Audience::Private,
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
            Some(Method::HumanAssertion),
            ids(&[""]),
            Audience::Private,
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
            Some(Method::HumanAssertion),
            ids(&["ev1", "ev1"]),
            Audience::Private,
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
            None,
            Some(Method::LlmSynthesis),
            1.0,
            vec![],
            Audience::Private,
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
            None,
            Some(Method::HumanAssertion),
            1.0,
            ids(&["ev1"]),
            Audience::Private,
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
