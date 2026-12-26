//! Sandbox → mem host-function surface and run-id binding.
//!
//! Exec-docs call a small set of mem host functions —
//! `remember`/`recall`/`derive`/`supersede`/`contest`/`retract`/`rests_on` — which the host delegates
//! to the injected [`EpistemicWriter`]/[`EpistemicReader`]. The security spine
//! (invariant 2) is that the **host** binds the run's [`RunContext`]: sandbox code
//! supplies only the payload args and **cannot** supply or override the
//! `run_id`/`actor`/`source`. This module implements that binding mechanism and
//! its forgery resistance.
//!
//! The write ops route to [`dispatch_mem_call`] and `recall` routes to
//! [`dispatch_mem_recall`]. Each write's input is validated once, by its typed request
//! ([`DeriveRequest`] and the rest), which the sandbox builds by parsing JSON and a
//! direct caller (`gecko-runtime`'s `MemSession`) builds from typed values. The guest reaches these via a `mem.*` global exposed by
//! the exec-doc JS runtime (`core/js-sandbox/src/main.rs`, compiled into the
//! committed `quickjs.wasm`); `gecko-bin/tests/mem_recall_e2e_test.rs` exercises the
//! full `mem.recall` → later `mem.derive` path end to end.
//!
//! ## Shared per-run scratch
//!
//! The host mints one [`RunContext`] for the whole run and threads the same
//! reference through every mem call. Its `run_id`/`actor`/`source` are the host's,
//! un-forgeable by the sandbox (invariant 2), and its `scratch` is shared across
//! every call in the run. That shared scratch is what lets a `recall` record its
//! retrievals there and a later `assert_belief` in the same run read them
//! back, correlating the synthesized belief to the retrieval that informed it
//! (retrieval-provenance). Both the write bridge and the reader bridge borrow the
//! same `ctx`, so the correlation holds across the reader→writer boundary.
//!
//! [`EpistemicWriter`]: gecko_extension_api::EpistemicWriter
//! [`EpistemicReader`]: gecko_extension_api::EpistemicReader

use std::future::Future;
use std::sync::Arc;

use gecko_extension_api::validation;
use gecko_extension_api::{
    ActorId, BeliefDraft, Carry, ContextBudget, DateTime, DerivationMethod, Entrenchment,
    EpisodeDraft, EpistemicError, EpistemicReader, EpistemicWriter, MemId, ProvenanceSource,
    RecallQuery, RunContext, RunId, SupersedeMode, SupersedeTier, Visibility, shown, whole_number,
};
use serde_json::{Value, json};

use super::engine::ExtensionCallback;

/// The mem host-function set callable from sandboxed exec-docs.
///
/// Names are the sandbox-facing surface; each maps to an
/// [`EpistemicWriter`](gecko_extension_api::EpistemicWriter) /
/// [`EpistemicReader`](gecko_extension_api::EpistemicReader) method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemHostFn {
    /// `mem.remember(...)` → `EpistemicWriter::observe`.
    Remember,
    /// `mem.recall(...)` → `EpistemicReader::recall`.
    Recall,
    /// `mem.derive(...)` → `EpistemicWriter::assert_belief`.
    Derive,
    /// `mem.supersede(...)` → `EpistemicWriter::supersede`.
    Supersede,
    /// `mem.contest(...)` → `EpistemicWriter::contest`.
    Contest,
    /// `mem.retract(...)` → `EpistemicWriter::retract`.
    Retract,
    /// `mem.restsOn(...)` → `EpistemicWriter::rests_on`.
    RestsOn,
}

impl MemHostFn {
    /// The sandbox-facing function name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Remember => "remember",
            Self::Recall => "recall",
            Self::Derive => "derive",
            Self::Supersede => "supersede",
            Self::Contest => "contest",
            Self::Retract => "retract",
            Self::RestsOn => "rests_on",
        }
    }

    /// Resolves a sandbox-supplied function name to a known mem host fn.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "remember" => Self::Remember,
            "recall" => Self::Recall,
            "derive" => Self::Derive,
            "supersede" => Self::Supersede,
            "contest" => Self::Contest,
            "retract" => Self::Retract,
            "rests_on" => Self::RestsOn,
            _ => return None,
        })
    }

    /// The full mem host-fn set (used by the name round-trip test, its only caller).
    pub fn all() -> [MemHostFn; 7] {
        [
            Self::Remember,
            Self::Recall,
            Self::Derive,
            Self::Supersede,
            Self::Contest,
            Self::Retract,
            Self::RestsOn,
        ]
    }
}

/// Provenance fields the sandbox is forbidden from supplying — the host stamps
/// these, so any occurrence in sandbox args is stripped before dispatch.
#[doc(hidden)]
pub const RESERVED_PROVENANCE_KEYS: [&str; 4] = ["run_id", "actor", "source", "occurred_at"];

/// Recorded-time fields the sandbox may never supply: the host stamps them from the
/// write clock, so a payload carrying one is refused rather than stripped.
#[doc(hidden)]
pub const HOST_STAMPED_TIME_KEYS: [&str; 2] = ["recorded_from", "recorded_to"];

/// A host-stamped mem call, ready to dispatch to the injected writer/reader.
///
/// The `run_id`/`actor` are taken from the host-minted [`RunContext`], **never**
/// from the sandbox payload. `payload` is the sandbox args with every reserved
/// provenance key removed.
#[derive(Debug, Clone, PartialEq)]
pub struct StampedMemCall {
    /// Which mem host fn is being invoked.
    pub func: MemHostFn,
    /// The host's run id — authoritative, un-forgeable by the sandbox.
    pub run_id: RunId,
    /// The host's actor.
    pub actor: ActorId,
    /// The host's provenance source.
    pub source: ProvenanceSource,
    /// The host's ingest-time anchor for this run.
    pub occurred_at: DateTime,
    /// Sandbox-supplied payload with reserved provenance keys stripped.
    pub payload: Value,
}

/// Binds a host-minted [`RunContext`] to a sandbox-supplied call.
///
/// This is the forgery-resistance mechanism (invariant 2):
/// the returned [`StampedMemCall`] always carries the host's `run_id`, even if
/// `args` tries to smuggle a different `run_id`/`actor`/`source`. Those keys are
/// stripped from the payload and replaced by the context's values.
pub fn bind_mem_call(ctx: &RunContext, func: MemHostFn, mut args: Value) -> StampedMemCall {
    if let Some(obj) = args.as_object_mut() {
        for key in RESERVED_PROVENANCE_KEYS {
            obj.remove(key);
        }
    }
    StampedMemCall {
        func,
        run_id: ctx.run_id,
        actor: ctx.actor.clone(),
        source: ctx.source.clone(),
        occurred_at: ctx.occurred_at,
        payload: args,
    }
}

// ── Typed requests: the one validation of each mem write ────────────────────

/// A mem call's input refused before any I/O: the field at fault and why.
#[derive(Debug, Clone, PartialEq)]
pub struct MemInputError {
    /// The payload field at fault.
    pub field: String,
    /// What is wrong with it.
    pub message: String,
    /// Whether the rule mirrors one the writer also enforces; the sandbox shows
    /// such a refusal as the writer's `invalid input:` error.
    mirrors_writer: bool,
}

impl MemInputError {
    fn new(field: &str, message: impl Into<String>) -> Self {
        Self {
            field: field.to_string(),
            message: message.into(),
            mirrors_writer: false,
        }
    }

    fn writer_rule(field: &str, message: impl Into<String>) -> Self {
        Self {
            mirrors_writer: true,
            ..Self::new(field, message)
        }
    }

    /// The text the sandbox reports for this refusal.
    fn sandbox_text(&self) -> String {
        if self.mirrors_writer {
            EpistemicError::InvalidInput(self.message.clone()).to_string()
        } else {
            self.message.clone()
        }
    }
}

impl std::fmt::Display for MemInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for MemInputError {}

type Input<T> = Result<T, MemInputError>;

/// Refuses a blank id in `field`.
fn no_blank_id(field: &str, ids: &[MemId]) -> Input<()> {
    match validation::blank_id_refusal(field, ids) {
        Some(message) => Err(MemInputError::new(field, message)),
        None => Ok(()),
    }
}

/// A refusal the writer also makes, on `field`, in the writer's words.
fn writer_rule(field: &str, refusal: Option<String>) -> Input<()> {
    refusal.map_or(Ok(()), |m| Err(MemInputError::writer_rule(field, m)))
}

/// Refuses a window given in full that is empty or inverted; one with an open start
/// is checked by the writer against the call's time.
fn check_window(valid_from: Option<DateTime>, valid_to: Option<DateTime>) -> Input<()> {
    match valid_from {
        Some(vf) => writer_rule("valid_to", validation::window_refusal(vf, valid_to)),
        None => Ok(()),
    }
}

/// A validated `remember`.
#[derive(Debug, Clone, PartialEq)]
pub struct RememberRequest {
    text: String,
    event_time: Option<DateTime>,
}

impl RememberRequest {
    /// An episode with `text`, which happened at `event_time` (the run's time when absent).
    pub fn new(text: String, event_time: Option<DateTime>) -> Input<Self> {
        Ok(Self { text, event_time })
    }
}

/// A validated `derive`.
#[derive(Debug, Clone, PartialEq)]
pub struct DeriveRequest {
    text: String,
    evidence: Vec<MemId>,
    method: DerivationMethod,
    confidence: Option<f64>,
    valid_from: Option<DateTime>,
    valid_to: Option<DateTime>,
    visibility: Option<Visibility>,
}

impl DeriveRequest {
    /// A belief `text` derived by `method` from `evidence`, private when `visibility`
    /// is `None`. Its confidence is checked first, then its evidence for blank ids,
    /// then for duplicates.
    pub fn new(
        text: String,
        evidence: Vec<MemId>,
        method: DerivationMethod,
        confidence: Option<f64>,
        valid_from: Option<DateTime>,
        valid_to: Option<DateTime>,
        visibility: Option<Visibility>,
    ) -> Input<Self> {
        writer_rule(
            "confidence",
            validation::confidence_refusal(confidence, Some(method)),
        )?;
        no_blank_id("evidence", &evidence)?;
        writer_rule(
            "evidence",
            validation::duplicate_refusal(&evidence, "derive", "evidence"),
        )?;
        check_window(valid_from, valid_to)?;
        Ok(Self {
            text,
            evidence,
            method,
            confidence,
            valid_from,
            valid_to,
            visibility,
        })
    }
}

/// A validated `supersede`.
#[derive(Debug, Clone, PartialEq)]
pub struct SupersedeRequest {
    old: MemId,
    text: String,
    reason: Option<String>,
    confidence: Option<f64>,
    valid_from: Option<DateTime>,
    valid_to: Option<DateTime>,
    mode: SupersedeMode,
    tier: SupersedeTier,
    visibility: Option<Visibility>,
    same_claim: bool,
}

impl SupersedeRequest {
    /// A belief `text` replacing `old` in `mode`, at the tier `tier` names (chosen by
    /// the writer's policy for [`SupersedeTier::Inherit`]), with `old`'s visibility
    /// when `visibility` is `None`; an `llm` tier at confidence 1.0 is refused.
    /// `same_claim` keeps `old`'s visible assumptions and what depends on it, and is
    /// refused unless `mode` is a correction.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        old: MemId,
        text: String,
        reason: Option<String>,
        confidence: Option<f64>,
        valid_from: Option<DateTime>,
        valid_to: Option<DateTime>,
        mode: SupersedeMode,
        tier: SupersedeTier,
        visibility: Option<Visibility>,
        same_claim: bool,
    ) -> Input<Self> {
        no_blank_id("old", std::slice::from_ref(&old))?;
        writer_rule("mode", validation::same_claim_refusal(same_claim, mode))?;
        let probabilistic =
            (tier.parts().0 == Some(Entrenchment::Llm)).then_some(DerivationMethod::LlmSynthesis);
        writer_rule(
            "confidence",
            validation::confidence_refusal(confidence, probabilistic),
        )?;
        check_window(valid_from, valid_to)?;
        Ok(Self {
            old,
            text,
            reason,
            confidence,
            valid_from,
            valid_to,
            mode,
            tier,
            visibility,
            same_claim,
        })
    }
}

/// A validated `contest`.
#[derive(Debug, Clone, PartialEq)]
pub struct ContestRequest {
    claims: Vec<MemId>,
}

impl ContestRequest {
    /// An anomaly over at least two distinct `claims`.
    pub fn new(claims: Vec<MemId>) -> Input<Self> {
        no_blank_id("claims", &claims)?;
        writer_rule("claims", validation::contest_refusal(&claims))?;
        Ok(Self { claims })
    }
}

/// A validated `retract`.
#[derive(Debug, Clone, PartialEq)]
pub struct RetractRequest {
    id: MemId,
    reason: Option<String>,
}

impl RetractRequest {
    /// Withdraws belief `id`, for `reason`.
    pub fn new(id: MemId, reason: Option<String>) -> Input<Self> {
        no_blank_id("id", std::slice::from_ref(&id))?;
        Ok(Self { id, reason })
    }

    /// The belief to retract.
    pub fn id(&self) -> &MemId {
        &self.id
    }

    /// Why it is retracted.
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }
}

/// A validated `rests_on`.
#[derive(Debug, Clone, PartialEq)]
pub struct RestsOnRequest {
    resting: MemId,
    assumptions: Vec<MemId>,
}

impl RestsOnRequest {
    /// Records that `resting` rests on each of at least one distinct, non-blank
    /// `assumptions`, none of them `resting` itself.
    pub fn new(resting: MemId, assumptions: Vec<MemId>) -> Input<Self> {
        no_blank_id("resting", std::slice::from_ref(&resting))?;
        no_blank_id("assumptions", &assumptions)?;
        writer_rule(
            "assumptions",
            validation::rests_on_refusal(&resting, &assumptions),
        )?;
        Ok(Self {
            resting,
            assumptions,
        })
    }
}

// ── Parsing: the sandbox's JSON rules ────────────────────────────────────────

/// The payload keys each mem function accepts, after the reserved provenance keys
/// are stripped. `gecko.callExtension("mem", …)` reaches the dispatchers without the
/// guest's own checks, so the host refuses anything else itself.
#[doc(hidden)]
pub fn allowed_keys(func: MemHostFn) -> &'static [&'static str] {
    match func {
        MemHostFn::Remember => &["text", "event_time"],
        MemHostFn::Derive => &[
            "text",
            "evidence",
            "method",
            "confidence",
            "valid_from",
            "valid_to",
            "visibility",
        ],
        MemHostFn::Supersede => &[
            "old",
            "text",
            "reason",
            "confidence",
            "valid_from",
            "valid_to",
            "mode",
            "method",
            "visibility",
        ],
        MemHostFn::Contest => &["claims"],
        MemHostFn::Retract => &["id", "reason"],
        MemHostFn::RestsOn => &["resting", "assumptions"],
        MemHostFn::Recall => &["text", "max_chunks", "as_of", "known_at"],
    }
}

/// Checks that the payload is a JSON object holding only `func`'s allowed keys.
fn check_payload(func: MemHostFn, p: &Value) -> Input<()> {
    let name = func.as_str();
    let obj = p.as_object().ok_or_else(|| {
        MemInputError::new(
            "payload",
            format!("mem.{name} payload must be a JSON object, got {}", shown(p)),
        )
    })?;
    if let Some(k) = HOST_STAMPED_TIME_KEYS
        .iter()
        .find(|k| obj.contains_key(**k))
    {
        return Err(MemInputError::new(
            k,
            format!("mem.{name} does not accept the field '{k}'; the host stamps recorded time"),
        ));
    }
    let allowed = allowed_keys(func);
    match obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(MemInputError::new(
            k,
            format!(
                "mem.{name} does not accept the field {}; it accepts {}",
                shown(&Value::String(k.clone())),
                allowed.join(", ")
            ),
        )),
        None => Ok(()),
    }
}

/// An optional field's value: `None` when it is missing or `null`.
fn present<'a>(p: &'a Value, key: &str) -> Option<&'a Value> {
    p.get(key).filter(|v| !v.is_null())
}

/// Reads a required string field, erroring with the field name if absent/non-string.
fn req_str(payload: &Value, key: &str) -> Input<String> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            MemInputError::new(
                key,
                format!("mem call missing required string field '{key}'"),
            )
        })
}

/// An optional string field; a present non-string is an error naming the field.
fn opt_str<'a>(p: &'a Value, key: &str) -> Input<Option<&'a str>> {
    present(p, key)
        .map(|v| {
            v.as_str().ok_or_else(|| {
                MemInputError::new(
                    key,
                    format!("mem call field '{key}' must be a string, got {}", shown(v)),
                )
            })
        })
        .transpose()
}

/// An optional number field; a present non-number is an error naming the field.
fn opt_number(p: &Value, key: &str) -> Input<Option<f64>> {
    present(p, key)
        .map(|v| {
            v.as_f64().ok_or_else(|| {
                MemInputError::new(
                    key,
                    format!("mem call field '{key}' must be a number, got {}", shown(v)),
                )
            })
        })
        .transpose()
}

/// An optional RFC 3339 datetime field; a present value that is not one is an error.
fn opt_rfc3339(p: &Value, key: &str) -> Input<Option<DateTime>> {
    opt_str(p, key)
        .map_err(|_| {
            MemInputError::new(
                key,
                format!("mem call field '{key}' must be an RFC3339 string"),
            )
        })?
        .map(|s| {
            chrono::DateTime::parse_from_rfc3339(s)
                .map(|dt| dt.with_timezone(&chrono::Utc))
                .map_err(|e| {
                    MemInputError::new(
                        key,
                        format!("mem call field '{key}' is not valid RFC3339: {e}"),
                    )
                })
        })
        .transpose()
}

/// An optional whole number (see [`whole_number`]) that must be at least 1.
fn opt_positive_int(p: &Value, key: &str) -> Input<Option<usize>> {
    let Some(v) = present(p, key) else {
        return Ok(None);
    };
    let n = whole_number(v).and_then(|n| usize::try_from(n).ok());
    match n {
        Some(n) if n >= 1 => Ok(Some(n)),
        _ => Err(MemInputError::new(
            key,
            format!(
                "mem call field '{key}' must be an integer of at least 1, got {}",
                shown(v)
            ),
        )),
    }
}

/// Collects a `[MemId]` from an optional string-array field: absent or `null` ⇒ empty,
/// and a non-array or a non-string entry is an error naming the field.
fn mem_ids(payload: &Value, key: &str) -> Input<Vec<MemId>> {
    let Some(field) = present(payload, key) else {
        return Ok(Vec::new());
    };
    let arr = field.as_array().ok_or_else(|| {
        MemInputError::new(
            key,
            format!("mem call field '{key}' must be an array of id strings"),
        )
    })?;
    arr.iter()
        .enumerate()
        .map(|(i, v)| {
            v.as_str().map(MemId::new).ok_or_else(|| {
                MemInputError::new(
                    key,
                    format!(
                        "mem call field '{key}' must be an array of id strings; [{i}] is {}",
                        shown(v)
                    ),
                )
            })
        })
        .collect()
}

/// Collects a required `[MemId]` field: missing and `null` are both errors.
fn required_mem_ids(payload: &Value, key: &str) -> Input<Vec<MemId>> {
    if present(payload, key).is_none() {
        return Err(MemInputError::new(
            key,
            format!("mem call missing required field '{key}' (an array of id strings)"),
        ));
    }
    mem_ids(payload, key)
}

/// Parses the optional `method` field; absent is [`DerivationMethod::LlmSynthesis`].
fn derivation_method(p: &Value) -> Input<DerivationMethod> {
    Ok(opt_derivation_method(p)?.unwrap_or(DerivationMethod::LlmSynthesis))
}

/// Parses the optional `method` field; absent or `null` is `None`.
fn opt_derivation_method(p: &Value) -> Input<Option<DerivationMethod>> {
    let accepted = || {
        DerivationMethod::ALL
            .iter()
            .map(DerivationMethod::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    match present(p, "method") {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .and_then(DerivationMethod::from_str)
            .map(Some)
            .ok_or_else(|| {
                MemInputError::new(
                    "method",
                    format!(
                        "mem call field 'method' must be one of {}, got {}",
                        accepted(),
                        shown(v)
                    ),
                )
            }),
    }
}

/// Parses the optional supersede `mode`; absent is [`SupersedeMode::WorldChange`].
fn supersede_mode(p: &Value) -> Input<SupersedeMode> {
    match present(p, "mode") {
        None => Ok(SupersedeMode::WorldChange),
        Some(v) => v.as_str().and_then(SupersedeMode::from_str).ok_or_else(|| {
            MemInputError::new(
                "mode",
                format!(
                    "mem call field 'mode' must be \"world-change\" or \"correction\", got {}",
                    shown(v)
                ),
            )
        }),
    }
}

/// Parses the optional `visibility`; absent or `null` is `None`.
fn opt_visibility(p: &Value) -> Input<Option<Visibility>> {
    match present(p, "visibility") {
        None => Ok(None),
        Some(v) => v.as_str().and_then(Visibility::from_str).map(Some).ok_or_else(|| {
            MemInputError::new(
                "visibility",
                format!(
                    "argument 'visibility' must be one of [\"private\", \"team\", \"shared\"], got {}",
                    shown(v)
                ),
            )
        }),
    }
}

/// Parses a `mem.remember` payload.
pub fn parse_remember(p: &Value) -> Input<RememberRequest> {
    check_payload(MemHostFn::Remember, p)?;
    RememberRequest::new(req_str(p, "text")?, opt_rfc3339(p, "event_time")?)
}

/// Parses a `mem.derive` payload.
pub fn parse_derive(p: &Value) -> Input<DeriveRequest> {
    check_payload(MemHostFn::Derive, p)?;
    let text = req_str(p, "text")?;
    let confidence = opt_number(p, "confidence")?;
    let valid_from = opt_rfc3339(p, "valid_from")?;
    let valid_to = opt_rfc3339(p, "valid_to")?;
    let evidence = mem_ids(p, "evidence")?;
    let method = derivation_method(p)?;
    let visibility = opt_visibility(p)?;
    DeriveRequest::new(
        text, evidence, method, confidence, valid_from, valid_to, visibility,
    )
}

/// Parses a `mem.supersede` payload. A `method` sets the new belief's tier; without
/// one the writer decides it.
pub fn parse_supersede(p: &Value) -> Input<SupersedeRequest> {
    check_payload(MemHostFn::Supersede, p)?;
    let old = MemId::new(req_str(p, "old")?);
    let text = req_str(p, "text")?;
    let confidence = opt_number(p, "confidence")?;
    let valid_from = opt_rfc3339(p, "valid_from")?;
    let valid_to = opt_rfc3339(p, "valid_to")?;
    let reason = opt_str(p, "reason")?.map(str::to_string);
    let mode = supersede_mode(p)?;
    let tier = opt_derivation_method(p)?.map_or(SupersedeTier::Inherit, SupersedeTier::Method);
    let visibility = opt_visibility(p)?;
    SupersedeRequest::new(
        old, text, reason, confidence, valid_from, valid_to, mode, tier, visibility, false,
    )
}

/// Parses a `mem.contest` payload.
pub fn parse_contest(p: &Value) -> Input<ContestRequest> {
    check_payload(MemHostFn::Contest, p)?;
    ContestRequest::new(required_mem_ids(p, "claims")?)
}

/// Parses a `mem.retract` payload.
pub fn parse_retract(p: &Value) -> Input<RetractRequest> {
    check_payload(MemHostFn::Retract, p)?;
    let id = req_str(p, "id")?;
    let reason = opt_str(p, "reason")?.map(str::to_string);
    RetractRequest::new(MemId::new(id), reason)
}

/// Parses a `mem.rests_on` payload.
pub fn parse_rests_on(p: &Value) -> Input<RestsOnRequest> {
    check_payload(MemHostFn::RestsOn, p)?;
    let resting = req_str(p, "resting")?;
    if resting.trim().is_empty() {
        return RestsOnRequest::new(MemId::new(resting), Vec::new());
    }
    RestsOnRequest::new(MemId::new(resting), required_mem_ids(p, "assumptions")?)
}

// ── Typed dispatch ───────────────────────────────────────────────────────────

/// The id `remember` minted.
#[derive(Debug, Clone, PartialEq)]
pub struct RememberReply {
    /// The new episode.
    pub id: MemId,
}

/// The id `derive` minted.
#[derive(Debug, Clone, PartialEq)]
pub struct DeriveReply {
    /// The new belief.
    pub id: MemId,
}

/// The new belief a `supersede` wrote and the mode it was applied as.
#[derive(Debug, Clone, PartialEq)]
pub struct SupersedeReply {
    /// The new belief.
    pub id: MemId,
    /// The mode applied.
    pub mode: SupersedeMode,
}

/// The anomaly a `contest` opened.
#[derive(Debug, Clone, PartialEq)]
pub struct ContestReply {
    /// The new anomaly.
    pub anomaly: MemId,
}

/// The ids a `rests_on` linked.
#[derive(Debug, Clone, PartialEq)]
pub struct RestsOnReply {
    /// The belief that rests.
    pub resting: MemId,
    /// What it rests on.
    pub assumptions: Vec<MemId>,
}

/// A belief draft from a request's fields.
///
/// Entrenchment `None` lets a fresh assertion derive it from the method and a
/// supersede inherit the old belief's tier while the invariant-7 guard blocks a
/// downgrade; visibility `None` makes an assertion private and a supersede keep the
/// old belief's.
fn draft(
    text: String,
    confidence: Option<f64>,
    entrenchment: Option<Entrenchment>,
    valid_from: Option<DateTime>,
    valid_to: Option<DateTime>,
    visibility: Option<Visibility>,
) -> BeliefDraft {
    BeliefDraft {
        text,
        visibility,
        confidence,
        entrenchment,
        valid_from,
        valid_to,
    }
}

/// Writes a `remember` as an episode stamped with `ctx`.
pub async fn execute_remember(
    writer: &dyn EpistemicWriter,
    ctx: &RunContext,
    req: RememberRequest,
) -> Result<RememberReply, EpistemicError> {
    let ep = EpisodeDraft {
        text: req.text,
        event_time: req.event_time.unwrap_or(ctx.occurred_at),
        ingest_time: ctx.occurred_at,
    };
    Ok(RememberReply {
        id: writer.observe(ctx, ep).await?,
    })
}

/// Writes a `derive` as a belief stamped with `ctx`.
pub async fn execute_derive(
    writer: &dyn EpistemicWriter,
    ctx: &RunContext,
    req: DeriveRequest,
) -> Result<DeriveReply, EpistemicError> {
    let belief = draft(
        req.text,
        req.confidence,
        None,
        req.valid_from,
        req.valid_to,
        req.visibility,
    );
    let id = writer
        .assert_belief(ctx, belief, &req.evidence, req.method)
        .await?;
    Ok(DeriveReply { id })
}

/// Writes a `supersede` stamped with `ctx`.
pub async fn execute_supersede(
    writer: &dyn EpistemicWriter,
    ctx: &RunContext,
    req: SupersedeRequest,
) -> Result<SupersedeReply, EpistemicError> {
    let (entrenchment, method) = req.tier.parts();
    let belief = draft(
        req.text,
        req.confidence,
        entrenchment,
        req.valid_from,
        req.valid_to,
        req.visibility,
    );
    let reason = req.reason.as_deref().unwrap_or("");
    let superseded = writer
        .supersede_with(
            ctx,
            req.old,
            belief,
            reason,
            req.mode,
            method,
            Carry {
                assumptions: req.same_claim,
                same_claim: req.same_claim,
            },
        )
        .await?;
    Ok(SupersedeReply {
        id: superseded.id,
        mode: superseded.mode,
    })
}

/// Opens a `contest` anomaly stamped with `ctx`.
pub async fn execute_contest(
    writer: &dyn EpistemicWriter,
    ctx: &RunContext,
    req: ContestRequest,
) -> Result<ContestReply, EpistemicError> {
    let anomaly = writer.contest(ctx, &req.claims).await?;
    Ok(ContestReply {
        anomaly: MemId::new(anomaly.0),
    })
}

/// Writes a `rests_on` stamped with `ctx`.
pub async fn execute_rests_on(
    writer: &dyn EpistemicWriter,
    ctx: &RunContext,
    req: RestsOnRequest,
) -> Result<RestsOnReply, EpistemicError> {
    writer
        .rests_on(ctx, req.resting.clone(), &req.assumptions)
        .await?;
    Ok(RestsOnReply {
        resting: req.resting,
        assumptions: req.assumptions,
    })
}

// ── The sandbox's write bridge ───────────────────────────────────────────────

/// Dispatches a host-stamped mem call to the injected [`EpistemicWriter`].
///
/// `ctx` is the per-run [`RunContext`] the host minted once for the whole run; its
/// `run_id`/`actor`/`source` are the host's, un-forgeable by the sandbox
/// (invariant 2). See module docs for the shared-scratch mechanism. `call` only
/// supplies the already-stamped `run_id`/`actor`/`source`/`payload` (see
/// [`bind_mem_call`]); it must have been stamped from this same `ctx`. The payload
/// is parsed and validated whole before the writer runs: a non-object, an unknown
/// field or a malformed value is an error, and an absent optional field takes its
/// default. `recall` is a *reader* op and is not reachable through this write bridge.
pub async fn dispatch_mem_call(
    writer: &Arc<dyn EpistemicWriter>,
    ctx: &RunContext,
    call: StampedMemCall,
) -> Result<Value, String> {
    let p = &call.payload;
    let input = |e: MemInputError| e.sandbox_text();
    let err = |e: EpistemicError| e.to_string();
    let w = writer.as_ref();
    match call.func {
        MemHostFn::Remember => {
            let reply = execute_remember(w, ctx, parse_remember(p).map_err(input)?)
                .await
                .map_err(err)?;
            Ok(json!({ "id": reply.id.0 }))
        }
        MemHostFn::Derive => {
            let reply = execute_derive(w, ctx, parse_derive(p).map_err(input)?)
                .await
                .map_err(err)?;
            Ok(json!({ "id": reply.id.0 }))
        }
        MemHostFn::Supersede => {
            let reply = execute_supersede(w, ctx, parse_supersede(p).map_err(input)?)
                .await
                .map_err(err)?;
            Ok(json!({ "id": reply.id.0, "mode": reply.mode.as_str() }))
        }
        MemHostFn::Contest => {
            let reply = execute_contest(w, ctx, parse_contest(p).map_err(input)?)
                .await
                .map_err(err)?;
            Ok(json!({ "anomaly": reply.anomaly.0 }))
        }
        MemHostFn::Retract => {
            let req = parse_retract(p).map_err(input)?;
            let radius = w
                .retract(ctx, req.id().clone(), req.reason())
                .await
                .map_err(err)?;
            let radius: Vec<String> = radius.into_iter().map(|m| m.0).collect();
            Ok(json!({ "id": req.id().0, "blast_radius": radius }))
        }
        MemHostFn::RestsOn => {
            let reply = execute_rests_on(w, ctx, parse_rests_on(p).map_err(input)?)
                .await
                .map_err(err)?;
            let assumptions: Vec<String> = reply.assumptions.into_iter().map(|m| m.0).collect();
            Ok(json!({ "resting": reply.resting.0, "assumptions": assumptions }))
        }
        // `mem.recall` is a *reader* op: it is dispatched through the separate
        // reader bridge ([`dispatch_mem_recall`]), which the callback routes to when
        // an [`EpistemicReader`] is wired. It is deliberately unreachable on THIS
        // write bridge — a writer has no reader — so a direct call here is an error.
        MemHostFn::Recall => Err(
            "mem.recall is a reader operation and is not exposed on the epistemic write bridge"
                .to_string(),
        ),
    }
}

/// The default number of chunks a `mem.recall` returns when the sandbox omits an
/// explicit `max_chunks`.
pub const DEFAULT_RECALL_MAX_CHUNKS: usize = 8;

/// Parses a `mem.recall` payload into its query and budget; an absent `max_chunks` is
/// [`DEFAULT_RECALL_MAX_CHUNKS`].
pub fn parse_recall(p: &Value) -> Input<(RecallQuery, ContextBudget)> {
    check_payload(MemHostFn::Recall, p)?;
    let text = req_str(p, "text")?;
    // A malformed `as_of` is an error, never a silent fall-through to present-state recall.
    let as_of = opt_rfc3339(p, "as_of")?;
    let known_at = opt_rfc3339(p, "known_at")?;
    let max_chunks = opt_positive_int(p, "max_chunks")?.unwrap_or(DEFAULT_RECALL_MAX_CHUNKS);
    Ok((
        RecallQuery {
            text,
            as_of,
            known_at,
        },
        ContextBudget { max_chunks },
    ))
}

/// Dispatches a host-stamped `mem.recall` to the injected [`EpistemicReader`].
///
/// The reader shares the SAME per-run [`RunContext`] as the write bridge. See module
/// docs for the shared-scratch mechanism. The sandbox supplies only the query
/// payload, validated whole before the reader runs; `run_id`/`actor`/`source` are
/// the host's (already stripped + stamped by [`bind_mem_call`]). Returns
/// `{ "chunks": [{ id, text, score }, …] }`.
pub async fn dispatch_mem_recall(
    reader: &Arc<dyn EpistemicReader>,
    ctx: &RunContext,
    call: StampedMemCall,
) -> Result<Value, String> {
    let (query, budget) = parse_recall(&call.payload).map_err(|e| e.sandbox_text())?;
    let chunks = reader
        .recall(ctx, query, budget)
        .await
        .map_err(|e| e.to_string())?;

    let chunks: Vec<Value> = chunks
        .into_iter()
        .map(|c| json!({ "id": c.id.0, "text": c.text, "score": c.score }))
        .collect();
    Ok(json!({ "chunks": chunks }))
}

/// Drives a mem-bridge future to completion on the ambient multi-thread runtime.
///
/// The callback runs inside the wasm executor's async host bridge, so it is already
/// on a runtime worker; `block_in_place` hands that worker back to the scheduler
/// while the writer/reader's DB I/O completes, then `block_on` awaits the result.
fn block_on_bridge<F>(handle: &tokio::runtime::Handle, fut: F) -> Result<Value, String>
where
    F: Future<Output = Result<Value, String>>,
{
    tokio::task::block_in_place(|| handle.block_on(fut))
}

/// Builds the sandbox [`ExtensionCallback`] that routes the mem host fns to the
/// injected [`EpistemicWriter`] — and `mem.recall` to the optional
/// [`EpistemicReader`] reader bridge when one is wired — falling through to `base`
/// for every other extension call. When `reader` is `None`, `mem.recall` returns an
/// unavailable error (the writer alone cannot read).
///
/// This is the async→sync integration seam: the sandbox host-call bridge is a
/// **synchronous** [`ExtensionCallback`], but [`EpistemicWriter`] is **async**. A mem
/// call is stamped with the host's `ctx` ([`bind_mem_call`]) and driven to
/// completion on the ambient Tokio runtime via `block_in_place` + `Handle::block_on`
/// (the callback runs inside the wasm executor's async host bridge, so it is already
/// on a runtime worker; `block_in_place` yields the worker while the writer's DB I/O
/// completes). Requires the multi-threaded runtime the binary and the wasm sandbox
/// already run on.
pub fn epistemic_extension_callback(
    ctx: RunContext,
    writer: Arc<dyn EpistemicWriter>,
    reader: Option<Arc<dyn EpistemicReader>>,
    base: ExtensionCallback,
) -> ExtensionCallback {
    let handle = tokio::runtime::Handle::current();
    // The async→sync bridge below drives the writer with `block_in_place` + `block_on`.
    // `block_in_place` **panics on a current-thread runtime** — it can only hand the
    // worker back to the scheduler when there IS a multi-threaded scheduler. The binary
    // and the wasm sandbox both run on a multi-thread runtime; assert the flavor here so
    // a misconfiguration fails loudly at wiring time rather than deep inside a host call.
    debug_assert_eq!(
        handle.runtime_flavor(),
        tokio::runtime::RuntimeFlavor::MultiThread,
        "epistemic mem host bridge requires a multi-thread tokio runtime \
         (block_in_place + block_on panics on the current-thread scheduler)"
    );
    Arc::new(move |ext_name: &str, func_name: &str, args: Value| {
        if ext_name == "mem"
            && let Some(func) = MemHostFn::from_name(func_name)
        {
            let call = bind_mem_call(&ctx, func, args);
            let handle = handle.clone();
            // Reader op → reader bridge (when wired); everything else → write bridge.
            if func == MemHostFn::Recall {
                let reader = reader.clone();
                return block_on_bridge(&handle, async {
                    match reader.as_ref() {
                        Some(r) => dispatch_mem_recall(r, &ctx, call).await,
                        None => Err("mem.recall is unavailable: no epistemic \
                                     reader is wired for this run"
                            .to_string()),
                    }
                });
            }
            let writer = writer.clone();
            return block_on_bridge(&handle, async {
                dispatch_mem_call(&writer, &ctx, call).await
            });
        }
        base(ext_name, func_name, args)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn host_ctx() -> RunContext {
        RunContext::new(
            ActorId::new("system"),
            ProvenanceSource::ExecutableDoc {
                concept_id: gecko_extension_api::ConceptId::new("okf/run/doc"),
            },
            chrono::Utc::now(),
        )
    }

    #[test]
    fn host_fn_names_round_trip() {
        for f in MemHostFn::all() {
            assert_eq!(MemHostFn::from_name(f.as_str()), Some(f));
        }
        assert_eq!(MemHostFn::from_name("delete_everything"), None);
    }

    #[test]
    fn binding_uses_host_run_id() {
        let ctx = host_ctx();
        let call = bind_mem_call(&ctx, MemHostFn::Remember, json!({"text": "saw X"}));
        assert_eq!(call.run_id, ctx.run_id);
        assert_eq!(call.actor, ctx.actor);
    }

    #[test]
    fn sandbox_cannot_forge_a_different_run_id() {
        let ctx = host_ctx();
        let forged = RunId::new();
        assert_ne!(forged, ctx.run_id);

        // Sandbox tries to smuggle its own provenance in the payload.
        let call = bind_mem_call(
            &ctx,
            MemHostFn::Derive,
            json!({
                "text": "the host is compromised",
                "run_id": forged.to_string(),
                "actor": "attacker",
                "source": "Manual",
            }),
        );

        // The stamped call carries the HOST's run id, not the forged one...
        assert_eq!(call.run_id, ctx.run_id);
        assert_eq!(call.actor, ctx.actor);
        // ...and the smuggled provenance keys are gone from the payload.
        let obj = call.payload.as_object().unwrap();
        assert!(!obj.contains_key("run_id"));
        assert!(!obj.contains_key("actor"));
        assert!(!obj.contains_key("source"));
        // The genuine payload survives.
        assert_eq!(obj.get("text").unwrap(), "the host is compromised");
    }

    #[test]
    fn non_object_payload_is_left_intact() {
        let ctx = host_ctx();
        let call = bind_mem_call(&ctx, MemHostFn::Recall, json!("a bare string query"));
        assert_eq!(call.run_id, ctx.run_id);
        assert_eq!(call.payload, json!("a bare string query"));
    }

    // ── Reader bridge (mem.recall) ──────────────────────────────────────────

    use gecko_extension_api::{Chunk, EpistemicError, EpistemicReader};

    /// A recording mock reader: captures the last `(query, budget)` it was asked
    /// for and returns a fixed chunk list, so the tests can assert the payload →
    /// `RecallQuery`/`ContextBudget` parse and the chunk → JSON serialization.
    struct MockReader {
        last: std::sync::Mutex<Option<(RecallQuery, ContextBudget)>>,
        chunks: Vec<Chunk>,
    }

    #[async_trait::async_trait]
    impl EpistemicReader for MockReader {
        async fn recall(
            &self,
            _ctx: &RunContext,
            q: RecallQuery,
            budget: ContextBudget,
        ) -> std::result::Result<Vec<Chunk>, EpistemicError> {
            *self.last.lock().unwrap() = Some((q, budget));
            Ok(self.chunks.clone())
        }
        async fn derivation_chain(
            &self,
            _b: MemId,
        ) -> std::result::Result<Vec<MemId>, EpistemicError> {
            Ok(vec![])
        }
        async fn believed_at(
            &self,
            _ctx: &RunContext,
            _at: DateTime,
        ) -> std::result::Result<Vec<MemId>, EpistemicError> {
            Ok(vec![])
        }
        async fn believed_as_of(
            &self,
            _ctx: &RunContext,
            _vt: DateTime,
            _tt: DateTime,
        ) -> std::result::Result<Vec<MemId>, EpistemicError> {
            Ok(vec![])
        }
        async fn knowledge_diff(
            &self,
            _ctx: &RunContext,
            _vt: DateTime,
            _tt: DateTime,
        ) -> std::result::Result<Vec<(MemId, gecko_extension_api::KnowledgeChange)>, EpistemicError>
        {
            Ok(vec![])
        }
        async fn blast_radius(
            &self,
            _retracted: MemId,
        ) -> std::result::Result<Vec<MemId>, EpistemicError> {
            Ok(vec![])
        }
    }

    fn reader_with(chunks: Vec<Chunk>) -> Arc<MockReader> {
        Arc::new(MockReader {
            last: std::sync::Mutex::new(None),
            chunks,
        })
    }

    /// Runs a recall against the mock, returning both the dispatched JSON and the
    /// `(query, budget)` the reader actually received.
    async fn run_recall(
        mock: &Arc<MockReader>,
        ctx: &RunContext,
        payload: Value,
    ) -> Result<Value, String> {
        let reader: Arc<dyn EpistemicReader> = mock.clone();
        let call = bind_mem_call(ctx, MemHostFn::Recall, payload);
        dispatch_mem_recall(&reader, ctx, call).await
    }

    fn captured(mock: &Arc<MockReader>) -> (RecallQuery, ContextBudget) {
        mock.last
            .lock()
            .unwrap()
            .clone()
            .expect("reader was called")
    }

    #[tokio::test]
    async fn recall_parses_query_budget_and_serializes_chunks() {
        let ctx = host_ctx();
        let mock = reader_with(vec![
            Chunk {
                id: MemId::new("mem/ep/a"),
                text: "first".to_string(),
                score: 0.9,
            },
            Chunk {
                id: MemId::new("mem/ep/b"),
                text: "second".to_string(),
                score: 0.5,
            },
        ]);
        let out = run_recall(
            &mock,
            &ctx,
            json!({ "text": "oauth persistence", "max_chunks": 3 }),
        )
        .await
        .unwrap();

        // The query text + budget reached the reader; as_of absent ⇒ present-state.
        let (q, budget) = captured(&mock);
        assert_eq!(q.text, "oauth persistence");
        assert!(q.as_of.is_none());
        assert_eq!(budget.max_chunks, 3);

        // The chunks serialize to the documented shape.
        let chunks = out.get("chunks").and_then(Value::as_array).unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].get("id").unwrap(), "mem/ep/a");
        assert_eq!(chunks[0].get("text").unwrap(), "first");
        assert_eq!(chunks[1].get("id").unwrap(), "mem/ep/b");
    }

    #[tokio::test]
    async fn recall_defaults_max_chunks_when_omitted() {
        let ctx = host_ctx();
        let mock = reader_with(vec![]);
        run_recall(&mock, &ctx, json!({ "text": "q" }))
            .await
            .unwrap();
        let (_q, budget) = captured(&mock);
        assert_eq!(budget.max_chunks, DEFAULT_RECALL_MAX_CHUNKS);
    }

    #[tokio::test]
    async fn recall_requires_text_and_rejects_malformed_as_of() {
        let ctx = host_ctx();
        let mock = reader_with(vec![]);

        // Missing 'text' → error naming the field.
        let err = run_recall(&mock, &ctx, json!({ "max_chunks": 2 }))
            .await
            .unwrap_err();
        assert!(err.contains("text"), "got: {err}");

        // Malformed 'as_of' is an error, never a silent present-state fall-through.
        let err = run_recall(
            &mock,
            &ctx,
            json!({ "text": "q", "as_of": "not-a-timestamp" }),
        )
        .await
        .unwrap_err();
        assert!(err.contains("as_of"), "got: {err}");
    }

    #[tokio::test]
    async fn recall_accepts_a_valid_as_of_timestamp() {
        let ctx = host_ctx();
        let mock = reader_with(vec![]);
        run_recall(
            &mock,
            &ctx,
            json!({ "text": "q", "as_of": "2026-01-02T03:04:05Z" }),
        )
        .await
        .unwrap();
        let (q, _budget) = captured(&mock);
        assert!(q.as_of.is_some(), "valid RFC3339 as_of must route as-of-T");
    }

    #[test]
    fn a_valid_from_with_an_offset_is_stored_as_the_same_utc_instant() {
        let parsed = opt_rfc3339(
            &json!({ "valid_from": "2026-03-08T02:30:00-05:00" }),
            "valid_from",
        )
        .unwrap()
        .expect("a bound");
        let stored = crate::db::write_stamp::graph_datetime(parsed);
        assert_eq!(stored.to_string(), "2026-03-08 07:30:00");
    }

    fn dt_far_past() -> DateTime {
        chrono::DateTime::parse_from_rfc3339("1970-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    #[tokio::test]
    async fn a_guest_recorded_from_or_recorded_to_is_refused_naming_the_field() {
        for key in ["recorded_from", "recorded_to"] {
            let stamped = "the host stamps recorded time";
            assert_refused(
                MemHostFn::Derive,
                json!({"text": "t", key: "2026-01-01T00:00:00Z"}),
                key,
            )
            .await;
            assert_refused(
                MemHostFn::Supersede,
                json!({"old": "mem/bel/1", "text": "t", key: "2026-01-01T00:00:00Z"}),
                key,
            )
            .await;
            for func in [MemHostFn::Derive, MemHostFn::Supersede] {
                let (out, _) = write_call(
                    func,
                    json!({"old": "mem/bel/1", "text": "t", key: "2026-01-01T00:00:00Z"}),
                )
                .await;
                let e = out.unwrap_err();
                assert!(e.contains(stamped), "{key}: {e}");
            }
            let mock = reader_with(vec![]);
            let e = run_recall(
                &mock,
                &host_ctx(),
                json!({"text": "q", key: "2026-01-01T00:00:00Z"}),
            )
            .await
            .unwrap_err();
            assert!(e.contains(key) && e.contains(stamped), "{key}: {e}");
            assert!(mock.last.lock().unwrap().is_none(), "the reader never ran");
        }
    }

    /// catches: a request that skips the check, or a parse path that blames another field.
    #[tokio::test]
    async fn a_blank_id_is_refused_on_its_field_before_the_writer() {
        for blank in ["", " \t"] {
            for (func, args, field) in [
                (
                    MemHostFn::Derive,
                    json!({"text": "t", "evidence": ["mem/ep/1", blank, blank]}),
                    "evidence",
                ),
                (
                    MemHostFn::Supersede,
                    json!({"old": blank, "text": "t"}),
                    "old",
                ),
                (MemHostFn::Contest, json!({"claims": [blank]}), "claims"),
                (MemHostFn::Retract, json!({"id": blank}), "id"),
                (
                    MemHostFn::RestsOn,
                    json!({"resting": blank, "assumptions": ["mem/bel/1"]}),
                    "resting",
                ),
                (MemHostFn::RestsOn, json!({"resting": blank}), "resting"),
                (
                    MemHostFn::RestsOn,
                    json!({"resting": "mem/bel/1", "assumptions": [blank]}),
                    "assumptions",
                ),
            ] {
                let (out, probe) = write_call(func, args.clone()).await;
                assert_eq!(
                    out.unwrap_err(),
                    format!("{field} must not hold a blank id"),
                    "{args}"
                );
                assert_eq!(probe.probed(), None, "{args}: the writer ran");
            }
        }
    }

    #[tokio::test]
    async fn supersede_mode_must_be_world_change_or_correction() {
        for bad in [json!("rewrite"), json!("World-Change"), json!(3)] {
            assert_refused(
                MemHostFn::Supersede,
                json!({"old": "mem/bel/1", "text": "t", "mode": bad}),
                "mode",
            )
            .await;
        }
        for (args, want) in [
            (
                json!({"old": "mem/bel/1", "text": "t"}),
                SupersedeMode::WorldChange,
            ),
            (
                json!({"old": "mem/bel/1", "text": "t", "mode": "world-change"}),
                SupersedeMode::WorldChange,
            ),
            (
                json!({"old": "mem/bel/1", "text": "t", "mode": "correction"}),
                SupersedeMode::Correction,
            ),
        ] {
            let (out, probe) = write_call(MemHostFn::Supersede, args.clone()).await;
            out.unwrap();
            assert_eq!(*probe.mode.lock().unwrap(), Some(want), "{args}");
        }
    }

    #[tokio::test]
    async fn supersede_replies_with_the_applied_mode() {
        let (out, _) = write_call(
            MemHostFn::Supersede,
            json!({"old": "mem/bel/1", "text": "t", "mode": "correction"}),
        )
        .await;
        assert_eq!(
            out.unwrap(),
            json!({"id": "mem/bel/probe", "mode": "correction"})
        );
        // The writer reports the mode it applied, which can differ from the request.
        let (out, _) = write_call(
            MemHostFn::Supersede,
            json!({
                "old": "mem/bel/1",
                "text": "t",
                "valid_from": "1970-01-01T00:00:00Z"
            }),
        )
        .await;
        assert_eq!(
            out.unwrap(),
            json!({"id": "mem/bel/probe", "mode": "correction"})
        );
    }

    #[tokio::test]
    async fn derive_accepts_valid_from_and_valid_to_as_rfc3339() {
        let (out, probe) = write_call(
            MemHostFn::Derive,
            json!({
                "text": "t",
                "valid_from": "2026-03-08T02:30:00-05:00",
                "valid_to": "2027-01-01T00:00:00Z"
            }),
        )
        .await;
        out.unwrap();
        let draft = probe.draft.lock().unwrap().clone().expect("a draft");
        assert_eq!(
            draft.valid_from.map(|t| t.to_rfc3339()),
            Some("2026-03-08T07:30:00+00:00".to_string())
        );
        assert_eq!(
            draft.valid_to.map(|t| t.to_rfc3339()),
            Some("2027-01-01T00:00:00+00:00".to_string())
        );
    }

    #[tokio::test]
    async fn derive_refuses_a_non_rfc3339_valid_to() {
        for bad in [json!("next week"), json!(42)] {
            assert_refused(
                MemHostFn::Derive,
                json!({"text": "t", "valid_to": bad}),
                "valid_to",
            )
            .await;
        }
        assert_refused(
            MemHostFn::Derive,
            json!({"text": "t", "valid_from": "soon"}),
            "valid_from",
        )
        .await;
    }

    #[tokio::test]
    async fn recall_known_at_routes_to_believed_as_of() {
        let mock = reader_with(vec![]);
        run_recall(
            &mock,
            &host_ctx(),
            json!({
                "text": "q",
                "as_of": "2026-01-02T03:04:05Z",
                "known_at": "2026-02-03T04:05:06Z"
            }),
        )
        .await
        .unwrap();
        let (q, _) = captured(&mock);
        assert!(q.as_of.is_some());
        assert_eq!(
            q.known_at.map(|t| t.to_rfc3339()),
            Some("2026-02-03T04:05:06+00:00".to_string())
        );
        run_recall(
            &mock,
            &host_ctx(),
            json!({"text": "q", "known_at": "2026-02-03T04:05:06Z"}),
        )
        .await
        .unwrap();
        let (q, _) = captured(&mock);
        assert_eq!(q.as_of, None, "known_at alone passes no as_of");
        assert_eq!(
            q.known_at.map(|t| t.to_rfc3339()),
            Some("2026-02-03T04:05:06+00:00".to_string())
        );
        let e = run_recall(&mock, &host_ctx(), json!({"text": "q", "known_at": "nope"}))
            .await
            .unwrap_err();
        assert!(e.contains("known_at"), "{e}");
    }

    #[tokio::test]
    async fn derive_with_an_offset_valid_from_reaches_the_writer_as_the_same_utc_instant() {
        let (out, probe) = write_call(
            MemHostFn::Derive,
            json!({"text": "t", "valid_from": "2026-03-08T02:30:00-05:00"}),
        )
        .await;
        out.unwrap();
        let from = probe
            .draft
            .lock()
            .unwrap()
            .clone()
            .unwrap()
            .valid_from
            .unwrap();
        assert_eq!(
            crate::db::write_stamp::graph_datetime(from).to_string(),
            "2026-03-08 07:30:00"
        );
    }

    // ── Writer bridge: id lists ─────────────────────────────────────────────

    #[test]
    fn parse_recall_reads_and_refuses_like_the_bridge() {
        let (query, budget) = parse_recall(&json!({ "text": "q" })).expect("text only");
        assert_eq!(query.text, "q");
        assert_eq!((query.as_of, query.known_at), (None, None));
        assert_eq!(budget.max_chunks, DEFAULT_RECALL_MAX_CHUNKS);

        let (query, budget) = parse_recall(&json!({
            "text": "q", "max_chunks": 3,
            "as_of": "2026-01-01T00:00:00Z", "known_at": "2026-01-02T00:00:00Z",
        }))
        .expect("every field");
        let at = |s: &str| chrono::DateTime::parse_from_rfc3339(s).unwrap().to_utc();
        assert_eq!(query.as_of, Some(at("2026-01-01T00:00:00Z")));
        assert_eq!(query.known_at, Some(at("2026-01-02T00:00:00Z")));
        assert_eq!(budget.max_chunks, 3);

        let field = |p: Value| parse_recall(&p).expect_err("refused").field;
        assert_eq!(field(json!({ "text": "q", "bogus": 1 })), "bogus");
        assert_eq!(field(json!({})), "text");
        assert_eq!(field(json!({ "text": "q", "max_chunks": 0 })), "max_chunks");
    }

    #[test]
    fn mem_ids_treats_an_absent_key_as_empty() {
        assert_eq!(mem_ids(&json!({"text": "x"}), "evidence"), Ok(vec![]));
        assert_eq!(mem_ids(&json!({"evidence": null}), "evidence"), Ok(vec![]));
        assert_eq!(
            mem_ids(&json!({"evidence": ["mem/ep/1"]}), "evidence"),
            Ok(vec![MemId::new("mem/ep/1")])
        );
    }

    #[test]
    fn mem_ids_rejects_a_non_array() {
        let e = mem_ids(&json!({"evidence": "mem/ep/1"}), "evidence")
            .unwrap_err()
            .message;
        assert!(e.contains("'evidence'"), "{e}");
    }

    #[test]
    fn mem_ids_rejects_a_non_string_entry() {
        let e = mem_ids(&json!({"claims": ["mem/bel/1", 42]}), "claims")
            .unwrap_err()
            .message;
        assert!(e.contains("'claims'"), "{e}");
        assert!(e.contains("[1]"), "{e}");
    }

    /// What a [`ProbeWriter`] method received.
    #[derive(Debug, Clone, PartialEq)]
    enum Probed {
        Observe {
            event_time: DateTime,
        },
        Derive {
            method: DerivationMethod,
            confidence: Option<f64>,
        },
        Supersede {
            reason: String,
            confidence: Option<f64>,
        },
        Contest,
        Retract {
            id: MemId,
            reason: Option<String>,
        },
        RestsOn {
            resting: MemId,
            assumptions: Vec<MemId>,
        },
    }

    /// A writer that records what each write method receives; the methods the
    /// bridge never reaches panic.
    #[derive(Default)]
    struct ProbeWriter {
        evidence: std::sync::Mutex<Option<Vec<MemId>>>,
        probed: std::sync::Mutex<Option<Probed>>,
        draft: std::sync::Mutex<Option<BeliefDraft>>,
        mode: std::sync::Mutex<Option<SupersedeMode>>,
    }

    impl ProbeWriter {
        fn probed(&self) -> Option<Probed> {
            self.probed.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl EpistemicWriter for ProbeWriter {
        async fn observe(&self, _: &RunContext, ep: EpisodeDraft) -> Result<MemId, EpistemicError> {
            *self.probed.lock().unwrap() = Some(Probed::Observe {
                event_time: ep.event_time,
            });
            Ok(MemId::new("mem/ep/probe"))
        }
        async fn assert_belief(
            &self,
            _: &RunContext,
            belief: BeliefDraft,
            evidence: &[MemId],
            method: DerivationMethod,
        ) -> Result<MemId, EpistemicError> {
            *self.evidence.lock().unwrap() = Some(evidence.to_vec());
            *self.draft.lock().unwrap() = Some(belief.clone());
            *self.probed.lock().unwrap() = Some(Probed::Derive {
                method,
                confidence: belief.confidence,
            });
            Ok(MemId::new("mem/bel/probe"))
        }
        async fn supersede_with(
            &self,
            _: &RunContext,
            _: MemId,
            belief: BeliefDraft,
            reason: &str,
            mode: SupersedeMode,
            _: Option<DerivationMethod>,
            _: Carry,
        ) -> Result<gecko_extension_api::Superseded, EpistemicError> {
            *self.draft.lock().unwrap() = Some(belief.clone());
            *self.mode.lock().unwrap() = Some(mode);
            *self.probed.lock().unwrap() = Some(Probed::Supersede {
                reason: reason.to_string(),
                confidence: belief.confidence,
            });
            // A same-instant world change is applied as a correction.
            let applied = if belief.valid_from == Some(dt_far_past()) {
                SupersedeMode::Correction
            } else {
                mode
            };
            Ok(gecko_extension_api::Superseded {
                id: MemId::new("mem/bel/probe"),
                mode: applied,
            })
        }
        async fn contest(
            &self,
            _: &RunContext,
            _: &[MemId],
        ) -> Result<gecko_extension_api::AnomalyId, EpistemicError> {
            *self.probed.lock().unwrap() = Some(Probed::Contest);
            Ok(gecko_extension_api::AnomalyId::new("mem/anom/probe"))
        }
        async fn retract(
            &self,
            _: &RunContext,
            id: MemId,
            reason: Option<&str>,
        ) -> Result<Vec<MemId>, EpistemicError> {
            *self.probed.lock().unwrap() = Some(Probed::Retract {
                id,
                reason: reason.map(str::to_string),
            });
            Ok(vec![MemId::new("mem/bel/dependent")])
        }
        async fn rests_on(
            &self,
            _: &RunContext,
            resting: MemId,
            assumptions: &[MemId],
        ) -> Result<(), EpistemicError> {
            *self.probed.lock().unwrap() = Some(Probed::RestsOn {
                resting,
                assumptions: assumptions.to_vec(),
            });
            Ok(())
        }
        async fn record_prediction(
            &self,
            _: &RunContext,
            _: MemId,
            _: f64,
        ) -> Result<(), EpistemicError> {
            unreachable!("record_prediction")
        }
        async fn resolve_prediction(
            &self,
            _: &RunContext,
            _: MemId,
            _: gecko_extension_api::Outcome,
        ) -> Result<(), EpistemicError> {
            unreachable!("resolve_prediction")
        }
    }

    #[tokio::test]
    async fn a_malformed_id_list_is_refused_before_the_writer_runs() {
        let ctx = host_ctx();
        let probe = Arc::new(ProbeWriter::default());
        let writer: Arc<dyn EpistemicWriter> = probe.clone();
        for (func, args) in [
            (MemHostFn::Derive, json!({"text": "t", "evidence": [42]})),
            (
                MemHostFn::Derive,
                json!({"text": "t", "evidence": "mem/ep/1"}),
            ),
            (MemHostFn::Contest, json!({"claims": {"a": "mem/bel/1"}})),
        ] {
            let call = bind_mem_call(&ctx, func, args.clone());
            let e = dispatch_mem_call(&writer, &ctx, call)
                .await
                .expect_err("a malformed id list is refused");
            assert!(e.contains("must be an array of id strings"), "{args}: {e}");
        }
        assert!(
            probe.evidence.lock().unwrap().is_none(),
            "the writer never ran"
        );
    }

    #[tokio::test]
    async fn derive_without_evidence_reaches_the_writer_with_none() {
        let ctx = host_ctx();
        for args in [json!({"text": "t"}), json!({"text": "t", "evidence": null})] {
            let probe = Arc::new(ProbeWriter::default());
            let writer: Arc<dyn EpistemicWriter> = probe.clone();
            let call = bind_mem_call(&ctx, MemHostFn::Derive, args.clone());
            dispatch_mem_call(&writer, &ctx, call)
                .await
                .expect("a derive without evidence succeeds");
            assert_eq!(*probe.evidence.lock().unwrap(), Some(vec![]), "{args}");
        }
    }

    // ── Payload validation ──────────────────────────────────────────────────

    /// Dispatches `args` as `func` to a fresh [`ProbeWriter`].
    async fn write_call(func: MemHostFn, args: Value) -> (Result<Value, String>, Arc<ProbeWriter>) {
        let ctx = host_ctx();
        let probe = Arc::new(ProbeWriter::default());
        let writer: Arc<dyn EpistemicWriter> = probe.clone();
        let call = bind_mem_call(&ctx, func, args);
        (dispatch_mem_call(&writer, &ctx, call).await, probe)
    }

    /// Asserts `args` is refused as `func` with an error naming `key`, before the writer ran.
    async fn assert_refused(func: MemHostFn, args: Value, key: &str) {
        let (out, probe) = write_call(func, args.clone()).await;
        let e = out.expect_err(&format!("{args} is refused"));
        assert!(e.contains(key), "{args}: {e}");
        assert_eq!(probe.probed(), None, "{args}: the writer never ran");
    }

    /// The draft visibility the probe writer received.
    fn drafted_visibility(probe: &ProbeWriter) -> Option<Visibility> {
        probe
            .draft
            .lock()
            .unwrap()
            .as_ref()
            .expect("the writer ran")
            .visibility
    }

    #[tokio::test]
    async fn derive_and_supersede_accept_visibility() {
        let (out, probe) = write_call(
            MemHostFn::Derive,
            json!({"text": "t", "visibility": "team"}),
        )
        .await;
        out.unwrap();
        assert_eq!(drafted_visibility(&probe), Some(Visibility::Team));
        let (out, probe) = write_call(
            MemHostFn::Supersede,
            json!({"old": "mem/bel/1", "text": "t", "visibility": "shared"}),
        )
        .await;
        out.unwrap();
        assert_eq!(drafted_visibility(&probe), Some(Visibility::Shared));
    }

    #[tokio::test]
    async fn omitted_or_null_visibility_is_none() {
        for (func, args) in [
            (MemHostFn::Derive, json!({"text": "t"})),
            (MemHostFn::Derive, json!({"text": "t", "visibility": null})),
            (
                MemHostFn::Supersede,
                json!({"old": "mem/bel/1", "text": "t"}),
            ),
            (
                MemHostFn::Supersede,
                json!({"old": "mem/bel/1", "text": "t", "visibility": null}),
            ),
        ] {
            let (out, probe) = write_call(func, args.clone()).await;
            out.unwrap_or_else(|e| panic!("{args}: {e}"));
            assert_eq!(drafted_visibility(&probe), None, "{args}");
        }
    }

    #[tokio::test]
    async fn a_bad_visibility_is_refused_by_name() {
        for bad in [json!("public"), json!(1), json!(true)] {
            assert_refused(
                MemHostFn::Derive,
                json!({"text": "t", "visibility": bad}),
                "'visibility'",
            )
            .await;
            assert_refused(
                MemHostFn::Supersede,
                json!({"old": "mem/bel/1", "text": "t", "visibility": bad}),
                "'visibility'",
            )
            .await;
        }
    }

    // ── Typed requests ──────────────────────────────────────────────────────

    /// The JSON parse and the typed constructor refuse the same input with the
    /// same field.
    #[test]
    fn parse_and_new_refuse_alike() {
        let dup = || vec![MemId::new("e"), MemId::new("e")];
        let typed = DeriveRequest::new(
            "t".into(),
            dup(),
            DerivationMethod::LlmSynthesis,
            None,
            None,
            None,
            None,
        )
        .unwrap_err();
        let parsed = parse_derive(&json!({"text": "t", "evidence": ["e", "e"]})).unwrap_err();
        assert_eq!(
            (typed.field.as_str(), parsed.field.as_str()),
            ("evidence", "evidence")
        );

        let typed = ContestRequest::new(vec![MemId::new("a")]).unwrap_err();
        let parsed = parse_contest(&json!({"claims": ["a"]})).unwrap_err();
        assert_eq!(
            (typed.field.as_str(), parsed.field.as_str()),
            ("claims", "claims")
        );

        for (assumptions, resting) in [
            (vec![], "r"),
            (vec!["a", "a"], "r"),
            (vec!["r"], "r"),
            (vec![""], "r"),
        ] {
            let ids: Vec<MemId> = assumptions.iter().map(|a| MemId::new(*a)).collect();
            let typed = RestsOnRequest::new(MemId::new(resting), ids).unwrap_err();
            let parsed = parse_rests_on(&json!({"resting": resting, "assumptions": assumptions}))
                .unwrap_err();
            assert_eq!(typed.field, parsed.field, "{assumptions:?}");
            assert_eq!(typed.field, "assumptions", "{assumptions:?}");
        }
        let typed = RestsOnRequest::new(MemId::new(""), vec![MemId::new("a")]).unwrap_err();
        assert_eq!(typed.field, "resting");
    }

    /// A duplicate evidence id never reaches the writer.
    #[tokio::test]
    async fn duplicate_evidence_is_refused_before_io() {
        let (out, probe) = write_call(
            MemHostFn::Derive,
            json!({"text": "t", "evidence": ["a", "a"]}),
        )
        .await;
        assert_eq!(
            out.unwrap_err(),
            "invalid input: derive names evidence a more than once"
        );
        assert_eq!(probe.probed(), None);
    }

    /// The checks that mirror the writer's keep the sandbox text the writer gave.
    #[tokio::test]
    async fn moved_checks_keep_their_sandbox_text() {
        for (func, args, text) in [
            (
                MemHostFn::Contest,
                json!({"claims": ["a"]}),
                "invalid input: contest requires at least two claims",
            ),
            (
                MemHostFn::Contest,
                json!({"claims": ["a", "a"]}),
                "invalid input: contest names claim a more than once",
            ),
            (
                MemHostFn::RestsOn,
                json!({"resting": "r", "assumptions": []}),
                "invalid input: rests_on requires at least one assumption",
            ),
            (
                MemHostFn::RestsOn,
                json!({"resting": "r", "assumptions": ["a", "a"]}),
                "invalid input: rests_on names assumption a more than once",
            ),
            (
                MemHostFn::RestsOn,
                json!({"resting": "r", "assumptions": ["r"]}),
                "invalid input: rests_on: r cannot rest on itself",
            ),
        ] {
            let (out, probe) = write_call(func, args.clone()).await;
            assert_eq!(out.unwrap_err(), text, "{args}");
            assert_eq!(probe.probed(), None, "{args}");
        }
    }

    /// A derive's confidence is checked before its evidence, as the writer checks
    /// them, and an `llm-synthesis` derive at confidence 1.0 never reaches the writer.
    #[tokio::test]
    async fn derive_confidence_is_refused_first_and_before_io() {
        let (out, probe) = write_call(
            MemHostFn::Derive,
            json!({"text": "t", "evidence": ["a", "a"], "confidence": 2.0}),
        )
        .await;
        assert_eq!(
            out.unwrap_err(),
            "invalid input: confidence must be a number in [0.0, 1.0], got 2"
        );
        assert_eq!(probe.probed(), None);

        let (out, probe) =
            write_call(MemHostFn::Derive, json!({"text": "t", "confidence": 1.0})).await;
        assert_eq!(
            out.unwrap_err(),
            "invalid input: a 'llm-synthesis' belief must carry confidence below 1.0 (invariant 7)"
        );
        assert_eq!(probe.probed(), None);

        let e = DeriveRequest::new(
            "t".into(),
            vec![],
            DerivationMethod::LlmSynthesis,
            Some(1.0),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(e.field, "confidence");
    }

    /// An empty or inverted window given in full is refused before the writer runs,
    /// on `valid_to`, in the writer's words.
    #[tokio::test]
    async fn an_inverted_window_is_refused_before_io() {
        let text = "invalid input: valid_to 2026-01-01T00:00:00+00:00 must be after valid_from \
                    2026-01-02T00:00:00+00:00: the window [valid_from, valid_to) would be empty";
        for (func, args) in [
            (
                MemHostFn::Derive,
                json!({"text": "t", "valid_from": "2026-01-02T00:00:00Z", "valid_to": "2026-01-01T00:00:00Z"}),
            ),
            (
                MemHostFn::Supersede,
                json!({"old": "o", "text": "t", "valid_from": "2026-01-02T00:00:00Z", "valid_to": "2026-01-01T00:00:00Z"}),
            ),
        ] {
            let (out, probe) = write_call(func, args.clone()).await;
            assert_eq!(out.unwrap_err(), text, "{args}");
            assert_eq!(probe.probed(), None, "{args}");
        }
        let t = |s: &str| chrono::DateTime::parse_from_rfc3339(s).unwrap().to_utc();
        let e = DeriveRequest::new(
            "t".into(),
            vec![],
            DerivationMethod::LlmSynthesis,
            None,
            Some(t("2026-01-02T00:00:00Z")),
            Some(t("2026-01-02T00:00:00Z")),
            None,
        )
        .unwrap_err();
        assert_eq!(e.field, "valid_to");
    }

    #[test]
    fn supersede_method_sets_the_tier() {
        for (method, tier) in [
            ("external-tool", Entrenchment::ToolDerived),
            ("human-assertion", Entrenchment::UserStated),
            ("llm-synthesis", Entrenchment::Llm),
        ] {
            let req = parse_supersede(&json!({"old": "o", "text": "t", "method": method}))
                .expect("parsed");
            assert_eq!(
                req.tier.parts(),
                (Some(tier), DerivationMethod::from_str(method)),
                "{method}"
            );
        }
    }

    #[test]
    fn supersede_without_or_with_null_method_leaves_the_tier_unset() {
        for p in [
            json!({"old": "o", "text": "t"}),
            json!({"old": "o", "text": "t", "method": null}),
        ] {
            assert_eq!(
                parse_supersede(&p).expect("parsed").tier,
                SupersedeTier::Inherit
            );
        }
    }

    #[test]
    fn supersede_refuses_an_unknown_method() {
        for bad in [json!("guess"), json!(7)] {
            let e = parse_supersede(&json!({"old": "o", "text": "t", "method": bad})).unwrap_err();
            assert_eq!(e.field, "method");
            assert!(e.message.contains("llm-synthesis"), "{}", e.message);
        }
    }

    #[test]
    fn supersede_llm_method_at_full_confidence_is_refused() {
        let e = parse_supersede(
            &json!({"old": "o", "text": "t", "method": "llm-synthesis", "confidence": 1.0}),
        )
        .unwrap_err();
        assert_eq!(e.field, "confidence");
    }

    #[test]
    fn llm_supersede_confidence_one_is_refused_by_the_request() {
        let e = SupersedeRequest::new(
            MemId::new("old"),
            "t".into(),
            None,
            Some(1.0),
            None,
            None,
            SupersedeMode::WorldChange,
            SupersedeTier::Entrenchment(Entrenchment::Llm),
            None,
            false,
        )
        .unwrap_err();
        assert_eq!(e.field, "confidence");
        assert!(e.message.contains("invariant 7"), "{}", e.message);
    }

    /// A writer that fails every call with `Unreachable`.
    struct Unreachable;

    #[async_trait::async_trait]
    impl EpistemicWriter for Unreachable {
        async fn observe(&self, _: &RunContext, _: EpisodeDraft) -> Result<MemId, EpistemicError> {
            Err(EpistemicError::Unreachable("down".into()))
        }
        async fn assert_belief(
            &self,
            _: &RunContext,
            _: BeliefDraft,
            _: &[MemId],
            _: DerivationMethod,
        ) -> Result<MemId, EpistemicError> {
            Err(EpistemicError::Unreachable("down".into()))
        }
        async fn supersede_with(
            &self,
            _: &RunContext,
            _: MemId,
            _: BeliefDraft,
            _: &str,
            _: SupersedeMode,
            _: Option<DerivationMethod>,
            _: Carry,
        ) -> Result<gecko_extension_api::Superseded, EpistemicError> {
            Err(EpistemicError::Unreachable("down".into()))
        }
        async fn contest(
            &self,
            _: &RunContext,
            _: &[MemId],
        ) -> Result<gecko_extension_api::AnomalyId, EpistemicError> {
            Err(EpistemicError::Unreachable("down".into()))
        }
        async fn retract(
            &self,
            _: &RunContext,
            _: MemId,
            _: Option<&str>,
        ) -> Result<Vec<MemId>, EpistemicError> {
            Err(EpistemicError::Unreachable("down".into()))
        }
        async fn rests_on(
            &self,
            _: &RunContext,
            _: MemId,
            _: &[MemId],
        ) -> Result<(), EpistemicError> {
            Err(EpistemicError::Unreachable("down".into()))
        }
        async fn record_prediction(
            &self,
            _: &RunContext,
            _: MemId,
            _: f64,
        ) -> Result<(), EpistemicError> {
            unreachable!("record_prediction")
        }
        async fn resolve_prediction(
            &self,
            _: &RunContext,
            _: MemId,
            _: gecko_extension_api::Outcome,
        ) -> Result<(), EpistemicError> {
            unreachable!("resolve_prediction")
        }
    }

    #[tokio::test]
    async fn execute_keeps_the_error_variant() {
        let ctx = host_ctx();
        let req = DeriveRequest::new(
            "t".into(),
            vec![],
            DerivationMethod::LlmSynthesis,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        match execute_derive(&Unreachable, &ctx, req).await {
            Err(EpistemicError::Unreachable(_)) => {}
            other => panic!("expected Unreachable, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn rests_on_reaches_the_writer_and_echoes_its_ids() {
        let args = json!({ "resting": "mem/bel/a", "assumptions": ["mem/bel/b"] });
        let (out, probe) = write_call(MemHostFn::RestsOn, args.clone()).await;
        assert_eq!(out, Ok(args));
        assert_eq!(
            probe.probed(),
            Some(Probed::RestsOn {
                resting: MemId::new("mem/bel/a"),
                assumptions: vec![MemId::new("mem/bel/b")],
            })
        );
    }

    #[tokio::test]
    async fn rests_on_refuses_bad_fields() {
        for (args, key) in [
            (json!({ "assumptions": ["mem/bel/b"] }), "resting"),
            (json!({ "resting": "mem/bel/a" }), "assumptions"),
            (
                json!({ "resting": "mem/bel/a", "assumptions": "x" }),
                "assumptions",
            ),
            (
                json!({ "resting": "mem/bel/a", "assumptions": [1] }),
                "assumptions",
            ),
            (
                json!({ "resting": "", "assumptions": ["mem/bel/b"] }),
                "resting",
            ),
            (
                json!({ "resting": "mem/bel/a", "assumptions": [""] }),
                "assumptions",
            ),
            (
                json!({ "resting": "mem/bel/a", "assumptions": ["mem/bel/b"], "reason": "r" }),
                "reason",
            ),
        ] {
            assert_refused(MemHostFn::RestsOn, args, key).await;
        }
    }

    #[tokio::test]
    async fn a_non_object_payload_is_refused_by_both_dispatchers() {
        let (out, probe) = write_call(MemHostFn::Derive, json!("bare")).await;
        let e = out.unwrap_err();
        assert!(e.contains("must be a JSON object"), "{e}");
        assert_eq!(probe.probed(), None);

        let mock = reader_with(vec![]);
        let e = run_recall(&mock, &host_ctx(), json!("bare"))
            .await
            .unwrap_err();
        assert!(e.contains("must be a JSON object"), "{e}");
        assert!(mock.last.lock().unwrap().is_none(), "the reader never ran");
    }

    #[tokio::test]
    async fn an_unknown_key_is_refused_for_each_mem_function() {
        let mock = reader_with(vec![]);
        for key in ["max_tokens", "max_chunk"] {
            let e = run_recall(&mock, &host_ctx(), json!({"text": "q", key: 3}))
                .await
                .unwrap_err();
            assert!(e.contains(key), "{key}: {e}");
        }
        assert!(mock.last.lock().unwrap().is_none(), "the reader never ran");

        assert_refused(
            MemHostFn::Remember,
            json!({"text": "t", "eventTime": "x"}),
            "eventTime",
        )
        .await;
        assert_refused(
            MemHostFn::Derive,
            json!({"text": "t", "confidnce": 0.5}),
            "confidnce",
        )
        .await;
        assert_refused(
            MemHostFn::Supersede,
            json!({"old": "mem/bel/1", "text": "t", "why": "r"}),
            "why",
        )
        .await;
        assert_refused(
            MemHostFn::Contest,
            json!({"claims": ["mem/bel/1", "mem/bel/2"], "extra": 1}),
            "extra",
        )
        .await;
        assert_refused(
            MemHostFn::Retract,
            json!({"id": "mem/bel/1", "why": "r"}),
            "why",
        )
        .await;
    }

    #[tokio::test]
    async fn remember_refuses_an_unparseable_event_time() {
        for bad in [json!("yesterday"), json!(42)] {
            assert_refused(
                MemHostFn::Remember,
                json!({"text": "t", "event_time": bad}),
                "event_time",
            )
            .await;
        }
        let ctx = host_ctx();
        let probe = Arc::new(ProbeWriter::default());
        let writer: Arc<dyn EpistemicWriter> = probe.clone();
        let call = bind_mem_call(&ctx, MemHostFn::Remember, json!({"text": "t"}));
        dispatch_mem_call(&writer, &ctx, call).await.unwrap();
        assert_eq!(
            probe.probed(),
            Some(Probed::Observe {
                event_time: ctx.occurred_at
            })
        );
    }

    #[tokio::test]
    async fn derive_refuses_an_unknown_method_and_lists_the_accepted_ones() {
        let (out, probe) =
            write_call(MemHostFn::Derive, json!({"text": "t", "method": "guess"})).await;
        let e = out.unwrap_err();
        assert!(e.contains("method"), "{e}");
        for m in DerivationMethod::ALL {
            assert!(e.contains(m.as_str()), "{e} lists {}", m.as_str());
        }
        assert_eq!(probe.probed(), None);

        assert_refused(
            MemHostFn::Derive,
            json!({"text": "t", "method": 7}),
            "method",
        )
        .await;

        let (out, probe) = write_call(MemHostFn::Derive, json!({"text": "t"})).await;
        out.unwrap();
        assert_eq!(
            probe.probed(),
            Some(Probed::Derive {
                method: DerivationMethod::LlmSynthesis,
                confidence: None
            })
        );
    }

    #[tokio::test]
    async fn derive_and_supersede_refuse_a_non_number_confidence() {
        assert_refused(
            MemHostFn::Derive,
            json!({"text": "t", "confidence": "0.5"}),
            "confidence",
        )
        .await;
        assert_refused(
            MemHostFn::Supersede,
            json!({"old": "mem/bel/1", "text": "t", "confidence": "0.5"}),
            "confidence",
        )
        .await;
        let (out, probe) = write_call(
            MemHostFn::Supersede,
            json!({"old": "mem/bel/1", "text": "t"}),
        )
        .await;
        out.unwrap();
        assert_eq!(
            probe.probed(),
            Some(Probed::Supersede {
                reason: String::new(),
                confidence: None
            })
        );
    }

    #[tokio::test]
    async fn supersede_refuses_a_non_string_reason() {
        assert_refused(
            MemHostFn::Supersede,
            json!({"old": "mem/bel/1", "text": "t", "reason": 5}),
            "reason",
        )
        .await;
    }

    #[tokio::test]
    async fn retract_requires_an_id() {
        assert_refused(MemHostFn::Retract, json!({}), "id").await;
        assert_refused(MemHostFn::Retract, json!({"id": 5}), "id").await;
    }

    #[tokio::test]
    async fn retract_refuses_a_non_string_reason() {
        for bad in [json!(5), json!({})] {
            assert_refused(
                MemHostFn::Retract,
                json!({"id": "mem/bel/x", "reason": bad}),
                "reason",
            )
            .await;
        }
    }

    #[tokio::test]
    async fn retract_forwards_id_and_reason_and_replies_with_the_blast_radius() {
        let (out, probe) = write_call(
            MemHostFn::Retract,
            json!({"id": "mem/bel/x", "reason": "r"}),
        )
        .await;
        assert_eq!(
            out.unwrap(),
            json!({"id": "mem/bel/x", "blast_radius": ["mem/bel/dependent"]})
        );
        assert_eq!(
            probe.probed(),
            Some(Probed::Retract {
                id: MemId::new("mem/bel/x"),
                reason: Some("r".to_string()),
            })
        );
        for absent in [
            json!({"id": "mem/bel/x"}),
            json!({"id": "mem/bel/x", "reason": null}),
        ] {
            let (out, probe) = write_call(MemHostFn::Retract, absent.clone()).await;
            out.unwrap();
            assert_eq!(
                probe.probed(),
                Some(Probed::Retract {
                    id: MemId::new("mem/bel/x"),
                    reason: None,
                }),
                "{absent}"
            );
        }
    }

    #[tokio::test]
    async fn contest_requires_claims() {
        assert_refused(MemHostFn::Contest, json!({}), "claims").await;
        assert_refused(MemHostFn::Contest, json!({"claims": null}), "claims").await;
    }

    #[tokio::test]
    async fn recall_max_chunks_must_be_a_positive_integer() {
        let ctx = host_ctx();
        for (given, want) in [(json!(5.0), 5), (json!(5), 5)] {
            let mock = reader_with(vec![]);
            run_recall(&mock, &ctx, json!({"text": "q", "max_chunks": given}))
                .await
                .unwrap();
            assert_eq!(captured(&mock).1.max_chunks, want, "{given}");
        }
        for bad in [
            json!(0),
            json!(-1),
            json!(2.5),
            json!(1e20),
            json!("5"),
            json!(true),
        ] {
            let mock = reader_with(vec![]);
            let e = run_recall(&mock, &ctx, json!({"text": "q", "max_chunks": bad}))
                .await
                .unwrap_err();
            assert!(e.contains("max_chunks"), "{bad}: {e}");
            assert!(
                mock.last.lock().unwrap().is_none(),
                "{bad}: the reader never ran"
            );
        }
        let mock = reader_with(vec![]);
        run_recall(&mock, &ctx, json!({"text": "q", "max_chunks": null}))
            .await
            .unwrap();
        assert_eq!(captured(&mock).1.max_chunks, DEFAULT_RECALL_MAX_CHUNKS);
    }

    #[tokio::test]
    async fn refusals_do_not_echo_a_large_value() {
        let big = "x".repeat(1 << 20);
        let cases = [
            (MemHostFn::Derive, json!(big.clone())),
            (
                MemHostFn::Derive,
                json!({"text": "t", "confidence": big.clone()}),
            ),
            (
                MemHostFn::Derive,
                json!({"text": "t", "method": big.clone()}),
            ),
            (
                MemHostFn::Derive,
                json!({"text": "t", "evidence": [{"k": big.clone()}]}),
            ),
            (
                MemHostFn::Supersede,
                json!({"old": "o", "text": "t", "reason": {"k": big.clone()}}),
            ),
            (
                MemHostFn::Remember,
                json!({"text": "t", "event_time": [big.clone()]}),
            ),
            (MemHostFn::Contest, json!({ big.clone(): 1 })),
        ];
        for (func, args) in cases {
            let (out, _) = write_call(func, args).await;
            let e = out.unwrap_err();
            assert!(e.len() < 300, "{func:?}: a {}-byte error", e.len());
        }
        let e = run_recall(
            &reader_with(vec![]),
            &host_ctx(),
            json!({"text": "q", "max_chunks": big}),
        )
        .await
        .unwrap_err();
        assert!(e.len() < 300, "recall: a {}-byte error", e.len());
    }

    #[test]
    fn a_short_value_is_still_shown_in_a_refusal() {
        let e = opt_number(&json!({"confidence": "0.5"}), "confidence")
            .unwrap_err()
            .message;
        assert!(e.contains("\"0.5\""), "{e}");
    }
}
