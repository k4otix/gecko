//! The requests of the memory operations, each validated once.
//!
//! A request has two constructors: `new` takes typed values, from a host that calls the
//! ledger itself, and `parse` a guest's JSON. `parse` checks what only JSON can get wrong
//! and then goes through `new`, so both refuse the same input in the same words, before
//! anything is read. What needs the graph, or the time of the run, the ledger checks.

use std::borrow::Cow;
use std::slice;

use gecko_extension_api::kebab::KebabEnum;
use gecko_extension_api::ledger::{
    ActorClass, AssertRequest, Asserted, Audience, Candidate, Contested, Draft, EndRequest, Ended,
    FieldRefusal, IngestRequest, Ingested, LedgerReader, LedgerWriter, Message, Method,
    RecallRequest, Tier, Withdrawn,
};
use gecko_extension_api::{
    Chunk, DateTime, DerivationMethod, EdgeId, EpistemicError, MemId, RunContext, shown,
    validation, whole_number,
};
use serde_json::{Map, Value};

use super::MemHostFn;

/// How many beliefs a recall returns when the caller does not say.
pub const DEFAULT_RECALL_MAX_CHUNKS: usize = 8;

/// The keys of a successor, which are those of a new belief.
const DRAFT_KEYS: [&str; 7] = [
    "text",
    "evidence",
    "method",
    "confidence",
    "valid_from",
    "valid_to",
    "visibility",
];

/// The keys of a message of an ingest.
const MESSAGE_KEYS: [&str; 3] = ["text", "author", "at"];

/// The keys of a candidate of an ingest.
const CANDIDATE_KEYS: [&str; 3] = ["text", "from", "confidence"];

/// Where the fields of a successor are in the request that names it.
const SUCCESSOR: &str = "successor.";

/// Input refused before anything is read: the field at fault and why.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{message}")]
pub struct MemInputError {
    /// The field, named as in the JSON of a request; one of a successor starts
    /// `successor.`.
    pub field: String,
    /// What is wrong with it.
    pub message: String,
}

type Input<T> = Result<T, MemInputError>;
type Written<T> = Result<T, EpistemicError>;

fn refuse<T>(field: impl Into<String>, message: impl Into<String>) -> Input<T> {
    Err(MemInputError {
        field: field.into(),
        message: message.into(),
    })
}

/// Turns the words of a [`validation`] rule, when it refuses, into a refusal of `field`.
fn rule(field: impl Into<String>, refusal: Option<String>) -> Input<()> {
    refusal.map_or(Ok(()), |message| refuse(field, message))
}

fn not_blank(field: &str, text: &str) -> Input<()> {
    if text.trim().is_empty() {
        return refuse(field, format!("{field} must not be blank"));
    }
    Ok(())
}

fn no_blank_id(field: &str, ids: &[MemId]) -> Input<()> {
    rule(field, validation::blank_id_refusal(field, ids))
}

/// The checks of a new belief in a run of `class`. `at` is where its fields are: nothing,
/// or [`SUCCESSOR`].
fn check_draft(class: ActorClass, draft: &Draft, at: &str) -> Input<()> {
    let field = |key: &str| format!("{at}{key}");
    rule(
        field("method"),
        validation::method_refusal(class, draft.method),
    )?;
    not_blank(&field("text"), &draft.text)?;
    no_blank_id(&field("evidence"), &draft.evidence)?;
    rule(
        field("evidence"),
        validation::duplicate_refusal(&draft.evidence, "the draft", "evidence"),
    )?;
    rule(
        field("confidence"),
        validation::confidence_refusal(
            draft.confidence,
            // The one method that is refused certainty; an agent's is not known yet.
            (draft.method == Some(Method::LlmSynthesis)).then_some(DerivationMethod::LlmSynthesis),
        ),
    )?;
    let window = draft
        .valid_from
        .and_then(|from| validation::window_refusal(from, draft.valid_to));
    rule(field("valid_to"), window)
}

/// A validated `observe`.
#[derive(Debug, Clone, PartialEq)]
pub struct Observe {
    text: String,
    event_time: Option<DateTime>,
}

impl Observe {
    /// An episode that says `text` and happened at `event_time`, or else at the run's time.
    pub fn new(text: String, event_time: Option<DateTime>) -> Input<Self> {
        not_blank("text", &text)?;
        Ok(Self { text, event_time })
    }

    /// The episode a guest asks for.
    pub fn parse(payload: &Value) -> Input<Self> {
        let fields = Fields::of(MemHostFn::Observe, payload)?;
        Self::new(fields.text("text")?, fields.time("event_time")?)
    }

    /// Records it and returns its id.
    pub async fn run(self, writer: &dyn LedgerWriter, ctx: &RunContext) -> Written<MemId> {
        writer.observe(ctx, &self.text, self.event_time).await
    }
}

/// A validated `ingest`.
#[derive(Debug, Clone, PartialEq)]
pub struct Ingest(IngestRequest);

impl Ingest {
    /// `candidates`, drawn from `messages`. `visibility` is that of the beliefs and of the
    /// messages they cite, private when absent.
    pub fn new(
        messages: Vec<Message>,
        candidates: Vec<Candidate>,
        visibility: Option<Audience>,
    ) -> Input<Self> {
        IngestRequest::new(messages, candidates, visibility)
            .map(Self)
            .map_err(|FieldRefusal { field, message }| MemInputError { field, message })
    }

    /// The candidates a guest hands over.
    pub fn parse(payload: &Value) -> Input<Self> {
        let fields = Fields::of(MemHostFn::Ingest, payload)?;
        let messages = fields.entries("messages", &MESSAGE_KEYS, Fields::message)?;
        let candidates = fields.entries("candidates", &CANDIDATE_KEYS, Fields::candidate)?;
        let visibility = fields.one_of("visibility", Audience::ALL)?;
        Self::new(messages, candidates, visibility)
    }

    /// Writes each candidate with the messages it cites, unless it has near duplicates.
    pub async fn run(self, writer: &dyn LedgerWriter, ctx: &RunContext) -> Written<Ingested> {
        writer.ingest(ctx, self.0).await
    }
}

/// A validated `assert`.
#[derive(Debug, Clone, PartialEq)]
pub struct Assert(AssertRequest);

impl Assert {
    /// `req` as a run of `class` may ask for it.
    pub fn new(class: ActorClass, req: AssertRequest) -> Input<Self> {
        rule(
            "proceed",
            validation::proceed_refusal(req.proceed, req.replaces.as_ref()),
        )?;
        no_blank_id("replaces", req.replaces.as_slice())?;
        check_draft(class, &req.draft, "")?;
        Ok(Self(req))
    }

    /// The assertion a guest asks for in a run of `class`.
    pub fn parse(class: ActorClass, payload: &Value) -> Input<Self> {
        let fields = Fields::of(MemHostFn::Assert, payload)?;
        let req = AssertRequest {
            draft: fields.draft()?,
            proceed: fields.flag("proceed")?,
            replaces: fields.optional_text("replaces")?.map(MemId),
        };
        Self::new(class, req)
    }

    /// Writes the belief, unless it has near duplicates.
    pub async fn run(self, writer: &dyn LedgerWriter, ctx: &RunContext) -> Written<Asserted> {
        writer.assert_request(ctx, self.0).await
    }
}

/// A validated `end`.
#[derive(Debug, Clone, PartialEq)]
pub struct End(EndRequest);

impl End {
    /// `req` as a run of `class` may ask for it.
    pub fn new(class: ActorClass, req: EndRequest) -> Input<Self> {
        no_blank_id("id", slice::from_ref(&req.id))?;
        rule(
            "same_claim",
            validation::restatement_refusal(
                req.same_claim,
                req.successor.is_some(),
                req.effective_at,
            ),
        )?;
        if let Some(draft) = &req.successor {
            rule(
                format!("{SUCCESSOR}valid_from"),
                validation::successor_start_refusal(draft.valid_from, req.effective_at),
            )?;
            check_draft(class, draft, SUCCESSOR)?;
        }
        Ok(Self(req))
    }

    /// The ending a guest asks for in a run of `class`.
    pub fn parse(class: ActorClass, payload: &Value) -> Input<Self> {
        let fields = Fields::of(MemHostFn::End, payload)?;
        let successor = fields
            .present("successor")
            .map(|successor| Fields::of_successor(successor)?.draft())
            .transpose()?;
        let req = EndRequest {
            id: MemId(fields.text("id")?),
            successor,
            effective_at: fields.time("effective_at")?,
            same_claim: fields.flag("same_claim")?,
            reason: fields.optional_text("reason")?,
            max_tier: None,
        };
        Self::new(class, req)
    }

    /// Ends the belief.
    pub async fn run(self, writer: &dyn LedgerWriter, ctx: &RunContext) -> Written<Ended> {
        writer.end(ctx, self.0).await
    }
}

/// A validated `withdraw`.
#[derive(Debug, Clone, PartialEq)]
pub struct Withdraw {
    id: String,
    reason: Option<String>,
}

impl Withdraw {
    /// Withdraws the edge or the anomaly `id`.
    pub fn new(id: String, reason: Option<String>) -> Input<Self> {
        not_blank("id", &id)?;
        Ok(Self { id, reason })
    }

    /// The withdrawal a guest asks for.
    pub fn parse(payload: &Value) -> Input<Self> {
        let fields = Fields::of(MemHostFn::Withdraw, payload)?;
        Self::new(fields.text("id")?, fields.optional_text("reason")?)
    }

    /// Makes the edge stop counting.
    pub async fn run(self, writer: &dyn LedgerWriter, ctx: &RunContext) -> Written<Withdrawn> {
        writer.withdraw(ctx, &self.id, self.reason.as_deref()).await
    }
}

/// A validated `contest`.
#[derive(Debug, Clone, PartialEq)]
pub struct Contest {
    claims: Vec<MemId>,
}

impl Contest {
    /// Says that `claims`, at least two distinct beliefs, cannot all hold.
    pub fn new(claims: Vec<MemId>) -> Input<Self> {
        no_blank_id("claims", &claims)?;
        rule("claims", validation::contest_refusal(&claims))?;
        Ok(Self { claims })
    }

    /// The contradiction a guest reports.
    pub fn parse(payload: &Value) -> Input<Self> {
        let fields = Fields::of(MemHostFn::Contest, payload)?;
        Self::new(fields.ids("claims")?)
    }

    /// Records the contradiction.
    pub async fn run(self, writer: &dyn LedgerWriter, ctx: &RunContext) -> Written<Contested> {
        writer.contest(ctx, &self.claims).await
    }
}

/// A validated `rests_on`.
#[derive(Debug, Clone, PartialEq)]
pub struct RestsOn {
    resting: MemId,
    assumptions: Vec<MemId>,
}

impl RestsOn {
    /// Says that `resting` assumes each of `assumptions`: at least one, distinct, and none
    /// of them `resting`.
    pub fn new(resting: MemId, assumptions: Vec<MemId>) -> Input<Self> {
        no_blank_id("resting", slice::from_ref(&resting))?;
        no_blank_id("assumptions", &assumptions)?;
        rule(
            "assumptions",
            validation::rests_on_refusal(&resting, &assumptions),
        )?;
        Ok(Self {
            resting,
            assumptions,
        })
    }

    /// The assumptions a guest declares.
    pub fn parse(payload: &Value) -> Input<Self> {
        let fields = Fields::of(MemHostFn::RestsOn, payload)?;
        Self::new(MemId(fields.text("resting")?), fields.ids("assumptions")?)
    }

    /// The belief that rests on the others.
    pub fn resting(&self) -> &MemId {
        &self.resting
    }

    /// Declares them, and returns each assumption with its edge.
    pub async fn run(
        self,
        writer: &dyn LedgerWriter,
        ctx: &RunContext,
    ) -> Written<Vec<(MemId, EdgeId)>> {
        writer.rests_on(ctx, &self.resting, &self.assumptions).await
    }
}

/// A validated `recall`.
#[derive(Debug, Clone, PartialEq)]
pub struct Recall(RecallRequest);

impl Recall {
    /// `req`, whose text may be blank only when it asks for a past time, where no text is
    /// compared.
    pub fn new(req: RecallRequest) -> Input<Self> {
        if req.as_of.is_none() && req.known_at.is_none() {
            not_blank("text", &req.text)?;
        }
        if req.max_chunks == 0 {
            return refuse("max_chunks", "max_chunks must be at least 1");
        }
        Ok(Self(req))
    }

    /// The recall a guest asks for.
    pub fn parse(payload: &Value) -> Input<Self> {
        let fields = Fields::of(MemHostFn::Recall, payload)?;
        Self::new(RecallRequest {
            text: fields.optional_text("text")?.unwrap_or_default(),
            as_of: fields.time("as_of")?,
            known_at: fields.time("known_at")?,
            max_chunks: fields
                .count("max_chunks")?
                .unwrap_or(DEFAULT_RECALL_MAX_CHUNKS),
            min_tier: fields.one_of("min_tier", Tier::ALL)?,
            edge_kind: fields.optional_text("edge_kind")?,
            exclude_contested: fields.flag("exclude_contested")?,
        })
    }

    /// Recalls, and has the run remember what came back.
    pub async fn run(self, reader: &dyn LedgerReader, ctx: &RunContext) -> Written<Vec<Chunk>> {
        reader.recall(ctx, self.0).await
    }

    /// Looks at the past without a record, for a reader that is not a run. A recall of the
    /// present is refused.
    pub async fn run_unrecorded(
        self,
        reader: &dyn LedgerReader,
        ctx: &RunContext,
    ) -> Written<Vec<Chunk>> {
        reader.recall_unrecorded(ctx, self.0).await
    }
}

/// Checks the payload of `mem.observations`, which takes no field.
#[doc(hidden)]
pub fn parse_observations(payload: &Value) -> Input<()> {
    Fields::of(MemHostFn::Observations, payload).map(drop)
}

/// The keys the payload of `func` may hold. `gecko.callExtension("mem", …)` reaches the host
/// without the checks of the guest's `mem` object, so the host refuses every other key: one
/// that is misspelt, and one that claims what the host stamps, as `run_id` or `actor` does.
#[doc(hidden)]
pub fn allowed_keys(func: MemHostFn) -> &'static [&'static str] {
    match func {
        MemHostFn::Observe => &["text", "event_time"],
        MemHostFn::Ingest => &["messages", "candidates", "visibility"],
        MemHostFn::Assert => &[
            "text",
            "evidence",
            "method",
            "confidence",
            "valid_from",
            "valid_to",
            "visibility",
            "proceed",
            "replaces",
        ],
        MemHostFn::End => &["id", "successor", "effective_at", "same_claim", "reason"],
        MemHostFn::Withdraw => &["id", "reason"],
        MemHostFn::Contest => &["claims"],
        MemHostFn::RestsOn => &["resting", "assumptions"],
        MemHostFn::Recall => &[
            "text",
            "as_of",
            "known_at",
            "max_chunks",
            "min_tier",
            "edge_kind",
            "exclude_contested",
        ],
        MemHostFn::Observations => &[],
    }
}

/// A JSON object of a request, read field by field. A field that is missing or `null` is
/// absent, and one of the wrong type is refused by name, never replaced by a default.
struct Fields<'a> {
    object: &'a Map<String, Value>,
    /// What a refusal puts before a key.
    at: Cow<'static, str>,
}

impl<'a> Fields<'a> {
    fn of(func: MemHostFn, payload: &'a Value) -> Input<Self> {
        Self::read(payload, "payload", allowed_keys(func), "")
    }

    fn of_successor(successor: &'a Value) -> Input<Self> {
        Self::read(successor, "successor", &DRAFT_KEYS, SUCCESSOR)
    }

    /// `value`, the object `what`, which may hold only `allowed` keys.
    fn read(
        value: &'a Value,
        what: &str,
        allowed: &[&str],
        at: impl Into<Cow<'static, str>>,
    ) -> Input<Self> {
        let at = at.into();
        let Some(object) = value.as_object() else {
            return refuse(
                what,
                format!("{what} must be an object, not {}", shown(value)),
            );
        };
        match object.keys().find(|key| !allowed.contains(&key.as_str())) {
            Some(key) => refuse(
                format!("{at}{key}"),
                format!(
                    "{what} does not accept the field {}; it accepts {}",
                    shown(&Value::String(key.clone())),
                    if allowed.is_empty() {
                        "none".to_string()
                    } else {
                        allowed.join(", ")
                    }
                ),
            ),
            None => Ok(Self { object, at }),
        }
    }

    fn present(&self, key: &str) -> Option<&'a Value> {
        self.object.get(key).filter(|value| !value.is_null())
    }

    /// The field `key` as `read` reads it, which takes only `expected`.
    fn typed<T>(
        &self,
        key: &str,
        expected: &str,
        read: impl FnOnce(&'a Value) -> Option<T>,
    ) -> Input<Option<T>> {
        let Some(value) = self.present(key) else {
            return Ok(None);
        };
        match read(value) {
            Some(read) => Ok(Some(read)),
            None => self.refuse(key, format!("must be {expected}, not {}", shown(value))),
        }
    }

    fn required<T>(&self, key: &str, value: Option<T>) -> Input<T> {
        value.map_or_else(|| self.refuse(key, "is required"), Ok)
    }

    /// Refuses the field `key` for being what `fault` says.
    fn refuse<T>(&self, key: &str, fault: impl std::fmt::Display) -> Input<T> {
        let field = format!("{}{key}", self.at);
        let message = format!("{field} {fault}");
        refuse(field, message)
    }

    fn optional_text(&self, key: &str) -> Input<Option<String>> {
        self.typed(key, "a string", |v| v.as_str().map(str::to_string))
    }

    fn text(&self, key: &str) -> Input<String> {
        let text = self.optional_text(key)?;
        self.required(key, text)
    }

    fn time(&self, key: &str) -> Input<Option<DateTime>> {
        self.typed(key, "an RFC 3339 time", |v| {
            let time = chrono::DateTime::parse_from_rfc3339(v.as_str()?).ok()?;
            Some(time.to_utc())
        })
    }

    fn flag(&self, key: &str) -> Input<bool> {
        Ok(self
            .typed(key, "true or false", Value::as_bool)?
            .unwrap_or(false))
    }

    fn count(&self, key: &str) -> Input<Option<usize>> {
        self.typed(key, "a whole number", |v| {
            whole_number(v).and_then(|n| usize::try_from(n).ok())
        })
    }

    /// The array `key` of objects, each of which may hold only `allowed` keys and is read by
    /// `read`.
    fn entries<T>(
        &self,
        key: &str,
        allowed: &[&str],
        read: impl Fn(&Fields<'a>) -> Input<T>,
    ) -> Input<Vec<T>> {
        let entries = self.typed(key, "an array", Value::as_array)?;
        let entries = self.required(key, entries)?;
        let read = |(i, entry)| {
            let what = format!("{}{key}[{i}]", self.at);
            read(&Fields::read(entry, &what, allowed, format!("{what}."))?)
        };
        entries.iter().enumerate().map(read).collect()
    }

    fn message(&self) -> Input<Message> {
        Ok(Message {
            text: self.text("text")?,
            author: self.optional_text("author")?,
            at: self.time("at")?,
        })
    }

    fn candidate(&self) -> Input<Candidate> {
        let from = self.typed("from", "an array of whole numbers", |v| {
            let places = v.as_array()?.iter();
            places
                .map(|place| usize::try_from(whole_number(place)?).ok())
                .collect()
        })?;
        Ok(Candidate {
            text: self.text("text")?,
            from: self.required("from", from)?,
            confidence: self.typed("confidence", "a number", Value::as_f64)?,
        })
    }

    fn optional_ids(&self, key: &str) -> Input<Option<Vec<MemId>>> {
        self.typed(key, "an array of id strings", |v| {
            v.as_array()?
                .iter()
                .map(|id| id.as_str().map(MemId::new))
                .collect()
        })
    }

    fn ids(&self, key: &str) -> Input<Vec<MemId>> {
        let ids = self.optional_ids(key)?;
        self.required(key, ids)
    }

    /// The field `key` as one of the names of `all`.
    fn one_of<T: KebabEnum, const N: usize>(&self, key: &str, all: [T; N]) -> Input<Option<T>> {
        let names: Vec<&str> = all.iter().map(KebabEnum::as_str).collect();
        let expected = format!("one of {}", names.join(", "));
        self.typed(key, &expected, |v| T::from_kebab(v.as_str()?))
    }

    fn draft(&self) -> Input<Draft> {
        Ok(Draft {
            text: self.text("text")?,
            method: self.one_of("method", Method::ALL)?,
            confidence: self.typed("confidence", "a number", Value::as_f64)?,
            evidence: self.optional_ids("evidence")?.unwrap_or_default(),
            valid_from: self.time("valid_from")?,
            valid_to: self.time("valid_to")?,
            visibility: self.one_of("visibility", Audience::ALL)?,
        })
    }
}
