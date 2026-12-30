//! The direct memory writes. Each runs as the configured actor with a `manual`
//! source and a person's authority, in a fresh memory session of its own, under a
//! shared hold on the database; the bodies carry no actor, source or run, so none can
//! be chosen by a client.

use axum::extract::State;
use chrono::{DateTime, Utc};
use gecko_runtime::{
    AssertOpts, AssertOutcome, Audience, BeliefDraft, Candidate, ContestOpts, ContestOutcome,
    EndOpts, EndOutcome, IngestOpts, IngestOutcome, KebabAudience, KebabMethod, KebabTier, Message,
    Method, ObserveOpts, ObserveOutcome, ProvenanceSource, RestsOnOpts, RestsOnOutcome, Tier,
    WithdrawOpts, WithdrawOutcome, kebab,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::db::WriteDb;
use crate::error::ApiError;
use crate::extract::{ApiJson, ApiQuery, ApiResult};
use crate::locks::{HoldGuard, HoldKind, Holder};
use crate::openapi::{ApiRouter, Op};
use crate::routes::{IdQuery, required_id, run_held};
use crate::state::AppState;

const TAG: &str = "memory";

/// Errors an episode write or an ingest, which name no id, can answer with.
const EPISODE_WRITE_ERRORS: [&str; 10] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "DATABASE_NOT_FOUND",
    "CONFLICT",
    "LEDGER_CONTENDED",
    "CONFIG_ERROR",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Errors a write through the semantic index that checks a belief's entrenchment
/// tier can answer with.
const TIERED_WRITE_ERRORS: [&str; 12] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "NOT_FOUND",
    "DATABASE_NOT_FOUND",
    "CONFLICT",
    "LEDGER_CONTENDED",
    "ENTRENCHMENT_VIOLATION",
    "CONFIG_ERROR",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Errors a contest, which never touches the semantic index, can answer with.
const CONTEST_ERRORS: [&str; 10] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "NOT_FOUND",
    "DATABASE_NOT_FOUND",
    "CONFLICT",
    "LEDGER_CONTENDED",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Errors a rests-on can answer with: a contest's, and the refusal of a resting belief
/// above the caller's tier.
const RESTS_ON_ERRORS: [&str; 11] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "NOT_FOUND",
    "DATABASE_NOT_FOUND",
    "CONFLICT",
    "LEDGER_CONTENDED",
    "ENTRENCHMENT_VIOLATION",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// An episode to record.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EpisodeBody {
    /// What happened.
    pub text: String,
    /// When it happened, RFC 3339; the time of the request when absent.
    pub event_time: Option<DateTime<Utc>>,
}

/// Messages, and the beliefs drawn from them.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IngestBody {
    /// What was said: 1 to 100 messages. Only those a written belief cites are stored.
    pub messages: Vec<MessageBody>,
    /// The beliefs drawn from them: 1 to 20.
    pub candidates: Vec<CandidateBody>,
    /// Who may see the beliefs and the messages they cite; private when absent.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabAudience>")]
    pub visibility: Option<Audience>,
}

/// One message.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageBody {
    /// What was said, stored word for word.
    pub text: String,
    /// Who said it, on one line.
    pub author: Option<String>,
    /// When it was said, RFC 3339; the time of the request when absent.
    pub at: Option<DateTime<Utc>>,
}

/// One belief drawn from the messages of an ingest. A model drew it, whoever sends it, so its
/// method is `llm-synthesis` and none is named.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CandidateBody {
    /// The belief.
    pub text: String,
    /// The places in `messages`, from 0, of those that say it: 1 to 20, each named once.
    pub from: Vec<usize>,
    /// How sure the writer is, from 0 to below 1.
    pub confidence: Option<f64>,
}

/// A belief to assert.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BeliefBody {
    /// The belief.
    pub text: String,
    /// How it came about; it sets the belief's entrenchment tier.
    #[serde(with = "kebab")]
    #[schemars(with = "KebabMethod")]
    pub method: Method,
    /// The memory ids it is derived from, observations included, each named once; empty
    /// when absent.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// How sure the writer is, in `[0, 1]`, and below 1 for `llm-synthesis`.
    pub confidence: Option<f64>,
    /// When it starts to hold, RFC 3339; the time of the request when absent.
    pub valid_from: Option<DateTime<Utc>>,
    /// When it stops holding, RFC 3339.
    pub valid_to: Option<DateTime<Utc>>,
    /// Who may see it; private when absent.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabAudience>")]
    pub visibility: Option<Audience>,
    /// Write it also beside a belief that says nearly the same. False when absent. Not
    /// together with `replaces`.
    #[serde(default)]
    pub proceed: bool,
    /// The belief this one corrects, which ends with this one as its successor.
    pub replaces: Option<String>,
}

/// A new belief that succeeds an ended one.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SuccessorBody {
    /// The new belief.
    pub text: String,
    /// How it came about; it sets its tier, which is never below the ended belief's.
    #[serde(with = "kebab")]
    #[schemars(with = "KebabMethod")]
    pub method: Method,
    /// How sure the writer is, in `[0, 1]`, and below 1 for `llm-synthesis`.
    pub confidence: Option<f64>,
    /// The memory ids it is derived from, observations included, each named once; empty
    /// when absent.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// When it starts to hold, RFC 3339; with `effective_at` it must equal that. When
    /// both bounds are absent, the successor holds from `effective_at` on, or without
    /// one for the ended belief's own window.
    pub valid_from: Option<DateTime<Utc>>,
    /// When it stops holding, RFC 3339. Given alone, the window starts at
    /// `effective_at`, or at the time of the request without one.
    pub valid_to: Option<DateTime<Utc>>,
    /// Who may see it; the ended belief's when absent. A team belief has no private
    /// successor.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabAudience>")]
    pub visibility: Option<Audience>,
}

/// The ending of the belief named by `?id=`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EndBody {
    /// Why it ends.
    pub reason: Option<String>,
    /// Until when it holds, RFC 3339. When absent, the belief is ended as never having
    /// held.
    pub effective_at: Option<DateTime<Utc>>,
    /// A new belief to replace it: a correction, or with `effective_at` what holds from
    /// then on.
    pub successor: Option<SuccessorBody>,
    /// The successor makes the same claim as the ended belief, for example at a higher
    /// tier. It then rests on each assumption of the ended one that the caller can see.
    /// Requires `successor` and no `effective_at`. The server takes the caller's word: it
    /// does not compare the texts. False when absent.
    #[serde(default)]
    pub same_claim: bool,
    /// The most entrenched tier to end; a belief above it is refused with nothing
    /// written. No cap when absent.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabTier>")]
    pub max_entrenchment: Option<Tier>,
}

/// The withdrawal of the edge or anomaly named by `?id=`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WithdrawBody {
    /// Why it is withdrawn.
    pub reason: Option<String>,
}

/// Claims that cannot all hold.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnomalyBody {
    /// At least two distinct belief ids.
    pub claims: Vec<String>,
}

/// The assumptions a belief rests on.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RestsOnBody {
    /// The belief that rests.
    pub resting: String,
    /// What it rests on: at least one distinct id, none of them `resting`.
    pub assumptions: Vec<String>,
}

/// Adds the memory write routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.post(
        "/api/v1/db/{db}/memory/episodes",
        Op {
            id: "observe",
            summary: "Record an episode",
            tag: TAG,
            errors: &EPISODE_WRITE_ERRORS,
        },
        observe,
    )
    .post(
        "/api/v1/db/{db}/memory/ingest",
        Op {
            id: "ingest",
            summary: "Write the beliefs drawn from messages, each with the messages it cites, \
                      unless there are beliefs nearly the same in text",
            tag: TAG,
            errors: &EPISODE_WRITE_ERRORS,
        },
        ingest,
    )
    .post(
        "/api/v1/db/{db}/memory/beliefs",
        Op {
            id: "assertBelief",
            summary: "Write a belief, or answer with the beliefs that already say nearly \
                      the same",
            tag: TAG,
            errors: &TIERED_WRITE_ERRORS,
        },
        assert,
    )
    .post(
        "/api/v1/db/{db}/memory/end",
        Op {
            id: "endBelief",
            summary: "End a belief, with or without a successor, and list the beliefs \
                      that directly depended on it",
            tag: TAG,
            errors: &TIERED_WRITE_ERRORS,
        },
        end,
    )
    .post(
        "/api/v1/db/{db}/memory/withdraw",
        Op {
            id: "withdraw",
            summary: "Make an ending, a rests-on or a contradiction stop counting, by its \
                      edge id or its anomaly",
            tag: TAG,
            errors: &TIERED_WRITE_ERRORS,
        },
        withdraw,
    )
    .post(
        "/api/v1/db/{db}/memory/anomalies",
        Op {
            id: "contestBeliefs",
            summary: "Open an anomaly over beliefs that cannot all hold",
            tag: TAG,
            errors: &CONTEST_ERRORS,
        },
        contest,
    )
    .post(
        "/api/v1/db/{db}/memory/rests-on",
        Op {
            id: "restsOn",
            summary: "Record the assumptions a belief rests on",
            tag: TAG,
            errors: &RESTS_ON_ERRORS,
        },
        rests_on,
    )
}

/// A shared memory-write hold on `db`, or `409 CONFLICT`.
fn hold(state: &AppState, db: &WriteDb) -> Result<HoldGuard, ApiError> {
    state
        .locks
        .try_shared(db.0.name(), Holder::request(HoldKind::MemoryWrite))
        .map_err(ApiError::from)
}

async fn observe(
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<EpisodeBody>,
) -> ApiResult<ObserveOutcome> {
    let guard = hold(&state, &db)?;
    let opts = ObserveOpts {
        text: body.text,
        event_time: body.event_time,
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.observe(opts).await }).await
}

async fn ingest(
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<IngestBody>,
) -> ApiResult<IngestOutcome> {
    let guard = hold(&state, &db)?;
    let messages = body.messages.into_iter().map(|message| Message {
        text: message.text,
        author: message.author,
        at: message.at,
    });
    let candidates = body.candidates.into_iter().map(|candidate| Candidate {
        text: candidate.text,
        from: candidate.from,
        confidence: candidate.confidence,
    });
    let opts = IngestOpts {
        messages: messages.collect(),
        candidates: candidates.collect(),
        visibility: body.visibility,
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.ingest(opts).await }).await
}

async fn assert(
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<BeliefBody>,
) -> ApiResult<AssertOutcome> {
    let guard = hold(&state, &db)?;
    let opts = AssertOpts {
        draft: BeliefDraft {
            text: body.text,
            method: Some(body.method),
            evidence: body.evidence,
            confidence: body.confidence,
            valid_from: body.valid_from,
            valid_to: body.valid_to,
            visibility: body.visibility,
        },
        proceed: body.proceed,
        replaces: body.replaces,
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.assert(opts).await }).await
}

async fn end(
    State(state): State<AppState>,
    db: WriteDb,
    ApiQuery(q): ApiQuery<IdQuery>,
    ApiJson(body): ApiJson<EndBody>,
) -> ApiResult<EndOutcome> {
    let id = required_id(&q.id)?.to_string();
    let guard = hold(&state, &db)?;
    let opts = EndOpts {
        id,
        reason: body.reason,
        effective_at: body.effective_at,
        successor: body.successor.map(|s| BeliefDraft {
            text: s.text,
            method: Some(s.method),
            evidence: s.evidence,
            confidence: s.confidence,
            valid_from: s.valid_from,
            valid_to: s.valid_to,
            visibility: s.visibility,
        }),
        same_claim: body.same_claim,
        max_entrenchment: body.max_entrenchment,
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.end(opts).await }).await
}

async fn withdraw(
    State(state): State<AppState>,
    db: WriteDb,
    ApiQuery(q): ApiQuery<IdQuery>,
    ApiJson(body): ApiJson<WithdrawBody>,
) -> ApiResult<WithdrawOutcome> {
    let id = required_id(&q.id)?.to_string();
    let guard = hold(&state, &db)?;
    let opts = WithdrawOpts {
        id,
        reason: body.reason,
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.withdraw(opts).await }).await
}

async fn contest(
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<AnomalyBody>,
) -> ApiResult<ContestOutcome> {
    let guard = hold(&state, &db)?;
    let opts = ContestOpts {
        claims: body.claims,
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.contest(opts).await }).await
}

async fn rests_on(
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<RestsOnBody>,
) -> ApiResult<RestsOnOutcome> {
    let guard = hold(&state, &db)?;
    let opts = RestsOnOpts {
        resting: body.resting,
        assumptions: body.assumptions,
        source: ProvenanceSource::Manual,
    };
    let session = db.session();
    run_held(guard, async move { session.rests_on(opts).await }).await
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn op(path: &str) -> Value {
        crate::openapi().as_json()["paths"][path]["post"].clone()
    }

    #[test]
    fn the_writes_take_no_view_as_and_name_their_bodies() {
        for (path, body) in [
            ("/api/v1/db/{db}/memory/episodes", "EpisodeBody"),
            ("/api/v1/db/{db}/memory/ingest", "IngestBody"),
            ("/api/v1/db/{db}/memory/beliefs", "BeliefBody"),
            ("/api/v1/db/{db}/memory/end", "EndBody"),
            ("/api/v1/db/{db}/memory/withdraw", "WithdrawBody"),
            ("/api/v1/db/{db}/memory/anomalies", "AnomalyBody"),
            ("/api/v1/db/{db}/memory/rests-on", "RestsOnBody"),
        ] {
            let write = op(path);
            let params = write["parameters"].as_array().unwrap();
            assert!(
                !params.iter().any(|p| p["name"] == "view_as"),
                "{path}: {write}"
            );
            assert_eq!(
                write["requestBody"]["content"]["application/json"]["schema"],
                json!({"$ref": format!("#/components/schemas/{body}")}),
                "{path}"
            );
        }
        for path in [
            "/api/v1/db/{db}/memory/end",
            "/api/v1/db/{db}/memory/withdraw",
        ] {
            let write = op(path);
            let id = write["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["name"] == "id")
                .unwrap_or_else(|| panic!("{path}: {write}"));
            assert_eq!(id["required"], true, "{path}");
        }
    }

    /// catches: a route that writes, now or later, and does not tell its clients to expect a
    /// lost race for the ledger. A recall writes too: it records what it returned.
    #[test]
    fn every_memory_and_cyber_write_documents_contention() {
        let doc = crate::openapi().as_json().clone();
        let mut writes = Vec::new();
        for (path, item) in doc["paths"].as_object().unwrap() {
            let ledger = path.contains("/memory/") || path.contains("/cyber/");
            let answers = &item["post"]["responses"];
            // The sync jobs answer 202, before they write.
            if !ledger || answers["200"].is_null() {
                continue;
            }
            let conflict = answers["409"]["description"].as_str().unwrap_or_default();
            assert!(conflict.contains("LEDGER_CONTENDED"), "{path}: {conflict}");
            writes.push(path);
        }
        let cyber = if cfg!(feature = "cyber") { 6 } else { 0 };
        assert_eq!(writes.len(), 8 + cyber, "{writes:?}");
    }

    #[test]
    fn the_write_bodies_spell_their_enums_in_kebab_case() {
        let doc = crate::openapi().as_json().clone();
        let schemas = &doc["components"]["schemas"];
        let method = &schemas["BeliefBody"]["properties"]["method"]["enum"];
        assert!(
            method
                .as_array()
                .unwrap()
                .contains(&json!("human-assertion")),
            "{method}"
        );
        assert_eq!(schemas["BeliefBody"]["required"], json!(["text", "method"]));
        let tiers = &schemas["EndBody"]["properties"]["max_entrenchment"]["enum"];
        assert!(
            tiers.as_array().unwrap().contains(&json!("user-stated")),
            "{tiers}"
        );
        for body in [
            "EpisodeBody",
            "BeliefBody",
            "SuccessorBody",
            "EndBody",
            "WithdrawBody",
            "AnomalyBody",
            "RestsOnBody",
        ] {
            assert_eq!(schemas[body]["additionalProperties"], false, "{body}");
        }
    }
}
