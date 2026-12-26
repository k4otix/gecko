//! The direct memory writes. Each runs as the configured actor with a `manual`
//! source, in a fresh memory session of its own, under a shared hold on the
//! database; the bodies carry no actor or source, so neither can be chosen by a
//! client.

use axum::extract::State;
use chrono::{DateTime, Utc};
use gecko_runtime::{
    ContestOpts, ContestOutcome, DerivationMethod, DeriveOpts, DeriveOutcome, Entrenchment,
    KebabDerivationMethod, KebabEntrenchment, KebabVisibility, ProvenanceSource, RememberOpts,
    RememberOutcome, RestsOnOpts, RestsOnOutcome, RetractOpts, RetractOutcome, SupersedeMode,
    SupersedeOpts, SupersedeOutcome, Visibility, kebab,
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

/// Errors an episode write, which names no id, can answer with.
const EPISODE_WRITE_ERRORS: [&str; 9] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "DATABASE_NOT_FOUND",
    "CONFLICT",
    "CONFIG_ERROR",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Errors a write through the semantic index that names ids can answer with.
const INDEXED_WRITE_ERRORS: [&str; 10] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "NOT_FOUND",
    "DATABASE_NOT_FOUND",
    "CONFLICT",
    "CONFIG_ERROR",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Errors a write through the semantic index that checks a belief's entrenchment
/// tier can answer with.
const TIERED_WRITE_ERRORS: [&str; 11] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "NOT_FOUND",
    "DATABASE_NOT_FOUND",
    "CONFLICT",
    "ENTRENCHMENT_VIOLATION",
    "CONFIG_ERROR",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Errors a write that never touches the semantic index can answer with.
const GRAPH_WRITE_ERRORS: [&str; 9] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "NOT_FOUND",
    "DATABASE_NOT_FOUND",
    "CONFLICT",
    "SCHEMA_MISSING",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// An episode to remember.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EpisodeBody {
    /// What happened.
    pub text: String,
    /// When it happened, RFC 3339; the time of the request when absent.
    pub event_time: Option<DateTime<Utc>>,
}

/// A belief to derive.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BeliefBody {
    /// The belief.
    pub text: String,
    /// The memory ids it is derived from, each named once; empty when absent.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// How it was derived; it sets the belief's entrenchment tier.
    #[serde(with = "kebab")]
    #[schemars(with = "KebabDerivationMethod")]
    pub method: DerivationMethod,
    /// How sure the writer is, in `[0, 1]`.
    pub confidence: Option<f64>,
    /// When it starts to hold, RFC 3339; the time of the request when absent.
    pub valid_from: Option<DateTime<Utc>>,
    /// When it stops holding, RFC 3339.
    pub valid_to: Option<DateTime<Utc>>,
    /// Who may see it; private when absent.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabVisibility>")]
    pub visibility: Option<Visibility>,
}

/// A belief replacing the one named by `?id=`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SupersedeBody {
    /// The new belief.
    pub text: String,
    /// Why the old belief is replaced.
    pub reason: Option<String>,
    /// How sure the writer is, in `[0, 1]`.
    pub confidence: Option<f64>,
    /// When the new belief starts to hold, RFC 3339.
    pub valid_from: Option<DateTime<Utc>>,
    /// When it stops holding, RFC 3339.
    pub valid_to: Option<DateTime<Utc>>,
    /// `world-change`: the old belief held until the new one starts; `correction`:
    /// the old belief never held.
    pub mode: SupersedeMode,
    /// The new belief's tier, never below the old one's; the old one's when absent.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabEntrenchment>")]
    pub entrenchment: Option<Entrenchment>,
    /// Who may see the new belief; the old one's when absent. A team or shared
    /// belief cannot be replaced by a private one: retract it instead.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabVisibility>")]
    pub visibility: Option<Visibility>,
    /// The new belief makes the same claim as the old one, for example at a higher tier. It
    /// then rests on each assumption of the old one that the caller can see, and retracting
    /// it reports what depends on the old one. Requires mode `correction`. The server takes
    /// the caller's word: it does not compare the texts. False when absent.
    #[serde(default)]
    pub same_claim: bool,
}

/// The retraction of the belief named by `?id=`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetractBody {
    /// Why it is withdrawn.
    pub reason: Option<String>,
    /// The most entrenched tier to retract; a belief above it is refused with
    /// nothing written. No cap when absent.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabEntrenchment>")]
    pub max_entrenchment: Option<Entrenchment>,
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
            id: "rememberEpisode",
            summary: "Record an episode",
            tag: TAG,
            errors: &EPISODE_WRITE_ERRORS,
        },
        remember,
    )
    .post(
        "/api/v1/db/{db}/memory/beliefs",
        Op {
            id: "deriveBelief",
            summary: "Derive a belief from evidence",
            tag: TAG,
            errors: &INDEXED_WRITE_ERRORS,
        },
        derive,
    )
    .post(
        "/api/v1/db/{db}/memory/supersede",
        Op {
            id: "supersedeBelief",
            summary: "Replace a belief with a new one",
            tag: TAG,
            errors: &TIERED_WRITE_ERRORS,
        },
        supersede,
    )
    .post(
        "/api/v1/db/{db}/memory/retract",
        Op {
            id: "retractBelief",
            summary: "Withdraw a belief and list the current beliefs resting on it",
            tag: TAG,
            errors: &TIERED_WRITE_ERRORS,
        },
        retract,
    )
    .post(
        "/api/v1/db/{db}/memory/anomalies",
        Op {
            id: "contestBeliefs",
            summary: "Open an anomaly over beliefs that cannot all hold",
            tag: TAG,
            errors: &GRAPH_WRITE_ERRORS,
        },
        contest,
    )
    .post(
        "/api/v1/db/{db}/memory/rests-on",
        Op {
            id: "restsOn",
            summary: "Record the assumptions a belief rests on",
            tag: TAG,
            errors: &GRAPH_WRITE_ERRORS,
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

async fn remember(
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<EpisodeBody>,
) -> ApiResult<RememberOutcome> {
    let guard = hold(&state, &db)?;
    let opts = RememberOpts {
        text: body.text,
        event_time: body.event_time,
        source: ProvenanceSource::Manual,
    };
    let session = db.0.mem_session();
    run_held(guard, async move { session.remember(opts).await }).await
}

async fn derive(
    State(state): State<AppState>,
    db: WriteDb,
    ApiJson(body): ApiJson<BeliefBody>,
) -> ApiResult<DeriveOutcome> {
    let guard = hold(&state, &db)?;
    let opts = DeriveOpts {
        text: body.text,
        evidence: body.evidence,
        method: body.method,
        confidence: body.confidence,
        valid_from: body.valid_from,
        valid_to: body.valid_to,
        visibility: body.visibility,
        source: ProvenanceSource::Manual,
    };
    let session = db.0.mem_session();
    run_held(guard, async move { session.derive(opts).await }).await
}

async fn supersede(
    State(state): State<AppState>,
    db: WriteDb,
    ApiQuery(q): ApiQuery<IdQuery>,
    ApiJson(body): ApiJson<SupersedeBody>,
) -> ApiResult<SupersedeOutcome> {
    let old = required_id(&q.id)?.to_string();
    let guard = hold(&state, &db)?;
    let opts = SupersedeOpts {
        old,
        text: body.text,
        reason: body.reason,
        confidence: body.confidence,
        valid_from: body.valid_from,
        valid_to: body.valid_to,
        mode: body.mode,
        tier: body.entrenchment.map_or(
            gecko_runtime::SupersedeTier::Inherit,
            gecko_runtime::SupersedeTier::Entrenchment,
        ),
        visibility: body.visibility,
        same_claim: body.same_claim,
        source: ProvenanceSource::Manual,
    };
    let session = db.0.mem_session();
    run_held(guard, async move {
        // The route names the old belief `id`.
        session
            .supersede(opts)
            .await
            .map_err(|e| e.with_field_renamed("old", "id"))
    })
    .await
}

async fn retract(
    State(state): State<AppState>,
    db: WriteDb,
    ApiQuery(q): ApiQuery<IdQuery>,
    ApiJson(body): ApiJson<RetractBody>,
) -> ApiResult<RetractOutcome> {
    let id = required_id(&q.id)?.to_string();
    let guard = hold(&state, &db)?;
    let opts = RetractOpts {
        id,
        reason: body.reason,
        max_entrenchment: body.max_entrenchment,
        source: ProvenanceSource::Manual,
    };
    let session = db.0.mem_session();
    run_held(guard, async move { session.retract(opts).await }).await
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
    let session = db.0.mem_session();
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
    let session = db.0.mem_session();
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
            ("/api/v1/db/{db}/memory/beliefs", "BeliefBody"),
            ("/api/v1/db/{db}/memory/supersede", "SupersedeBody"),
            ("/api/v1/db/{db}/memory/retract", "RetractBody"),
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
            "/api/v1/db/{db}/memory/supersede",
            "/api/v1/db/{db}/memory/retract",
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
        for (body, field) in [
            ("RetractBody", "max_entrenchment"),
            ("SupersedeBody", "entrenchment"),
        ] {
            let tiers = &schemas[body]["properties"][field]["enum"];
            assert!(
                tiers.as_array().unwrap().contains(&json!("user-stated")),
                "{body}: {tiers}"
            );
        }
        let modes: Vec<&Value> = schemas["SupersedeMode"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| &m["const"])
            .collect();
        assert_eq!(modes, [&json!("world-change"), &json!("correction")]);
        for body in [
            "EpisodeBody",
            "BeliefBody",
            "SupersedeBody",
            "RetractBody",
            "AnomalyBody",
            "RestsOnBody",
        ] {
            assert_eq!(schemas[body]["additionalProperties"], false, "{body}");
        }
    }
}
