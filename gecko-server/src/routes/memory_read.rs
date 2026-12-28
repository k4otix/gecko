//! The belief read routes and recall. Each reads as `view_as` when given, except a
//! present-state recall, which records its retrieval and so runs only as the
//! configured actor.

use std::num::NonZeroUsize;

use axum::extract::State;
use chrono::{DateTime, Utc};
use gecko_runtime::{
    ActorName, Audience, BeliefCard, BeliefListOpts, BeliefListOutcome, BeliefState,
    BlastRadiusPreview, Cited, KebabAudience, KebabBeliefState, KebabTier, ProvenanceOpts,
    ProvenanceOutcome, ProvenanceSource, RecallOpts, RecallOutcome, Surface, Tier, kebab,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::db::ReadDb;
use crate::error::ApiError;
use crate::extract::{ApiJson, ApiQuery, ApiResult};
use crate::locks::{HoldKind, Holder};
use crate::openapi::{ApiRouter, Op};
use crate::routes::{GRAPH_READ_ERRORS, ID_READ_ERRORS, IdQuery, required_id, run_held};
use crate::state::AppState;

const TAG: &str = "memory";

/// What a belief list page asks for. Every filter is optional and they combine
/// with AND.
#[derive(Deserialize, JsonSchema)]
pub struct BeliefListQuery {
    /// The belief's state, by the ending in force.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabBeliefState>")]
    pub state: Option<BeliefState>,
    /// `true`: a contradiction over the belief has another claim the actor can see.
    pub contested: Option<bool>,
    /// Exactly this entrenchment tier.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabTier>")]
    pub entrenchment: Option<Tier>,
    /// This entrenchment tier or a higher one.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabTier>")]
    pub min_tier: Option<Tier>,
    /// Beliefs with an edge of this relation, which an extension defines
    /// (`technique-detection`, for example); one the database lacks is refused.
    pub edge_kind: Option<String>,
    /// Beliefs that cite, directly, an item of this kind that the actor can see: `episode`
    /// for those drawn from messages.
    pub cites: Option<Cited>,
    /// `true`: each row has the `messages` its belief cites and the actor can see, in the
    /// order they were said, and a count of its `other_sources`.
    #[serde(default)]
    pub messages: bool,
    /// Beliefs this actor owns; visibility still applies.
    pub owner: Option<String>,
    /// The belief's visibility.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabAudience>")]
    pub visibility: Option<Audience>,
    /// World time, RFC 3339: beliefs that held then.
    pub as_of: Option<DateTime<Utc>>,
    /// Recorded time, RFC 3339: beliefs as the system knew them then.
    pub known_at: Option<DateTime<Utc>>,
    /// The page size, at most 100; the runtime's default when absent.
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// Whose provenance to walk, and how far.
#[derive(Deserialize, JsonSchema)]
pub struct ProvenanceQuery {
    /// The belief's id.
    pub id: String,
    /// Derivation hops, at most 32; 0 is the belief alone. The runtime's default
    /// when absent.
    pub max_depth: Option<usize>,
    /// Nodes, counting the belief, at most 500. The runtime's default when absent.
    pub max_nodes: Option<NonZeroUsize>,
}

/// What to recall. With neither `as_of` nor `known_at` it is a present-state
/// recall, which needs `text`, records its retrieval and refuses `view_as`; with
/// either it is a temporal recall, which reads the beliefs held at that time,
/// ignores `text` and records nothing. The filters combine with AND.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecallBody {
    /// What to recall; required for a present-state recall. Beliefs rank by similarity to it
    /// when semantic recall is enabled, and by the words and identifiers of it they contain. One
    /// that contains an identifier, such as a CVE id, an IP address, a hash, a path or a
    /// function name, is recalled whatever its similarity.
    pub text: Option<String>,
    /// World time, RFC 3339: recall what held then.
    pub as_of: Option<DateTime<Utc>>,
    /// Recorded time, RFC 3339: recall what the system believed then.
    pub known_at: Option<DateTime<Utc>>,
    /// The most chunks to return, at most 100; 8 when absent.
    pub max_chunks: Option<NonZeroUsize>,
    /// Only beliefs of this entrenchment tier or a higher one.
    #[serde(default, with = "kebab::option")]
    #[schemars(with = "Option<KebabTier>")]
    pub min_tier: Option<Tier>,
    /// Only beliefs with an edge of this relation, which an extension defines; one the
    /// database lacks is refused.
    pub edge_kind: Option<String>,
    /// Leaves out a belief that is contested as the actor sees it. False when absent.
    #[serde(default)]
    pub exclude_contested: bool,
}

/// Adds the belief read and recall routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.get(
        "/api/v1/db/{db}/memory/beliefs",
        Op {
            id: "listBeliefs",
            summary: "One page of the beliefs the actor can see, newest first",
            tag: TAG,
            errors: &GRAPH_READ_ERRORS,
        },
        belief_list,
    )
    .get(
        "/api/v1/db/{db}/memory/belief",
        Op {
            id: "getBelief",
            summary: "One belief's card: its row, validity intervals, ending, what it \
                      replaced and its support",
            tag: TAG,
            errors: &ID_READ_ERRORS,
        },
        belief_card,
    )
    .get(
        "/api/v1/db/{db}/memory/provenance",
        Op {
            id: "beliefProvenance",
            summary: "Why a belief is believed: its derivations, origins and retrievals",
            tag: TAG,
            errors: &ID_READ_ERRORS,
        },
        provenance,
    )
    .get(
        "/api/v1/db/{db}/memory/blast-radius",
        Op {
            id: "beliefBlastRadius",
            summary: "What ending a belief would undermine, directly or through others, \
                      without ending it",
            tag: TAG,
            errors: &ID_READ_ERRORS,
        },
        blast_radius,
    )
    .post(
        "/api/v1/db/{db}/memory/recall",
        Op {
            id: "recall",
            summary: "Recall memories by text, or as of a past time; stage the embedding \
                      model with the model fetch route first, since a cold model load \
                      can take seconds",
            tag: TAG,
            errors: &[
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
            ],
        },
        recall,
    )
}

async fn belief_list(
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<BeliefListQuery>,
) -> ApiResult<BeliefListOutcome> {
    let owner = q
        .owner
        .map(ActorName::try_from)
        .transpose()
        .map_err(|e| ApiError::invalid_input("owner", e.to_string()))?;
    let opts = BeliefListOpts {
        state: q.state,
        contested: q.contested,
        entrenchment: q.entrenchment,
        min_tier: q.min_tier,
        edge_kind: q.edge_kind,
        cites: q.cites,
        messages: q.messages,
        owner,
        visibility: q.visibility,
        as_of: q.as_of,
        known_at: q.known_at,
        limit: q.limit,
        cursor: q.cursor,
    };
    Ok(ApiJson(db.belief_list(opts).await?))
}

async fn belief_card(
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<IdQuery>,
) -> ApiResult<BeliefCard> {
    Ok(ApiJson(db.belief_card(required_id(&q.id)?).await?))
}

async fn provenance(
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<ProvenanceQuery>,
) -> ApiResult<ProvenanceOutcome> {
    let id = required_id(&q.id)?.to_string();
    let opts = ProvenanceOpts {
        id,
        max_depth: q.max_depth,
        max_nodes: q.max_nodes,
    };
    Ok(ApiJson(db.provenance(opts).await?))
}

async fn blast_radius(
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<IdQuery>,
) -> ApiResult<BlastRadiusPreview> {
    Ok(ApiJson(db.blast_radius_preview(required_id(&q.id)?).await?))
}

async fn recall(
    State(state): State<AppState>,
    ReadDb { db, view_as }: ReadDb,
    ApiJson(body): ApiJson<RecallBody>,
) -> ApiResult<RecallOutcome> {
    let opts = RecallOpts {
        text: body.text,
        as_of: body.as_of,
        known_at: body.known_at,
        max_chunks: body.max_chunks,
        min_tier: body.min_tier,
        edge_kind: body.edge_kind,
        exclude_contested: body.exclude_contested,
        source: ProvenanceSource::Manual,
    };
    // A temporal recall writes nothing, so it takes no hold and reads as `view_as`.
    if opts.is_temporal() {
        return Ok(ApiJson(db.recall(Surface::Http, opts).await?));
    }
    if view_as.is_some() {
        return Err(ApiError::invalid_input(
            "view_as",
            "a present-state recall records its retrieval as the configured actor and \
             does not accept view_as; set as_of or known_at for a temporal recall",
        ));
    }
    let guard = state
        .locks
        .try_shared(db.name(), Holder::request(HoldKind::Recall))?;
    run_held(guard, async move { db.recall(Surface::Http, opts).await }).await
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn op(path: &str, method: &str) -> Value {
        crate::openapi().as_json()["paths"][path][method].clone()
    }

    fn param<'a>(op: &'a Value, name: &str) -> &'a Value {
        op["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name)
            .unwrap_or_else(|| panic!("no parameter {name} in {op}"))
    }

    #[test]
    fn the_belief_list_documents_its_filters_in_kebab_case() {
        let list = op("/api/v1/db/{db}/memory/beliefs", "get");
        for name in [
            "view_as",
            "state",
            "contested",
            "entrenchment",
            "min_tier",
            "edge_kind",
            "cites",
            "messages",
            "owner",
            "visibility",
            "as_of",
            "known_at",
            "limit",
            "cursor",
        ] {
            assert_eq!(param(&list, name)["in"], "query", "{name}");
        }
        assert!(
            param(&list, "entrenchment")["schema"]
                .to_string()
                .contains("user-stated"),
            "{list}"
        );
    }

    #[test]
    fn the_memory_reads_accept_view_as_and_recall_takes_a_body() {
        for path in [
            "/api/v1/db/{db}/memory/belief",
            "/api/v1/db/{db}/memory/provenance",
            "/api/v1/db/{db}/memory/blast-radius",
        ] {
            let read = op(path, "get");
            assert_eq!(param(&read, "id")["required"], true, "{path}");
            assert_eq!(param(&read, "view_as")["required"], false, "{path}");
        }
        let recall = op("/api/v1/db/{db}/memory/recall", "post");
        assert_eq!(param(&recall, "view_as")["required"], false);
        assert_eq!(
            recall["requestBody"]["content"]["application/json"]["schema"],
            json!({"$ref": "#/components/schemas/RecallBody"})
        );
    }
}
