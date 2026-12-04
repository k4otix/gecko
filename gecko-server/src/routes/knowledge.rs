//! The knowledge read routes: a database's bundles, its concepts and their detail,
//! and its live schema text.

use std::num::NonZeroUsize;

use gecko_runtime::{
    BundleListOutcome, ConceptDetail, ConceptListOpts, ConceptListOutcome, SchemaOutcome,
    TrustTierFilter,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::db::{PlainDb, ReadDb};
use crate::extract::{ApiJson, ApiQuery, ApiResult};
use crate::openapi::{ApiRouter, Op};
use crate::routes::{IdQuery, required_id};

const TAG: &str = "knowledge";

/// Errors every knowledge read can answer with.
const READ_ERRORS: [&str; 5] = [
    "INVALID_INPUT",
    "DATABASE_NOT_FOUND",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Errors the concept detail read can answer with.
const CONCEPT_ERRORS: [&str; 6] = [
    "INVALID_INPUT",
    "DATABASE_NOT_FOUND",
    "NOT_FOUND",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// What a concept list page asks for. Every filter is optional and they combine
/// with AND.
#[derive(Deserialize, JsonSchema)]
pub struct ConceptListQuery {
    /// Only the concepts this bundle contains; must not be blank.
    pub bundle: Option<String>,
    /// Only the concepts with this OKF `type`, exactly; must not be blank.
    #[serde(rename = "type")]
    pub concept_type: Option<String>,
    /// Only the concepts with this tag, exactly; must not be blank.
    pub tag: Option<String>,
    /// Only the concepts with this trust tier; `unverified` also matches a concept
    /// with none, since absence means unverified.
    pub trust_tier: Option<TrustTierFilter>,
    /// Only the concepts with this OKF status, exactly; `stable` also matches a
    /// concept with none, since absence means stable. Must not be blank.
    pub okf_status: Option<String>,
    /// `true`: only the concepts whose `stale_after` is at or before now; `false`:
    /// only those with no `stale_after` or one after now.
    pub stale: Option<bool>,
    /// Whether the concept has a code block that is not all whitespace.
    pub has_program: Option<bool>,
    /// `true`: retired concepts only; `false`: live concepts only; both when absent.
    pub retired: Option<bool>,
    /// The page size, at most 200; 50 when absent.
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page; must not be blank.
    pub cursor: Option<String>,
}

/// Adds the knowledge read routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.get(
        "/api/v0/db/{db}/bundles",
        Op {
            id: "listBundles",
            summary: "Every bundle synced into the database, by name, with its concept counts",
            tag: TAG,
            errors: &READ_ERRORS,
        },
        bundles,
    )
    .get(
        "/api/v0/db/{db}/concepts",
        Op {
            id: "listConcepts",
            summary: "One page of concepts, in concept id order, without body or code",
            tag: TAG,
            errors: &READ_ERRORS,
        },
        concepts,
    )
    .get(
        "/api/v0/db/{db}/concept",
        Op {
            id: "getConcept",
            summary: "One concept in full, retired or not, with the linked beliefs the \
                      actor can see",
            tag: TAG,
            errors: &CONCEPT_ERRORS,
        },
        concept,
    )
    .get(
        "/api/v0/db/{db}/schema",
        Op {
            id: "getSchema",
            summary: "The database's live TypeQL schema, `@doc` annotations and functions \
                      included",
            tag: TAG,
            errors: &READ_ERRORS,
        },
        schema,
    )
}

async fn bundles(PlainDb(db): PlainDb) -> ApiResult<BundleListOutcome> {
    Ok(ApiJson(db.bundles().await?))
}

async fn concepts(
    PlainDb(db): PlainDb,
    ApiQuery(q): ApiQuery<ConceptListQuery>,
) -> ApiResult<ConceptListOutcome> {
    let opts = ConceptListOpts {
        bundle: q.bundle,
        concept_type: q.concept_type,
        tag: q.tag,
        trust_tier: q.trust_tier,
        okf_status: q.okf_status,
        stale: q.stale,
        has_program: q.has_program,
        retired: q.retired,
        limit: q.limit,
        cursor: q.cursor,
    };
    Ok(ApiJson(db.concept_list(opts).await?))
}

async fn concept(
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<IdQuery>,
) -> ApiResult<ConceptDetail> {
    Ok(ApiJson(db.concept(required_id(&q.id)?).await?))
}

async fn schema(PlainDb(db): PlainDb) -> ApiResult<SchemaOutcome> {
    Ok(ApiJson(db.schema_text().await?))
}
