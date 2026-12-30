//! Playbook discovery routes.

use std::num::NonZeroUsize;

use axum::extract::State;
use gecko_runtime::{PlaybookDetail, PlaybookListOpts, PlaybookListOutcome, PlaybookPermissions};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::db::{PlainDb, WriteDb};
use crate::extract::{ApiJson, ApiQuery, ApiResult};
use crate::locks::{HoldKind, Holder};
use crate::openapi::{ApiRouter, Op};
use crate::routes::{IdQuery, required_id, run_held};
use crate::state::AppState;

const TAG: &str = "playbooks";

/// What a playbook list page asks for.
#[derive(Deserialize, JsonSchema)]
pub struct PlaybookListQuery {
    /// Only the playbooks this bundle contains.
    pub bundle: Option<String>,
    /// Only the playbooks whose concept id starts with this, case-sensitively; at
    /// most 256 chars. Must not be blank.
    pub prefix: Option<String>,
    /// Only the playbooks whose concept id, title or description contains this,
    /// ignoring case; at most 256 chars. Must not be blank.
    pub q: Option<String>,
    /// Only the playbooks with this OKF status, exactly; `stable` also matches a
    /// playbook with none, since absence means stable. Must not be blank.
    pub okf_status: Option<String>,
    /// `true`: only the playbooks whose `stale_after` is at or before now; `false`:
    /// only those with no `stale_after` or one after now.
    pub stale: Option<bool>,
    /// The page size; the runtime's default when absent.
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// A person's change to what a playbook may call.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PermissionBody {
    /// The scope to change, one that the playbook declares, as in `mem:assert`.
    pub scope: String,
    /// Whether the playbook's runs may use it from now on.
    pub allowed: bool,
    /// To turn a connection or a folder on, `http:<name>` or `files:<name>`: the `review` that
    /// `GET` gave with it, which stands for the program, the scopes and the connection or
    /// folder that a person looked at.
    #[serde(default)]
    pub review: Option<String>,
}

/// Adds the playbook routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.get(
        "/api/v1/db/{db}/playbooks",
        Op {
            id: "listPlaybooks",
            summary: "One page of the playbooks `run` accepts, in concept id order",
            tag: TAG,
            errors: &[
                "INVALID_INPUT",
                "DATABASE_NOT_FOUND",
                "STORAGE_ERROR",
                "TYPEDB_AUTH_FAILED",
                "TYPEDB_CONNECTION_CONFIG",
            ],
        },
        list,
    )
    .get(
        "/api/v1/db/{db}/playbook",
        Op {
            id: "getPlaybook",
            summary: "One playbook with its markdown body",
            tag: TAG,
            errors: &[
                "INVALID_INPUT",
                "DATABASE_NOT_FOUND",
                "NOT_FOUND",
                "CONCEPT_RETIRED",
                "NOT_EXECUTABLE",
                "STORAGE_ERROR",
                "TYPEDB_AUTH_FAILED",
                "TYPEDB_CONNECTION_CONFIG",
            ],
        },
        get,
    )
    .post(
        "/api/v1/db/{db}/playbook/permission",
        Op {
            id: "setPlaybookPermission",
            summary: "Turn a scope that the playbook declares off, or on again, for its next runs",
            tag: TAG,
            errors: &[
                "INVALID_INPUT",
                "INVALID_JSON",
                "DATABASE_NOT_FOUND",
                "NOT_FOUND",
                "CONCEPT_RETIRED",
                "NOT_EXECUTABLE",
                "CONFLICT",
                "LEDGER_CONTENDED",
                "PERMISSION_STALE",
                "SCHEMA_MISSING",
                "CONFIG_ERROR",
                "STORAGE_ERROR",
                "TYPEDB_AUTH_FAILED",
                "TYPEDB_CONNECTION_CONFIG",
            ],
        },
        set_permission,
    )
}

async fn list(
    PlainDb(db): PlainDb,
    ApiQuery(q): ApiQuery<PlaybookListQuery>,
) -> ApiResult<PlaybookListOutcome> {
    let opts = PlaybookListOpts {
        bundle: q.bundle,
        prefix: q.prefix,
        q: q.q,
        okf_status: q.okf_status,
        stale: q.stale,
        limit: q.limit,
        cursor: q.cursor,
    };
    Ok(ApiJson(db.playbook_list(opts).await?))
}

async fn get(PlainDb(db): PlainDb, ApiQuery(q): ApiQuery<IdQuery>) -> ApiResult<PlaybookDetail> {
    Ok(ApiJson(db.playbook(required_id(&q.id)?).await?))
}

async fn set_permission(
    State(state): State<AppState>,
    WriteDb(db): WriteDb,
    ApiQuery(q): ApiQuery<IdQuery>,
    ApiJson(body): ApiJson<PermissionBody>,
) -> ApiResult<PlaybookPermissions> {
    let id = required_id(&q.id)?.to_string();
    let holder = Holder::request(HoldKind::MemoryWrite);
    let guard = state.locks.try_shared(db.name(), holder)?;
    run_held(guard, async move {
        db.set_playbook_permission(&id, &body.scope, body.allowed, body.review.as_deref())
            .await
    })
    .await
}
