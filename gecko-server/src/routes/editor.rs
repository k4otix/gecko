//! Reading and writing the file of a playbook. A path comes from the database and is opened only
//! under the configured `editable_roots`: with none configured each route is `403
//! FEATURE_DISABLED`. A save writes the file and syncs nothing.

use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use gecko_runtime::{ConceptFile, EditableBundlesOutcome, FileEdit, FilePreview, SavedFile};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::db::PlainDb;
use crate::error::{ApiError, ServerErrorCode};
use crate::extract::{ApiJson, ApiQuery, ApiResult};
use crate::openapi::{ApiRouter, DescribeInput, Op, Operation, Schemas};
use crate::routes::{IdQuery, required_id};
use crate::state::AppState;

const TAG: &str = "editor";

/// Errors a save and a preview can both answer with.
const EDIT_ERRORS: [&str; 11] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "FEATURE_DISABLED",
    "DATABASE_NOT_FOUND",
    "FILE_CHANGED",
    "SCHEMA_MISSING",
    "CONFIG_ERROR",
    "IO_ERROR",
    "STORAGE_ERROR",
    "TYPEDB_AUTH_FAILED",
    "TYPEDB_CONNECTION_CONFIG",
];

/// Which file to read.
#[derive(Deserialize, JsonSchema)]
pub struct ConceptFileQuery {
    /// The bundle the file is in.
    pub bundle: String,
    /// The concept's id: the file's path in the bundle, without `.md`.
    pub id: String,
}

/// What a playbook's file is to hold.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConceptFileBody {
    /// The bundle the file is in.
    pub bundle: String,
    /// The whole text of the file, byte for byte; at most 512 KiB.
    pub text: String,
    /// The `revision` the file was read with. Absent for a new file, which must not be there.
    #[serde(default)]
    pub revision: Option<String>,
}

/// Admits a request only when `editable_roots` is configured on a system where files are edited,
/// else `403 FEATURE_DISABLED`. It reads the server state alone, so it runs before the database
/// is checked or the body is read.
pub struct EditingEnabled;

impl FromRequestParts<AppState> for EditingEnabled {
    type Rejection = ApiError;

    async fn from_request_parts(
        _parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        EditingEnabled::check(state).map(|()| EditingEnabled)
    }
}

impl EditingEnabled {
    /// `Ok` when the feature is enabled, else the `403 FEATURE_DISABLED` answer.
    pub fn check(state: &AppState) -> Result<(), ApiError> {
        let why = if cfg!(not(unix)) {
            "files are not edited on this system"
        } else if state.editable.is_empty() {
            "editing files is not configured; list directories under [server] editable_roots"
        } else {
            return Ok(());
        };
        Err(ApiError::server(ServerErrorCode::FeatureDisabled, why))
    }
}

impl DescribeInput for EditingEnabled {
    fn describe(op: &mut Operation, _schemas: &mut Schemas) {
        op.add_gate(EditingEnabled::check);
    }
}

/// Adds the editor routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.get(
        "/api/v1/db/{db}/bundles/editable",
        Op {
            id: "listEditableBundles",
            summary: "Every bundle of the database, with its folders or why its files cannot be edited",
            tag: TAG,
            errors: &[
                "FEATURE_DISABLED",
                "DATABASE_NOT_FOUND",
                "SCHEMA_MISSING",
                "STORAGE_ERROR",
                "TYPEDB_AUTH_FAILED",
                "TYPEDB_CONNECTION_CONFIG",
            ],
        },
        bundles,
    )
    .get(
        "/api/v1/db/{db}/concept/file",
        Op {
            id: "readConceptFile",
            summary: "The file of one concept as it is on disk now",
            tag: TAG,
            errors: &[
                "INVALID_INPUT",
                "FEATURE_DISABLED",
                "DATABASE_NOT_FOUND",
                "NOT_FOUND",
                "IO_ERROR",
                "SCHEMA_MISSING",
                "STORAGE_ERROR",
                "TYPEDB_AUTH_FAILED",
                "TYPEDB_CONNECTION_CONFIG",
            ],
        },
        read,
    )
    .post(
        "/api/v1/db/{db}/concept/file/preview",
        Op {
            id: "previewConceptFile",
            summary: "What saving a playbook's text and syncing its bundle would do, writing nothing",
            tag: TAG,
            errors: &EDIT_ERRORS,
        },
        preview,
    )
    .post(
        "/api/v1/db/{db}/concept/file",
        Op {
            id: "saveConceptFile",
            summary: "Write a playbook's file, whole or not at all, without syncing it",
            tag: TAG,
            errors: &EDIT_ERRORS,
        },
        save,
    )
}

fn edit(q: IdQuery, body: ConceptFileBody) -> Result<FileEdit, ApiError> {
    Ok(FileEdit {
        concept_id: required_id(&q.id)?.to_string(),
        bundle: body.bundle,
        text: body.text,
        revision: body.revision,
    })
}

async fn bundles(
    _: EditingEnabled,
    State(state): State<AppState>,
    PlainDb(db): PlainDb,
) -> ApiResult<EditableBundlesOutcome> {
    Ok(ApiJson(db.editable_bundles(&state.editable).await?))
}

async fn read(
    _: EditingEnabled,
    State(state): State<AppState>,
    PlainDb(db): PlainDb,
    ApiQuery(q): ApiQuery<ConceptFileQuery>,
) -> ApiResult<ConceptFile> {
    let id = required_id(&q.id)?;
    Ok(ApiJson(
        db.concept_file(&state.editable, &q.bundle, id).await?,
    ))
}

async fn preview(
    _: EditingEnabled,
    State(state): State<AppState>,
    PlainDb(db): PlainDb,
    ApiQuery(q): ApiQuery<IdQuery>,
    ApiJson(body): ApiJson<ConceptFileBody>,
) -> ApiResult<FilePreview> {
    let edit = edit(q, body)?;
    Ok(ApiJson(db.preview_file(&state.editable, &edit).await?))
}

async fn save(
    _: EditingEnabled,
    State(state): State<AppState>,
    PlainDb(db): PlainDb,
    ApiQuery(q): ApiQuery<IdQuery>,
    ApiJson(body): ApiJson<ConceptFileBody>,
) -> ApiResult<SavedFile> {
    let edit = edit(q, body)?;
    Ok(ApiJson(db.save_file(&state.editable, &edit).await?))
}
