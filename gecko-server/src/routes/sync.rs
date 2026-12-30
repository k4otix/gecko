//! The bundle sync routes, each run as a job holding its database exclusively. They
//! read only paths under the configured `allowed_roots`: with none configured every
//! sync route is `403 FEATURE_DISABLED`, and any refused path is the one uniform
//! `400 INVALID_INPUT`.

use std::future::Future;
use std::sync::Arc;

use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use gecko_runtime::policy::{CheckedDir, path_refused, validate_database_name};
use gecko_runtime::{GeckoRuntime, Observer, RuntimeError, bundle_name};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::error::{ApiError, ServerErrorCode};
use crate::extract::ApiJson;
use crate::jobs::{Accepted, JobId, JobKind, JobPlan, JobRecord, JobResult, start_job};
use crate::locks::Holder;
use crate::openapi::{ApiRouter, DescribeInput, Op, Operation, Schemas};
use crate::state::AppState;

const TAG: &str = "sync";

/// Errors an OKF sync answers with before its job exists.
const OKF_ERRORS: [&str; 6] = [
    "INVALID_INPUT",
    "INVALID_JSON",
    "FEATURE_DISABLED",
    "CONFLICT",
    "TOO_MANY_JOBS",
    "SHUTTING_DOWN",
];

/// A request to sync the OKF bundle directory at `path`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OkfSyncBody {
    /// The absolute path of the bundle directory, under one of the allowed roots.
    pub path: String,
    /// The database to sync into; absent, the name the bundle declares.
    pub database: Option<String>,
}

/// Adds the sync routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    let r = r.post(
        "/api/v1/sync/okf",
        Op {
            id: "syncOkf",
            summary: "Sync an OKF bundle directory into its database, as a job",
            tag: TAG,
            errors: &OKF_ERRORS,
        },
        sync_okf,
    );
    #[cfg(feature = "cyber")]
    let r = cyber::routes(r);
    r
}

/// Admits a request only when `allowed_roots` is configured, else `403
/// FEATURE_DISABLED`. It reads the server state alone, so it runs before the
/// database is checked or the body is read.
pub struct SyncEnabled;

impl FromRequestParts<AppState> for SyncEnabled {
    type Rejection = ApiError;

    async fn from_request_parts(
        _parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        SyncEnabled::check(state).map(|()| SyncEnabled)
    }
}

impl SyncEnabled {
    /// `Ok` when the feature is enabled, else the `403 FEATURE_DISABLED` answer.
    pub fn check(state: &AppState) -> Result<(), ApiError> {
        if !state.roots.is_empty() {
            return Ok(());
        }
        Err(ApiError::server(
            ServerErrorCode::FeatureDisabled,
            "syncing from disk is not configured; list directories under [server] allowed_roots",
        ))
    }
}

impl DescribeInput for SyncEnabled {
    fn describe(op: &mut Operation, _schemas: &mut Schemas) {
        op.add_gate(SyncEnabled::check);
    }
}

/// Starts a job of `kind` on `db`: mints its id, takes the exclusive hold on `db` in
/// that id's name (a conflict is `409` and no job exists), then starts `work`.
fn sync_job<F, Fut>(
    state: &AppState,
    kind: JobKind,
    db: String,
    work: F,
) -> Result<Accepted<JobRecord>, ApiError>
where
    F: FnOnce(Arc<dyn Observer>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<JobResult, RuntimeError>> + Send + 'static,
{
    let id = JobId::new();
    let hold = state
        .locks
        .try_exclusive(&db, Holder::job(kind.into(), id.to_string()))?;
    let plan = JobPlan {
        id,
        kind,
        database: Some(db),
        holds: vec![hold],
        permit: None,
    };
    start_job(state, plan, work).map(Accepted)
}

/// An OKF sync's work: syncs the bundle directory into `db`, refused when it is no
/// longer the directory checked, before the parse or before the write.
pub(crate) async fn okf_sync_work(
    rt: GeckoRuntime,
    db: String,
    checked: CheckedDir,
    obs: Arc<dyn Observer>,
) -> Result<JobResult, RuntimeError> {
    rt.database(db)
        .with_observer(obs)
        .sync_okf_checked(&checked)
        .await
        .map(JobResult::SyncOkf)
}

/// The database an OKF sync of `checked` writes to: `database` when given, else the
/// name the bundle declares; either is validated. A bundle that can no longer be
/// read is the uniform path refusal.
async fn okf_database(checked: &CheckedDir, database: Option<String>) -> Result<String, ApiError> {
    let name = match database {
        Some(name) => name,
        None => bundle_name(checked.path())
            .await
            .map_err(bundle_read_refusal)?,
    };
    Ok(validate_database_name(&name)?)
}

/// A failed bundle-name read as the answer: a missing, unreadable or malformed bundle
/// is the uniform path refusal, and any other failure keeps its own code.
fn bundle_read_refusal(err: RuntimeError) -> ApiError {
    match err {
        RuntimeError::NotFound { .. }
        | RuntimeError::Io { .. }
        | RuntimeError::InvalidInput { .. } => path_refused().into(),
        other => other.into(),
    }
}

async fn sync_okf(
    _: SyncEnabled,
    State(state): State<AppState>,
    ApiJson(body): ApiJson<OkfSyncBody>,
) -> Result<Accepted<JobRecord>, ApiError> {
    let checked = state.roots.check_dir(&body.path).await?;
    let db = okf_database(&checked, body.database).await?;
    let rt = state.rt.clone();
    let name = db.clone();
    sync_job(&state, JobKind::SyncOkf, db, move |obs| {
        okf_sync_work(rt, name, checked, obs)
    })
}

/// The STIX, sensor and intelligence source syncs, served only when the config enables the cyber
/// extension.
#[cfg(feature = "cyber")]
mod cyber {
    use super::*;
    use crate::db::{PlainDb, TargetDb};
    use crate::routes::cyber::CyberEnabled;
    use gecko_runtime::Database;
    use gecko_runtime::policy::{
        CheckedFile, validate_intel_source_name, validate_sensor_bundle_name,
        validate_stix_bundle_name,
    };

    /// Errors a STIX sync answers with before its job exists.
    const STIX_ERRORS: [&str; 6] = [
        "INVALID_INPUT",
        "INVALID_JSON",
        "FEATURE_DISABLED",
        "CONFLICT",
        "TOO_MANY_JOBS",
        "SHUTTING_DOWN",
    ];

    /// Errors a sync into an existing database answers with before its job exists.
    const INTO_EXISTING_ERRORS: [&str; 10] = [
        "INVALID_INPUT",
        "INVALID_JSON",
        "DATABASE_NOT_FOUND",
        "FEATURE_DISABLED",
        "STORAGE_ERROR",
        "TYPEDB_AUTH_FAILED",
        "TYPEDB_CONNECTION_CONFIG",
        "CONFLICT",
        "TOO_MANY_JOBS",
        "SHUTTING_DOWN",
    ];

    /// A request to sync the STIX 2.1 bundle file at `path`.
    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    pub struct StixSyncBody {
        /// The absolute path of the STIX JSON file, under one of the allowed roots.
        pub path: String,
        /// The bundle name to record; absent, the STIX default.
        pub bundle_name: Option<String>,
    }

    /// A request to sync the sensor file at `path`.
    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    pub struct SensorsSyncBody {
        /// The absolute path of the sensor YAML file, under one of the allowed roots.
        pub path: String,
        /// The bundle name to record; absent, `sensors`.
        pub bundle_name: Option<String>,
    }

    /// A request to load the STIX file at `path` as an intelligence source.
    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    pub struct IntelSyncBody {
        /// The absolute path of the STIX JSON file, under one of the allowed roots.
        pub path: String,
        /// The source's name. What an earlier file of that name said is replaced.
        pub source: String,
    }

    pub(super) fn routes(r: ApiRouter) -> ApiRouter {
        r.post(
            "/api/v1/db/{db}/cyber/sync-stix",
            Op {
                id: "cyberSyncStix",
                summary: "Sync a STIX 2.1 bundle file into the database, creating it if \
                          absent, as a job",
                tag: TAG,
                errors: &STIX_ERRORS,
            },
            sync_stix,
        )
        .post(
            "/api/v1/db/{db}/cyber/sync-sensors",
            Op {
                id: "cyberSyncSensors",
                summary: "Sync a sensor file into a database that holds ATT&CK, as a job",
                tag: TAG,
                errors: &INTO_EXISTING_ERRORS,
            },
            sync_sensors,
        )
        .post(
            "/api/v1/db/{db}/cyber/sync-intel",
            Op {
                id: "cyberSyncIntel",
                summary: "Load one intelligence source, a STIX file such as a report or a MISP \
                          event, into a database that holds ATT&CK, as a job",
                tag: TAG,
                errors: &INTO_EXISTING_ERRORS,
            },
            sync_intel,
        )
    }

    /// A STIX sync's work: opens the file under its root, then syncs it into `db`.
    pub(crate) async fn stix_sync_work(
        rt: GeckoRuntime,
        db: String,
        checked: CheckedFile,
        bundle_name: Option<String>,
        obs: Arc<dyn Observer>,
    ) -> Result<JobResult, RuntimeError> {
        let opened = checked.open().await?;
        rt.database(db)
            .with_observer(obs)
            .sync_stix(opened, bundle_name.as_deref())
            .await
            .map(JobResult::SyncStix)
    }

    /// A sensor sync's work: opens the file under its root, then syncs it into `db`.
    pub(crate) async fn sensors_sync_work(
        db: Database,
        checked: CheckedFile,
        bundle_name: Option<String>,
        obs: Arc<dyn Observer>,
    ) -> Result<JobResult, RuntimeError> {
        let opened = checked.open().await?;
        db.with_observer(obs)
            .sync_sensors(opened, bundle_name.as_deref())
            .await
            .map(JobResult::SyncSensors)
    }

    /// An intel sync's work: opens the file under its root, then loads it into `db`.
    async fn intel_sync_work(
        db: Database,
        checked: CheckedFile,
        source: String,
        obs: Arc<dyn Observer>,
    ) -> Result<JobResult, RuntimeError> {
        let opened = checked.open().await?;
        db.with_observer(obs)
            .sync_intel(opened, &source)
            .await
            .map(|outcome| JobResult::SyncIntel(Box::new(outcome)))
    }

    async fn sync_stix(
        _: CyberEnabled,
        _: SyncEnabled,
        State(state): State<AppState>,
        TargetDb(db): TargetDb,
        ApiJson(body): ApiJson<StixSyncBody>,
    ) -> Result<Accepted<JobRecord>, ApiError> {
        let checked = state.roots.check_file(&body.path).await?;
        if let Some(name) = &body.bundle_name {
            validate_stix_bundle_name(name)?;
        }
        let rt = state.rt.clone();
        let name = db.clone();
        sync_job(&state, JobKind::SyncStix, db, move |obs| {
            stix_sync_work(rt, name, checked, body.bundle_name, obs)
        })
    }

    async fn sync_sensors(
        _: CyberEnabled,
        _: SyncEnabled,
        State(state): State<AppState>,
        PlainDb(db): PlainDb,
        ApiJson(body): ApiJson<SensorsSyncBody>,
    ) -> Result<Accepted<JobRecord>, ApiError> {
        let checked = state.roots.check_file(&body.path).await?;
        if let Some(name) = &body.bundle_name {
            validate_sensor_bundle_name(name)?;
        }
        let name = db.name().to_string();
        sync_job(&state, JobKind::SyncSensors, name, move |obs| {
            sensors_sync_work(db, checked, body.bundle_name, obs)
        })
    }

    async fn sync_intel(
        _: CyberEnabled,
        _: SyncEnabled,
        State(state): State<AppState>,
        PlainDb(db): PlainDb,
        ApiJson(body): ApiJson<IntelSyncBody>,
    ) -> Result<Accepted<JobRecord>, ApiError> {
        let checked = state.roots.check_file(&body.path).await?;
        validate_intel_source_name(&body.source)?;
        let name = db.name().to_string();
        sync_job(&state, JobKind::SyncIntel, name, move |obs| {
            intel_sync_work(db, checked, body.source, obs)
        })
    }
}

#[cfg(feature = "cyber")]
pub use cyber::{IntelSyncBody, SensorsSyncBody, StixSyncBody};

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use axum::body::Body;
    use axum::http::{Method, Request, header};
    use gecko_runtime::doctor::DoctorOpts;
    use gecko_runtime::policy::{AllowedRoots, PATH_REFUSED};
    use gecko_runtime::{ConnectionOpts, GeckoConfig, NoopObserver, TlsMode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;
    use crate::config::ServerConfig;
    use crate::locks::HoldKind;
    use crate::token::resolve_token;

    const PORT: u16 = 7436;
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn conn() -> ConnectionOpts {
        ConnectionOpts {
            address: Some("127.0.0.1:1".into()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        }
    }

    /// A runtime whose TypeDB address nothing listens on, with cyber enabled when
    /// `cyber` is set.
    fn runtime(cyber: bool) -> GeckoRuntime {
        let mut cfg = GeckoConfig::default();
        if cyber {
            cfg.extensions.enabled = vec!["cyber".to_string()];
        }
        GeckoRuntime::new(cfg, conn())
    }

    fn state(rt: GeckoRuntime, roots: &[PathBuf]) -> AppState {
        let cfg = ServerConfig::default();
        let (token, _) = resolve_token(Some(TOKEN), &cfg, None, 0).unwrap();
        let doctor = DoctorOpts {
            config_path: PathBuf::from("/nonexistent/gecko.toml"),
            conn: conn(),
            only: None,
        };
        AppState::new(rt, cfg, token, PORT, doctor)
            .with_roots(AllowedRoots::new("allowed_roots", roots).unwrap())
    }

    async fn post(state: AppState, path: &str, body: Value) -> (u16, Value) {
        let req = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::HOST, format!("127.0.0.1:{PORT}"))
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let res = crate::app(state).oneshot(req).await.unwrap();
        let status = res.status().as_u16();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn assert_refused(status: u16, body: &Value) {
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
        assert_eq!(body["error"]["field"], "path", "{body}");
        assert_eq!(body["error"]["message"], PATH_REFUSED, "{body}");
    }

    fn str_path(p: &Path) -> &str {
        p.to_str().unwrap()
    }

    #[tokio::test]
    async fn sync_without_roots_is_feature_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let state = state(runtime(true), &[]);
        let bodies = [json!({"path": str_path(dir.path())}), json!({"nope": 1})];
        for body in bodies {
            let (status, answer) = post(state.clone(), "/api/v1/sync/okf", body).await;
            assert_eq!(status, 403, "{answer}");
            assert_eq!(answer["error"]["code"], "FEATURE_DISABLED", "{answer}");
        }
        #[cfg(feature = "cyber")]
        for tail in ["sync-stix", "sync-sensors"] {
            let path = format!("/api/v1/db/x/cyber/{tail}");
            let (status, answer) = post(state.clone(), &path, json!({"nope": 1})).await;
            assert_eq!(status, 403, "{tail}: the gate runs first: {answer}");
            assert_eq!(answer["error"]["code"], "FEATURE_DISABLED", "{answer}");
        }
        assert!(state.jobs.list(None, None).is_empty());
    }

    #[cfg(feature = "cyber")]
    #[tokio::test]
    async fn cyber_sync_with_cyber_disabled_is_feature_disabled_before_the_database() {
        let root = tempfile::tempdir().unwrap();
        let state = state(runtime(false), &[root.path().to_path_buf()]);
        for tail in ["sync-stix", "sync-sensors"] {
            let path = format!("/api/v1/db/x/cyber/{tail}");
            let (status, answer) = post(state.clone(), &path, json!({"nope": 1})).await;
            assert_eq!(status, 403, "{tail}: {answer}");
            assert_eq!(answer["error"]["code"], "FEATURE_DISABLED", "{answer}");
            assert!(
                answer["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("cyber"),
                "{answer}"
            );
        }
    }

    #[tokio::test]
    async fn path_outside_roots_is_the_uniform_400() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let state = state(runtime(true), &[root.path().to_path_buf()]);
        std::fs::write(root.path().join("file"), "x").unwrap();
        let bad = [
            str_path(outside.path()).to_string(),
            str_path(&root.path().join("missing")).to_string(),
            str_path(&root.path().join("file")).to_string(),
            "relative/bundle".to_string(),
        ];
        for path in &bad {
            let (status, body) =
                post(state.clone(), "/api/v1/sync/okf", json!({ "path": path })).await;
            assert_refused(status, &body);
        }
        #[cfg(feature = "cyber")]
        {
            let outside_file = outside.path().join("attack.json");
            std::fs::write(&outside_file, "{}").unwrap();
            for path in [
                str_path(&outside_file).to_string(),
                str_path(root.path()).to_string(),
                str_path(&root.path().join("missing.json")).to_string(),
            ] {
                let (status, body) = post(
                    state.clone(),
                    "/api/v1/db/x/cyber/sync-stix",
                    json!({ "path": path }),
                )
                .await;
                assert_refused(status, &body);
            }
        }
        assert!(state.jobs.list(None, None).is_empty());
        assert!(state.locks.holders(None).is_empty());
    }

    #[tokio::test]
    async fn an_okf_sync_refuses_view_as() {
        let root = tempfile::tempdir().unwrap();
        let bundle = root.path().join("b");
        std::fs::create_dir(&bundle).unwrap();
        std::fs::write(bundle.join("bundle.json"), r#"{"name":"viewed"}"#).unwrap();
        let state = state(runtime(false), &[root.path().to_path_buf()]);
        let (status, body) = post(
            state.clone(),
            "/api/v1/sync/okf?view_as=bob",
            json!({ "path": str_path(&bundle) }),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
        assert_eq!(body["error"]["field"], "view_as", "{body}");
        assert!(
            state.jobs.list(None, None).is_empty(),
            "no job was recorded"
        );
        assert!(state.locks.holders(None).is_empty(), "no hold was taken");
    }

    #[tokio::test]
    async fn an_okf_sync_while_its_database_is_held_is_409_and_records_no_job() {
        let root = tempfile::tempdir().unwrap();
        let bundle = root.path().join("b");
        std::fs::create_dir(&bundle).unwrap();
        std::fs::write(bundle.join("bundle.json"), r#"{"name":"held-db"}"#).unwrap();
        let state = state(runtime(false), &[root.path().to_path_buf()]);
        let holder = Holder::job(HoldKind::SyncStix, "job-1".into());
        let _held = state
            .locks
            .try_exclusive("held-db", holder.clone())
            .unwrap();
        let (status, body) = post(
            state.clone(),
            "/api/v1/sync/okf",
            json!({ "path": str_path(&bundle) }),
        )
        .await;
        assert_eq!(status, 409, "{body}");
        assert_eq!(body["error"]["details"]["holders"], json!([holder]));
        assert!(state.jobs.list(None, None).is_empty());
    }

    #[tokio::test]
    async fn a_bundle_removed_after_acceptance_fails_the_job_uniformly() {
        let root = tempfile::tempdir().unwrap();
        let bundle = root.path().join("b");
        std::fs::create_dir(&bundle).unwrap();
        std::fs::write(bundle.join("bundle.json"), r#"{"name":"gone"}"#).unwrap();
        let roots = AllowedRoots::new("allowed_roots", &[root.path().to_path_buf()]).unwrap();
        let checked = roots.check_dir(str_path(&bundle)).await.unwrap();
        std::fs::remove_dir_all(&bundle).unwrap();
        let err = okf_sync_work(
            runtime(false),
            "gone".into(),
            checked,
            Arc::new(NoopObserver),
        )
        .await
        .unwrap_err();
        match err {
            RuntimeError::InvalidInput { field, message } => {
                assert_eq!(field, "path");
                assert_eq!(message, PATH_REFUSED);
            }
            other => panic!("expected the uniform path refusal, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn okf_sync_refuses_a_bundle_dir_swapped_after_the_check() {
        let root = tempfile::tempdir().unwrap();
        let bundle = root.path().join("b");
        std::fs::create_dir(&bundle).unwrap();
        let roots = AllowedRoots::new("allowed_roots", &[root.path().to_path_buf()]).unwrap();
        let checked = roots.check_dir(str_path(&bundle)).await.unwrap();
        std::fs::rename(&bundle, root.path().join("moved")).unwrap();
        std::fs::create_dir(&bundle).unwrap();
        let err = okf_sync_work(runtime(false), "b".into(), checked, Arc::new(NoopObserver))
            .await
            .unwrap_err();
        assert!(gecko_runtime::policy::is_path_refused(&err), "{err:?}");
    }

    #[tokio::test]
    async fn a_bundle_unreadable_after_the_path_check_is_the_uniform_400() {
        let root = tempfile::tempdir().unwrap();
        let bundle = root.path().join("b");
        std::fs::create_dir(&bundle).unwrap();
        let roots = AllowedRoots::new("allowed_roots", &[root.path().to_path_buf()]).unwrap();
        let checked = roots.check_dir(str_path(&bundle)).await.unwrap();
        std::fs::remove_dir_all(&bundle).unwrap();
        let err = okf_database(&checked, None).await.unwrap_err();
        assert_eq!(err.field.as_deref(), Some("path"));
        assert_eq!(err.message, PATH_REFUSED);
    }

    #[test]
    fn only_an_unreadable_bundle_is_the_uniform_path_refusal() {
        let unreadable = [
            RuntimeError::NotFound {
                resource: "bundle".into(),
                id: "/b".into(),
                message: "gone".into(),
            },
            RuntimeError::io_message("unreadable"),
            RuntimeError::InvalidInput {
                field: "bundle_path".into(),
                message: "not a bundle".into(),
            },
        ];
        for err in unreadable {
            let refused = bundle_read_refusal(err);
            assert_eq!(refused.field.as_deref(), Some("path"));
            assert_eq!(refused.message, PATH_REFUSED);
        }
        let internal = bundle_read_refusal(RuntimeError::internal(
            "bundle read",
            std::io::Error::other("the task panicked"),
        ));
        assert_eq!(
            internal.code,
            crate::error::ApiErrorCode::Runtime(gecko_runtime::ErrorCode::Internal)
        );
    }

    #[tokio::test]
    async fn view_as_without_roots_is_feature_disabled_first() {
        let state = state(runtime(false), &[]);
        let (status, body) = post(
            state.clone(),
            "/api/v1/sync/okf?view_as=bob",
            json!({"path": "/anywhere"}),
        )
        .await;
        assert_eq!(
            status, 403,
            "the sync gate runs before the query-key check: {body}"
        );
        assert_eq!(body["error"]["code"], "FEATURE_DISABLED", "{body}");
    }

    #[cfg(feature = "cyber")]
    #[tokio::test]
    async fn a_blank_stix_bundle_name_is_refused_before_a_job() {
        let root = tempfile::tempdir().unwrap();
        let stix = root.path().join("attack.json");
        std::fs::write(&stix, "{}").unwrap();
        let state = state(runtime(true), &[root.path().to_path_buf()]);
        let (status, body) = post(
            state.clone(),
            "/api/v1/db/x/cyber/sync-stix",
            json!({ "path": str_path(&stix), "bundle_name": "  " }),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
        assert_eq!(body["error"]["field"], "bundle_name", "{body}");
        assert!(
            state.jobs.list(None, None).is_empty(),
            "no job was recorded"
        );
        assert!(state.locks.holders(None).is_empty(), "no hold was taken");
    }
}
