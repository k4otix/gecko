//! The MCP server: the tools over one [`Database`], filtered by a [`ToolPolicy`].

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gecko_runtime::{
    DEFAULT_QUERY_LIMIT, Database, MAX_RECALL_CHUNKS, ProvenanceSource, QueryOpts, RecallOpts,
    RuntimeError, StatusOutcome,
};
use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, Implementation, JsonObject, ServerCapabilities, ServerConfig};
use rmcp::{ErrorData, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::Semaphore;

use crate::config::ToolPolicy;
use crate::result::{
    CollectingObserver, NoteKind, err_result, ok_result, query_result, recall_result, run_result,
    sync_result,
};

/// The most rows or documents one `query` call may ask for.
pub(crate) const MAX_MCP_QUERY_LIMIT: NonZeroUsize =
    NonZeroUsize::new(DEFAULT_QUERY_LIMIT).expect("the runtime's query limit is non-zero");

const BUNDLE_PATH_REFUSED: &str = "bundle_path must be an absolute path to an existing bundle \
     directory inside one of the configured sync roots";

/// The arguments of `status`: none.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatusInput {}

/// The arguments of `run`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunInput {
    /// The playbook concept to run, as its bundle-relative path (e.g. `playbooks/hello_js`).
    pub(crate) concept_id: String,
    /// Arguments handed to the playbook as `gecko.args`.
    #[serde(default)]
    pub(crate) args: Option<Map<String, Value>>,
}

/// The arguments of `query`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct QueryInput {
    /// The TypeQL read query.
    pub(crate) tql: String,
    /// The most rows or documents to return; at most 1000, which is also the default.
    #[serde(default)]
    #[schemars(range(min = 1, max = DEFAULT_QUERY_LIMIT))]
    pub(crate) limit: Option<NonZeroUsize>,
}

/// The arguments of `sync`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct SyncInput {
    /// The absolute path to a bundle directory inside one of the server's configured
    /// sync roots.
    pub(crate) bundle_path: String,
}

/// The arguments of `recall`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecallInput {
    /// What to recall. Required unless as_of or known_at is given; it ranks the
    /// result only when the semantic index is enabled, never a temporal recall.
    #[serde(default)]
    pub(crate) text: Option<String>,
    /// RFC 3339 world time: recall what held then.
    #[serde(default)]
    pub(crate) as_of: Option<String>,
    /// RFC 3339 recorded time: recall what the system believed then.
    #[serde(default)]
    pub(crate) known_at: Option<String>,
    /// The most chunks to return; 8 by default, at most 100.
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_RECALL_CHUNKS))]
    pub(crate) max_chunks: Option<NonZeroUsize>,
}

/// Parses the RFC 3339 time `field`, refusing a malformed one by name without
/// echoing a long value back.
fn rfc3339(
    field: &str,
    value: Option<String>,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, RuntimeError> {
    value
        .map(|raw| {
            chrono::DateTime::parse_from_rfc3339(&raw)
                .map(|t| t.with_timezone(&chrono::Utc))
                .map_err(|e| RuntimeError::InvalidInput {
                    field: field.to_string(),
                    message: format!(
                        "{field} must be an RFC 3339 time, got {}: {e}",
                        gecko_runtime::shown(&Value::String(raw.clone()))
                    ),
                })
        })
        .transpose()
}

/// The `status` result: the database and its bundles by name, without the host
/// paths they were synced from.
#[derive(Debug, Serialize)]
pub(crate) struct McpStatus {
    database: String,
    bundles: Vec<McpBundle>,
}

/// One synced bundle in a `status` result.
#[derive(Debug, Serialize)]
pub(crate) struct McpBundle {
    name: String,
}

impl From<StatusOutcome> for McpStatus {
    fn from(outcome: StatusOutcome) -> Self {
        McpStatus {
            database: outcome.database,
            bundles: outcome
                .bundles
                .into_iter()
                .map(|bundle| McpBundle { name: bundle.name })
                .collect(),
        }
    }
}

/// Deserializes tool arguments into `T`; a mismatch is `INVALID_INPUT` on `arguments`.
pub(crate) fn parse_input<T: DeserializeOwned>(args: JsonObject) -> Result<T, RuntimeError> {
    serde_json::from_value(Value::Object(args)).map_err(|e| RuntimeError::InvalidInput {
        field: "arguments".to_string(),
        message: e.to_string(),
    })
}

/// The one refusal every `bundle_path` check returns.
fn refused() -> RuntimeError {
    RuntimeError::InvalidInput {
        field: "bundle_path".to_string(),
        message: BUNDLE_PATH_REFUSED.to_string(),
    }
}

/// Canonicalizes an absolute `raw` and accepts it only as a directory under one of the
/// canonical `roots`. Every refusal carries the same message, so the answer says
/// nothing about what exists on disk.
pub(crate) async fn check_bundle_path(
    roots: &[PathBuf],
    raw: &str,
) -> Result<PathBuf, RuntimeError> {
    if !Path::new(raw).is_absolute() {
        return Err(refused());
    }
    let canonical = tokio::fs::canonicalize(raw).await.map_err(|_| refused())?;
    let is_dir = tokio::fs::metadata(&canonical)
        .await
        .map(|m| m.is_dir())
        .unwrap_or(false);
    if is_dir && roots.iter().any(|root| canonical.starts_with(root)) {
        Ok(canonical)
    } else {
        Err(refused())
    }
}

/// Confirms, just before a sync reads it, that the last component of the `canonical`
/// path [`check_bundle_path`] accepted is still a directory and not a symlink; a
/// refusal carries the same message. It checks only that leaf: an intermediate
/// component swapped for a symlink is not caught, and the leaf itself can still be
/// swapped between this check and the parse `sync_okf` runs on the blocking pool.
pub(crate) async fn recheck_bundle_dir(canonical: &Path) -> Result<(), RuntimeError> {
    match tokio::fs::symlink_metadata(canonical).await {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => Ok(()),
        _ => Err(refused()),
    }
}

/// An MCP server over one GECKO database. Each `run` and `sync` call reports to its
/// own observer, and `run` calls share a pool of `max_concurrent_runs` permits.
///
/// `run` needs a multi-thread Tokio runtime: the runtime refuses a playbook run on
/// any other flavour.
#[derive(Clone)]
pub struct GeckoMcp {
    db: Database,
    policy: Arc<ToolPolicy>,
    runs: Arc<Semaphore>,
    tool_router: ToolRouter<Self>,
}

impl GeckoMcp {
    /// A server over `db` offering the tools `policy` enables: `status`, `run` and
    /// `recall` always, `query` when `allow_query`, `sync` when `sync_roots` is
    /// non-empty.
    pub fn new(db: Database, policy: ToolPolicy) -> GeckoMcp {
        let mut tool_router = Self::tool_router();
        if !policy.allow_query() {
            tool_router.remove_route("query");
        }
        if policy.sync_roots().is_empty() {
            tool_router.remove_route("sync");
        }
        GeckoMcp {
            db,
            runs: Arc::new(Semaphore::new(policy.max_concurrent_runs().get())),
            policy: Arc::new(policy),
            tool_router,
        }
    }

    /// The semaphore `run` takes a permit from.
    #[doc(hidden)]
    pub fn run_permits(&self) -> Arc<Semaphore> {
        Arc::clone(&self.runs)
    }

    fn instructions(&self) -> String {
        let mut text = format!(
            "GECKO knowledge graph on the TypeDB database `{}`. `status` lists its synced \
             bundles; `run` executes a playbook concept by its id (e.g. `playbooks/hello_js`) \
             in the WebAssembly sandbox; `recall` retrieves beliefs, by similarity to its \
             text only when the semantic index is enabled (its `ranking` says how), or as of \
             a past time.",
            self.db.name()
        );
        if self.policy.allow_query() {
            text.push_str(" `query` runs a TypeQL read query.");
        }
        if !self.policy.sync_roots().is_empty() {
            let roots: Vec<String> = self
                .policy
                .sync_roots()
                .iter()
                .map(|root| format!("`{}`", root.display()))
                .collect();
            text.push_str(&format!(
                " `sync` loads an OKF bundle directory, given as an absolute path inside one \
                 of the sync roots: {}.",
                roots.join(", ")
            ));
        }
        text.push_str(
            " A failed call returns isError with a JSON body whose `error` has a stable `code`.",
        );
        text
    }
}

#[tool_router]
impl GeckoMcp {
    /// Reports the database and the bundles synced into it.
    #[tool(
        input_schema = schema_for_type::<StatusInput>(),
        annotations(read_only_hint = true, idempotent_hint = true, destructive_hint = false)
    )]
    async fn status(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Err(e) = parse_input::<StatusInput>(args) {
            return Ok(err_result(&e, vec![]));
        }
        Ok(match self.db.status().await {
            Ok(outcome) => ok_result(&McpStatus::from(outcome)),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// Runs a playbook concept in the sandbox and returns its run id, output and
    /// logs. A run may write beliefs to the graph.
    #[tool(
        input_schema = schema_for_type::<RunInput>(),
        annotations(read_only_hint = false, idempotent_hint = false, destructive_hint = true)
    )]
    async fn run(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        let input = match parse_input::<RunInput>(args) {
            Ok(input) => input,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let _permit = match self.runs.acquire().await {
            Ok(permit) => permit,
            Err(e) => {
                let closed = RuntimeError::internal("waiting for a run permit", e);
                return Ok(err_result(&closed, vec![]));
            }
        };
        let obs = CollectingObserver::new(NoteKind::Run);
        let db = self.db.with_observer(obs.clone());
        Ok(
            match db
                .run_playbook(&input.concept_id, input.args.as_ref())
                .await
            {
                Ok(outcome) => run_result(outcome, obs.notes()),
                Err(e) => err_result(&e, obs.notes()),
            },
        )
    }

    /// Recalls beliefs. With the semantic index enabled, the beliefs most similar
    /// to `text`; without it, the most recent and salient, whatever `text` says.
    /// With `as_of`/`known_at`, the beliefs held at that time, which `text` does not
    /// rank. The result's `ranking` (`similarity`, `salience` or `time`) says which.
    /// A similarity recall with at least one result is recorded in the graph when
    /// retrieval recording is on.
    #[tool(
        input_schema = schema_for_type::<RecallInput>(),
        annotations(read_only_hint = false, idempotent_hint = false, destructive_hint = false)
    )]
    async fn recall(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        let input = match parse_input::<RecallInput>(args) {
            Ok(input) => input,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let times = rfc3339("as_of", input.as_of)
            .and_then(|as_of| Ok((as_of, rfc3339("known_at", input.known_at)?)));
        let (as_of, known_at) = match times {
            Ok(times) => times,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let opts = RecallOpts {
            text: input.text,
            as_of,
            known_at,
            max_chunks: input.max_chunks,
            source: ProvenanceSource::Tool {
                name: "recall".to_string(),
            },
        };
        Ok(match self.db.recall(opts).await {
            Ok(outcome) => recall_result(&outcome),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// Runs a TypeQL read query. It reads every actor's beliefs, bypassing
    /// `visible-to`.
    #[tool(
        input_schema = schema_for_type::<QueryInput>(),
        annotations(read_only_hint = true, idempotent_hint = true, destructive_hint = false)
    )]
    async fn query(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        let input = match parse_input::<QueryInput>(args) {
            Ok(input) => input,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let limit = input.limit.unwrap_or(MAX_MCP_QUERY_LIMIT);
        if limit > MAX_MCP_QUERY_LIMIT {
            let over = RuntimeError::InvalidInput {
                field: "limit".to_string(),
                message: format!("limit must be at most {MAX_MCP_QUERY_LIMIT}, got {limit}"),
            };
            return Ok(err_result(&over, vec![]));
        }
        let opts = QueryOpts {
            limit: Some(limit.get()),
        };
        Ok(match self.db.query(&input.tql, opts).await {
            Ok(outcome) => query_result(&outcome),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// Syncs an OKF bundle directory into the database. Concepts removed from the
    /// bundle are retired or deleted; syncing the same bundle again changes nothing.
    #[tool(
        input_schema = schema_for_type::<SyncInput>(),
        annotations(read_only_hint = false, idempotent_hint = true, destructive_hint = true)
    )]
    async fn sync(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        let input = match parse_input::<SyncInput>(args) {
            Ok(input) => input,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let canonical = match check_bundle_path(self.policy.sync_roots(), &input.bundle_path).await
        {
            Ok(path) => path,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let obs = CollectingObserver::new(NoteKind::Sync);
        let db = self.db.with_observer(obs.clone());
        if let Err(e) = recheck_bundle_dir(&canonical).await {
            return Ok(err_result(&e, vec![]));
        }
        Ok(match db.sync_okf(&canonical).await {
            Ok(outcome) => sync_result(outcome),
            Err(e) => err_result(&e, obs.notes()),
        })
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for GeckoMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("gecko-mcp", env!("CARGO_PKG_VERSION")))
            .with_instructions(self.instructions())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn object(value: Value) -> JsonObject {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn a_serde_error_is_invalid_input_on_arguments() {
        let err = parse_input::<RunInput>(object(json!({"concept_id": 1}))).unwrap_err();
        match err {
            RuntimeError::InvalidInput { field, .. } => assert_eq!(field, "arguments"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn absent_optional_fields_parse() {
        let input = parse_input::<QueryInput>(object(json!({"tql": "match"}))).unwrap();
        assert!(input.limit.is_none());
        let input = parse_input::<RunInput>(object(json!({"concept_id": "p"}))).unwrap();
        assert!(input.args.is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bundle_inside_a_root_is_accepted_canonically() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        let raw = root.join("b/../b");
        let path = check_bundle_path(std::slice::from_ref(&root), raw.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(path, root.join("b"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_relative_path_is_refused_not_resolved() {
        let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
        assert!(cwd.join("src").is_dir(), "tests run from the package root");
        let err = check_bundle_path(std::slice::from_ref(&cwd), "src")
            .await
            .unwrap_err();
        assert_eq!(err.to_envelope().message, BUNDLE_PATH_REFUSED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_inside_a_root_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("f"), "x").unwrap();
        let err = check_bundle_path(
            std::slice::from_ref(&root),
            root.join("f").to_str().unwrap(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_envelope().message, BUNDLE_PATH_REFUSED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_checked_directory_passes_the_recheck() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        let path = check_bundle_path(
            std::slice::from_ref(&root),
            root.join("b").to_str().unwrap(),
        )
        .await
        .unwrap();
        recheck_bundle_dir(&path).await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_bundle_replaced_by_a_symlink_after_the_check_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        let path = check_bundle_path(
            std::slice::from_ref(&root),
            root.join("b").to_str().unwrap(),
        )
        .await
        .unwrap();
        std::fs::remove_dir(&path).unwrap();
        std::os::unix::fs::symlink(outside.path(), &path).unwrap();
        let err = recheck_bundle_dir(&path).await.unwrap_err();
        assert_eq!(err.to_envelope().message, BUNDLE_PATH_REFUSED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bundle_removed_after_the_check_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        let path = check_bundle_path(
            std::slice::from_ref(&root),
            root.join("b").to_str().unwrap(),
        )
        .await
        .unwrap();
        std::fs::remove_dir(&path).unwrap();
        let err = recheck_bundle_dir(&path).await.unwrap_err();
        assert_eq!(err.to_envelope().message, BUNDLE_PATH_REFUSED);
    }
}
