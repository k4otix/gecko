//! The `[mcp]` table of `gecko.toml` and the checks run once at startup.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use gecko_runtime::RuntimeError;
use gecko_runtime::config::{GeckoConfig, PathEnv};
use gecko_runtime::policy::{AllowedRoots, validate_absolute_paths};
use serde::{Deserialize, Serialize};

const DEFAULT_MAX_CONCURRENT_RUNS: usize = 4;

fn four() -> NonZeroUsize {
    NonZeroUsize::new(DEFAULT_MAX_CONCURRENT_RUNS).expect("the default is non-zero")
}

/// The `[mcp]` table. Absent means every gated tool stays off.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    /// Whether the `query` tool is offered.
    #[serde(default)]
    pub allow_query: bool,
    /// Whether the memory write tools (`observe`, `assert`, `end`, `withdraw`, `contest`,
    /// `rests_on`) are offered, `check` when a check is configured, and the cyber writes
    /// (`cyber_claim`, `cyber_disposition`, `cyber_promote_claim`,
    /// `cyber_revise_disposition`) when the config enables cyber. It does not affect
    /// `run`, `sync`, `recall` or the other reads.
    #[serde(default)]
    pub allow_writes: bool,
    /// The directories `sync` may read bundles from; empty disables `sync`.
    #[serde(default)]
    pub sync_roots: Vec<PathBuf>,
    /// How many `run` calls may execute at once.
    #[serde(default = "four")]
    pub max_concurrent_runs: NonZeroUsize,
}

impl Default for McpConfig {
    fn default() -> Self {
        McpConfig {
            allow_query: false,
            allow_writes: false,
            sync_roots: Vec::new(),
            max_concurrent_runs: four(),
        }
    }
}

#[derive(Deserialize)]
struct Document {
    #[serde(default)]
    mcp: McpConfig,
}

impl McpConfig {
    /// Reads the `[mcp]` table from the text of a `gecko.toml`; other tables belong
    /// to [`GeckoConfig`] and are ignored here.
    pub fn parse(toml_text: &str, path: &Path) -> Result<McpConfig, RuntimeError> {
        toml::from_str::<Document>(toml_text)
            .map(|d| d.mcp)
            .map_err(|e| RuntimeError::Config {
                field: Some("mcp".to_string()),
                message: format!("Failed to parse {}: {e}", path.display()),
                source: Some(Box::new(e)),
            })
    }
}

/// The validated settings the tools run under, built only by [`ToolPolicy::new`] or
/// [`validate_startup`].
#[derive(Debug, Clone)]
pub struct ToolPolicy {
    allow_query: bool,
    allow_writes: bool,
    sync_roots: AllowedRoots,
    max_concurrent_runs: NonZeroUsize,
    checks: Vec<String>,
}

impl ToolPolicy {
    /// A policy whose `sync_roots` must each be an absolute path to an existing
    /// directory; they are kept canonicalized. Reads the filesystem, so async code
    /// calls it off the async workers.
    pub fn new(
        allow_query: bool,
        allow_writes: bool,
        sync_roots: Vec<PathBuf>,
        max_concurrent_runs: NonZeroUsize,
    ) -> Result<ToolPolicy, RuntimeError> {
        let sync_roots = AllowedRoots::new("mcp.sync_roots", &sync_roots)?;
        Ok(ToolPolicy {
            allow_query,
            allow_writes,
            sync_roots,
            max_concurrent_runs,
            checks: Vec::new(),
        })
    }

    /// Whether the `query` tool is offered.
    pub fn allow_query(&self) -> bool {
        self.allow_query
    }

    /// Whether the memory write tools are offered.
    pub fn allow_writes(&self) -> bool {
        self.allow_writes
    }

    /// The canonical directories `sync` may read from; empty disables `sync`.
    pub fn sync_roots(&self) -> &[PathBuf] {
        self.sync_roots.roots()
    }

    /// The roots a `sync` bundle path is checked against.
    pub fn allowed_roots(&self) -> &AllowedRoots {
        &self.sync_roots
    }

    /// The names of the configured checks, sorted; only [`validate_startup`], which
    /// reads the config, sets any.
    pub fn checks(&self) -> &[String] {
        &self.checks
    }

    /// How many `run` calls may execute at once.
    pub fn max_concurrent_runs(&self) -> NonZeroUsize {
        self.max_concurrent_runs
    }
}

/// Checks that every configured path is absolute and every sync root is an existing
/// directory, and returns the policy with the roots canonicalized and the names of the
/// configured checks.
pub fn validate_startup(
    cfg: &GeckoConfig,
    mcp: &McpConfig,
    env: &PathEnv,
) -> Result<ToolPolicy, RuntimeError> {
    validate_absolute_paths(cfg, env)?;
    let mut policy = ToolPolicy::new(
        mcp.allow_query,
        mcp.allow_writes,
        mcp.sync_roots.clone(),
        mcp.max_concurrent_runs,
    )?;
    policy.checks = cfg.checks.keys().cloned().collect();
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gecko_runtime::RuntimeError;
    use gecko_runtime::config::{GeckoConfig, PathEnv};
    use std::path::Path;

    fn p() -> &'static Path {
        Path::new("gecko.toml")
    }

    fn indexed(extra: &str) -> GeckoConfig {
        GeckoConfig::parse(&format!("[semantic_index]\nenabled = true\n{extra}"), p()).unwrap()
    }

    fn config_field(e: RuntimeError) -> Option<String> {
        match e {
            RuntimeError::Config { field, .. } => field,
            other => panic!("expected Config, got {other:?}"),
        }
    }

    fn mcp_with_roots(roots: &[&str]) -> McpConfig {
        McpConfig {
            sync_roots: roots.iter().map(Into::into).collect(),
            ..McpConfig::default()
        }
    }

    #[test]
    fn an_absent_mcp_table_is_the_safe_default() {
        let c = McpConfig::parse("[typedb]\n", p()).unwrap();
        assert!(!c.allow_query);
        assert!(c.sync_roots.is_empty());
        assert_eq!(c.max_concurrent_runs.get(), 4);
    }

    #[test]
    fn allow_writes_defaults_off() {
        for text in ["[typedb]\n", "[mcp]\n"] {
            assert!(!McpConfig::parse(text, p()).unwrap().allow_writes, "{text}");
        }
        assert!(!McpConfig::default().allow_writes);
    }

    #[test]
    fn allow_writes_parses() {
        let c = McpConfig::parse("[mcp]\nallow_writes = true\n", p()).unwrap();
        assert!(c.allow_writes);
        let policy = validate_startup(&GeckoConfig::default(), &c, &PathEnv::default()).unwrap();
        assert!(policy.allow_writes());
    }

    #[test]
    fn a_misspelled_mcp_key_is_refused() {
        let e = McpConfig::parse("[mcp]\nallow_qurey = true\n", p()).unwrap_err();
        assert!(matches!(e, RuntimeError::Config { .. }));
        assert!(e.to_string().contains("allow_qurey"), "{e}");
    }

    #[test]
    fn zero_concurrent_runs_is_refused() {
        let e = McpConfig::parse("[mcp]\nmax_concurrent_runs = 0\n", p()).unwrap_err();
        assert!(matches!(e, RuntimeError::Config { .. }), "{e:?}");
    }

    #[test]
    fn a_relative_model_path_is_refused_by_name() {
        let cfg = indexed("embedder = \"candle\"\nmodel_path = \"models\"\n");
        let e = validate_startup(&cfg, &McpConfig::default(), &PathEnv::default()).unwrap_err();
        assert_eq!(
            config_field(e).as_deref(),
            Some("semantic_index.model_path")
        );
    }

    #[test]
    fn a_relative_winning_cache_variable_is_refused() {
        let cfg = GeckoConfig::parse(
            "cache_dir = \"/abs\"\n[semantic_index]\nenabled = true\nembedder = \"candle\"\n",
            p(),
        )
        .unwrap();
        let env = PathEnv {
            gecko_cache_dir: Some("rel".into()),
            ..PathEnv::default()
        };
        let e = validate_startup(&cfg, &McpConfig::default(), &env).unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("GECKO_CACHE_DIR"));
    }

    #[test]
    fn a_tilde_path_is_relative() {
        let cfg = indexed("embedder = \"candle\"\nmodel_path = \"~/models\"\n");
        let e = validate_startup(&cfg, &McpConfig::default(), &PathEnv::default()).unwrap_err();
        assert_eq!(
            config_field(e).as_deref(),
            Some("semantic_index.model_path")
        );
    }

    #[test]
    fn a_relative_sync_root_is_refused() {
        let e = validate_startup(
            &GeckoConfig::default(),
            &mcp_with_roots(&["bundles"]),
            &PathEnv::default(),
        )
        .unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("mcp.sync_roots"));
    }

    #[test]
    fn a_missing_sync_root_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("nope");
        let e = validate_startup(
            &GeckoConfig::default(),
            &mcp_with_roots(&[missing.to_str().unwrap()]),
            &PathEnv::default(),
        )
        .unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("mcp.sync_roots"));
    }

    #[test]
    fn an_unusable_sync_root_keeps_its_io_error_as_the_source() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("nope");
        let e = ToolPolicy::new(false, false, vec![missing], NonZeroUsize::MIN).unwrap_err();
        let source = std::error::Error::source(&e).expect("a source");
        assert!(
            source.downcast_ref::<std::io::Error>().is_some(),
            "{source:?}"
        );
    }

    #[test]
    fn a_policy_canonicalizes_its_roots_and_reports_its_settings() {
        let tmp = tempfile::tempdir().unwrap();
        let raw = tmp.path().join("r/../r");
        std::fs::create_dir(tmp.path().join("r")).unwrap();
        let runs = NonZeroUsize::new(2).unwrap();
        let policy = ToolPolicy::new(true, false, vec![raw], runs).unwrap();
        assert!(policy.allow_query());
        assert_eq!(policy.max_concurrent_runs(), runs);
        assert_eq!(
            policy.sync_roots(),
            [std::fs::canonicalize(tmp.path().join("r")).unwrap()]
        );
    }

    #[test]
    fn a_file_as_sync_root_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("f");
        std::fs::write(&file, "x").unwrap();
        let e = validate_startup(
            &GeckoConfig::default(),
            &mcp_with_roots(&[file.to_str().unwrap()]),
            &PathEnv::default(),
        )
        .unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("mcp.sync_roots"));
    }

    #[cfg(unix)]
    #[test]
    fn sync_roots_are_canonicalized() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real");
        std::fs::create_dir(&target).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let policy = validate_startup(
            &GeckoConfig::default(),
            &mcp_with_roots(&[link.to_str().unwrap()]),
            &PathEnv::default(),
        )
        .unwrap();
        assert_eq!(
            policy.sync_roots()[0],
            std::fs::canonicalize(&target).unwrap()
        );
    }
}
