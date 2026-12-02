//! The `[mcp]` table of `gecko.toml` and the checks run once at startup.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use gecko_runtime::RuntimeError;
use gecko_runtime::config::{GeckoConfig, PathEnv, path_sources};
use serde::Deserialize;

const DEFAULT_MAX_CONCURRENT_RUNS: usize = 4;

fn four() -> NonZeroUsize {
    NonZeroUsize::new(DEFAULT_MAX_CONCURRENT_RUNS).expect("the default is non-zero")
}

/// The `[mcp]` table. Absent means every gated tool stays off.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    /// Whether the `query` tool is offered.
    #[serde(default)]
    pub allow_query: bool,
    /// Whether the memory write tools (`remember`, `derive`, `supersede`, `contest`,
    /// `retract`, `rests_on`) are offered, and the cyber writes (`cyber_claim`,
    /// `cyber_disposition`) when the config enables cyber. It does not affect `run`,
    /// `sync`, `recall` or the cyber reads.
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
    sync_roots: Vec<PathBuf>,
    max_concurrent_runs: NonZeroUsize,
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
        let mut canonical_roots = Vec::with_capacity(sync_roots.len());
        for root in &sync_roots {
            absolute_required("mcp.sync_roots", root)?;
            let canonical = std::fs::canonicalize(root).map_err(|e| {
                RuntimeError::config(
                    Some("mcp.sync_roots"),
                    &format!("sync root `{}` is unusable", root.display()),
                    e,
                )
            })?;
            if !canonical.is_dir() {
                return Err(RuntimeError::config_message(
                    Some("mcp.sync_roots"),
                    format!("sync root `{}` is not a directory", root.display()),
                ));
            }
            canonical_roots.push(canonical);
        }
        Ok(ToolPolicy {
            allow_query,
            allow_writes,
            sync_roots: canonical_roots,
            max_concurrent_runs,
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
        &self.sync_roots
    }

    /// How many `run` calls may execute at once.
    pub fn max_concurrent_runs(&self) -> NonZeroUsize {
        self.max_concurrent_runs
    }
}

fn absolute_required(field: &str, path: &Path) -> Result<(), RuntimeError> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err(RuntimeError::config_message(
            Some(field),
            format!(
                "{field} must be an absolute path, got `{}` (`~` is not expanded)",
                path.display()
            ),
        ))
    }
}

/// Checks that every configured path is absolute and every sync root is an existing
/// directory, and returns the policy with the roots canonicalized.
pub fn validate_startup(
    cfg: &GeckoConfig,
    mcp: &McpConfig,
    env: &PathEnv,
) -> Result<ToolPolicy, RuntimeError> {
    for source in path_sources(cfg, env)? {
        absolute_required(source.source, &source.path)?;
    }
    ToolPolicy::new(
        mcp.allow_query,
        mcp.allow_writes,
        mcp.sync_roots.clone(),
        mcp.max_concurrent_runs,
    )
}

/// Trims a database name and refuses an empty one or one with control characters.
pub fn validate_database_name(raw: &str) -> Result<String, RuntimeError> {
    let name = raw.trim();
    let problem = if name.is_empty() {
        Some("the database name is empty")
    } else if name.chars().any(char::is_control) {
        Some("the database name contains a control character")
    } else {
        None
    };
    match problem {
        Some(message) => Err(RuntimeError::InvalidInput {
            field: "database".to_string(),
            message: message.to_string(),
        }),
        None => Ok(name.to_string()),
    }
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
    fn a_relative_index_dir_is_refused_by_name() {
        let cfg = indexed("dir = \"idx\"\n");
        let e = validate_startup(&cfg, &McpConfig::default(), &PathEnv::default()).unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("semantic_index.dir"));
    }

    #[test]
    fn a_relative_winning_cache_variable_is_refused() {
        let cfg = GeckoConfig::parse(
            "cache_dir = \"/abs\"\n[semantic_index]\nenabled = true\n",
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
        let cfg = indexed("dir = \"~/idx\"\n");
        let e = validate_startup(&cfg, &McpConfig::default(), &PathEnv::default()).unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("semantic_index.dir"));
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

    #[test]
    fn database_names_are_trimmed_and_checked() {
        assert_eq!(validate_database_name(" db ").unwrap(), "db");
        for bad in ["", "   ", "a\nb"] {
            match validate_database_name(bad).unwrap_err() {
                RuntimeError::InvalidInput { field, .. } => assert_eq!(field, "database"),
                other => panic!("expected InvalidInput, got {other:?}"),
            }
        }
    }
}
