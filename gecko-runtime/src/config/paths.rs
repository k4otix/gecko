//! Runtime-asset path resolution for the `config` module.
//!
//! GECKO ships three artifacts with three lifecycles: the `gecko` binary (build
//! tree), the TypeDB server (its own process), and the ~1.3GB embedding model (a
//! RUNTIME asset). Load-bearing rule #1: the model is NEVER a build dependency —
//! the binary holds only a PATH, resolved at runtime here from `model_id`. All
//! runtime assets live under the cache root, OUTSIDE the repo/build tree.
//!
//! This module owns the cache-root / model-dir precedence resolvers; the parent
//! [`config`](super) module re-exports the public ones ([`cache_dir`],
//! [`model_path`]).

use std::path::{Path, PathBuf};

use gecko_semantic_index::fetch;

use crate::error::RuntimeError;

use super::GeckoConfig;

/// Treats an empty string as unset: `Some("")` collapses to `None`, so a blank
/// config/env value falls through to the next precedence step.
fn non_empty(s: Option<&str>) -> Option<&str> {
    s.filter(|v| !v.is_empty())
}

/// The error for a cache root no source resolves.
fn unresolved_cache_dir() -> RuntimeError {
    RuntimeError::config_message(
        Some("cache_dir"),
        "cannot resolve GECKO cache dir: set GECKO_CACHE_DIR, or `cache_dir` in \
         gecko.toml, or ensure HOME/XDG_CACHE_HOME is set",
    )
}

/// The single source that decides the cache root, as its label and raw value.
/// Order: `GECKO_CACHE_DIR` env > `gecko.toml` `cache_dir` > `XDG_CACHE_HOME` >
/// `HOME`; an empty value is unset. Does no I/O.
fn winning_cache_source<'a>(
    env_override: Option<&'a str>,
    cfg_cache: Option<&'a str>,
    xdg_cache_home: Option<&'a str>,
    home: Option<&'a str>,
) -> Option<(&'static str, &'a str)> {
    [
        ("GECKO_CACHE_DIR", env_override),
        ("cache_dir", cfg_cache),
        ("XDG_CACHE_HOME", xdg_cache_home),
        ("HOME", home),
    ]
    .into_iter()
    .find_map(|(label, v)| non_empty(v).map(|v| (label, v)))
}

/// Pure precedence resolver for the cache root, factored out for testing. Order:
/// `GECKO_CACHE_DIR` env > `gecko.toml` `cache_dir` > `XDG_CACHE_HOME/gecko` >
/// `<home>/.cache/gecko`. Does no I/O and reads no environment itself — callers
/// pass the resolved inputs.
fn resolve_cache_dir(
    env_override: Option<&str>,
    cfg_cache: Option<&str>,
    xdg_cache_home: Option<&str>,
    home: Option<&str>,
) -> Result<PathBuf, RuntimeError> {
    match winning_cache_source(env_override, cfg_cache, xdg_cache_home, home) {
        Some(("XDG_CACHE_HOME", v)) => Ok(PathBuf::from(v).join("gecko")),
        Some(("HOME", v)) => Ok(PathBuf::from(v).join(".cache").join("gecko")),
        Some((_, v)) => Ok(PathBuf::from(v)),
        None => Err(unresolved_cache_dir()),
    }
}

/// The environment variables that take part in resolving the cache root and the config
/// directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathEnv {
    /// `GECKO_CACHE_DIR`.
    pub gecko_cache_dir: Option<String>,
    /// `XDG_CACHE_HOME`.
    pub xdg_cache_home: Option<String>,
    /// `HOME`.
    pub home: Option<String>,
    /// `GECKO_CONFIG_DIR`.
    pub gecko_config_dir: Option<String>,
    /// `XDG_CONFIG_HOME`.
    pub xdg_config_home: Option<String>,
}

impl PathEnv {
    /// Reads the variables from the process environment.
    pub fn from_process() -> PathEnv {
        PathEnv {
            gecko_cache_dir: std::env::var("GECKO_CACHE_DIR").ok(),
            xdg_cache_home: std::env::var("XDG_CACHE_HOME").ok(),
            home: std::env::var("HOME").ok(),
            gecko_config_dir: std::env::var("GECKO_CONFIG_DIR").ok(),
            xdg_config_home: std::env::var("XDG_CONFIG_HOME").ok(),
        }
    }

    /// The directory of the user's own files, credentials and approvals: `GECKO_CONFIG_DIR`,
    /// else `$XDG_CONFIG_HOME/gecko`, else `~/.config/gecko`. Only the environment names it,
    /// never a file: a `gecko.toml` that came with a repository could name one of its own.
    pub fn config_dir(&self) -> Result<PathBuf, String> {
        if let Some(dir) = non_empty(self.gecko_config_dir.as_deref()) {
            let dir = PathBuf::from(dir);
            return if dir.is_absolute() {
                Ok(dir)
            } else {
                Err("GECKO_CONFIG_DIR is not an absolute path".to_string())
            };
        }
        // The XDG specification says to ignore a relative one.
        let absolute = |v: &Option<String>| {
            let dir = PathBuf::from(non_empty(v.as_deref())?);
            dir.is_absolute().then_some(dir)
        };
        absolute(&self.xdg_config_home)
            .or_else(|| Some(absolute(&self.home)?.join(".config")))
            .map(|dir| dir.join("gecko"))
            .ok_or_else(|| {
                "no config directory: set HOME, XDG_CONFIG_HOME or GECKO_CONFIG_DIR".to_string()
            })
    }
}

/// One configured path and the source that decides it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathSource {
    /// The deciding source: `GECKO_CACHE_DIR`, `cache_dir`, `XDG_CACHE_HOME`,
    /// `HOME` or `semantic_index.model_path`.
    pub source: &'static str,
    /// The source's value as configured; for `XDG_CACHE_HOME` and `HOME` the raw
    /// variable, not the directory derived from it.
    pub path: PathBuf,
}

/// Lists the sources that decide the paths the runtime will use for `cfg` under
/// `env`, by the same precedence as the resolvers above. Only the candle embedder
/// reads a path, its model's: `[semantic_index] model_path` when set, else the
/// cache root (listed as its single winning source). A disabled index, and any
/// other embedder, use no paths. Does no I/O.
pub fn path_sources(cfg: &GeckoConfig, env: &PathEnv) -> Result<Vec<PathSource>, RuntimeError> {
    let sic = &cfg.semantic_index;
    // Only the candle embedder reads a model, the one `build_embedder` builds for
    // `"candle"`; any other value is refused there before a path is used.
    if !sic.enabled || sic.embedder != "candle" {
        return Ok(Vec::new());
    }
    if let Some(m) = non_empty(sic.model_path.as_deref()) {
        return Ok(vec![PathSource {
            source: "semantic_index.model_path",
            path: PathBuf::from(m),
        }]);
    }
    let (source, value) = winning_cache_source(
        env.gecko_cache_dir.as_deref(),
        cfg.cache_dir.as_deref(),
        env.xdg_cache_home.as_deref(),
        env.home.as_deref(),
    )
    .ok_or_else(unresolved_cache_dir)?;
    Ok(vec![PathSource {
        source,
        path: PathBuf::from(value),
    }])
}

/// Creates the cache root `root` and its missing parents, without group or other
/// write whatever the umask. An existing directory is left as it is.
#[doc(hidden)]
pub fn ensure_cache_root(root: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o755);
    }
    builder.create(root)
}

/// Resolves the GECKO cache root and ensures it exists and is writable.
///
/// Precedence: `GECKO_CACHE_DIR` env > `gecko.toml` `cache_dir` >
/// `XDG_CACHE_HOME/gecko` > `~/.cache/gecko`. All runtime assets (models, the
/// guest compile cache and a downloaded TypeDB) live under the returned directory.
pub fn cache_dir(cfg: &GeckoConfig) -> Result<PathBuf, RuntimeError> {
    let dir = cache_root(cfg)?;
    ensure_cache_root(&dir)
        .map_err(|e| RuntimeError::io(&format!("cache dir not creatable: {}", dir.display()), e))?;
    Ok(dir)
}

/// Resolves the cache root by the [`cache_dir`] precedence without creating it.
pub fn cache_root(cfg: &GeckoConfig) -> Result<PathBuf, RuntimeError> {
    cache_root_in(cfg, &PathEnv::from_process())
}

/// [`cache_root`] with the environment variables in `env`.
pub fn cache_root_in(cfg: &GeckoConfig, env: &PathEnv) -> Result<PathBuf, RuntimeError> {
    resolve_cache_dir(
        env.gecko_cache_dir.as_deref(),
        cfg.cache_dir.as_deref(),
        env.xdg_cache_home.as_deref(),
        env.home.as_deref(),
    )
}

/// The directory for the sandbox guest's compile cache, `<cache root>/wasmtime`, by
/// the [`cache_dir`] precedence; `None` when no source resolves the root. Does no
/// I/O: the sandbox executor checks the directory, and creates it, before it uses it.
pub(crate) fn guest_cache_dir(cfg: &GeckoConfig) -> Option<PathBuf> {
    guest_cache_dir_in(cfg, &PathEnv::from_process())
}

/// [`guest_cache_dir`] with the environment variables in `env`.
fn guest_cache_dir_in(cfg: &GeckoConfig, env: &PathEnv) -> Option<PathBuf> {
    cache_root_in(cfg, env)
        .ok()
        .map(|root| root.join("wasmtime"))
}

/// Checks that `model_id` is `<model>@<revision>` and safe to use both as a
/// directory strictly below the models directory and as segments of a download
/// URL. The model is one or more `/`-separated names and the revision is one
/// name; a name is non-empty, is not `.` or `..`, and holds no `\`, `:` or
/// control character. The text is checked as written, not through
/// [`Path::components`], which drops a `.` segment and a doubled `/`.
pub(crate) fn validate_model_id(model_id: &str) -> Result<(), String> {
    let (model, revision) = fetch::parse_model_id(model_id).map_err(|e| format!("{e:#}"))?;
    let refuse = |why: &str| Err(format!("model_id '{}' {why}", model_id.escape_debug()));
    if model_id
        .chars()
        .any(|c| c == '\\' || c == ':' || c.is_control())
    {
        return refuse("may not contain '\\', ':' or a control character");
    }
    let plain = |name: &str| !matches!(name, "" | "." | "..");
    if !model.split('/').all(plain) {
        return refuse(
            "must name a directory under the cache root: its model may not be absolute or \
             contain an empty, '.' or '..' segment",
        );
    }
    if revision.contains('/') || !plain(revision) {
        return refuse("must have a revision that is one name: not '.', '..' or a path");
    }
    Ok(())
}

/// The error for a `model_id` that [`validate_model_id`] refuses.
fn invalid_model_id(message: String) -> RuntimeError {
    RuntimeError::config_message(Some("semantic_index.model_id"), message)
}

/// Resolves the directory `model_id` is staged in, content-addressed as
/// `cache_root/models/<model_id>/`. Pure (no I/O); refuses an id
/// [`validate_model_id`] refuses.
fn derive_model_path(cache_root: &Path, model_id: &str) -> Result<PathBuf, RuntimeError> {
    validate_model_id(model_id).map_err(invalid_model_id)?;
    Ok(cache_root.join("models").join(model_id))
}

/// Resolves the directory `model_id` is staged in for `cfg`: `[semantic_index]
/// model_path` when set, else the directory derived under the cache root. Creates
/// nothing.
pub(crate) fn model_dir_for(cfg: &GeckoConfig, model_id: &str) -> Result<PathBuf, RuntimeError> {
    if let Some(explicit) = non_empty(cfg.semantic_index.model_path.as_deref()) {
        return Ok(PathBuf::from(explicit));
    }
    derive_model_path(&cache_root(cfg)?, model_id)
}

/// Resolves the embedding model directory. Content-addressed as
/// `cache_dir/models/<model_id>/` unless `[semantic_index] model_path` is set,
/// which overrides (air-gapped / pre-provisioned dirs). Load-bearing rule #1:
/// this path is always OUTSIDE the build tree. Creates nothing.
pub fn model_path(cfg: &GeckoConfig) -> Result<PathBuf, RuntimeError> {
    model_dir_for(cfg, &cfg.semantic_index.model_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{GeckoConfig, SemanticIndexConfig};

    /// Serializes the handful of tests that mutate process-global env vars.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// catches: the user's credentials looked for in a directory they did not name.
    #[test]
    fn the_config_directory_comes_from_the_environment() {
        for (gecko, xdg, home, want) in [
            (Some("/g"), Some("/x"), Some("/h"), Some("/g")),
            (Some(""), Some("/x"), Some("/h"), Some("/x/gecko")),
            (None, Some("x"), Some("/h"), Some("/h/.config/gecko")),
            (None, None, Some("/h"), Some("/h/.config/gecko")),
            (Some("g"), Some("/x"), Some("/h"), None),
            (None, None, Some("h"), None),
            (None, None, None, None),
        ] {
            let env = PathEnv {
                gecko_config_dir: gecko.map(str::to_string),
                xdg_config_home: xdg.map(str::to_string),
                home: home.map(str::to_string),
                ..PathEnv::default()
            };
            assert_eq!(env.config_dir().ok(), want.map(PathBuf::from), "{env:?}");
        }
    }

    #[test]
    fn cache_dir_precedence_env_over_config_over_xdg_over_home() {
        // env override wins over everything
        assert_eq!(
            resolve_cache_dir(Some("/e"), Some("/c"), Some("/x"), Some("/h")).unwrap(),
            PathBuf::from("/e")
        );
        // config wins over xdg/home
        assert_eq!(
            resolve_cache_dir(None, Some("/c"), Some("/x"), Some("/h")).unwrap(),
            PathBuf::from("/c")
        );
        // xdg (gets /gecko suffix) wins over home
        assert_eq!(
            resolve_cache_dir(None, None, Some("/x"), Some("/h")).unwrap(),
            PathBuf::from("/x/gecko")
        );
        // home fallback → ~/.cache/gecko
        assert_eq!(
            resolve_cache_dir(None, None, None, Some("/h")).unwrap(),
            PathBuf::from("/h/.cache/gecko")
        );
        // empty strings are treated as unset
        assert_eq!(
            resolve_cache_dir(Some(""), Some(""), Some(""), Some("/h")).unwrap(),
            PathBuf::from("/h/.cache/gecko")
        );
        // nothing resolvable → error
        assert!(resolve_cache_dir(None, None, None, None).is_err());
    }

    #[test]
    fn cache_dir_env_override_is_created_and_writable() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("nested/cache");
        let prev = std::env::var("GECKO_CACHE_DIR").ok();
        // SAFETY: serialized by ENV_LOCK; restored below.
        unsafe { std::env::set_var("GECKO_CACHE_DIR", &target) };
        let resolved = cache_dir(&GeckoConfig::default()).unwrap();
        assert_eq!(resolved, target);
        assert!(resolved.is_dir(), "cache dir should be created");
        match prev {
            Some(v) => unsafe { std::env::set_var("GECKO_CACHE_DIR", v) },
            None => unsafe { std::env::remove_var("GECKO_CACHE_DIR") },
        }
    }

    #[test]
    fn model_path_derives_from_cache_and_model_id() {
        assert_eq!(
            derive_model_path(Path::new("/cache/gecko"), "bge-large-en-v1.5@abc123").unwrap(),
            PathBuf::from("/cache/gecko/models/bge-large-en-v1.5@abc123")
        );
        assert_eq!(
            derive_model_path(Path::new("/cache/gecko"), "BAAI/bge-large-en-v1.5@abc123").unwrap(),
            PathBuf::from("/cache/gecko/models/BAAI/bge-large-en-v1.5@abc123")
        );
    }

    #[test]
    fn model_ids_that_escape_the_models_dir_or_lack_a_revision_are_refused() {
        for bad in [
            "/tmp/evil@rev",
            "../../../etc@rev",
            "a/../../b@rev",
            "./a@rev",
            "no-revision",
            "@rev",
            "model@",
            // A revision is one name: it is a URL segment and a directory name.
            "BAAI/bge@..",
            "BAAI/bge@.",
            "BAAI/bge@rev/sub",
            "BAAI/bge@rev/.",
            "BAAI/@rev",
            // Segments `Path::components` would drop.
            "a/./b@rev",
            "a//b@rev",
            "a/b/@rev",
            // Separators and bytes of other platforms and layers.
            "..\\..\\evil@rev",
            "a\\b@rev",
            "C:evil@rev",
            "a\0b@rev",
            "a\nb@rev",
        ] {
            assert!(validate_model_id(bad).is_err(), "{bad} must be refused");
            let err = derive_model_path(Path::new("/cache/gecko"), bad).unwrap_err();
            assert!(
                matches!(&err, RuntimeError::Config { field: Some(f), .. } if f == "semantic_index.model_id"),
                "{bad}: {err:?}"
            );
        }
        validate_model_id("BAAI/bge-large-en-v1.5@d4aa6901").unwrap();
        validate_model_id("bge-large-en-v1.5@<revision>").unwrap();
        validate_model_id(&super::super::default_model_id()).unwrap();
    }

    #[test]
    fn resolving_the_model_path_creates_nothing() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("cache");
        let prev = std::env::var("GECKO_CACHE_DIR").ok();
        // SAFETY: serialized by ENV_LOCK; restored below.
        unsafe { std::env::set_var("GECKO_CACHE_DIR", &cache) };
        let resolved = model_path(&GeckoConfig::default());
        match prev {
            Some(v) => unsafe { std::env::set_var("GECKO_CACHE_DIR", v) },
            None => unsafe { std::env::remove_var("GECKO_CACHE_DIR") },
        }
        assert!(resolved.unwrap().starts_with(cache.join("models")));
        assert!(!cache.exists(), "resolving creates nothing");
    }

    #[test]
    fn model_path_explicit_override_wins() {
        let sic = SemanticIndexConfig {
            model_id: "bge-large-en-v1.5@abc123".to_string(),
            model_path: Some("/opt/preprovisioned/model".to_string()),
            ..Default::default()
        };
        // The resolver honors the override without touching the cache root.
        let cfg = GeckoConfig {
            semantic_index: sic,
            ..Default::default()
        };
        assert_eq!(
            model_path(&cfg).unwrap(),
            PathBuf::from("/opt/preprovisioned/model")
        );
    }

    /// Load-bearing rule #1, encoded structurally: the model can never resolve
    /// inside the repo or `target/`.
    #[test]
    fn runtime_assets_never_resolve_inside_repo_or_target() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");
        // A representative cache root outside the repo (as ~/.cache/gecko would be).
        let cache_root = resolve_cache_dir(None, None, None, Some("/home/gecko-user")).unwrap();
        assert!(
            !cache_root.starts_with(repo_root),
            "cache root must be outside the repo"
        );
        let sic = SemanticIndexConfig::default();
        let model = derive_model_path(&cache_root, &sic.model_id).unwrap();
        assert!(
            !model.starts_with(repo_root),
            "{model:?} must not be under the repo"
        );
        assert!(
            !model.components().any(|c| c.as_os_str() == "target"),
            "{model:?} must not be under target/"
        );
    }

    fn src(source: &'static str, path: &str) -> PathSource {
        PathSource {
            source,
            path: PathBuf::from(path),
        }
    }

    fn index_cfg(embedder: &str) -> GeckoConfig {
        GeckoConfig {
            semantic_index: SemanticIndexConfig {
                enabled: true,
                embedder: embedder.to_string(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn an_index_that_is_off_needs_no_paths() {
        let cfg = GeckoConfig {
            semantic_index: SemanticIndexConfig {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(path_sources(&cfg, &PathEnv::default()).unwrap(), vec![]);
    }

    #[test]
    fn the_winning_cache_source_is_the_one_reported() {
        let mut cfg = index_cfg("candle");
        cfg.cache_dir = Some("/abs".to_string());
        let env = PathEnv {
            gecko_cache_dir: Some("rel/cache".to_string()),
            ..Default::default()
        };
        assert_eq!(
            path_sources(&cfg, &env).unwrap(),
            vec![src("GECKO_CACHE_DIR", "rel/cache")]
        );
    }

    #[test]
    fn the_guest_cache_follows_the_cache_root_and_does_no_io() {
        let root = tempfile::tempdir().unwrap();
        let mut cfg = index_cfg("candle");
        let missing = root.path().join("from-config");
        cfg.cache_dir = Some(missing.display().to_string());
        let home = PathEnv {
            home: Some("/home/u".to_string()),
            ..Default::default()
        };
        assert_eq!(
            guest_cache_dir_in(&cfg, &home),
            Some(missing.join("wasmtime"))
        );
        assert!(!missing.exists(), "resolving the directory created it");

        let env = PathEnv {
            gecko_cache_dir: Some("/from-env".to_string()),
            ..home.clone()
        };
        assert_eq!(
            guest_cache_dir_in(&cfg, &env),
            Some(PathBuf::from("/from-env/wasmtime"))
        );

        cfg.cache_dir = None;
        assert_eq!(
            guest_cache_dir_in(&cfg, &home),
            Some(PathBuf::from("/home/u/.cache/gecko/wasmtime"))
        );
        assert_eq!(guest_cache_dir_in(&cfg, &PathEnv::default()), None);
    }

    #[test]
    fn an_empty_value_falls_through() {
        let mut cfg = index_cfg("candle");
        cfg.cache_dir = Some(String::new());
        let env = PathEnv {
            gecko_cache_dir: Some(String::new()),
            xdg_cache_home: Some("/x".to_string()),
            ..Default::default()
        };
        assert_eq!(
            path_sources(&cfg, &env).unwrap(),
            vec![src("XDG_CACHE_HOME", "/x")]
        );
    }

    #[test]
    fn a_stub_index_needs_no_cache_root() {
        assert_eq!(
            path_sources(&index_cfg("stub"), &PathEnv::default()).unwrap(),
            vec![],
            "no cache root is needed, so an unresolvable one is no error"
        );
    }

    #[test]
    fn a_real_embedder_without_model_path_needs_the_cache_root() {
        let env = PathEnv {
            home: Some("/h".to_string()),
            ..Default::default()
        };
        assert_eq!(
            path_sources(&index_cfg("candle"), &env).unwrap(),
            vec![src("HOME", "/h")]
        );
    }

    #[test]
    fn a_needed_cache_root_that_cannot_resolve_is_a_config_error() {
        let err = path_sources(&index_cfg("candle"), &PathEnv::default()).unwrap_err();
        assert!(
            matches!(&err, RuntimeError::Config { field: Some(f), .. } if f == "cache_dir"),
            "{err:?}"
        );
    }

    #[test]
    fn model_path_is_reported_only_for_a_real_embedder() {
        let mut stub = index_cfg("stub");
        stub.semantic_index.model_path = Some("m".to_string());
        assert_eq!(path_sources(&stub, &PathEnv::default()).unwrap(), vec![]);
        let mut real = index_cfg("candle");
        real.semantic_index.model_path = Some("m".to_string());
        assert_eq!(
            path_sources(&real, &PathEnv::default()).unwrap(),
            vec![src("semantic_index.model_path", "m")]
        );
    }

    #[test]
    fn only_the_candle_embedder_needs_a_model_path_or_the_cache_root() {
        let mut other = index_cfg("other");
        other.semantic_index.model_path = Some("m".to_string());
        assert_eq!(path_sources(&other, &PathEnv::default()).unwrap(), vec![]);
        assert_eq!(
            path_sources(&index_cfg("other"), &PathEnv::default()).unwrap(),
            vec![],
            "no cache root is needed, so an unresolvable one is no error"
        );
    }

    #[test]
    fn the_config_cache_dir_beats_xdg_cache_home() {
        let mut cfg = index_cfg("candle");
        cfg.cache_dir = Some("/c".to_string());
        let env = PathEnv {
            xdg_cache_home: Some("/x".to_string()),
            home: Some("/h".to_string()),
            ..Default::default()
        };
        assert_eq!(
            path_sources(&cfg, &env).unwrap(),
            vec![src("cache_dir", "/c")]
        );
    }

    #[test]
    fn home_alone_is_the_fallback_cache_source() {
        let env = PathEnv {
            home: Some("/h".to_string()),
            ..Default::default()
        };
        assert_eq!(
            path_sources(&index_cfg("candle"), &env).unwrap(),
            vec![src("HOME", "/h")]
        );
    }
}
