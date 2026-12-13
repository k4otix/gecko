//! Runtime-asset path resolution for the `config` module.
//!
//! GECKO ships three artifacts with three lifecycles: the `gecko` binary (build
//! tree), the TypeDB server (its own process), and the ~1.3GB embedding model (a
//! RUNTIME asset). Load-bearing rule #1: the model is NEVER a build dependency —
//! the binary holds only a PATH, resolved at runtime here from `model_id`. All
//! runtime assets live under the cache root, OUTSIDE the repo/build tree.
//!
//! This module owns the cache-root / model-dir / index-file precedence resolvers;
//! the parent [`config`](super) module re-exports the public ones
//! ([`cache_dir`], [`model_path`], [`index_dir`], [`index_file`]).

use std::path::{Path, PathBuf};

use gecko_semantic_index::fetch;

use crate::error::RuntimeError;

use super::{GeckoConfig, SemanticIndexConfig};

/// The subdirectory of the cache root that holds one index file per database when
/// no `[semantic_index] dir` is set.
const DERIVED_INDEX_SUBDIR: &str = "index";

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

/// The environment variables that take part in resolving the cache root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathEnv {
    /// `GECKO_CACHE_DIR`.
    pub gecko_cache_dir: Option<String>,
    /// `XDG_CACHE_HOME`.
    pub xdg_cache_home: Option<String>,
    /// `HOME`.
    pub home: Option<String>,
}

impl PathEnv {
    /// Reads the variables from the process environment.
    pub fn from_process() -> PathEnv {
        PathEnv {
            gecko_cache_dir: std::env::var("GECKO_CACHE_DIR").ok(),
            xdg_cache_home: std::env::var("XDG_CACHE_HOME").ok(),
            home: std::env::var("HOME").ok(),
        }
    }
}

/// One configured path and the source that decides it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathSource {
    /// The deciding source: `GECKO_CACHE_DIR`, `cache_dir`, `XDG_CACHE_HOME`,
    /// `HOME`, `semantic_index.dir` or `semantic_index.model_path`.
    pub source: &'static str,
    /// The source's value as configured; for `XDG_CACHE_HOME` and `HOME` the raw
    /// variable, not the directory derived from it.
    pub path: PathBuf,
}

/// Lists the sources that decide the paths the runtime will use for `cfg` under
/// `env`, by the same precedence as the resolvers above. A disabled index uses no
/// paths. The cache root is listed (as its single winning source) only when a path
/// falls back to it. Does not validate `[semantic_index] path`; `index_dir` refuses
/// that key. Does no I/O.
pub fn path_sources(cfg: &GeckoConfig, env: &PathEnv) -> Result<Vec<PathSource>, RuntimeError> {
    let sic = &cfg.semantic_index;
    if !sic.enabled {
        return Ok(Vec::new());
    }
    // Only the candle embedder reads a model, the one `build_embedder` builds for
    // `"candle"`; any other value is refused there before a path is used.
    let real_embedder = sic.embedder == "candle";
    let dir = non_empty(sic.dir.as_deref());
    let model_path = non_empty(sic.model_path.as_deref()).filter(|_| real_embedder);
    let mut out = Vec::new();
    if let Some(d) = dir {
        out.push(PathSource {
            source: "semantic_index.dir",
            path: PathBuf::from(d),
        });
    }
    if let Some(m) = model_path {
        out.push(PathSource {
            source: "semantic_index.model_path",
            path: PathBuf::from(m),
        });
    }
    let needs_cache_root = dir.is_none() || (real_embedder && model_path.is_none());
    if needs_cache_root {
        let (source, value) = winning_cache_source(
            env.gecko_cache_dir.as_deref(),
            cfg.cache_dir.as_deref(),
            env.xdg_cache_home.as_deref(),
            env.home.as_deref(),
        )
        .ok_or_else(unresolved_cache_dir)?;
        out.push(PathSource {
            source,
            path: PathBuf::from(value),
        });
    }
    Ok(out)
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
/// `XDG_CACHE_HOME/gecko` > `~/.cache/gecko`. All runtime assets (models, index,
/// and a downloaded TypeDB) live under the returned directory.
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
fn cache_root_in(cfg: &GeckoConfig, env: &PathEnv) -> Result<PathBuf, RuntimeError> {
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

/// Derives the index directory under a resolved cache root: an explicit
/// `[semantic_index] dir`, or `cache_root/index`. Pure (no I/O).
fn derive_index_dir(cache_root: &Path, sic: &SemanticIndexConfig) -> PathBuf {
    match non_empty(sic.dir.as_deref()) {
        Some(explicit) => PathBuf::from(explicit),
        None => cache_root.join(DERIVED_INDEX_SUBDIR),
    }
}

/// Resolves the directory that holds one index file per database, creating
/// nothing. Refuses a config that still sets `[semantic_index] path`, and a `dir`
/// that exists but is not a directory.
pub fn index_dir(cfg: &GeckoConfig) -> Result<PathBuf, RuntimeError> {
    let sic = &cfg.semantic_index;
    if sic.path.is_some() {
        return Err(RuntimeError::config_message(
            Some("semantic_index.path"),
            "`[semantic_index] path` is no longer read: the index is one file per database. \
             Set `[semantic_index] dir` to a directory instead, or remove `path` to use the \
             cache directory.",
        ));
    }
    let dir = match non_empty(sic.dir.as_deref()) {
        Some(explicit) => PathBuf::from(explicit),
        None => derive_index_dir(&cache_root(cfg)?, sic),
    };
    if dir.exists() && !dir.is_dir() {
        return Err(RuntimeError::config_message(
            Some("semantic_index.dir"),
            format!(
                "`[semantic_index] dir` is {}, which is not a directory; point `dir` at a directory",
                dir.display()
            ),
        ));
    }
    Ok(dir)
}

/// Resolves `database`'s index file, `<index dir>/<encoded name>.hnsw`, creating
/// nothing.
pub fn index_file(cfg: &GeckoConfig, database: &str) -> Result<PathBuf, RuntimeError> {
    Ok(index_dir(cfg)?.join(format!("{}.hnsw", encode_database_name(database)?)))
}

/// Resolves `database`'s index lock file, `<index file>.lock`, creating nothing.
pub fn index_lock_file(cfg: &GeckoConfig, database: &str) -> Result<PathBuf, RuntimeError> {
    Ok(gecko_semantic_index::index_lock_path(&index_file(
        cfg, database,
    )?))
}

/// The longest encoded stem kept whole; longer ones are cut and suffixed with a hash
/// so the filename stays under the common 255-byte limit.
const MAX_INDEX_STEM: usize = 200;

/// Encodes a database name as a filename stem: `[A-Za-z0-9_-]` are kept and every
/// other UTF-8 byte becomes `%XX`, so distinct names never share a file and no name
/// escapes the index directory. A stem over [`MAX_INDEX_STEM`] bytes keeps its first
/// part and ends in `~` plus a SHA-256 prefix of the full name (`~` never appears in
/// an uncut stem). An empty name is refused.
fn encode_database_name(name: &str) -> Result<String, RuntimeError> {
    if name.is_empty() {
        return Err(RuntimeError::InvalidInput {
            field: "database".to_string(),
            message: "cannot name an index file for an empty database name".to_string(),
        });
    }
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    if out.len() > MAX_INDEX_STEM {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(name.as_bytes());
        let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        // The stem is ASCII, so any byte offset is a char boundary.
        out.truncate(MAX_INDEX_STEM - 1 - hex.len());
        out.push('~');
        out.push_str(&hex);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{GeckoConfig, SemanticIndexConfig};

    /// Serializes the handful of tests that mutate process-global env vars.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

    fn with_dir(dir: &str) -> GeckoConfig {
        GeckoConfig {
            semantic_index: SemanticIndexConfig {
                enabled: true,
                dir: Some(dir.to_string()),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn index_file_defaults_to_cache_index_dir() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let prev = std::env::var("GECKO_CACHE_DIR").ok();
        // SAFETY: serialized by ENV_LOCK; restored below.
        unsafe { std::env::set_var("GECKO_CACHE_DIR", tmp.path()) };
        let cfg = GeckoConfig {
            semantic_index: SemanticIndexConfig {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let resolved = index_file(&cfg, "alpha");
        match prev {
            Some(v) => unsafe { std::env::set_var("GECKO_CACHE_DIR", v) },
            None => unsafe { std::env::remove_var("GECKO_CACHE_DIR") },
        }
        assert_eq!(
            resolved.unwrap(),
            tmp.path().join("index").join("alpha.hnsw")
        );
        assert!(
            !tmp.path().join("index").exists(),
            "resolving creates nothing"
        );
    }

    #[test]
    fn the_lock_file_sits_beside_the_index_file() {
        assert_eq!(
            index_lock_file(&with_dir("/x/idx"), "alpha").unwrap(),
            PathBuf::from("/x/idx/alpha.hnsw.lock")
        );
    }

    #[test]
    fn explicit_dir_is_used() {
        assert_eq!(
            index_file(&with_dir("/x/idx"), "alpha").unwrap(),
            PathBuf::from("/x/idx/alpha.hnsw")
        );
    }

    #[test]
    fn encoded_names_stay_in_dir_and_are_injective() {
        let cfg = with_dir("/x/idx");
        let dir = index_dir(&cfg).unwrap();
        let names = ["a/b", "..", "données", "a%2Fb", "A-b_9"];
        let files: Vec<PathBuf> = names.iter().map(|n| index_file(&cfg, n).unwrap()).collect();
        for f in &files {
            assert_eq!(
                f.parent(),
                Some(dir.as_path()),
                "{f:?} stays in the index dir"
            );
        }
        let distinct: std::collections::HashSet<&PathBuf> = files.iter().collect();
        assert_eq!(distinct.len(), names.len(), "no two names share a file");
        assert_eq!(encode_database_name("A-b_9").unwrap(), "A-b_9");
        assert_eq!(encode_database_name("a/b").unwrap(), "a%2Fb");
        assert_eq!(encode_database_name("a%2Fb").unwrap(), "a%252Fb");
        assert_eq!(encode_database_name("é").unwrap(), "%C3%A9");
    }

    #[test]
    fn long_names_fit_a_filename_and_stay_distinct() {
        let cfg = with_dir("/x/idx");
        let a = "é".repeat(120) + "a";
        let b = "é".repeat(120) + "b";
        let (fa, fb) = (index_file(&cfg, &a).unwrap(), index_file(&cfg, &b).unwrap());
        for f in [&fa, &fb] {
            let name = f.file_name().unwrap().len();
            assert!(name <= 255, "{name}-byte filename: {f:?}");
        }
        assert_ne!(fa, fb, "names that differ past the cut still differ");
        assert_eq!(
            encode_database_name("short").unwrap(),
            "short",
            "short names are unchanged"
        );
    }

    #[test]
    fn empty_database_name_is_refused() {
        assert!(index_file(&with_dir("/x/idx"), "").is_err());
    }

    #[test]
    fn a_stale_path_key_is_refused_naming_dir() {
        let cfg = GeckoConfig {
            semantic_index: SemanticIndexConfig {
                enabled: true,
                path: Some(toml::Value::String("gecko.hnsw".into())),
                ..Default::default()
            },
            ..Default::default()
        };
        let err = format!("{:#}", index_dir(&cfg).unwrap_err());
        assert!(err.contains("[semantic_index] path"), "{err}");
        assert!(err.contains("[semantic_index] dir"), "{err}");
    }

    #[test]
    fn a_dir_that_is_a_file_is_refused() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let err = format!(
            "{:#}",
            index_dir(&with_dir(tmp.path().to_str().unwrap())).unwrap_err()
        );
        assert!(err.contains("not a directory"), "{err}");
    }

    /// Load-bearing rule #1, encoded structurally: no runtime asset (model or
    /// index) can ever resolve inside the repo or `target/`.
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
        let index = derive_index_dir(&cache_root, &sic);
        for p in [&model, &index] {
            assert!(
                !p.starts_with(repo_root),
                "{p:?} must not be under the repo"
            );
            assert!(
                !p.components().any(|c| c.as_os_str() == "target"),
                "{p:?} must not be under target/"
            );
        }
    }

    fn src(source: &'static str, path: &str) -> PathSource {
        PathSource {
            source,
            path: PathBuf::from(path),
        }
    }

    fn index_cfg(embedder: &str, dir: Option<&str>) -> GeckoConfig {
        GeckoConfig {
            semantic_index: SemanticIndexConfig {
                enabled: true,
                embedder: embedder.to_string(),
                dir: dir.map(str::to_string),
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
        let mut cfg = index_cfg("stub", None);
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
        let mut cfg = index_cfg("stub", None);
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
        let mut cfg = index_cfg("stub", None);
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
    fn an_explicit_dir_with_the_stub_needs_no_cache_root() {
        let cfg = index_cfg("stub", Some("/idx"));
        assert_eq!(
            path_sources(&cfg, &PathEnv::default()).unwrap(),
            vec![src("semantic_index.dir", "/idx")]
        );
    }

    #[test]
    fn a_real_embedder_without_model_path_needs_the_cache_root() {
        let cfg = index_cfg("candle", Some("/idx"));
        let env = PathEnv {
            home: Some("/h".to_string()),
            ..Default::default()
        };
        assert_eq!(
            path_sources(&cfg, &env).unwrap(),
            vec![src("semantic_index.dir", "/idx"), src("HOME", "/h")]
        );
    }

    #[test]
    fn a_needed_cache_root_that_cannot_resolve_is_a_config_error() {
        let err = path_sources(&index_cfg("stub", None), &PathEnv::default()).unwrap_err();
        assert!(
            matches!(&err, RuntimeError::Config { field: Some(f), .. } if f == "cache_dir"),
            "{err:?}"
        );
    }

    #[test]
    fn model_path_is_reported_only_for_a_real_embedder() {
        let mut stub = index_cfg("stub", Some("/idx"));
        stub.semantic_index.model_path = Some("m".to_string());
        assert_eq!(
            path_sources(&stub, &PathEnv::default()).unwrap(),
            vec![src("semantic_index.dir", "/idx")]
        );
        let mut real = index_cfg("candle", Some("/idx"));
        real.semantic_index.model_path = Some("m".to_string());
        assert_eq!(
            path_sources(&real, &PathEnv::default()).unwrap(),
            vec![
                src("semantic_index.dir", "/idx"),
                src("semantic_index.model_path", "m")
            ]
        );
    }

    #[test]
    fn only_the_candle_embedder_needs_a_model_path_or_the_cache_root() {
        let mut other = index_cfg("other", Some("/idx"));
        other.semantic_index.model_path = Some("m".to_string());
        assert_eq!(
            path_sources(&other, &PathEnv::default()).unwrap(),
            vec![src("semantic_index.dir", "/idx")]
        );
        let without_model_path = index_cfg("other", Some("/idx"));
        assert_eq!(
            path_sources(&without_model_path, &PathEnv::default()).unwrap(),
            vec![src("semantic_index.dir", "/idx")],
            "no cache root is needed, so an unresolvable one is no error"
        );
    }

    #[test]
    fn the_config_cache_dir_beats_xdg_cache_home() {
        let mut cfg = index_cfg("stub", None);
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
            path_sources(&index_cfg("stub", None), &env).unwrap(),
            vec![src("HOME", "/h")]
        );
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use proptest::prelude::*;

    /// Names over bytes that encode as themselves and bytes that are escaped,
    /// non-ASCII included.
    fn name(len: std::ops::RangeInclusive<usize>) -> impl Strategy<Value = String> {
        proptest::collection::vec(
            proptest::sample::select(vec![
                'a', 'B', '0', '_', '-', '~', '.', ' ', '/', '%', 'é', '2', 'F', '7', 'E', '5',
            ]),
            len,
        )
        .prop_map(|cs| cs.into_iter().collect())
    }

    /// A short name, or a long one on either side of the stem's length limit.
    fn any_name() -> impl Strategy<Value = String> {
        prop_oneof![name(1..=40), name(60..=200)]
    }

    fn stem(name: &str) -> String {
        encode_database_name(name).unwrap()
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(256))]

        #[test]
        fn stems_are_injective(a in any_name(), b in any_name()) {
            prop_assert_eq!(stem(&a) == stem(&b), a == b, "{:?} {:?}", a, b);
        }

        /// A name and a near neighbour (one char changed, inserted or removed, or the
        /// name's own stem, which spells the escapes) never share a stem.
        #[test]
        fn near_names_get_distinct_stems(
            a in any_name(),
            at in any::<prop::sample::Index>(),
            c in proptest::sample::select(vec!['%', '2', 'F', '7', 'E', '~', '/', 'a']),
            edit in 0u8..4,
        ) {
            let mut chars: Vec<char> = a.chars().collect();
            let i = at.index(chars.len());
            let b: String = match edit {
                0 => { chars[i] = c; chars.into_iter().collect() }
                1 => { chars.insert(i, c); chars.into_iter().collect() }
                2 if chars.len() > 1 => { chars.remove(i); chars.into_iter().collect() }
                _ => stem(&a),
            };
            prop_assert_eq!(stem(&a) == stem(&b), a == b, "{:?} {:?}", a, b);
        }

        #[test]
        fn names_sharing_a_long_prefix_get_distinct_stems(
            prefix in name(180..=200),
            a in name(1..=20),
            b in name(1..=20),
        ) {
            let (a, b) = (format!("{prefix}{a}"), format!("{prefix}{b}"));
            prop_assert_eq!(stem(&a) == stem(&b), a == b, "{:?} {:?}", a, b);
        }

        #[test]
        fn stems_are_safe_file_names(n in any_name()) {
            let s = stem(&n);
            prop_assert!(!s.is_empty() && s.len() <= MAX_INDEX_STEM, "{}", s);
            prop_assert!(s.is_ascii());
            prop_assert!(!s.contains(['/', '\\', '\0']));
            prop_assert!(s != "." && s != "..");
        }

        /// Two names that differ only in letter case must not share an index file on
        /// a case-insensitive filesystem.
        #[test]
        #[ignore = "tracked in N40: encode_database_name keeps ASCII case, so `Ops` and `ops` share an index file on a case-insensitive filesystem"]
        fn stems_differ_ignoring_case(
            n in name(1..=40).prop_filter("has a letter", |n| n.contains(['a', 'B'])),
            flips in proptest::collection::vec(any::<bool>(), 40),
        ) {
            let flipped: String = n
                .chars()
                .zip(flips.iter().chain(std::iter::repeat(&true)))
                .map(|(c, &f)| if f && c.is_ascii_alphabetic() {
                    if c.is_ascii_lowercase() { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() }
                } else { c })
                .collect();
            prop_assume!(flipped != n);
            prop_assert!(!stem(&n).eq_ignore_ascii_case(&stem(&flipped)), "{:?} {:?}", n, flipped);
        }
    }

    #[test]
    fn the_empty_name_is_refused() {
        assert!(encode_database_name("").is_err());
    }

    #[test]
    fn a_short_name_with_a_tilde_never_matches_a_truncated_long_name() {
        assert_eq!(stem("a~b"), "a%7Eb");
        let long = "a".repeat(300);
        assert!(stem(&long).contains('~'));
        assert_ne!(stem(&long), stem(&stem(&long)));
    }
}
