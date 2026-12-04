//! Startup checks shared by the hosts that serve a runtime.

use std::path::{Path, PathBuf};

use crate::RuntimeError;
use crate::config::{GeckoConfig, PathEnv, path_sources};

/// Refuses a relative `path`, naming `field`.
pub fn absolute_required(field: &str, path: &Path) -> Result<(), RuntimeError> {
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

/// Checks that every configured path is absolute.
pub fn validate_absolute_paths(cfg: &GeckoConfig, env: &PathEnv) -> Result<(), RuntimeError> {
    for source in path_sources(cfg, env)? {
        absolute_required(source.source, &source.path)?;
    }
    Ok(())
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

/// Refuses a blank STIX bundle name, naming the field `bundle_name`.
pub fn validate_stix_bundle_name(name: &str) -> Result<(), RuntimeError> {
    if name.trim().is_empty() {
        return Err(RuntimeError::InvalidInput {
            field: "bundle_name".to_string(),
            message: "the bundle name must not be empty".to_string(),
        });
    }
    Ok(())
}

/// Refuses a sensor bundle name that is not of the form `[A-Za-z0-9._-]+`, naming
/// the field `bundle_name`.
#[cfg(feature = "cyber")]
pub fn validate_sensor_bundle_name(name: &str) -> Result<(), RuntimeError> {
    if !cyber_gecko::sensors::is_valid_name(name) {
        return Err(RuntimeError::InvalidInput {
            field: "bundle_name".to_string(),
            message: format!("the bundle name '{name}' is not of the form [A-Za-z0-9._-]+"),
        });
    }
    Ok(())
}

/// The one message every path refused by [`AllowedRoots`] carries, so a refusal says
/// nothing about what exists on disk.
pub const PATH_REFUSED: &str =
    "the path is not an allowed directory or file under the configured roots";

/// The uniform [`PATH_REFUSED`] refusal, naming the field `path`.
pub fn path_refused() -> RuntimeError {
    RuntimeError::InvalidInput {
        field: "path".to_string(),
        message: PATH_REFUSED.to_string(),
    }
}

/// Canonical directories a caller-supplied path must lie under; empty allows nothing.
#[derive(Debug, Clone, Default)]
pub struct AllowedRoots(Vec<PathBuf>);

/// A canonical directory [`AllowedRoots::check_dir`] accepted.
#[derive(Debug, Clone)]
pub struct CheckedDir(PathBuf);

/// A canonical regular file [`AllowedRoots::check_file`] accepted.
#[derive(Debug, Clone)]
pub struct CheckedFile(PathBuf);

impl AllowedRoots {
    /// Canonicalizes `roots`, each of which must be an absolute path to an existing
    /// directory; a refusal is a configuration error naming `field`. Reads the
    /// filesystem, so async code calls it off the async workers.
    pub fn new(field: &str, roots: &[PathBuf]) -> Result<Self, RuntimeError> {
        let mut canonical_roots = Vec::with_capacity(roots.len());
        for root in roots {
            absolute_required(field, root)?;
            let canonical = std::fs::canonicalize(root).map_err(|e| {
                RuntimeError::config(
                    Some(field),
                    &format!("{field} entry `{}` is unusable", root.display()),
                    e,
                )
            })?;
            if !canonical.is_dir() {
                return Err(RuntimeError::config_message(
                    Some(field),
                    format!("{field} entry `{}` is not a directory", root.display()),
                ));
            }
            canonical_roots.push(canonical);
        }
        Ok(AllowedRoots(canonical_roots))
    }

    /// Whether no root is configured, so every path is refused.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The canonical roots.
    pub fn roots(&self) -> &[PathBuf] {
        &self.0
    }

    /// These roots followed by those of `other` that are not already among them.
    pub fn merge(mut self, other: AllowedRoots) -> AllowedRoots {
        for root in other.0 {
            if !self.0.contains(&root) {
                self.0.push(root);
            }
        }
        self
    }

    /// Canonicalizes an absolute `raw` and returns it if it lies under a root and
    /// `wanted` accepts its metadata; every refusal is [`PATH_REFUSED`].
    async fn check(
        &self,
        raw: &str,
        wanted: fn(&std::fs::Metadata) -> bool,
    ) -> Result<PathBuf, RuntimeError> {
        if !Path::new(raw).is_absolute() {
            return Err(path_refused());
        }
        let canonical = tokio::fs::canonicalize(raw)
            .await
            .map_err(|_| path_refused())?;
        let kind_ok = tokio::fs::metadata(&canonical)
            .await
            .map(|m| wanted(&m))
            .unwrap_or(false);
        if kind_ok && self.0.iter().any(|root| canonical.starts_with(root)) {
            Ok(canonical)
        } else {
            Err(path_refused())
        }
    }

    /// Accepts an absolute `raw` only as a directory under one of the roots.
    pub async fn check_dir(&self, raw: &str) -> Result<CheckedDir, RuntimeError> {
        self.check(raw, std::fs::Metadata::is_dir)
            .await
            .map(CheckedDir)
    }

    /// Accepts an absolute `raw` only as a regular file under one of the roots.
    pub async fn check_file(&self, raw: &str) -> Result<CheckedFile, RuntimeError> {
        self.check(raw, std::fs::Metadata::is_file)
            .await
            .map(CheckedFile)
    }
}

/// Refuses `path` unless its last component is, without following a symlink, of the
/// kind `wanted` accepts.
async fn recheck_leaf(
    path: &Path,
    wanted: fn(&std::fs::Metadata) -> bool,
) -> Result<(), RuntimeError> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) if wanted(&meta) && !meta.file_type().is_symlink() => Ok(()),
        _ => Err(path_refused()),
    }
}

impl CheckedDir {
    /// The canonical directory.
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Confirms, just before the directory is read, that its last component is still
    /// a directory and not a symlink; a refusal is [`PATH_REFUSED`]. An intermediate
    /// component swapped for a symlink is not caught, and the leaf can still be
    /// swapped between this check and the read.
    pub async fn recheck(&self) -> Result<(), RuntimeError> {
        recheck_leaf(&self.0, std::fs::Metadata::is_dir).await
    }
}

impl CheckedFile {
    /// The canonical file.
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Confirms, just before the file is read, that its last component is still a
    /// regular file and not a symlink; a refusal is [`PATH_REFUSED`]. An intermediate
    /// component swapped for a symlink is not caught, and the leaf can still be
    /// swapped between this check and the read.
    pub async fn recheck(&self) -> Result<(), RuntimeError> {
        recheck_leaf(&self.0, std::fs::Metadata::is_file).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_bundle_name_refused(err: RuntimeError) {
        match err {
            RuntimeError::InvalidInput { field, message } => {
                assert_eq!(field, "bundle_name");
                assert!(!message.contains("--"), "names no CLI flag: {message}");
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[test]
    fn stix_bundle_names_must_not_be_blank() {
        validate_stix_bundle_name("attack").unwrap();
        for bad in ["", "  "] {
            assert_bundle_name_refused(validate_stix_bundle_name(bad).unwrap_err());
        }
    }

    #[cfg(feature = "cyber")]
    #[test]
    fn sensor_bundle_names_are_checked() {
        validate_sensor_bundle_name("sensors.v-1_a").unwrap();
        for bad in ["", "a b", "x/y"] {
            assert_bundle_name_refused(validate_sensor_bundle_name(bad).unwrap_err());
        }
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

    fn indexed(dir: Option<&str>, model_path: Option<&str>) -> GeckoConfig {
        GeckoConfig {
            semantic_index: crate::config::SemanticIndexConfig {
                enabled: true,
                dir: dir.map(str::to_string),
                model_path: model_path.map(str::to_string),
                embedder: "candle".to_string(),
                ..crate::config::SemanticIndexConfig::default()
            },
            ..GeckoConfig::default()
        }
    }

    #[test]
    fn a_relative_configured_path_is_refused_naming_its_field() {
        let env = PathEnv {
            home: Some("/home/u".to_string()),
            ..PathEnv::default()
        };
        for (cfg, field) in [
            (indexed(Some("relative/index"), None), "semantic_index.dir"),
            (
                indexed(Some("/abs/index"), Some("models/bge")),
                "semantic_index.model_path",
            ),
        ] {
            match validate_absolute_paths(&cfg, &env).unwrap_err() {
                RuntimeError::Config {
                    field: Some(got),
                    message,
                    ..
                } => {
                    assert_eq!(got, field);
                    assert!(message.contains(field), "{message}");
                }
                other => panic!("expected a Config error, got {other:?}"),
            }
        }
    }

    #[test]
    fn all_absolute_configured_paths_pass() {
        let env = PathEnv {
            home: Some("/home/u".to_string()),
            ..PathEnv::default()
        };
        let cfg = indexed(Some("/abs/index"), Some("/abs/models/bge"));
        validate_absolute_paths(&cfg, &env).expect("absolute paths pass");
        validate_absolute_paths(&GeckoConfig::default(), &env).expect("no paths pass");
    }

    #[test]
    fn merged_roots_keep_order_without_repeats() {
        let dirs: Vec<tempfile::TempDir> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let paths: Vec<PathBuf> = dirs.iter().map(|d| d.path().to_path_buf()).collect();
        let first = AllowedRoots::new("first", &paths[..2]).unwrap();
        let second = AllowedRoots::new("second", &[paths[2].clone(), paths[0].clone()]).unwrap();
        let canonical: Vec<PathBuf> = [0, 1, 2]
            .iter()
            .map(|&i| std::fs::canonicalize(&paths[i]).unwrap())
            .collect();
        assert_eq!(first.merge(second).roots(), canonical);
        assert!(
            AllowedRoots::default()
                .merge(AllowedRoots::default())
                .is_empty()
        );
    }

    fn root() -> (tempfile::TempDir, AllowedRoots) {
        let dir = tempfile::tempdir().unwrap();
        let roots = AllowedRoots::new("roots", &[dir.path().to_path_buf()]).unwrap();
        (dir, roots)
    }

    fn assert_refused(e: RuntimeError) {
        match e {
            RuntimeError::InvalidInput { field, message } => {
                assert_eq!(field, "path");
                assert_eq!(message, PATH_REFUSED);
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    fn s(path: &Path) -> &str {
        path.to_str().unwrap()
    }

    #[tokio::test]
    async fn dir_under_root_is_accepted() {
        let (dir, roots) = root();
        std::fs::create_dir(dir.path().join("b")).unwrap();
        let checked = roots
            .check_dir(s(&dir.path().join("b/../b")))
            .await
            .unwrap();
        assert_eq!(
            checked.path(),
            std::fs::canonicalize(dir.path().join("b")).unwrap()
        );
        checked.recheck().await.unwrap();
    }

    #[tokio::test]
    async fn file_under_root_is_accepted_by_check_file_only() {
        let (dir, roots) = root();
        let file = dir.path().join("f.json");
        std::fs::write(&file, "{}").unwrap();
        let checked = roots.check_file(s(&file)).await.unwrap();
        assert_eq!(checked.path(), std::fs::canonicalize(&file).unwrap());
        checked.recheck().await.unwrap();
        assert_refused(roots.check_dir(s(&file)).await.unwrap_err());
        assert_refused(roots.check_file(s(dir.path())).await.unwrap_err());
    }

    #[tokio::test]
    async fn outside_root_is_refused() {
        let (_dir, roots) = root();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("f"), "x").unwrap();
        assert_refused(roots.check_dir(s(outside.path())).await.unwrap_err());
        assert_refused(
            roots
                .check_file(s(&outside.path().join("f")))
                .await
                .unwrap_err(),
        );
    }

    #[tokio::test]
    async fn a_sibling_sharing_the_root_name_as_a_prefix_is_refused() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("root");
        let sibling = parent.path().join("root-x");
        std::fs::create_dir_all(root.join("b")).unwrap();
        std::fs::create_dir_all(sibling.join("b")).unwrap();
        std::fs::write(sibling.join("f.json"), "{}").unwrap();
        let roots = AllowedRoots::new("roots", std::slice::from_ref(&root)).unwrap();
        roots.check_dir(s(&root.join("b"))).await.unwrap();
        assert_refused(roots.check_dir(s(&sibling)).await.unwrap_err());
        assert_refused(roots.check_dir(s(&sibling.join("b"))).await.unwrap_err());
        assert_refused(
            roots
                .check_file(s(&sibling.join("f.json")))
                .await
                .unwrap_err(),
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_escaping_root_is_refused() {
        let (dir, roots) = root();
        let outside = tempfile::tempdir().unwrap();
        let link = dir.path().join("escape");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        assert_refused(roots.check_dir(s(&link)).await.unwrap_err());
    }

    #[tokio::test]
    async fn relative_is_refused() {
        let cwd = std::env::current_dir().unwrap();
        let roots = AllowedRoots::new("roots", std::slice::from_ref(&cwd)).unwrap();
        assert!(cwd.join("src").is_dir(), "tests run from the package root");
        assert_refused(roots.check_dir("src").await.unwrap_err());
        assert_refused(roots.check_file("Cargo.toml").await.unwrap_err());
    }

    #[tokio::test]
    async fn missing_is_refused() {
        let (dir, roots) = root();
        let missing = dir.path().join("nope");
        assert_refused(roots.check_dir(s(&missing)).await.unwrap_err());
        assert_refused(roots.check_file(s(&missing)).await.unwrap_err());
    }

    #[tokio::test]
    async fn every_refusal_has_the_same_message() {
        let (dir, roots) = root();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f"), "x").unwrap();
        let errors = [
            roots.check_dir("relative").await.unwrap_err(),
            roots
                .check_dir(s(&dir.path().join("nope")))
                .await
                .unwrap_err(),
            roots.check_dir(s(&dir.path().join("f"))).await.unwrap_err(),
            roots.check_dir(s(outside.path())).await.unwrap_err(),
            AllowedRoots::default()
                .check_dir(s(dir.path()))
                .await
                .unwrap_err(),
        ];
        for e in errors {
            assert_eq!(e.to_envelope().message, PATH_REFUSED);
            assert_refused(e);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recheck_catches_a_leaf_swapped_for_a_symlink() {
        let (dir, roots) = root();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("b")).unwrap();
        let checked = roots.check_dir(s(&dir.path().join("b"))).await.unwrap();
        std::fs::remove_dir(checked.path()).unwrap();
        std::os::unix::fs::symlink(outside.path(), checked.path()).unwrap();
        assert_refused(checked.recheck().await.unwrap_err());

        let file = dir.path().join("f");
        std::fs::write(&file, "x").unwrap();
        let checked = roots.check_file(s(&file)).await.unwrap();
        std::fs::remove_file(checked.path()).unwrap();
        std::fs::write(outside.path().join("g"), "y").unwrap();
        std::os::unix::fs::symlink(outside.path().join("g"), checked.path()).unwrap();
        assert_refused(checked.recheck().await.unwrap_err());
    }

    #[tokio::test]
    async fn recheck_catches_a_removed_leaf() {
        let (dir, roots) = root();
        std::fs::create_dir(dir.path().join("b")).unwrap();
        let checked = roots.check_dir(s(&dir.path().join("b"))).await.unwrap();
        std::fs::remove_dir(checked.path()).unwrap();
        assert_refused(checked.recheck().await.unwrap_err());

        std::fs::write(dir.path().join("f"), "x").unwrap();
        let checked = roots.check_file(s(&dir.path().join("f"))).await.unwrap();
        std::fs::remove_file(checked.path()).unwrap();
        assert_refused(checked.recheck().await.unwrap_err());
    }

    #[test]
    fn new_refuses_a_relative_root() {
        match AllowedRoots::new("server.allowed_roots", &[PathBuf::from("bundles")]).unwrap_err() {
            RuntimeError::Config { field, .. } => {
                assert_eq!(field.as_deref(), Some("server.allowed_roots"))
            }
            other => panic!("expected Config, got {other:?}"),
        }
    }

    #[test]
    fn new_keeps_the_io_error_of_a_missing_root_and_refuses_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let e = AllowedRoots::new("roots", &[dir.path().join("nope")]).unwrap_err();
        assert!(matches!(&e, RuntimeError::Config { field: Some(f), .. } if f == "roots"));
        let source = std::error::Error::source(&e).expect("a source");
        assert!(source.downcast_ref::<std::io::Error>().is_some());

        std::fs::write(dir.path().join("f"), "x").unwrap();
        let e = AllowedRoots::new("roots", &[dir.path().join("f")]).unwrap_err();
        assert!(matches!(&e, RuntimeError::Config { field: Some(f), .. } if f == "roots"));
    }

    #[test]
    fn default_roots_are_empty() {
        let roots = AllowedRoots::default();
        assert!(roots.is_empty());
        assert!(roots.roots().is_empty());
        let dir = tempfile::tempdir().unwrap();
        assert!(
            !AllowedRoots::new("roots", &[dir.path().to_path_buf()])
                .unwrap()
                .is_empty()
        );
    }
}
