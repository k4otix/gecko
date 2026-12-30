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

/// Refuses a name that cannot be an intelligence source's, naming the field `source`.
#[cfg(feature = "cyber")]
pub fn validate_intel_source_name(name: &str) -> Result<(), RuntimeError> {
    if !cyber_gecko::intel::is_valid_source_name(name) {
        return Err(RuntimeError::InvalidInput {
            field: "source".to_string(),
            message: "a source's name is letters, digits, `.`, `_` and `-`, and begins with a \
                      letter or digit"
                .to_string(),
        });
    }
    Ok(())
}

/// The one message every path refused by [`AllowedRoots`] carries, so a refusal says
/// nothing about what exists on disk.
pub const PATH_REFUSED: &str =
    "the path is not an allowed directory or file under the configured roots";

/// Whether `err` is the uniform [`PATH_REFUSED`] refusal.
pub fn is_path_refused(err: &RuntimeError) -> bool {
    matches!(err, RuntimeError::InvalidInput { field, message }
        if field == "path" && message == PATH_REFUSED)
}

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

/// A canonical directory [`AllowedRoots::check_dir`] accepted, with the root it lies
/// under and its identity when it was checked.
#[derive(Debug, Clone)]
pub struct CheckedDir {
    path: PathBuf,
    root: PathBuf,
    id: Option<(u64, u64)>,
}

/// The `(device, inode)` of `meta`, where the platform has one.
pub(crate) fn identity(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// A canonical regular file [`AllowedRoots::check_file`] accepted, with the root it
/// lies under.
#[derive(Debug, Clone)]
pub struct CheckedFile {
    root: PathBuf,
    rel: PathBuf,
    path: PathBuf,
}

/// A regular file opened under its allowed root by [`CheckedFile::open`].
#[derive(Debug)]
pub struct OpenedFile {
    file: std::fs::File,
    path: PathBuf,
}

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

    /// Canonicalizes an absolute `raw` and returns it, with the root it lies under,
    /// if `wanted` accepts its metadata; every refusal is [`PATH_REFUSED`].
    async fn check(
        &self,
        raw: &str,
        wanted: fn(&std::fs::Metadata) -> bool,
    ) -> Result<(PathBuf, PathBuf, std::fs::Metadata), RuntimeError> {
        if !Path::new(raw).is_absolute() {
            return Err(path_refused());
        }
        let canonical = tokio::fs::canonicalize(raw)
            .await
            .map_err(|_| path_refused())?;
        let meta = tokio::fs::metadata(&canonical)
            .await
            .map_err(|_| path_refused())?;
        match self.0.iter().find(|root| canonical.starts_with(root)) {
            Some(root) if wanted(&meta) => Ok((canonical, root.clone(), meta)),
            _ => Err(path_refused()),
        }
    }

    /// Accepts an absolute `raw` only as a directory under one of the roots.
    pub async fn check_dir(&self, raw: &str) -> Result<CheckedDir, RuntimeError> {
        self.check(raw, std::fs::Metadata::is_dir)
            .await
            .map(|(path, root, meta)| CheckedDir {
                id: identity(&meta),
                path,
                root,
            })
    }

    /// Accepts an absolute `raw` only as a regular file under one of the roots.
    pub async fn check_file(&self, raw: &str) -> Result<CheckedFile, RuntimeError> {
        let (path, root, _) = self.check(raw, std::fs::Metadata::is_file).await?;
        let rel = path
            .strip_prefix(&root)
            .map_err(|_| path_refused())?
            .to_path_buf();
        Ok(CheckedFile { root, rel, path })
    }
}

/// Canonical directories, each inside an allowed root, in which a person may write a bundle's
/// files; none by default.
#[derive(Debug, Clone, Default)]
pub struct EditableRoots(Vec<PathBuf>);

impl EditableRoots {
    /// Canonicalizes `roots` as [`AllowedRoots::new`] does, and refuses one that lies in none of
    /// `allowed`: what is saved must be able to be synced. A refusal is a configuration error
    /// naming `field`.
    pub fn new(
        field: &str,
        roots: &[PathBuf],
        allowed: &AllowedRoots,
    ) -> Result<Self, RuntimeError> {
        let editable = AllowedRoots::new(field, roots)?.0;
        for (root, written) in editable.iter().zip(roots) {
            if !allowed.0.iter().any(|a| root.starts_with(a)) {
                return Err(RuntimeError::config_message(
                    Some(field),
                    format!(
                        "{field} entry `{}` is in no allowed root: list it, or a directory above \
                         it, under server.allowed_roots too",
                        written.display()
                    ),
                ));
            }
        }
        Ok(EditableRoots(editable))
    }

    /// Whether no root is configured, so nothing may be edited.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The canonical roots.
    pub fn roots(&self) -> &[PathBuf] {
        &self.0
    }

    /// The root that `path` lies in, and the names from there to it. It goes by the text alone and
    /// touches no disk, since `path` can be any that a database holds: another machine's, or one
    /// on a network drive that somebody else chose.
    pub fn locate<'p>(&self, path: &'p str) -> Option<(&Path, Vec<&'p str>)> {
        self.0.iter().find_map(|root| {
            // Only the root of the disk ends with a `/` of its own.
            let above = root.to_str()?.trim_end_matches('/');
            let rest = path.strip_prefix(above)?;
            if path == root.to_str()? {
                return Some((root.as_path(), vec![]));
            }
            let parts: Vec<&str> = rest.strip_prefix('/')?.split('/').collect();
            let names = parts.iter().all(|p| !matches!(*p, "" | "." | ".."));
            names.then_some((root.as_path(), parts))
        })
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
        &self.path
    }

    /// Confirms that the directory is still the one checked: its last component a
    /// directory and not a symlink, its path still canonical and under its root, and,
    /// where the platform has one, its identity unchanged. A refusal is
    /// [`PATH_REFUSED`]. A swap between two rechecks, such as during a parse, is not
    /// caught by either.
    pub async fn recheck(&self) -> Result<(), RuntimeError> {
        recheck_leaf(&self.path, std::fs::Metadata::is_dir).await?;
        let canonical = tokio::fs::canonicalize(&self.path)
            .await
            .map_err(|_| path_refused())?;
        if canonical != self.path || !canonical.starts_with(&self.root) {
            return Err(path_refused());
        }
        let meta = tokio::fs::metadata(&self.path)
            .await
            .map_err(|_| path_refused())?;
        if identity(&meta) != self.id {
            return Err(path_refused());
        }
        Ok(())
    }
}

impl CheckedFile {
    /// The canonical file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens the file for reading by walking down from its root without following
    /// any symlink, so a component swapped since the check cannot redirect the open
    /// outside the root; a refusal, a non-regular file included, is
    /// [`PATH_REFUSED`]. On a non-Unix target the leaf is rechecked and the path
    /// opened, and an intermediate component swapped for a symlink is not caught.
    pub async fn open(&self) -> Result<OpenedFile, RuntimeError> {
        let (root, rel, path) = (self.root.clone(), self.rel.clone(), self.path.clone());
        #[cfg(not(unix))]
        recheck_leaf(&path, std::fs::Metadata::is_file).await?;
        let file = crate::ops::blocking("checked file open", move || open_beneath(&root, &rel))
            .await?
            .map_err(|_| path_refused())?;
        Ok(OpenedFile { file, path })
    }
}

impl OpenedFile {
    /// The canonical path the file was opened at.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The open file.
    pub fn into_file(self) -> std::fs::File {
        self.file
    }
}

/// Opens the regular file `rel` under `root`: the root, then each directory with
/// `O_NOFOLLOW`, then the leaf with `O_NOFOLLOW | O_NONBLOCK`, so no symlink is
/// followed and a FIFO cannot block the open. Every descriptor is close-on-exec.
#[cfg(unix)]
fn open_beneath(root: &Path, rel: &Path) -> std::io::Result<std::fs::File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    fn c_path(bytes: &[u8]) -> std::io::Result<CString> {
        CString::new(bytes).map_err(|_| std::io::ErrorKind::InvalidInput.into())
    }
    fn owned(fd: libc::c_int) -> std::io::Result<OwnedFd> {
        if fd < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            // SAFETY: `fd` was just returned by a successful open and is owned here.
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        }
    }

    let names: Vec<&std::ffi::OsStr> = rel
        .components()
        .map(|c| match c {
            Component::Normal(name) => Ok(name),
            _ => Err(std::io::Error::from(std::io::ErrorKind::InvalidInput)),
        })
        .collect::<std::io::Result<_>>()?;
    let Some((leaf, parents)) = names.split_last() else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    let root = c_path(root.as_os_str().as_bytes())?;
    // SAFETY: `root` is a valid NUL-terminated path.
    let mut dir = owned(unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    })?;
    for name in parents {
        let name = c_path(name.as_bytes())?;
        // SAFETY: `dir` is an open directory and `name` a valid NUL-terminated name.
        dir = owned(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
    }
    let leaf = c_path(leaf.as_bytes())?;
    // SAFETY: as above.
    let fd = owned(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    })?;
    let file = std::fs::File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

/// Opens `root.join(rel)`; the caller has rechecked the leaf.
#[cfg(not(unix))]
fn open_beneath(root: &Path, rel: &Path) -> std::io::Result<std::fs::File> {
    let file = std::fs::File::open(root.join(rel))?;
    if !file.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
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

    fn indexed(model_path: Option<&str>) -> GeckoConfig {
        GeckoConfig {
            semantic_index: crate::config::SemanticIndexConfig {
                enabled: true,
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
        let field = "semantic_index.model_path";
        match validate_absolute_paths(&indexed(Some("models/bge")), &env).unwrap_err() {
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

    #[test]
    fn all_absolute_configured_paths_pass() {
        let env = PathEnv {
            home: Some("/home/u".to_string()),
            ..PathEnv::default()
        };
        let cfg = indexed(Some("/abs/models/bge"));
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
        let opened = checked.open().await.unwrap();
        assert_eq!(opened.path(), checked.path());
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
        assert_refused(checked.open().await.unwrap_err());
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
        assert_refused(checked.open().await.unwrap_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recheck_refuses_a_directory_replaced_by_another() {
        let (dir, roots) = root();
        std::fs::create_dir(dir.path().join("b")).unwrap();
        let checked = roots.check_dir(s(&dir.path().join("b"))).await.unwrap();
        checked.recheck().await.unwrap();
        std::fs::rename(dir.path().join("b"), dir.path().join("b-moved")).unwrap();
        std::fs::create_dir(dir.path().join("b")).unwrap();
        assert_refused(checked.recheck().await.unwrap_err());
    }

    #[test]
    fn is_path_refused_matches_only_the_uniform_refusal() {
        assert!(is_path_refused(&path_refused()));
        assert!(!is_path_refused(&RuntimeError::InvalidInput {
            field: "path".to_string(),
            message: "a parse error".to_string(),
        }));
    }

    /// The text of the file `checked` opens.
    async fn opened_text(checked: &CheckedFile) -> Result<String, RuntimeError> {
        use std::io::Read;
        let mut text = String::new();
        checked
            .open()
            .await?
            .into_file()
            .read_to_string(&mut text)
            .unwrap();
        Ok(text)
    }

    #[tokio::test]
    async fn open_reads_a_nested_file() {
        let (dir, roots) = root();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        std::fs::write(dir.path().join("a/b/f"), "nested").unwrap();
        let checked = roots
            .check_file(s(&dir.path().join("a/b/f")))
            .await
            .unwrap();
        assert_eq!(opened_text(&checked).await.unwrap(), "nested");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_refuses_a_parent_swapped_for_a_symlink() {
        let (dir, roots) = root();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("a")).unwrap();
        std::fs::write(dir.path().join("a/f"), "inside").unwrap();
        std::fs::write(outside.path().join("f"), "outside").unwrap();
        let checked = roots.check_file(s(&dir.path().join("a/f"))).await.unwrap();
        std::fs::rename(dir.path().join("a"), dir.path().join("a-moved")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("a")).unwrap();
        assert_refused(opened_text(&checked).await.unwrap_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_refuses_a_parent_swapped_for_an_in_root_symlink() {
        let (dir, roots) = root();
        std::fs::create_dir(dir.path().join("a")).unwrap();
        std::fs::create_dir(dir.path().join("b")).unwrap();
        std::fs::write(dir.path().join("a/f"), "a").unwrap();
        std::fs::write(dir.path().join("b/f"), "b").unwrap();
        let checked = roots.check_file(s(&dir.path().join("a/f"))).await.unwrap();
        std::fs::rename(dir.path().join("a"), dir.path().join("a-moved")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("b"), dir.path().join("a")).unwrap();
        assert_refused(opened_text(&checked).await.unwrap_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_path_through_an_in_root_symlink_opens_its_canonical_file() {
        let (dir, roots) = root();
        std::fs::create_dir(dir.path().join("b")).unwrap();
        std::fs::write(dir.path().join("b/f"), "b").unwrap();
        std::os::unix::fs::symlink(dir.path().join("b"), dir.path().join("link")).unwrap();
        let checked = roots
            .check_file(s(&dir.path().join("link/f")))
            .await
            .unwrap();
        let opened = checked.open().await.unwrap();
        assert_eq!(
            opened.path(),
            std::fs::canonicalize(dir.path().join("b/f")).unwrap()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_refuses_a_leaf_swapped_for_a_fifo() {
        let (dir, roots) = root();
        let file = dir.path().join("f");
        std::fs::write(&file, "x").unwrap();
        let checked = roots.check_file(s(&file)).await.unwrap();
        std::fs::remove_file(&file).unwrap();
        let c = std::ffi::CString::new(file.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let opened = tokio::time::timeout(std::time::Duration::from_secs(5), checked.open())
            .await
            .expect("the open does not hang");
        assert_refused(opened.unwrap_err());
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

    /// catches: writing where reading was not allowed.
    #[test]
    fn an_editable_root_lies_in_an_allowed_one() {
        let tmp = tempfile::tempdir().unwrap();
        let at = tmp.path().canonicalize().unwrap();
        for dir in ["a/b/in", "a/bc", "other"] {
            std::fs::create_dir_all(at.join(dir)).unwrap();
        }
        std::fs::write(at.join("a/b/file"), "").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(at.join("other"), at.join("a/b/out")).unwrap();
        let allowed = AllowedRoots::new("server.allowed_roots", &[at.join("a/b")]).unwrap();
        let new = |root: PathBuf| EditableRoots::new("server.editable_roots", &[root], &allowed);

        for inside in ["a/b", "a/b/in"] {
            assert_eq!(new(at.join(inside)).unwrap().roots(), [at.join(inside)]);
        }
        let mut refused = vec![
            PathBuf::from("a/b"),
            at.join("a/b/missing"),
            at.join("a/b/file"),
            at.join("other"),
            at.join("a"),
            at.join("a/bc"),
        ];
        if cfg!(unix) {
            refused.push(at.join("a/b/out"));
        }
        for root in refused {
            match new(root.clone()) {
                Err(RuntimeError::Config { field, .. }) => {
                    assert_eq!(field.as_deref(), Some("server.editable_roots"), "{root:?}");
                }
                other => panic!("{root:?}: {other:?}"),
            }
        }
    }

    /// catches: a path taken for one inside a root.
    #[test]
    fn a_path_is_located_by_its_text_alone() {
        let roots = EditableRoots(vec!["/r/mine".into(), "/s".into()]);
        for (path, found) in [
            ("/r/mine", Some(("/r/mine", vec![]))),
            ("/r/mine/kb/.b", Some(("/r/mine", vec!["kb", ".b"]))),
            ("/s/x", Some(("/s", vec!["x"]))),
            ("/r", None),
            ("/r/mine2/kb", None),
            ("/r/mine/../other", None),
            ("/r/mine/./kb", None),
            ("/r/mine//kb", None),
            ("/r/mine/kb/", None),
            ("/r//mine/kb", None),
            ("r/mine/kb", None),
            ("sensors", None),
            ("", None),
        ] {
            let found = found.map(|(root, parts)| (Path::new(root), parts));
            assert_eq!(roots.locate(path), found, "{path}");
        }
        let disk = EditableRoots(vec!["/".into()]);
        assert_eq!(disk.locate("/a/b"), Some((Path::new("/"), vec!["a", "b"])));
        assert_eq!(disk.locate("/"), Some((Path::new("/"), vec![])));
        assert_eq!(disk.locate(""), None);
    }
}
