//! The sandbox guest's wasmtime compile-cache directory: which paths the host trusts
//! to hold native code it loads unchecked.

use std::path::{Component, Path, PathBuf};

/// Accepts `dir` as a compile cache and returns the path to use: `dir` without a
/// trailing `/` or `.` component, which would make `lstat` follow a symlink. A
/// missing directory is created (mode `0o700` on Unix). The cache holds native code
/// the host loads unchecked, so `dir` must be absolute, below the root and free of
/// `..`, and, on Unix, a real directory (not a symlink) owned by the effective user
/// and writable by no one else. Only the last component is checked, not its parents.
pub(super) fn check_cache_dir(dir: &Path) -> std::result::Result<PathBuf, String> {
    if !dir.is_absolute() {
        return Err("the path is not absolute".to_string());
    }
    if dir.components().any(|c| c == Component::ParentDir) {
        return Err("the path contains `..`".to_string());
    }
    let dir: PathBuf = dir.components().collect();
    if dir.parent().is_none() {
        return Err("the path is the filesystem root".to_string());
    }
    if let Err(e) = std::fs::symlink_metadata(&dir) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(format!("cannot read it: {e}"));
        }
        create_private_dir(&dir).map_err(|e| format!("cannot create it: {e}"))?;
    }
    let meta = std::fs::symlink_metadata(&dir).map_err(|e| format!("cannot read it: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("it is a symlink".to_string());
    }
    if !meta.is_dir() {
        return Err("it is not a directory".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid` takes no arguments, cannot fail, and touches no memory.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err("it is not owned by the effective user".to_string());
        }
        if meta.mode() & 0o022 != 0 {
            return Err(format!(
                "it is writable by group or others (mode {:o})",
                meta.mode() & 0o777
            ));
        }
    }
    Ok(dir)
}

/// Creates `dir` and any missing parents, each with mode `0o700` on Unix, which never
/// grants group or other bits whatever the umask.
pub(super) fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_cache_directory_is_created_private() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("a").join("wasmtime");
        check_cache_dir(&dir).unwrap();
        assert!(dir.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_cache_directory_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        for mode in [0o775, 0o757] {
            let dir = root.path().join(format!("m{mode:o}"));
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = check_cache_dir(&dir).unwrap_err();
            assert!(err.contains("writable by group or others"), "{err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_cache_directory_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        create_private_dir(&real).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(check_cache_dir(&link).unwrap_err(), "it is a symlink");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_cache_directory_with_a_trailing_slash_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        create_private_dir(&real).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        for raw in [
            format!("{}/", link.display()),
            format!("{}/.", link.display()),
        ] {
            assert_eq!(
                check_cache_dir(Path::new(&raw)).unwrap_err(),
                "it is a symlink",
                "{raw}"
            );
        }
    }

    #[test]
    fn a_cache_path_is_used_without_its_trailing_slash() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("cache");
        let raw = format!("{}/", dir.display());
        assert_eq!(check_cache_dir(Path::new(&raw)).unwrap(), dir);
    }

    #[test]
    fn a_cache_path_with_a_parent_component_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("a").join("..").join("b");
        assert_eq!(check_cache_dir(&dir).unwrap_err(), "the path contains `..`");
        assert!(!root.path().join("b").exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_filesystem_root_is_not_a_cache_directory() {
        for raw in ["/", "/."] {
            assert_eq!(
                check_cache_dir(Path::new(raw)).unwrap_err(),
                "the path is the filesystem root",
                "{raw}"
            );
        }
    }

    #[test]
    fn a_file_is_not_a_cache_directory() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("f");
        std::fs::write(&file, b"").unwrap();
        assert_eq!(check_cache_dir(&file).unwrap_err(), "it is not a directory");
    }
}
