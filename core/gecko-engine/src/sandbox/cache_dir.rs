//! The sandbox guest's wasmtime compile-cache directory: which paths the host trusts
//! to hold native code it loads unchecked.

#[cfg(unix)]
use std::collections::VecDeque;
#[cfg(unix)]
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

/// The most symlinks [`check_cache_dir`] follows on the way to a cache directory.
#[cfg(unix)]
const MAX_CACHE_SYMLINKS: usize = 40;

/// Accepts `dir` as a compile cache and returns the path to use. The cache holds native
/// code the host loads unchecked, so `dir` must be absolute, below the root and free of
/// `..`; a trailing `/` or `.` is dropped first. On Unix every component from `/` to the
/// leaf must be one only root or the effective user can change: each directory on the
/// way passes [`ancestor_verdict`], each symlink [`symlink_verdict`] (at most
/// [`MAX_CACHE_SYMLINKS`], followed from where it sits), and the leaf is a real
/// directory owned by the effective user and writable by no one else. Every existing
/// component is checked before a missing one is created (mode `0o700`), so a refused
/// path creates nothing below a verified directory, and the path returned is the
/// resolved one, holding no symlink. Elsewhere only the leaf is checked.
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
    #[cfg(unix)]
    {
        check_unix(&dir)
    }
    #[cfg(not(unix))]
    {
        if let Err(e) = std::fs::symlink_metadata(&dir) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(format!("cannot read it: {e}"));
            }
            create_private_dir(&dir).map_err(|e| format!("cannot create it: {e}"))?;
        }
        check_leaf(&dir)?;
        Ok(dir)
    }
}

/// [`check_cache_dir`] on Unix, for a normalized `dir` below the root.
#[cfg(unix)]
fn check_unix(dir: &Path) -> std::result::Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: `geteuid` takes no arguments, cannot fail, and touches no memory.
    let euid = unsafe { libc::geteuid() };
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return Err("the path has no last component".to_string());
    };
    let (existing, missing) = resolve_existing(parent, euid)?;
    let mut leaf = existing.clone();
    leaf.extend(&missing);
    leaf.push(name);
    let leaf_missing = match std::fs::symlink_metadata(&leaf) {
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(format!("cannot read it: {e}")),
    };
    if !missing.is_empty() || leaf_missing {
        create_private_dir(&leaf).map_err(|e| format!("cannot create it: {e}"))?;
    }
    let mut created = existing;
    for component in &missing {
        created.push(component);
        let meta = std::fs::symlink_metadata(&created)
            .map_err(|e| format!("cannot read {}: {e}", created.display()))?;
        if !meta.file_type().is_dir() {
            return Err(format!("{} is not a directory", created.display()));
        }
        ancestor_verdict(meta.mode(), meta.uid(), euid)
            .map_err(|why| format!("ancestor {} {why}", created.display()))?;
    }
    check_leaf(&leaf)?;
    Ok(leaf)
}

/// The leaf rule: a real directory (not a symlink), and on Unix owned by the effective
/// user and writable by no one else, with no sticky exemption.
fn check_leaf(dir: &Path) -> std::result::Result<(), String> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("cannot read it: {e}"))?;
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
    Ok(())
}

/// One step of a path being resolved.
#[cfg(unix)]
enum Step {
    Root,
    Parent,
    Name(OsString),
}

/// `path`'s components as steps; `.` is dropped.
#[cfg(unix)]
fn steps(path: &Path) -> Vec<Step> {
    path.components()
        .filter_map(|c| match c {
            Component::RootDir => Some(Step::Root),
            Component::ParentDir => Some(Step::Parent),
            Component::Normal(name) => Some(Step::Name(name.to_owned())),
            Component::CurDir | Component::Prefix(_) => None,
        })
        .collect()
}

/// Resolves `parent` from `/` one component at a time with `lstat`, checking each
/// directory with [`ancestor_verdict`] and each symlink with [`symlink_verdict`] before
/// following it. Returns the deepest existing directory, canonical and verified, and
/// the names below it still to create. A `..` steps back to the verified directory it
/// came from (and stays at `/`), and a path whose missing part is followed by a `..`
/// or a root is refused, so the names returned are plain.
#[cfg(unix)]
fn resolve_existing(
    parent: &Path,
    euid: u32,
) -> std::result::Result<(PathBuf, Vec<OsString>), String> {
    use std::os::unix::fs::MetadataExt;
    let mut cur = PathBuf::from("/");
    let meta = std::fs::symlink_metadata(&cur).map_err(|e| format!("cannot read /: {e}"))?;
    ancestor_verdict(meta.mode(), meta.uid(), euid).map_err(|why| format!("ancestor / {why}"))?;
    let mut queue: VecDeque<Step> = steps(parent).into();
    let mut hops = 0;
    while let Some(step) = queue.pop_front() {
        let name = match step {
            Step::Root => {
                cur = PathBuf::from("/");
                continue;
            }
            Step::Parent => {
                cur.pop();
                continue;
            }
            Step::Name(name) => name,
        };
        let next = cur.join(&name);
        let meta = match std::fs::symlink_metadata(&next) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if queue.iter().any(|s| !matches!(s, Step::Name(_))) {
                    return Err(format!(
                        "{} leads through a missing directory",
                        next.display()
                    ));
                }
                let mut missing = vec![name];
                missing.extend(queue.into_iter().filter_map(|s| match s {
                    Step::Name(n) => Some(n),
                    Step::Root | Step::Parent => None,
                }));
                return Ok((cur, missing));
            }
            Err(e) => return Err(format!("cannot read {}: {e}", next.display())),
        };
        if meta.file_type().is_symlink() {
            symlink_verdict(meta.uid(), euid)
                .map_err(|why| format!("symlink {} {why}", next.display()))?;
            hops += 1;
            if hops > MAX_CACHE_SYMLINKS {
                return Err(format!("more than {MAX_CACHE_SYMLINKS} symlinks"));
            }
            let target = std::fs::read_link(&next)
                .map_err(|e| format!("cannot read {}: {e}", next.display()))?;
            for s in steps(&target).into_iter().rev() {
                queue.push_front(s);
            }
        } else if meta.is_dir() {
            ancestor_verdict(meta.mode(), meta.uid(), euid)
                .map_err(|why| format!("ancestor {} {why}", next.display()))?;
            cur = next;
        } else {
            return Err(format!("{} is not a directory", next.display()));
        }
    }
    Ok((cur, Vec::new()))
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

/// Whether a directory on the way to the cache, with this `mode` and owner `uid`, is
/// one only root or `euid` can change: owned by one of them, and writable by no one
/// else unless the sticky bit stops others renaming entries they don't own.
#[cfg(unix)]
fn ancestor_verdict(mode: u32, uid: u32, euid: u32) -> Result<(), String> {
    if uid != 0 && uid != euid {
        return Err(format!("is owned by uid {uid}"));
    }
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        return Err(format!(
            "is writable by group or others (mode {:o})",
            mode & 0o777
        ));
    }
    Ok(())
}

/// Whether a symlink on the way to the cache, owned by `uid`, is one only root or
/// `euid` can have made. Its own mode is never meaningful.
#[cfg(unix)]
fn symlink_verdict(uid: u32, euid: u32) -> Result<(), String> {
    if uid != 0 && uid != euid {
        return Err(format!("is owned by uid {uid}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn ancestor_verdict_accepts_only_root_or_euid_and_no_group_write_unless_sticky() {
        let me = 501;
        for (mode, uid, ok) in [
            (0o755, 0, true),
            (0o755, me, true),
            (0o700, me, true),
            (0o1777, 0, true),
            (0o1775, me, true),
            (0o775, me, false),
            (0o757, 0, false),
            (0o777, 0, false),
            (0o755, 777, false),
            (0o700, 777, false),
            (0o1777, 777, false),
        ] {
            assert_eq!(
                ancestor_verdict(mode, uid, me).is_ok(),
                ok,
                "mode {mode:o} uid {uid}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlink_verdict_accepts_only_root_or_euid() {
        assert!(symlink_verdict(0, 501).is_ok());
        assert!(symlink_verdict(501, 501).is_ok());
        assert_eq!(
            symlink_verdict(777, 501).unwrap_err(),
            "is owned by uid 777"
        );
    }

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
        #[cfg(unix)]
        let dir = std::fs::canonicalize(root.path()).unwrap().join("cache");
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

    /// Sets `path`'s permission bits to `mode`.
    #[cfg(unix)]
    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The canonical form of a tempdir path (macOS's `/var` is a symlink).
    fn canon(path: &Path) -> PathBuf {
        std::fs::canonicalize(path).unwrap()
    }

    /// Removes a directory created outside a tempdir when the test ends, pass or fail.
    struct RemoveOnDrop(PathBuf);

    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_cache_under_a_group_writable_parent_is_refused_and_nothing_is_created() {
        let t = tempfile::tempdir().unwrap();
        let bad = t.path().join("bad");
        std::fs::create_dir(&bad).unwrap();
        chmod(&bad, 0o775);
        let err = check_cache_dir(&bad.join("sub").join("wasmtime")).unwrap_err();
        assert!(err.contains(&canon(&bad).display().to_string()), "{err}");
        assert!(err.contains("writable by group or others"), "{err}");
        assert!(!bad.join("sub").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_in_a_group_writable_parent_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let good = t.path().join("good");
        create_private_dir(&good.join("wasmtime")).unwrap();
        let bad = t.path().join("bad");
        std::fs::create_dir(&bad).unwrap();
        std::os::unix::fs::symlink(&good, bad.join("link")).unwrap();
        chmod(&bad, 0o775);
        let err = check_cache_dir(&bad.join("link").join("wasmtime")).unwrap_err();
        assert!(err.contains(&canon(&bad).display().to_string()), "{err}");
        assert!(err.contains("writable by group or others"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_cache_path_through_a_symlink_returns_the_canonical_path() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("real");
        create_private_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, t.path().join("link")).unwrap();
        let got = check_cache_dir(&t.path().join("link").join("wasmtime")).unwrap();
        assert_eq!(got, canon(&real).join("wasmtime"));
        for a in got.ancestors() {
            let meta = std::fs::symlink_metadata(a).unwrap();
            assert!(!meta.file_type().is_symlink(), "{}", a.display());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_relative_symlink_with_dot_dot_is_followed() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("real");
        create_private_dir(&real).unwrap();
        create_private_dir(&t.path().join("a")).unwrap();
        std::os::unix::fs::symlink("../real", t.path().join("a").join("link")).unwrap();
        let dir = t.path().join("a").join("link").join("wasmtime");
        assert_eq!(
            check_cache_dir(&dir).unwrap(),
            canon(&real).join("wasmtime")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_climbing_above_the_root_stays_at_the_root() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("real");
        create_private_dir(&real).unwrap();
        let depth = canon(t.path()).components().count() + 3;
        let below_root = canon(&real);
        let below_root = below_root.strip_prefix("/").unwrap();
        let target = format!("{}{}", "../".repeat(depth), below_root.display());
        std::os::unix::fs::symlink(&target, t.path().join("link")).unwrap();
        let dir = t.path().join("link").join("wasmtime");
        assert_eq!(
            check_cache_dir(&dir).unwrap(),
            canon(&real).join("wasmtime")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_loop_in_the_cache_path_is_refused() {
        let t = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(t.path().join("y"), t.path().join("x")).unwrap();
        std::os::unix::fs::symlink(t.path().join("x"), t.path().join("y")).unwrap();
        let err = check_cache_dir(&t.path().join("x").join("wasmtime")).unwrap_err();
        assert!(err.contains("more than 40 symlinks"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_through_a_missing_directory_and_dot_dot_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let target = t.path().join("missing").join("..").join("other");
        std::os::unix::fs::symlink(&target, t.path().join("link")).unwrap();
        let err = check_cache_dir(&t.path().join("link").join("wasmtime")).unwrap_err();
        assert!(err.contains("leads through a missing directory"), "{err}");
        assert!(err.contains("missing"), "{err}");
        assert!(!t.path().join("missing").exists());
        assert!(!t.path().join("other").exists());
    }

    // Regression guard: passes on the leaf-only check too.
    #[cfg(unix)]
    #[test]
    fn a_cache_under_a_sticky_world_writable_parent_is_accepted() {
        let t = tempfile::tempdir().unwrap();
        let sticky = t.path().join("sticky");
        std::fs::create_dir(&sticky).unwrap();
        chmod(&sticky, 0o1777);
        let got = check_cache_dir(&sticky.join("wasmtime")).unwrap();
        assert!(got.is_dir());
    }

    // Regression guard: on Linux it passes on the leaf-only check too.
    #[cfg(unix)]
    #[test]
    fn a_cache_under_the_system_temp_dir_is_accepted() {
        let dir = Path::new("/tmp").join(format!("gecko-cache-probe-{}", uuid::Uuid::new_v4()));
        let _guard = RemoveOnDrop(dir.clone());
        let got = check_cache_dir(&dir).unwrap();
        assert!(got.is_dir());
        #[cfg(target_os = "macos")]
        assert!(got.starts_with("/private/tmp"), "{}", got.display());
    }

    // Regression guard: the shared test cache `.cargo/config.toml` configures stays usable.
    #[test]
    fn the_configured_test_cache_is_accepted() {
        let dir = std::env::var_os("GECKO_WASMTIME_CACHE_DIR")
            .expect("GECKO_WASMTIME_CACHE_DIR is set by .cargo/config.toml");
        if let Err(e) = check_cache_dir(Path::new(&dir)) {
            // In CI a refusal means every test process compiles the guest itself.
            assert!(
                std::env::var_os("CI").is_none()
                    && e.starts_with("ancestor ")
                    && e.contains("writable by group or others"),
                "{}: {e}",
                Path::new(&dir).display()
            );
            eprintln!("skipped: a parent of the checkout is group-writable (umask 002): {e}");
        }
    }
}
