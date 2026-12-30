//! An open folder: listing it and reading its files, and never what is outside it.

#[cfg(unix)]
use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::PathBuf,
};

#[cfg(unix)]
use chrono::{DateTime, SecondsFormat, Utc};
#[cfg(unix)]
use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fstat, openat, statat};
#[cfg(unix)]
use rustix::io::Errno;
use serde::Serialize;

use super::config::Folder;
#[cfg(unix)]
use super::request::parts;

/// The longest file that is read, in bytes.
pub(crate) const MAX_FILE_LEN: u64 = 4 * 1024 * 1024;

/// The most entries of one level that are listed.
pub(crate) const MAX_ENTRIES: usize = 10_000;

/// Why a folder does not give what was asked for. None says where the folder is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum TreeError {
    #[error("bad path: {0}")]
    BadPath(&'static str),
    #[error("not found")]
    NotFound,
    #[error("not a file")]
    NotAFile,
    #[error("not a folder")]
    NotAFolder,
    #[error("too long: {0}")]
    TooLong(&'static str),
    #[error("not text: the file is not UTF-8")]
    NotText,
    #[error("not permitted")]
    NotPermitted,
    /// The folder itself, which is nothing about the path that was asked for.
    #[error("the folder cannot be opened")]
    Unopened,
    /// Any other failure of the system, in its words.
    #[error("the system failed: {0}")]
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum EntryKind {
    File,
    Folder,
}

/// One entry of a level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Entry {
    pub(crate) name: String,
    pub(crate) kind: EntryKind,
    /// The bytes of a file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) modified: Option<String>,
}

/// One level of a folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Listing {
    /// By name.
    pub(crate) entries: Vec<Entry>,
    /// How many entries that are not hidden are left out: links, special files, and names that
    /// no path can hold.
    pub(crate) skipped: usize,
}

/// One file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct FileText {
    pub(crate) text: String,
    pub(crate) size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) modified: Option<String>,
}

/// A folder as it was opened, held whatever happens to its path.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) struct Tree {
    root: OwnedFd,
    /// See [`Folder::off_limits`].
    off_limits: Vec<PathBuf>,
}

/// The device and inode of a file or a directory.
#[cfg(unix)]
type Identity = (u64, u64);

/// What is off limits as it is now: a program that saves a file often puts a new one in its
/// place.
#[cfg(unix)]
struct OffLimits(Vec<Identity>);

#[cfg(unix)]
impl OffLimits {
    fn check(&self, stat: &Stat) -> Result<(), TreeError> {
        if self.0.contains(&identity(stat)) {
            return Err(TreeError::NotPermitted);
        }
        Ok(())
    }
}

/// An RFC 3339 time of `seconds` since the epoch, when there is one.
#[cfg(unix)]
fn time(seconds: i64) -> Option<String> {
    let at: DateTime<Utc> = DateTime::from_timestamp(seconds, 0)?;
    Some(at.to_rfc3339_opts(SecondsFormat::Secs, true))
}

/// The error for `errno`, which the system gave for a part of a path that should be a `wanted`:
/// it answers a link with one of several.
#[cfg(unix)]
fn failed(errno: Errno, wanted: EntryKind) -> TreeError {
    match errno {
        // No file has a name too long for the system.
        Errno::NOENT | Errno::NAMETOOLONG => TreeError::NotFound,
        Errno::NOTDIR | Errno::LOOP => match wanted {
            EntryKind::File => TreeError::NotAFile,
            EntryKind::Folder => TreeError::NotAFolder,
        },
        Errno::ACCESS | Errno::PERM => TreeError::NotPermitted,
        other => TreeError::Failed(other.to_string()),
    }
}

/// Opens the directory `name` in `from`, itself and no link to one.
#[cfg(unix)]
fn step(
    from: BorrowedFd<'_>,
    name: impl rustix::path::Arg,
    how: OFlags,
) -> Result<OwnedFd, TreeError> {
    // Linux ignores all flags but these beside `PATH`, and would open a link without
    // `DIRECTORY`.
    let flags = how | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    openat(from, name, flags, Mode::empty()).map_err(|e| failed(e, EntryKind::Folder))
}

/// Checks that `directory` lists the very `name`. A filesystem can open an entry by another name
/// than its own: in another case, by a short name, or with a character it leaves out, by which
/// some open a hidden file, or `..`. So no rule on the text of a name can stand in for this.
#[cfg(unix)]
fn listed(directory: &OwnedFd, name: &str, wanted: EntryKind) -> Result<(), TreeError> {
    let broken = |e| failed(e, wanted);
    for entry in Dir::read_from(directory).map_err(broken)? {
        if entry.map_err(broken)?.file_name().to_bytes() == name.as_bytes() {
            return Ok(());
        }
    }
    Err(TreeError::NotFound)
}

/// Opens a directory only to go on from it, which takes no permission to read it.
#[cfg(target_os = "linux")]
const PASS: OFlags = OFlags::PATH;
#[cfg(target_vendor = "apple")]
const PASS: OFlags = OFlags::from_bits_retain(libc::O_SEARCH as u32);
#[cfg(all(unix, not(any(target_os = "linux", target_vendor = "apple"))))]
const PASS: OFlags = OFlags::RDONLY;

#[cfg(unix)]
fn identity(stat: &Stat) -> Identity {
    // The types differ by system.
    #[allow(clippy::unnecessary_cast)]
    (stat.st_dev as u64, stat.st_ino as u64)
}

#[cfg(unix)]
impl Tree {
    /// Opens `folder` by the path that was approved, following no link that was put in it since.
    pub(crate) fn open(folder: &Folder) -> Result<Tree, TreeError> {
        let parts: Vec<&str> = folder.path.split('/').filter(|p| !p.is_empty()).collect();
        let (last, above) = parts.split_last().ok_or(TreeError::NotPermitted)?;
        let mut at = step(CWD, "/", PASS)?;
        for part in above {
            at = step(at.as_fd(), *part, PASS)?;
        }
        Ok(Tree {
            root: step(at.as_fd(), *last, OFlags::RDONLY)?,
            off_limits: folder.off_limits.clone(),
        })
    }

    /// One that cannot be looked at refuses the call: nothing else would tell it apart.
    fn off_limits(&self) -> Result<OffLimits, TreeError> {
        let mut found = Vec::new();
        for path in &self.off_limits {
            match rustix::fs::stat(path) {
                Ok(stat) => found.push(identity(&stat)),
                Err(Errno::NOENT | Errno::NOTDIR) => {}
                Err(_) => return Err(TreeError::NotPermitted),
            }
        }
        Ok(OffLimits(found))
    }

    /// Opens the directory that `parts` lead to.
    fn folder(&self, parts: &[&str], off_limits: &OffLimits) -> Result<OwnedFd, TreeError> {
        let mut at = step(self.root.as_fd(), ".", OFlags::RDONLY)?;
        for part in parts {
            listed(&at, part, EntryKind::Folder)?;
            at = step(at.as_fd(), *part, OFlags::RDONLY)?;
            off_limits.check(&fstat(&at).map_err(|e| failed(e, EntryKind::Folder))?)?;
        }
        Ok(at)
    }

    /// The level at `path`, whole.
    pub(crate) fn list(&self, path: &str) -> Result<Listing, TreeError> {
        let parts_of_path = parts(path).map_err(TreeError::BadPath)?;
        let off_limits = self.off_limits()?;
        let at = self.folder(&parts_of_path, &off_limits)?;
        let broken = |e| failed(e, EntryKind::Folder);
        let mut listing = Listing {
            entries: Vec::new(),
            skipped: 0,
        };
        for entry in Dir::read_from(&at).map_err(broken)? {
            let entry = entry.map_err(broken)?;
            let name = entry.file_name();
            if name.to_bytes().starts_with(b".") {
                continue;
            }
            if listing.entries.len() + listing.skipped == MAX_ENTRIES {
                return Err(TreeError::TooLong("the folder has over 10,000 entries"));
            }
            let stat = match statat(&at, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                // It went meanwhile.
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(broken(e)),
            };
            let kind = match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => Some(EntryKind::File),
                FileType::Directory => Some(EntryKind::Folder),
                _ => None,
            };
            let name = name.to_str().ok().filter(|name| {
                let whole = if path.is_empty() {
                    name.to_string()
                } else {
                    format!("{path}/{name}")
                };
                // A name that is no single part would be read as another path.
                parts(&whole).is_ok()
            });
            match (name, kind) {
                (Some(name), Some(kind)) if off_limits.check(&stat).is_ok() => {
                    listing.entries.push(Entry {
                        name: name.to_string(),
                        kind,
                        size: (kind == EntryKind::File).then_some(stat.st_size as u64),
                        modified: time(stat.st_mtime),
                    });
                }
                _ => listing.skipped += 1,
            }
        }
        listing.entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(listing)
    }

    /// The file at `path`, whole.
    pub(crate) fn read(&self, path: &str) -> Result<FileText, TreeError> {
        let parts = parts(path).map_err(TreeError::BadPath)?;
        let (name, above) = parts.split_last().ok_or(TreeError::NotAFile)?;
        let off_limits = self.off_limits()?;
        let at = self.folder(above, &off_limits)?;
        let broken = |e| failed(e, EntryKind::File);
        let is_file = |stat: &Stat| {
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                return Err(TreeError::NotAFile);
            }
            off_limits.check(stat)
        };
        listed(&at, name, EntryKind::File)?;
        // Looked at first, since to open a device can do something; and again once open, since
        // another can have taken its place. `NONBLOCK`: a FIFO would wait for a writer.
        is_file(&statat(&at, *name, AtFlags::SYMLINK_NOFOLLOW).map_err(broken)?)?;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = openat(&at, *name, flags, Mode::empty()).map_err(broken)?;
        let stat = fstat(&file).map_err(broken)?;
        is_file(&stat)?;

        let mut bytes = Vec::new();
        File::from(file)
            .take(MAX_FILE_LEN + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| TreeError::Failed(e.to_string()))?;
        if bytes.len() as u64 > MAX_FILE_LEN {
            return Err(TreeError::TooLong("the file is over 4 MiB"));
        }
        Ok(FileText {
            size: bytes.len() as u64,
            text: String::from_utf8(bytes).map_err(|_| TreeError::NotText)?,
            modified: time(stat.st_mtime),
        })
    }
}

/// No folder is ready on another system, so none is ever opened there.
#[cfg(not(unix))]
#[derive(Debug)]
pub(crate) enum Tree {}

#[cfg(not(unix))]
impl Tree {
    pub(crate) fn open(_: &Folder) -> Result<Tree, TreeError> {
        Err(TreeError::NotPermitted)
    }

    pub(crate) fn list(&self, _: &str) -> Result<Listing, TreeError> {
        match *self {}
    }

    pub(crate) fn read(&self, _: &str) -> Result<FileText, TreeError> {
        match *self {}
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    use proptest::prelude::*;

    use super::*;

    fn folder(path: &Path) -> Folder {
        Folder {
            name: "f".to_string(),
            description: None,
            configured: path.to_path_buf(),
            path: path.canonicalize().unwrap().to_str().unwrap().to_string(),
            evidence: false,
            off_limits: vec![],
        }
    }

    fn fifo(at: &Path) {
        let made = std::process::Command::new("mkfifo").arg(at).status();
        assert!(made.unwrap().success());
    }

    /// `f`, and beside it what no path may reach. Each file's text says whether it may be read.
    fn trees(at: &Path) -> Tree {
        for dir in ["f/a/b", "f/.h/b", "out/b"] {
            fs::create_dir_all(at.join(dir)).unwrap();
        }
        for (file, text) in [
            ("f/x", "in"),
            ("f/a/x", "in"),
            ("f/a/b/x", "in"),
            ("f/.x", "OUT"),
            ("f/a/.x", "OUT"),
            ("f/.h/x", "OUT"),
            ("f/.h/b/x", "OUT"),
            ("out/x", "OUT"),
            ("out/b/x", "OUT"),
            ("x", "OUT"),
        ] {
            fs::write(at.join(file), text).unwrap();
        }
        symlink(at.join("out"), at.join("f/l")).unwrap();
        symlink("../..", at.join("f/a/l")).unwrap();
        symlink(at.join("out/x"), at.join("f/a/lx")).unwrap();
        // A link is refused even when it leads to a file of the folder.
        symlink("x", at.join("f/lx")).unwrap();
        Tree::open(&folder(&at.join("f"))).unwrap()
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(2000))]

        /// catches: any way out of the folder, or to a hidden file or through a link in it.
        #[test]
        fn no_path_reads_outside(
            path in prop::collection::vec(
                prop_oneof![
                    // What is there, links above all, more often than what never is.
                    8 => prop::sample::select(vec!["a", "b", "x", "l", "lx"]).prop_map(String::from),
                    2 => prop::sample::select(vec!["", ".", "..", ".h", ".x", "out"]).prop_map(String::from),
                    1 => "\\PC{0,3}",
                ],
                0..5,
            ).prop_map(|parts| parts.join("/")),
            absolute: bool,
        ) {
            thread_local! {
                static TREE: (tempfile::TempDir, Tree) = {
                    let tmp = tempfile::tempdir().unwrap();
                    let tree = trees(tmp.path());
                    (tmp, tree)
                };
            }
            TREE.with(|(tmp, tree)| {
                let path = if absolute { tmp.path().join(&path).display().to_string() } else { path };
                if let Ok(file) = tree.read(&path) {
                    prop_assert_eq!(file.text, "in", "{}", path);
                    let real = tmp.path().join("f").join(&path);
                    prop_assert!(real.symlink_metadata().unwrap().is_file(), "{}", path);
                }
                if let Ok(level) = tree.list(&path) {
                    let hidden = level.entries.iter().any(|e| e.name.starts_with('.'));
                    prop_assert!(!hidden && !path.contains(".."), "{}", path);
                }
                Ok(())
            })?;
        }
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(64))]

        /// catches: a listed file that cannot be read by the name it is listed under.
        #[test]
        fn every_listed_file_can_be_read(names in prop::collection::vec("[\\PC\\n\\\\]{1,8}", 1..8)) {
            let tmp = tempfile::tempdir().unwrap();
            for name in &names {
                // Some names no file can have; what counts is what is there afterwards.
                let _ = fs::write(tmp.path().join(name.replace('/', "_")), "t");
            }
            let tree = Tree::open(&folder(tmp.path())).unwrap();
            let there = fs::read_dir(tmp.path()).unwrap();
            let there = there.map(|e| e.unwrap().file_name());
            let shown = there.filter(|name| !name.as_encoded_bytes().starts_with(b".")).count();
            let level = tree.list("").unwrap();
            prop_assert_eq!(level.entries.len() + level.skipped, shown);
            for Entry { name, .. } in &level.entries {
                let read = tree.read(name).map(|f| f.text);
                prop_assert_eq!(read, Ok("t".to_string()), "{:?}", name);
            }
        }
    }

    /// catches: a file listed in a folder so deep that no path can name it.
    #[test]
    fn a_name_that_makes_the_path_too_long_is_left_out() {
        let tmp = tempfile::tempdir().unwrap();
        // Made step by step: whole, the path is too long for macOS too.
        let part = "d".repeat(250);
        let mut at = rustix::fs::open(tmp.path(), OFlags::RDONLY, Mode::empty()).unwrap();
        for _ in 0..4 {
            rustix::fs::mkdirat(&at, &part, Mode::RWXU).unwrap();
            at = openat(&at, &part, OFlags::RDONLY, Mode::empty()).unwrap();
        }
        for name in ["short", "a-name-that-is-too-long"] {
            openat(&at, name, OFlags::CREATE | OFlags::WRONLY, Mode::RWXU).unwrap();
        }
        let tree = Tree::open(&folder(tmp.path())).unwrap();
        let deep = [part.as_str(); 4].join("/");
        let level = tree.list(&deep).unwrap();
        assert_eq!((level.entries.len(), level.skipped), (1, 1), "{level:?}");
        assert_eq!(tree.read(&format!("{deep}/short")).unwrap().size, 0);
    }

    /// catches: a secret reached below the folder by a second name of its directory, which no
    /// comparison of paths can foresee.
    #[test]
    fn what_is_off_limits_is_not_reached_from_above() {
        let tmp = tempfile::tempdir().unwrap();
        let at = tmp.path();
        fs::create_dir_all(at.join("up/secrets/deep")).unwrap();
        for file in ["up/secrets/x", "up/secrets/deep/x", "up/token", "up/x"] {
            fs::write(at.join(file), "").unwrap();
        }
        let tree = Tree::open(&Folder {
            off_limits: ["up/secrets", "up/token", "none"]
                .map(|p| at.join(p))
                .into(),
            ..folder(at)
        })
        .unwrap();
        for path in ["up/secrets/x", "up/secrets/deep/x", "up/token"] {
            assert_eq!(tree.read(path), Err(TreeError::NotPermitted), "{path}");
        }
        assert_eq!(tree.list("up/secrets"), Err(TreeError::NotPermitted));
        let level = tree.list("up").unwrap();
        assert_eq!((level.entries.len(), level.skipped), (1, 2), "{level:?}");
        assert!(tree.read("up/x").is_ok());

        // As an editor saves it: another file under the same name.
        fs::rename(at.join("up/x"), at.join("up/token")).unwrap();
        assert_eq!(tree.read("up/token"), Err(TreeError::NotPermitted));
    }

    /// catches: a program that learns which hidden files exist; an error that differs by the
    /// system; a FIFO that blocks the run; a text returned in part.
    #[test]
    fn each_refusal_has_its_error() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = trees(tmp.path());
        let f = tmp.path().join("f");
        fifo(&f.join("fifo"));
        fs::write(f.join("latin"), b"caf\xe9").unwrap();
        fs::write(f.join("most"), "m".repeat(MAX_FILE_LEN as usize)).unwrap();
        fs::write(f.join("more"), "m".repeat(MAX_FILE_LEN as usize + 1)).unwrap();
        fs::write(f.join("mine"), "").unwrap();
        fs::set_permissions(f.join("mine"), fs::Permissions::from_mode(0o000)).unwrap();
        let bad = "bad path";
        let long = "p/".repeat(512) + "p";
        for (path, want) in [
            ("/a/x", bad),
            ("a//x", bad),
            ("a/x/", bad),
            ("a/../x", bad),
            ("./x", bad),
            ("a\\x", bad),
            ("a\nx", bad),
            (".x", bad),
            (".none", bad),
            (".h/x", bad),
            (".none/x", bad),
            (long.as_str(), bad),
            (&long[2..], "not found"),
            ("none", "not found"),
            ("none/x", "not found"),
            ("", "not a file"),
            ("a", "not a file"),
            ("lx", "not a file"),
            ("l", "not a file"),
            ("fifo", "not a file"),
            ("x/x", "not a folder"),
            ("l/x", "not a folder"),
            ("fifo/x", "not a folder"),
            ("latin", "not text"),
            ("more", "too long"),
        ] {
            let got = tree.read(path).map(|f| f.size).unwrap_err().to_string();
            assert!(got.starts_with(want), "{path:?}: {got}");
        }
        for (path, want) in [
            ("x", "not a folder"),
            ("l", "not a folder"),
            ("fifo", "not a folder"),
            ("none", "not found"),
            (".h", bad),
            ("..", bad),
        ] {
            let got = tree.list(path).unwrap_err().to_string();
            assert!(got.starts_with(want), "list {path:?}: {got}");
        }
        assert_eq!(tree.read("most").unwrap().size, MAX_FILE_LEN);
        // root reads everything.
        if fs::read(f.join("mine")).is_err() {
            assert_eq!(tree.read("mine"), Err(TreeError::NotPermitted));
        }
    }

    /// catches: a name that the filesystem reads as another one, by which a hidden file, or `..`
    /// on some, is opened. exFAT leaves U+FEFF out of a name and HFS+ more, and no test can count
    /// on a disk of theirs; to macOS's own, `X` is `x`.
    #[test]
    fn a_name_opens_only_what_is_listed_by_it() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = trees(tmp.path());
        for path in ["X", "A/x", "a/X"] {
            assert_eq!(tree.read(path), Err(TreeError::NotFound), "{path}");
        }
        assert_eq!(tree.list("A"), Err(TreeError::NotFound));
    }

    /// catches: something left out of a list unsaid, or a hidden entry given away by the count;
    /// a second list of the folder that is empty.
    #[test]
    fn a_list_says_how_much_it_leaves_out() {
        let tmp = tempfile::tempdir().unwrap();
        let at = tmp.path();
        fs::create_dir(at.join("b")).unwrap();
        fs::write(at.join("c"), "123").unwrap();
        let june = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_780_315_200);
        let c = fs::File::options().write(true).open(at.join("c")).unwrap();
        c.set_modified(june).unwrap();
        fs::write(at.join(".hidden"), "").unwrap();
        fs::write(at.join("a\\b"), "").unwrap();
        symlink("c", at.join("link")).unwrap();
        fifo(&at.join("fifo"));
        let mut skipped = 3;
        if cfg!(target_os = "linux") {
            use std::os::unix::ffi::OsStrExt;
            fs::write(at.join(std::ffi::OsStr::from_bytes(b"\xff")), "").unwrap();
            skipped += 1;
        }
        let tree = Tree::open(&folder(at)).unwrap();
        for _ in 0..2 {
            let level = tree.list("").unwrap();
            assert_eq!(level.skipped, skipped);
            let [b, c] = &level.entries[..] else {
                panic!("{level:?}")
            };
            assert_eq!(
                (b.name.as_str(), b.kind, b.size),
                ("b", EntryKind::Folder, None)
            );
            assert_eq!(
                (c.name.as_str(), c.kind, c.size),
                ("c", EntryKind::File, Some(3))
            );
            assert_eq!(c.modified.as_deref(), Some("2026-06-01T12:00:00Z"));
        }
    }

    /// catches: a long list that is cut.
    #[test]
    fn a_level_over_the_limit_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..MAX_ENTRIES {
            fs::write(tmp.path().join(i.to_string()), "").unwrap();
        }
        let tree = Tree::open(&folder(tmp.path())).unwrap();
        assert_eq!(tree.list("").unwrap().entries.len(), MAX_ENTRIES);
        fs::write(tmp.path().join("more"), "").unwrap();
        assert!(matches!(tree.list(""), Err(TreeError::TooLong(_))));
    }

    /// catches: a folder opened, or read again, by its name, which somebody has since made a
    /// link to another place.
    #[test]
    fn a_link_made_later_leads_nowhere() {
        let tmp = tempfile::tempdir().unwrap();
        let at = tmp.path().canonicalize().unwrap();
        fs::create_dir_all(at.join("up/f")).unwrap();
        fs::create_dir_all(at.join("evil/f")).unwrap();
        fs::write(at.join("up/f/x"), "in").unwrap();
        fs::write(at.join("evil/f/x"), "OUT").unwrap();
        let approved = folder(&at.join("up/f"));
        let tree = Tree::open(&approved).unwrap();

        symlink(at.join("evil/f/x"), at.join("up/f/y")).unwrap();
        assert_eq!(tree.read("y"), Err(TreeError::NotAFile));
        fs::rename(at.join("up"), at.join("moved")).unwrap();
        symlink(at.join("evil"), at.join("up")).unwrap();
        assert_eq!(tree.read("x").unwrap().text, "in", "the open one is kept");
        assert_eq!(Tree::open(&approved).unwrap_err(), TreeError::NotAFolder);
    }

    /// catches: a folder that is ready and never opens, since a directory above it can be
    /// passed through and not read.
    #[test]
    fn a_parent_that_cannot_be_listed_is_passed() {
        let tmp = tempfile::tempdir().unwrap();
        let (up, f) = (tmp.path().join("up"), tmp.path().join("up/f"));
        fs::create_dir_all(&f).unwrap();
        fs::write(f.join("x"), "in").unwrap();
        let folder = folder(&f);
        fs::set_permissions(&up, fs::Permissions::from_mode(0o111)).unwrap();
        let read = Tree::open(&folder).and_then(|tree| tree.read("x"));
        fs::set_permissions(&up, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(read.unwrap().text, "in");
    }
}
