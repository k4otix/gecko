//! A bundle's directory, held open: the files of its concepts are read and written from there,
//! and nothing else is. Nothing here follows a link. It is blocking code.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::Mutex;

use gecko_engine::okf::parser::{MAX_MANIFEST_BYTES, bundle_name_in, is_reserved_file};
use rustix::fs::{
    Access, AtFlags, Dir, FileType, Mode, OFlags, Stat, accessat, fchmod, fstat, fsync, linkat,
    openat, renameat, stat, statat, unlinkat,
};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::files::request::parts as parts_of;
use crate::opendir::{self, identity, listed, step};

/// The longest file that is read or written, in bytes.
pub(crate) const MAX_TEXT_LEN: usize = 512 * 1024;

/// The most folders that are listed.
pub(crate) const MAX_FOLDERS: usize = 1000;

/// How deep folders are listed: each level holds a descriptor.
const MAX_DEPTH: usize = 32;

/// Held by a save from its check to its write, so that no other of this process comes between.
static SAVING: Mutex<()> = Mutex::new(());

/// What stands for the very bytes of a file.
fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Why a file is not read or not written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum EditError {
    /// The bundle cannot be edited, whatever the file.
    #[error("{0}")]
    Bundle(String),
    /// The file cannot be edited, by its place or by what is there.
    #[error("{0}")]
    Id(String),
    #[error("there is no such file")]
    NotFound,
    /// The file is not the one its writer read, or one is there that they did not expect.
    #[error("the file changed since it was read")]
    Changed,
    /// Any other failure of the system, in its words.
    #[error("the system failed: {0}")]
    Failed(String),
}

/// One file, whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileText {
    pub(crate) text: String,
    pub(crate) revision: String,
}

/// The folders a new file can go in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Folders {
    /// Sorted, the bundle's own first, as the empty name.
    pub(crate) names: Vec<String>,
    /// Whether there are more.
    pub(crate) truncated: bool,
}

/// A bundle's directory as it was opened, held whatever happens to its path.
#[derive(Debug)]
pub(crate) struct BundleDir {
    root: OwnedFd,
}

/// Where the file of a concept is, or would be.
struct Place<'i> {
    folder: OwnedFd,
    name: String,
    id: &'i str,
}

/// What is at a [`Place`].
enum Found {
    Nothing,
    TooLong,
    File(Vec<u8>, Stat),
}

/// A file that a failure takes away again.
struct Temporary<'f> {
    folder: &'f OwnedFd,
    name: String,
}

impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        let _ = unlinkat(self.folder, &*self.name, AtFlags::empty());
    }
}

fn failed(errno: Errno) -> EditError {
    EditError::Failed(errno.to_string())
}

/// The error for `errno` on the way to the file of `id`.
fn on_the_way(errno: Errno, id: &str) -> EditError {
    match errno {
        Errno::NOENT => EditError::Id(format!("`{id}` is in a folder that is not there")),
        Errno::NOTDIR | Errno::LOOP => EditError::Id(format!(
            "`{id}` is in something that is a file or a link and no folder"
        )),
        Errno::ACCESS | Errno::PERM => {
            EditError::Id(format!("the folder of `{id}` may not be read"))
        }
        Errno::NAMETOOLONG => EditError::Id(format!("`{id}` has a name too long for the system")),
        other => failed(other),
    }
}

/// The error for `errno` while the bundle itself is opened.
fn on_opening(errno: Errno) -> EditError {
    EditError::Bundle(match errno {
        Errno::NOENT => "its directory is no longer there; sync it from where it is now".into(),
        Errno::NOTDIR | Errno::LOOP => {
            "its path is no directory, or goes through a link; sync it by its real path".into()
        }
        Errno::ACCESS | Errno::PERM => "its directory may not be read".to_string(),
        other => format!("its directory cannot be opened: {other}"),
    })
}

fn is_regular(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
}

/// At most `most` bytes, and one more when there are more, of the regular file `name`; `None`
/// when it is no such file.
fn bytes_of(folder: &OwnedFd, name: &str, most: usize) -> Result<Option<(Vec<u8>, Stat)>, Errno> {
    // Looked at first, since to open a device can do something; and again once open, since
    // another can have taken its place. `NONBLOCK`: a FIFO would wait for a writer.
    if !is_regular(&statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)?) {
        return Ok(None);
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = openat(folder, name, flags, Mode::empty())?;
    let stat = fstat(&file)?;
    if !is_regular(&stat) {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    File::from(file)
        .take(most as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))?;
    Ok(Some((bytes, stat)))
}

impl Place<'_> {
    fn found(&self) -> Result<Found, EditError> {
        match listed(&self.folder, &self.name) {
            Err(Errno::NOENT) => return Ok(Found::Nothing),
            other => other.map_err(|e| on_the_way(e, self.id))?,
        }
        match bytes_of(&self.folder, &self.name, MAX_TEXT_LEN) {
            Ok(Some((bytes, _))) if bytes.len() > MAX_TEXT_LEN => Ok(Found::TooLong),
            Ok(Some((bytes, stat))) => Ok(Found::File(bytes, stat)),
            Ok(None) | Err(Errno::LOOP) => Err(EditError::Id(format!(
                "`{}` is a link, a folder or a special file, and no plain file",
                self.id
            ))),
            // It went meanwhile.
            Err(Errno::NOENT) => Ok(Found::Nothing),
            Err(Errno::ACCESS | Errno::PERM) => Err(EditError::Id(format!(
                "the file of `{}` may not be read",
                self.id
            ))),
            Err(e) => Err(failed(e)),
        }
    }

    /// Refuses all that can be refused before anything is written: a file that is not the one of
    /// `revision`, or one that may not be written. What is there, when something is.
    fn check(&self, revision: Option<&str>) -> Result<Option<Stat>, EditError> {
        let writable =
            |name: &str, access| match accessat(&self.folder, name, access, AtFlags::empty()) {
                Ok(()) => Ok(true),
                Err(Errno::ACCESS | Errno::PERM | Errno::ROFS) => Ok(false),
                Err(e) => Err(failed(e)),
            };
        let there = match (self.found()?, revision) {
            (Found::File(bytes, stat), Some(revision)) if digest(&bytes) == revision => Some(stat),
            (Found::Nothing, None) => None,
            _ => return Err(EditError::Changed),
        };
        if there.is_some() {
            if !writable(&self.name, Access::WRITE_OK)? {
                return Err(EditError::Id(format!(
                    "the file of `{}` may not be written",
                    self.id
                )));
            }
        } else if statat(&self.folder, &*self.name, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
            return Err(EditError::Id(format!(
                "`{}` names a file that is there under another name: this disk takes both for \
                 one, as it does with upper and lower case",
                self.id
            )));
        }
        if !writable(".", Access::WRITE_OK | Access::EXEC_OK)? {
            return Err(EditError::Id(format!(
                "the folder of `{}` may not be written",
                self.id
            )));
        }
        Ok(there)
    }

    /// Puts a file of `text` in the place of the one that is `there`, or where none is.
    fn write(&self, text: &str, there: Option<&Stat>) -> Result<(), EditError> {
        // A sync skips it by its first character, one that a crash left too.
        let name = format!(".gecko-{}.tmp", ulid::Ulid::generate());
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        // What replaces a file is nobody else's to read until it has that file's mode.
        let mode = Mode::from_raw_mode(if there.is_some() { 0o600 } else { 0o666 });
        let file = openat(&self.folder, &*name, flags, mode).map_err(failed)?;
        let temporary = Temporary {
            folder: &self.folder,
            name,
        };
        let mut file = File::from(file);
        file.write_all(text.as_bytes())
            .map_err(|e| EditError::Failed(e.to_string()))?;
        if let Some(there) = there {
            fchmod(&file, Mode::from_raw_mode(there.st_mode & 0o7777)).map_err(failed)?;
        }
        fsync(&file).map_err(failed)?;
        if there.is_some() {
            renameat(&self.folder, &*temporary.name, &self.folder, &*self.name).map_err(failed)?;
            // Nothing is under its name now.
            std::mem::forget(temporary);
        } else {
            // Unlike a rename, a link never takes the place of a file.
            linkat(
                &self.folder,
                &*temporary.name,
                &self.folder,
                &*self.name,
                AtFlags::empty(),
            )
            .map_err(|e| match e {
                Errno::EXIST => EditError::Changed,
                // Two of them are one on Linux.
                e if [Errno::PERM, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS].contains(&e) => {
                    EditError::Id(format!(
                        "`{}` cannot be made here: this disk has no hard links, which a new file \
                         needs so that it replaces none",
                        self.id
                    ))
                }
                other => failed(other),
            })?;
        }
        // The file is saved. Whether its name survives a loss of power is up to the disk.
        let _ = fsync(&self.folder);
        Ok(())
    }
}

impl BundleDir {
    /// Opens the bundle `name` in the directory that `parts` lead to from `root`, a canonical
    /// path. Each part must be the name its directory lists.
    pub(crate) fn open(root: &Path, parts: &[&str], name: &str) -> Result<BundleDir, EditError> {
        let not_text = || EditError::Bundle("its path is not text".to_string());
        let mut at = opendir::absolute(root.to_str().ok_or_else(not_text)?, OFlags::RDONLY)
            .map_err(on_opening)?;
        for part in parts {
            listed(&at, part).map_err(on_opening)?;
            at = step(at.as_fd(), *part, OFlags::RDONLY).map_err(on_opening)?;
        }
        let dir_name = match parts.last() {
            Some(last) => last,
            None => root.file_name().and_then(|n| n.to_str()).unwrap_or(""),
        };
        // As for a sync, one that is not there or cannot be read declares nothing.
        let manifest = match bytes_of(&at, "bundle.json", MAX_MANIFEST_BYTES as usize) {
            Ok(Some((bytes, _))) => bytes,
            _ => Vec::new(),
        };
        let declared = bundle_name_in(&manifest, dir_name);
        if declared != name {
            return Err(EditError::Bundle(format!(
                "its directory now holds another bundle, `{declared}`"
            )));
        }
        Ok(BundleDir { root: at })
    }

    /// Whether `path` still leads to this directory.
    pub(crate) fn is_at(&self, path: &Path) -> bool {
        match (fstat(&self.root), stat(path)) {
            (Ok(held), Ok(there)) => identity(&held) == identity(&there),
            _ => false,
        }
    }

    /// Where the file of the concept `id` is. The rule for an id is a sync's: it reads no hidden
    /// file, no reserved one, and nothing behind a link.
    fn place<'i>(&self, id: &'i str) -> Result<Place<'i>, EditError> {
        let parts = parts_of(id).map_err(|why| EditError::Id(format!("`{id}` is no id: {why}")))?;
        let (last, above) = parts
            .split_last()
            .ok_or_else(|| EditError::Id("the id is empty".to_string()))?;
        let name = format!("{last}.md");
        if is_reserved_file(Path::new(&name)) {
            return Err(EditError::Id(format!(
                "`{id}` is no id: a file named `index.md` or `log.md` is about its folder and no \
                 concept"
            )));
        }
        let on_the_way = |e| on_the_way(e, id);
        let mut folder = step(self.root.as_fd(), ".", OFlags::RDONLY).map_err(on_the_way)?;
        for part in above {
            listed(&folder, part).map_err(on_the_way)?;
            folder = step(folder.as_fd(), *part, OFlags::RDONLY).map_err(on_the_way)?;
        }
        Ok(Place { folder, name, id })
    }

    /// The file of the concept `id`, whole.
    pub(crate) fn read(&self, id: &str) -> Result<FileText, EditError> {
        let too_long = || EditError::Id(format!("the file of `{id}` is over 512 KiB"));
        match self.place(id)?.found()? {
            Found::Nothing => Err(EditError::NotFound),
            Found::TooLong => Err(too_long()),
            Found::File(bytes, _) => Ok(FileText {
                revision: digest(&bytes),
                text: String::from_utf8(bytes)
                    .map_err(|_| EditError::Id(format!("the file of `{id}` is not UTF-8 text")))?,
            }),
        }
    }

    /// Refuses what [`BundleDir::save`] would, and writes nothing. No `revision` means a new file.
    pub(crate) fn check(&self, id: &str, revision: Option<&str>) -> Result<(), EditError> {
        self.place(id)?.check(revision).map(|_| ())
    }

    /// Writes `text` as the file of the concept `id`, whole or not at all, and returns its
    /// revision. `revision` is the one its writer read, and none means a new file. Another program
    /// that writes the file between the check and the rename loses its text.
    pub(crate) fn save(
        &self,
        id: &str,
        text: &str,
        revision: Option<&str>,
    ) -> Result<String, EditError> {
        let _one_at_a_time = SAVING.lock().unwrap_or_else(|e| e.into_inner());
        let place = self.place(id)?;
        let there = place.check(revision)?;
        place.write(text, there.as_ref())?;
        Ok(digest(text.as_bytes()))
    }

    /// The folders of the bundle that a sync reads.
    pub(crate) fn folders(&self) -> Result<Folders, EditError> {
        let mut folders = Folders {
            names: vec![String::new()],
            truncated: false,
        };
        folders_in(&self.root, "", 0, &mut folders).map_err(on_opening)?;
        Ok(folders)
    }
}

/// Adds the folders in `at`, whose own name is `path`, to `found`.
fn folders_in(at: &OwnedFd, path: &str, depth: usize, found: &mut Folders) -> Result<(), Errno> {
    let mut names = Vec::new();
    for entry in Dir::read_from(at)? {
        let entry = entry?;
        let kind = match entry.file_type() {
            // Some filesystems leave it to be asked for.
            FileType::Unknown => match statat(at, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => FileType::from_raw_mode(stat.st_mode),
                Err(_) => continue,
            },
            kind => kind,
        };
        if kind != FileType::Directory {
            continue;
        }
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        let whole = if path.is_empty() {
            name.to_string()
        } else {
            format!("{path}/{name}")
        };
        if parts_of(&whole).is_ok() {
            names.push((name.to_string(), whole));
        }
    }
    names.sort();
    for (name, whole) in names {
        if found.names.len() == MAX_FOLDERS || depth == MAX_DEPTH {
            found.truncated = true;
            return Ok(());
        }
        // One that went meanwhile, or that may not be read, takes no new file.
        let Ok(folder) = step(at.as_fd(), &*name, OFlags::RDONLY) else {
            continue;
        };
        found.names.push(whole.clone());
        folders_in(&folder, &whole, depth + 1, found)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Read;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::Barrier;

    use super::*;

    const OLD: &str = "old\n";

    /// A root `r` with the bundle `kb` in it: a file `a.md`, and one in the folder `notes`.
    struct Kb {
        tmp: tempfile::TempDir,
        root: std::path::PathBuf,
    }

    impl Kb {
        fn new() -> Kb {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().canonicalize().unwrap().join("r");
            fs::create_dir_all(root.join("kb/notes")).unwrap();
            fs::write(root.join("kb/bundle.json"), r#"{"name":"kb"}"#).unwrap();
            for file in ["kb/a.md", "kb/notes/b.md"] {
                fs::write(root.join(file), OLD).unwrap();
            }
            Kb { tmp, root }
        }

        fn at(&self, path: &str) -> std::path::PathBuf {
            self.root.join("kb").join(path)
        }

        fn open(&self) -> BundleDir {
            BundleDir::open(&self.root, &["kb"], "kb").unwrap()
        }

        fn names(&self, folder: &str) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(self.at(folder))
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }

        /// Whether this disk takes `A` for `a`.
        fn ignores_case(&self) -> bool {
            self.at("A.md").exists()
        }
    }

    fn refused_id(result: Result<impl std::fmt::Debug, EditError>, what: &str) -> String {
        match result {
            Err(EditError::Id(message)) => message,
            other => panic!("{what}: {other:?}"),
        }
    }

    /// catches: any way out of the bundle; a file that no sync reads.
    #[test]
    fn nothing_outside_is_read_or_written() {
        let kb = Kb::new();
        let out = kb.tmp.path().join("out");
        fs::create_dir_all(out.join("sub")).unwrap();
        let secrets = [out.join("x.md"), out.join("sub/x.md"), kb.root.join("x.md")];
        for file in &secrets {
            fs::write(file, "OUT").unwrap();
        }
        symlink(&out, kb.at("l")).unwrap();
        symlink(out.join("x.md"), kb.at("lx.md")).unwrap();
        symlink("a.md", kb.at("la.md")).unwrap();
        fs::create_dir(kb.at("dir.md")).unwrap();
        fs::create_dir(kb.at(".h")).unwrap();
        fs::write(kb.at(".h/x.md"), "OUT").unwrap();
        fs::write(kb.at("index.md"), "OUT").unwrap();

        let dir = kb.open();
        for id in [
            "..",
            "../x",
            ".x",
            ".h/x",
            "notes/../a",
            "a//b",
            "a\\b",
            "/a",
            "a/",
            "",
            "index",
            "LOG",
            "notes/Index",
            "l/x",
            "l/sub/x",
            "lx",
            "la",
            "none/x",
            "a.md/x",
            "dir",
        ] {
            refused_id(dir.read(id), id);
            for revision in [None, Some(digest(b"OUT"))] {
                refused_id(dir.save(id, "NEW", revision.as_deref()), id);
            }
        }
        for file in &secrets {
            assert_eq!(fs::read_to_string(file).unwrap(), "OUT", "{file:?}");
        }
        assert_eq!(fs::read_to_string(kb.at(".h/x.md")).unwrap(), "OUT");
        assert_eq!(fs::read_to_string(kb.at("index.md")).unwrap(), "OUT");
        assert_eq!(kb.names("notes"), ["b.md"]);
    }

    /// catches: a bundle reached through a link, or by another name than its own.
    #[test]
    fn a_bundle_is_opened_where_it_is_and_by_its_name() {
        let kb = Kb::new();
        symlink(&kb.root, kb.root.join("up")).unwrap();
        symlink("kb", kb.root.join("link")).unwrap();
        fs::write(kb.root.join("file"), "").unwrap();
        fs::create_dir(kb.root.join("plain")).unwrap();
        let mut refused = vec![
            (vec!["link"], "kb"),
            (vec!["up", "kb"], "kb"),
            (vec!["missing"], "kb"),
            (vec!["file"], "kb"),
            (vec!["kb"], "other"),
            (vec!["plain"], "kb"),
        ];
        if kb.ignores_case() {
            refused.push((vec!["KB"], "kb"));
        }
        for (parts, name) in refused {
            match BundleDir::open(&kb.root, &parts, name) {
                Err(EditError::Bundle(_)) => {}
                other => panic!("{parts:?} as {name}: {other:?}"),
            }
        }
        // Without a name of its own it has its directory's.
        BundleDir::open(&kb.root, &["plain"], "plain").unwrap();
        BundleDir::open(&kb.root.join("kb"), &[], "kb").unwrap();
    }

    /// catches: a request that hangs on a FIFO; a file cut short, or shown as what it is not.
    #[test]
    fn a_file_that_cannot_be_a_text_is_refused() {
        let kb = Kb::new();
        let made = std::process::Command::new("mkfifo")
            .arg(kb.at("fifo.md"))
            .status();
        assert!(made.unwrap().success());
        fs::write(kb.at("latin.md"), b"caf\xe9").unwrap();
        fs::write(kb.at("full.md"), vec![b'x'; MAX_TEXT_LEN]).unwrap();
        fs::write(kb.at("over.md"), vec![b'x'; MAX_TEXT_LEN + 1]).unwrap();
        let dir = kb.open();
        for id in ["fifo", "latin", "over"] {
            refused_id(dir.read(id), id);
        }
        assert_eq!(dir.read("full").unwrap().text.len(), MAX_TEXT_LEN);
        assert_eq!(dir.read("none"), Err(EditError::NotFound));
    }

    /// catches: a file rewritten by opening it and saving it.
    #[test]
    fn unchanged_bytes_keep_their_revision() {
        let kb = Kb::new();
        let dir = kb.open();
        for text in [
            "\u{feff}a\n",
            "a\r\nb\r\n",
            "a\r\nb\nc",
            "no last line end",
            "",
        ] {
            fs::write(kb.at("a.md"), text).unwrap();
            let read = dir.read("a").unwrap();
            let revision = dir.save("a", &read.text, Some(&read.revision)).unwrap();
            assert_eq!(revision, read.revision, "{text:?}");
            assert_eq!(dir.read("a").unwrap().revision, read.revision, "{text:?}");
            assert_eq!(fs::read(kb.at("a.md")).unwrap(), text.as_bytes());
        }
    }

    /// catches: somebody else's work lost.
    #[test]
    fn a_save_never_covers_another() {
        let kb = Kb::new();
        let dir = kb.open();
        let read = digest(OLD.as_bytes());
        for (what, there, revision) in [
            ("changed since", Some("theirs"), Some(&read)),
            (
                "too long since",
                Some(&*"x".repeat(MAX_TEXT_LEN + 1)),
                Some(&read),
            ),
            ("gone since", None, Some(&read)),
            ("there where none was expected", Some(OLD), None),
        ] {
            let _ = fs::remove_file(kb.at("a.md"));
            if let Some(text) = there {
                fs::write(kb.at("a.md"), text).unwrap();
            }
            let saved = dir.save("a", "mine", revision.map(String::as_str));
            assert_eq!(saved, Err(EditError::Changed), "{what}");
            assert_eq!(
                fs::read_to_string(kb.at("a.md")).ok().as_deref(),
                there,
                "{what}"
            );
        }
    }

    /// catches: a check and a write that another save can come between.
    #[test]
    fn two_saves_from_one_revision() {
        for round in 0..50 {
            let kb = Kb::new();
            let read = digest(OLD.as_bytes());
            let together = Barrier::new(2);
            let save = |text: &'static str| {
                let dir = kb.open();
                together.wait();
                dir.save("a", text, Some(&read)).map(|_| text)
            };
            let (one, two) = std::thread::scope(|s| {
                let one = s.spawn(|| save("one"));
                let two = s.spawn(|| save("two"));
                (one.join().unwrap(), two.join().unwrap())
            });
            let there = fs::read_to_string(kb.at("a.md")).unwrap();
            match (one, two) {
                (Ok(text), Err(EditError::Changed)) | (Err(EditError::Changed), Ok(text)) => {
                    assert_eq!(there, text, "round {round}");
                }
                other => panic!("round {round}: {other:?}"),
            }
        }
    }

    /// catches: a reader that sees half a file; a private file made public; a new one that others
    /// cannot read; a temporary file left.
    #[test]
    fn the_file_is_replaced_and_not_written_into() {
        let kb = Kb::new();
        let mode = |file: &str| fs::metadata(kb.at(file)).unwrap().permissions().mode() & 0o7777;
        fs::set_permissions(kb.at("a.md"), fs::Permissions::from_mode(0o640)).unwrap();
        let mut reader = fs::File::open(kb.at("a.md")).unwrap();
        let dir = kb.open();

        dir.save("a", "new", Some(&digest(OLD.as_bytes()))).unwrap();
        let mut seen = String::new();
        reader.read_to_string(&mut seen).unwrap();
        assert_eq!(seen, OLD);
        assert_eq!(fs::read_to_string(kb.at("a.md")).unwrap(), "new");
        assert_eq!(mode("a.md"), 0o640);

        dir.save("notes/c", "new", None).unwrap();
        fs::File::create(kb.at("notes/plain.md")).unwrap();
        assert_eq!(mode("notes/c.md"), mode("notes/plain.md"));
        assert_eq!(kb.names(""), ["a.md", "bundle.json", "notes"]);
        assert_eq!(kb.names("notes"), ["b.md", "c.md", "plain.md"]);
    }

    /// catches: a read-only file replaced; a temporary file left by a failure.
    #[test]
    fn a_failed_save_leaves_nothing() {
        let kb = Kb::new();
        let dir = kb.open();
        let read = digest(OLD.as_bytes());
        let set = |path: &str, mode| {
            fs::set_permissions(kb.at(path), fs::Permissions::from_mode(mode)).unwrap();
        };
        set("a.md", 0o444);
        set("notes", 0o555);
        // root writes everywhere.
        if fs::write(kb.at("a.md"), OLD).is_err() {
            refused_id(dir.save("a", "new", Some(&read)), "a read-only file");
            refused_id(
                dir.save("notes/b", "new", Some(&read)),
                "in a read-only folder",
            );
            refused_id(
                dir.save("notes/c", "new", None),
                "new in a read-only folder",
            );
        }
        set("notes", 0o755);
        assert_eq!(fs::read_to_string(kb.at("a.md")).unwrap(), OLD);
        assert_eq!(kb.names(""), ["a.md", "bundle.json", "notes"]);
        assert_eq!(kb.names("notes"), ["b.md"]);
    }

    /// catches: `quiet` replaced by a new playbook `Quiet`.
    #[test]
    fn a_name_in_another_case() {
        let kb = Kb::new();
        let dir = kb.open();
        let saved = dir.save("A", "new", None);
        if kb.ignores_case() && !kb.names("").contains(&"A.md".to_string()) {
            assert!(refused_id(saved, "A").contains("case"));
            refused_id(dir.read("NOTES/b"), "a folder in another case");
            assert_eq!(dir.read("A"), Err(EditError::NotFound));
        } else {
            saved.unwrap();
        }
        assert_eq!(fs::read_to_string(kb.at("a.md")).unwrap(), OLD);
    }

    /// catches: a new file in a folder that no sync enters; a list cut unsaid.
    #[test]
    fn folders_are_those_a_sync_reads() {
        let kb = Kb::new();
        for folder in ["notes/z", ".git/x", "b/c"] {
            fs::create_dir_all(kb.at(folder)).unwrap();
        }
        symlink("notes", kb.at("link")).unwrap();
        let dir = kb.open();
        assert_eq!(
            dir.folders().unwrap(),
            Folders {
                names: ["", "b", "b/c", "notes", "notes/z"]
                    .map(String::from)
                    .to_vec(),
                truncated: false,
            }
        );
        // With these, one over the limit.
        for i in 5..=MAX_FOLDERS {
            fs::create_dir(kb.at(&format!("n{i:04}"))).unwrap();
        }
        let folders = dir.folders().unwrap();
        assert_eq!(
            (folders.names.len(), folders.truncated),
            (MAX_FOLDERS, true)
        );
        fs::remove_dir(kb.at("n0005")).unwrap();
        let folders = dir.folders().unwrap();
        assert_eq!(
            (folders.names.len(), folders.truncated),
            (MAX_FOLDERS, false)
        );
    }
}
