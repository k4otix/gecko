//! The `[folder.<name>]` tables: the folders the owner lets playbooks read, and those that
//! none may, whatever a table says.

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::owner::named::{Kind, Named};
use crate::patience::{GaveUp, ask_folder};
use crate::policy::identity;

/// How long a folder has to answer while it is looked up.
const ANSWER_LIMIT: Duration = Duration::from_secs(3);

/// One `[folder.<name>]` table as it is written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FolderTable {
    path: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    evidence: bool,
}

/// A folder that can be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Folder {
    pub(crate) name: String,
    pub(crate) description: Option<String>,
    /// The path as `gecko.toml` has it.
    pub(crate) configured: PathBuf,
    /// Where that leads, with no symlink left in it.
    pub(crate) path: String,
    /// Whether a file is a fact from a tool, which a belief can cite.
    pub(crate) evidence: bool,
    /// The secrets, whose directories are not entered and whose files are not read by whatever
    /// name a path leads to them.
    pub(crate) off_limits: Vec<PathBuf>,
}

impl Kind for Folder {
    const KIND: &'static str = "folder";
}

/// The folders as `gecko.toml` has them now.
pub(crate) type Folders = Named<Folder>;

/// What no playbook may read, wherever a folder's path leads.
#[derive(Debug, Clone, Default)]
pub(crate) struct Protected {
    /// `gecko.toml`, whose checks can hold a secret.
    pub(crate) config: PathBuf,
    /// The config directory, with the keys and the approvals, when one resolves.
    pub(crate) config_dir: Option<PathBuf>,
    /// The cache root, with the server's token and the compiled guest, when one resolves.
    pub(crate) cache_root: Option<PathBuf>,
}

impl Folders {
    /// The folders of `config` that `wanted` asks for by name. No other is touched, so that a
    /// drive that is gone holds up only what uses it. Each has [`ANSWER_LIMIT`] to answer.
    pub(crate) fn parse(
        config: &str,
        protected: &Protected,
        wanted: impl Fn(&str) -> bool,
    ) -> Folders {
        let token_file = token_file(config);
        Named::from_config(config, wanted, |name, table: FolderTable| {
            let path = PathBuf::from(&table.path);
            if !path.is_absolute() {
                return Err("`path` is not absolute".to_string());
            }
            if path.components().any(|c| c == Component::ParentDir) {
                return Err("`path` contains `..`".to_string());
            }
            let secrets = Secrets {
                protected: protected.clone(),
                token_file: token_file.clone()?,
            };
            let off_limits = secrets.paths();
            let at = path.clone();
            let found = ask_folder(&path, ANSWER_LIMIT, move || resolve(&at, &secrets));
            let resolved = found.map_err(|e| match e {
                GaveUp::NotStarted(why) => why,
                _ => "it did not answer".to_string(),
            })??;
            Ok(Folder {
                name: name.to_string(),
                description: table.description.filter(|d| !d.trim().is_empty()),
                configured: path,
                path: resolved,
                evidence: table.evidence,
                off_limits,
            })
        })
    }
}

/// `[server] token_file`, which holds gecko-server's token wherever it is.
fn token_file(config: &str) -> Result<Option<PathBuf>, String> {
    // A file that is no TOML has no folders either.
    let config: toml::Table = toml::from_str(config).unwrap_or_default();
    match config.get("server").and_then(|s| s.get("token_file")) {
        None => Ok(None),
        Some(file) => match file.as_str().map(PathBuf::from) {
            Some(file) if file.is_absolute() => Ok(Some(file)),
            _ => Err("`[server] token_file` is not an absolute path".to_string()),
        },
    }
}

/// What a folder may not reach.
struct Secrets {
    protected: Protected,
    token_file: Option<PathBuf>,
}

impl Secrets {
    fn paths(&self) -> Vec<PathBuf> {
        let Protected {
            config,
            config_dir,
            cache_root,
        } = &self.protected;
        let all = [Some(config), config_dir.as_ref(), cache_root.as_ref()];
        all.into_iter()
            .chain([self.token_file.as_ref()])
            .flatten()
            .cloned()
            .collect()
    }

    /// Refuses the directory `folder`, a path with no symlink in it, when a secret is in it or
    /// it is in a directory of secrets.
    fn keep_from(&self, folder: &Path) -> Result<(), String> {
        let Protected {
            config,
            config_dir,
            cache_root,
        } = &self.protected;
        let directories = [
            (config_dir, "GECKO's config directory"),
            (cache_root, "GECKO's cache"),
        ];
        for (directory, what) in directories {
            let Some(directory) = directory else { continue };
            if is_near(folder, directory, holds)? {
                return Err(format!("it holds {what}"));
            }
            if is_near(folder, directory, lies_inside)? {
                return Err(format!("it lies inside {what}"));
            }
        }
        let files = [
            (Some(config), "`gecko.toml`"),
            (self.token_file.as_ref(), "gecko-server's token"),
        ];
        for (file, what) in files {
            if let Some(file) = file
                && is_near(folder, file, holds)?
            {
                return Err(format!("it holds {what}"));
            }
        }
        Ok(())
    }
}

/// `test` of `folder` and the secret at `path`; one that cannot be looked at is an error, since
/// nothing then says that the folder is safe.
fn is_near(
    folder: &Path,
    path: &Path,
    test: fn(&Path, &Path) -> std::io::Result<bool>,
) -> Result<bool, String> {
    test(folder, path).map_err(|e| format!("`{}` cannot be looked at: {e}", path.display()))
}

/// The device and inode at `path`. Two names can lead to one directory with no symlink between
/// them, as `/Users` and `/System/Volumes/Data/Users` do on macOS, so names are not compared.
fn identity_at(path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    Ok(identity(&path.symlink_metadata()?))
}

/// `path` with no symlink in it: of what exists, since the rest can be made later.
fn existing(path: &Path) -> std::io::Result<PathBuf> {
    let mut path = path;
    loop {
        match (path.canonicalize(), path.parent()) {
            (Err(e), Some(parent))
                if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
            {
                path = parent;
            }
            (found, _) => return found,
        }
    }
}

/// Whether `secret` is `folder` or below it.
fn holds(folder: &Path, secret: &Path) -> std::io::Result<bool> {
    let secret = existing(secret)?;
    let id = identity_at(folder)?;
    for ancestor in secret.ancestors() {
        if identity_at(ancestor)? == id {
            return Ok(true);
        }
    }
    // The root of a volume is no ancestor of what is in it under the volume's other name, but
    // the secret is below it all the same, by the end of its path.
    let id = identity_at(&secret)?;
    let names: Vec<_> = secret.components().skip(1).collect();
    Ok((0..names.len()).any(|from| {
        let below = folder.join(names[from..].iter().collect::<PathBuf>());
        identity_at(&below).is_ok_and(|found| found == id)
    }))
}

/// Whether `folder` is the directory `secrets` or below it.
fn lies_inside(folder: &Path, secrets: &Path) -> std::io::Result<bool> {
    let id = match std::fs::metadata(secrets) {
        Ok(found) => identity(&found),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(false);
        }
        Err(e) => return Err(e),
    };
    for ancestor in folder.ancestors() {
        if identity_at(ancestor)? == id {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Where `path` leads, or why no playbook may read there.
fn resolve(path: &Path, secrets: &Secrets) -> Result<String, String> {
    if !cfg!(unix) {
        return Err("folders can be read on macOS and Linux only".to_string());
    }
    let unopened = |e| format!("`path` cannot be opened: {e}");
    let folder = path.canonicalize().map_err(unopened)?;
    if !folder.is_dir() {
        return Err("`path` is not a directory".to_string());
    }
    std::fs::read_dir(&folder).map_err(unopened)?;
    secrets.keep_from(&folder)?;
    match folder.into_os_string().into_string() {
        Ok(folder) => Ok(folder),
        Err(_) => Err("`path` leads to a name that is not UTF-8".to_string()),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::owner::named::Found;

    /// Why the folder `f` at `path` is not ready, with `more` in `gecko.toml`.
    fn refused(path: &Path, protected: &Protected, more: &str) -> Option<String> {
        let config = format!("{more}\n[folder.f]\npath = {:?}\n", path.to_str().unwrap());
        let folders = Folders::parse(&config, protected, |_| true);
        match folders.find("f") {
            Found::Ready(folder) => {
                assert_eq!(folder.path, path.canonicalize().unwrap().to_str().unwrap());
                None
            }
            _ => Some(folders.problems().join("; ")),
        }
    }

    /// catches: a key, an approval or the server's token in a playbook's reach, by whatever
    /// name; a rule so wide that no folder is ready.
    #[test]
    fn folders_near_secrets_are_refused() {
        let tmp = tempfile::Builder::new().prefix("near").tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        for dir in [
            "home/own/deep",
            "home/cache/server",
            "project/docs",
            "tokens",
            "free/deep",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join("project/gecko.toml"), "").unwrap();
        fs::write(root.join("tokens/t"), "").unwrap();
        symlink(root.join("home/own"), root.join("free/to-own")).unwrap();
        symlink(root.join("home"), root.join("free/to-home")).unwrap();
        // The config directory is reached through a link here, as a home on another disk is.
        symlink(root.join("home"), root.join("linked")).unwrap();
        let there = Protected {
            config: root.join("project/gecko.toml"),
            config_dir: Some(root.join("linked/own")),
            cache_root: Some(root.join("home/cache")),
        };
        let missing = Protected {
            config_dir: Some(root.join("home/later/gecko")),
            cache_root: None,
            ..there.clone()
        };
        let token = format!("[server]\ntoken_file = {:?}", root.join("tokens/t"));
        let own = "config directory";
        let mut cases = vec![
            ("home/own", &there, Some(own)),
            ("home/own/deep", &there, Some(own)),
            ("free/to-own", &there, Some(own)),
            ("free/to-home", &there, Some(own)),
            ("home/cache", &there, Some("cache")),
            ("home/cache/server", &there, Some("cache")),
            ("home", &missing, Some(own)),
            ("home/own", &missing, None),
            ("project", &there, Some("gecko.toml")),
            ("project/docs", &there, None),
            ("tokens", &there, Some("token")),
            ("free", &there, None),
            ("free/deep", &there, None),
        ];
        cases.push(("", &there, Some(own)));
        for (path, protected, want) in cases {
            let mut names = vec![root.join(path)];
            // The same directory by a second name that is no link.
            if cfg!(target_os = "macos") {
                let data = Path::new("/System/Volumes/Data");
                names.push(data.join(root.strip_prefix("/").unwrap()).join(path));
            }
            for name in names {
                let got = refused(&name, protected, &token);
                match (&got, want) {
                    (None, None) => {}
                    (Some(why), Some(want)) if why.contains(want) => {}
                    _ => panic!("{}: {got:?}, not {want:?}", name.display()),
                }
            }
        }
        let volume = Path::new("/System/Volumes/Data");
        if cfg!(target_os = "macos") {
            assert!(refused(volume, &there, "").is_some(), "it holds every home");
            // Nothing in this path says that the secrets are below it.
            let config = "[folder.v]\npath = \"/System/Volumes\"";
            let folders = Folders::parse(config, &there, |_| true);
            let Found::Ready(volumes) = folders.find("v") else {
                panic!("{:?}", folders.problems());
            };
            let tree = crate::files::tree::Tree::open(volumes).unwrap();
            for secret in ["project/gecko.toml", "home/cache/server/x", "home/own/x"] {
                let path = format!("Data{}/{secret}", root.display());
                // The temporary directory has a hidden name, which would refuse it by itself.
                assert!(!path.contains("/."), "{path}");
                let read = tree.read(&path);
                assert_eq!(
                    read,
                    Err(crate::files::tree::TreeError::NotPermitted),
                    "{path}"
                );
            }
        }
        assert!(refused(Path::new("/"), &there, "").is_some());
    }

    /// catches: a mistake taken for a folder; a key of a later version ignored, which would
    /// give less or more than the owner wrote.
    #[test]
    fn a_table_with_a_mistake_is_not_ready() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let (good, file) = (root.join("good"), root.join("file"));
        fs::create_dir(&good).unwrap();
        fs::write(&file, "").unwrap();
        let protected = Protected::default();
        for (path, more, want) in [
            ("notes".into(), "", "not absolute"),
            ("~/notes".into(), "", "not absolute"),
            (good.join("../good"), "", "`..`"),
            (root.join("none"), "", "cannot be opened"),
            (file, "", "not a directory"),
            (good.clone(), "[server]\ntoken_file = \"t\"", "token_file"),
            (good.clone(), "[server]\ntoken_file = 1", "token_file"),
        ] {
            let got = refused(&path, &protected, more).unwrap_or_default();
            assert!(got.contains(want), "{}: {got}", path.display());
        }
        let good = good.to_str().unwrap();
        for table in [
            format!("[folder.f]\npath = {good:?}\nwrite = true"),
            "[folder.f]\ndescription = \"d\"".to_string(),
            format!("[folder.\"f.g\"]\npath = {good:?}"),
        ] {
            let folders = Folders::parse(&table, &protected, |_| true);
            assert_eq!(folders.problems().len(), 1, "{table}");
            assert_eq!(folders.ready().count(), 0, "{table}");
        }
    }

    /// catches: a page or `doctor` that waits for a drive that is gone; one that holds up a
    /// playbook which does not use it.
    #[test]
    fn a_folder_that_does_not_answer_is_not_ready() {
        let tmp = tempfile::tempdir().unwrap();
        let hold = crate::patience::held::Hold::on(tmp.path());
        let config = format!("[folder.f]\npath = \"{}\"", tmp.path().display());
        let there = Protected::default();
        Folders::parse(&config, &there, |name| name != "f");
        assert_eq!(hold.begun(), 0, "nobody asked for it");
        for (begun, why) in [
            (1, "did not answer"),
            (1, "has not answered an earlier call"),
        ] {
            let folders = Folders::parse(&config, &there, |_| true);
            assert!(matches!(folders.find("f"), Found::NotReady));
            let problems = folders.problems();
            assert!(problems[0].contains(why), "{problems:?}");
            assert_eq!(hold.begun(), begun);
        }
    }
}
