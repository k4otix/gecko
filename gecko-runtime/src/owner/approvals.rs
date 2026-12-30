//! What a person approved on this computer: programs that may use a connection.
//!
//! The file is never the database's: whoever shares a database could otherwise turn the
//! network on with this user's keys.

use std::fs::{File, OpenOptions};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::private_file::{
    PrivateFileError, check_private_dir, read_private_file, replace_private_file,
};

/// The approvals' file in the config directory.
pub(crate) const APPROVALS_FILE: &str = "approvals.json";
/// The file whose lock a change holds. The approvals' own is replaced by each change.
const LOCK_FILE: &str = "approvals.lock";
/// The longest file read or written.
const MAX_LEN: u64 = 16 * 1024 * 1024;
/// The form of the file. A later one may mean what this code cannot tell.
const VERSION: u32 = 1;

/// What an approval is for: one scope of one playbook in one database of one server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Subject {
    /// TypeDB's address, since another server can hold a database of the same name.
    pub(crate) server: String,
    pub(crate) database: String,
    pub(crate) concept_id: String,
    pub(crate) scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Approval {
    #[serde(flatten)]
    subject: Subject,
    /// The review a person was shown: a digest of all that the approval covers.
    review: String,
}

/// The approvals as the file has them.
#[derive(Debug, Clone, Default)]
pub(crate) struct Approvals(Vec<Approval>);

#[derive(Serialize, Deserialize)]
struct Document {
    version: u32,
    approvals: Vec<Approval>,
}

impl Approvals {
    /// Reads the approvals in `dir`. No file is no approval; one that is refused, or is not
    /// understood, is an error, and never no approval, which a change would then write over.
    pub(crate) fn read(dir: &Path) -> Result<Approvals, String> {
        let path = dir.join(APPROVALS_FILE);
        let refused = |why: &str| format!("the approvals `{}` are refused: {why}", path.display());
        if !dir.exists() {
            return Ok(Approvals::default());
        }
        check_private_dir(dir)
            .map_err(|why| format!("the config directory `{}` is refused: {why}", dir.display()))?;
        let bytes = match read_private_file(&path, MAX_LEN) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Ok(Approvals::default()),
            Err(PrivateFileError::Io(e)) => {
                return Err(format!("`{}` cannot be read: {e}", path.display()));
            }
            Err(e) => return Err(refused(&e.to_string())),
        };
        let document: Document = serde_json::from_slice(&bytes)
            .map_err(|_| refused("the file is not a list of approvals"))?;
        if document.version != VERSION {
            return Err(refused("a later version of gecko wrote the file"));
        }
        Ok(Approvals(document.approvals))
    }

    /// The review a person approved for `subject`, if any.
    pub(crate) fn review(&self, subject: &Subject) -> Option<&str> {
        self.0
            .iter()
            .find(|a| a.subject == *subject)
            .map(|a| a.review.as_str())
    }

    /// Makes `review` the one approved for `subject`, or takes away what was approved, and
    /// keeps every other approval, one made at the same time by another process included.
    pub(crate) fn change(
        dir: &Path,
        subject: &Subject,
        review: Option<&str>,
    ) -> Result<(), String> {
        check_private_dir(dir)
            .map_err(|why| format!("the config directory `{}` is refused: {why}", dir.display()))?;
        let _lock = lock(dir)?;
        let mut approvals = Approvals::read(dir)?.0;
        let before = approvals.clone();
        approvals.retain(|a| a.subject != *subject);
        approvals.extend(review.map(|review| Approval {
            subject: subject.clone(),
            review: review.to_string(),
        }));
        if approvals == before {
            return Ok(());
        }
        let document = Document {
            version: VERSION,
            approvals,
        };
        let failed = |why: String| format!("the approvals were not changed: {why}");
        let bytes = serde_json::to_vec_pretty(&document).map_err(|e| failed(e.to_string()))?;
        if bytes.len() as u64 > MAX_LEN {
            return Err(failed("there are too many".to_string()));
        }
        replace_private_file(&dir.join(APPROVALS_FILE), &bytes).map_err(|e| failed(e.to_string()))
    }
}

/// Waits for the lock that a change holds. It ends when the file is dropped.
fn lock(dir: &Path) -> Result<File, String> {
    let path = dir.join(LOCK_FILE);
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options
        .open(&path)
        .and_then(|file| file.lock().map(|()| file))
        .map_err(|e| format!("`{}` cannot be locked: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject(scope: &str) -> Subject {
        Subject {
            server: "localhost:1729".to_string(),
            database: "db".to_string(),
            concept_id: "playbooks/p".to_string(),
            scope: scope.to_string(),
        }
    }

    /// catches: an approval that counts for another scope, playbook, database or server; an
    /// older one that is still good; one that comes back after *off*.
    #[test]
    fn an_approval_is_for_one_subject_and_the_last_one_counts() {
        let tmp = tempfile::tempdir().unwrap();
        // As `~/.config/gecko` for somebody who has no `~/.config` yet.
        let dir = tmp.path().join("config/gecko");
        let a = subject("http:a");
        assert_eq!(Approvals::read(&dir).unwrap().review(&a), None);
        assert!(!dir.exists(), "a read makes nothing");
        Approvals::change(&dir, &a, Some("r1")).unwrap();
        Approvals::change(&dir, &a, Some("r2")).unwrap();
        let read = Approvals::read(&dir).unwrap();
        assert_eq!(read.review(&a), Some("r2"));
        for other in [
            subject("http:b"),
            Subject {
                concept_id: "playbooks/q".into(),
                ..a.clone()
            },
            Subject {
                database: "db2".into(),
                ..a.clone()
            },
            Subject {
                server: "evil:1729".into(),
                ..a.clone()
            },
        ] {
            assert_eq!(read.review(&other), None, "{other:?}");
        }
        Approvals::change(&dir, &subject("http:b"), Some("r3")).unwrap();
        Approvals::change(&dir, &a, None).unwrap();
        let read = Approvals::read(&dir).unwrap();
        assert_eq!(read.review(&a), None);
        assert_eq!(read.review(&subject("http:b")), Some("r3"));
    }

    /// catches: one of two approvals made at once lost.
    #[test]
    fn changes_made_at_once_are_all_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("gecko");
        std::thread::scope(|s| {
            for i in 0..16 {
                let dir = &dir;
                s.spawn(move || {
                    Approvals::change(dir, &subject(&format!("http:c{i}")), Some("r")).unwrap();
                });
            }
        });
        let read = Approvals::read(&dir).unwrap();
        for i in 0..16 {
            assert_eq!(
                read.review(&subject(&format!("http:c{i}"))),
                Some("r"),
                "{i}"
            );
        }
        let mut left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, [APPROVALS_FILE, LOCK_FILE]);
    }

    /// catches: a file that cannot be trusted or understood read as approvals, or written
    /// over as if it were empty.
    #[cfg(unix)]
    #[test]
    fn a_file_that_is_refused_is_neither_used_nor_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("gecko");
        let a = subject("http:a");
        Approvals::change(&dir, &a, Some("r")).unwrap();
        let path = dir.join(APPROVALS_FILE);
        let good = std::fs::read_to_string(&path).unwrap();
        let later = good.replace("\"version\": 1", "\"version\": 2");
        assert_ne!(later, good);
        for (text, mode) in [
            (good.as_str(), 0o644),
            (later.as_str(), 0o600),
            ("{}", 0o600),
            ("", 0o600),
        ] {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(Approvals::read(&dir).is_err(), "{mode:o} {text}");
            assert!(
                Approvals::change(&dir, &a, None).is_err(),
                "{mode:o} {text}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
    }
}
