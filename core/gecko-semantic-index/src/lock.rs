//! The lock that makes one handle, across processes, the writer of an index file.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

/// The lock file of `index_file`: its full name with `.lock` appended
/// (`d.hnsw` → `d.hnsw.lock`).
pub fn index_lock_path(index_file: &Path) -> PathBuf {
    let mut name = index_file.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

/// An exclusive lock on an index's lock file, held until dropped. It exists only
/// while held. The file itself is never deleted: a process that deleted it while
/// another held it would let a third lock a fresh file at the same path.
#[derive(Debug)]
pub struct IndexLock {
    _file: File,
}

/// The result of trying to take a lock that is created when missing.
#[derive(Debug)]
pub enum LockAttempt {
    Acquired(IndexLock),
    /// Another handle, in this process or another, holds it.
    Contended,
}

/// The result of trying to take a lock only if its file already exists.
#[derive(Debug)]
pub enum ExistingLockAttempt {
    Acquired(IndexLock),
    Contended,
    /// No lock file exists; nothing was created.
    NotFound,
}

impl IndexLock {
    /// Takes the lock at `path` without waiting, creating the file and its
    /// directory when missing. The file is opened for writing, which an exclusive
    /// lock needs on Windows, and never truncated.
    pub fn try_acquire(path: &Path) -> io::Result<LockAttempt> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        Ok(match lock(file)? {
            Some(lock) => LockAttempt::Acquired(lock),
            None => LockAttempt::Contended,
        })
    }

    /// Takes the lock at `path` without waiting, only if the file exists. Creates
    /// nothing.
    pub fn try_acquire_existing(path: &Path) -> io::Result<ExistingLockAttempt> {
        let file = match OpenOptions::new().read(true).write(true).open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(ExistingLockAttempt::NotFound);
            }
            Err(e) => return Err(e),
        };
        Ok(match lock(file)? {
            Some(lock) => ExistingLockAttempt::Acquired(lock),
            None => ExistingLockAttempt::Contended,
        })
    }
}

/// Locks `file` exclusively without waiting: `None` when another handle holds it.
fn lock(file: File) -> io::Result<Option<IndexLock>> {
    match file.try_lock() {
        Ok(()) => Ok(Some(IndexLock { _file: file })),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acquired(a: LockAttempt) -> IndexLock {
        match a {
            LockAttempt::Acquired(l) => l,
            LockAttempt::Contended => panic!("contended"),
        }
    }

    #[test]
    fn the_lock_path_keeps_the_hnsw_extension() {
        assert_eq!(
            index_lock_path(Path::new("/x/d.hnsw")),
            PathBuf::from("/x/d.hnsw.lock")
        );
    }

    #[test]
    fn a_held_lock_is_contended_until_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.hnsw.lock");
        let held = acquired(IndexLock::try_acquire(&path).unwrap());
        assert!(matches!(
            IndexLock::try_acquire(&path).unwrap(),
            LockAttempt::Contended
        ));
        drop(held);
        acquired(IndexLock::try_acquire(&path).unwrap());
    }

    #[test]
    fn acquiring_creates_the_directory_and_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("d.hnsw.lock");
        let _held = acquired(IndexLock::try_acquire(&path).unwrap());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    }

    #[test]
    fn acquiring_never_truncates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.hnsw.lock");
        std::fs::write(&path, b"x").unwrap();
        let _held = acquired(IndexLock::try_acquire(&path).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"x");
    }

    #[test]
    fn acquiring_an_existing_lock_creates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let attempt = IndexLock::try_acquire_existing(&missing.join("d.hnsw.lock")).unwrap();
        assert!(matches!(attempt, ExistingLockAttempt::NotFound));
        assert!(!missing.exists());
    }

    #[test]
    fn an_existing_lock_held_elsewhere_is_contended() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d.hnsw.lock");
        let held = acquired(IndexLock::try_acquire(&path).unwrap());
        assert!(matches!(
            IndexLock::try_acquire_existing(&path).unwrap(),
            ExistingLockAttempt::Contended
        ));
        drop(held);
        assert!(matches!(
            IndexLock::try_acquire_existing(&path).unwrap(),
            ExistingLockAttempt::Acquired(_)
        ));
    }
}
