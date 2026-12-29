//! Files that hold a secret or a person's decision: only their owner may read or write them.

use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path};

/// Why a private file or directory was not used. The reason never quotes its content.
#[derive(Debug, thiserror::Error)]
pub enum PrivateFileError {
    /// It is not private, or not a file of the expected kind.
    #[error("{0}")]
    Refused(&'static str),
    /// It holds more bytes than the caller reads.
    #[error("it is too long")]
    TooLong,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Checks a directory that holds private files, creating it `0o700` when missing: absolute,
/// no `..`, not a symlink, a directory, owned by the effective user and writable by no one
/// else. Each reason is a fixed phrase.
pub fn check_private_dir(dir: &Path) -> Result<(), &'static str> {
    if !dir.is_absolute() {
        return Err("the path is not absolute");
    }
    if dir.components().any(|c| c == Component::ParentDir) {
        return Err("the path contains `..`");
    }
    match std::fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(dir)
                .or_else(|e| match e.kind() {
                    ErrorKind::AlreadyExists => Ok(()),
                    _ => Err(e),
                })
                .map_err(|_| "it cannot be created")?;
        }
        Err(_) => return Err("it cannot be read"),
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|_| "it cannot be read")?;
    if meta.file_type().is_symlink() {
        return Err("it is a symlink");
    }
    if !meta.is_dir() {
        return Err("it is not a directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != effective_uid() {
            return Err("it is not owned by the effective user");
        }
        if meta.mode() & 0o022 != 0 {
            return Err("it is writable by group or others");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, cannot fail, and touches no memory.
    unsafe { libc::geteuid() }
}

/// Why a file's metadata is refused: it must be a regular file, not a symlink, owned by the
/// effective user and open to no one else.
fn refusal(meta: &std::fs::Metadata) -> Option<&'static str> {
    if meta.file_type().is_symlink() {
        return Some("it is a symlink");
    }
    if !meta.is_file() {
        return Some("it is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != effective_uid() {
            return Some("it is not owned by the effective user");
        }
        if meta.mode() & 0o077 != 0 {
            return Some("it is readable or writable by group or others");
        }
    }
    None
}

/// Reads the private file at `path`, at most `max` bytes, or `None` when no file is there.
/// The file is checked before it is opened, opened without following a symlink, and checked
/// again through the open handle.
pub fn read_private_file(path: &Path, max: u64) -> Result<Option<Vec<u8>>, PrivateFileError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if let Some(why) = refusal(&meta) {
        return Err(PrivateFileError::Refused(why));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if let Some(why) = refusal(&file.metadata()?) {
        return Err(PrivateFileError::Refused(why));
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(PrivateFileError::TooLong);
    }
    Ok(Some(bytes))
}

/// Puts `bytes` in the place of the private file at `path`, so that a reader finds the old
/// file or the new one, whole, and so does whoever reads it after a crash.
pub fn replace_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().ok_or(ErrorKind::InvalidInput)?;
    let new = dir.join(format!(".{}.tmp", ulid::Ulid::generate()));
    let replaced = create_private_file(&new, bytes)
        .and_then(|()| std::fs::rename(&new, path))
        // The rename itself is only kept once the directory is.
        .and_then(|()| std::fs::File::open(dir)?.sync_all());
    if replaced.is_err() {
        // Nothing reads it; what matters is the error before.
        let _ = std::fs::remove_file(&new);
    }
    replaced
}

/// Writes `bytes` to a new file at `path`, private from the moment it exists, and syncs it.
pub fn create_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}
