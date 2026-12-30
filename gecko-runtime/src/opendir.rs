//! Directories opened by descriptor, name by name, without following a link.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{CWD, Dir, Mode, OFlags, Stat, openat};
use rustix::io::Errno;

/// The device and inode of a file or a directory.
pub(crate) type Identity = (u64, u64);

pub(crate) fn identity(stat: &Stat) -> Identity {
    // The types differ by system.
    #[allow(clippy::unnecessary_cast)]
    (stat.st_dev as u64, stat.st_ino as u64)
}

/// Opens a directory only to go on from it, which takes no permission to read it.
#[cfg(target_os = "linux")]
const PASS: OFlags = OFlags::PATH;
#[cfg(target_vendor = "apple")]
const PASS: OFlags = OFlags::from_bits_retain(libc::O_SEARCH as u32);
#[cfg(all(unix, not(any(target_os = "linux", target_vendor = "apple"))))]
const PASS: OFlags = OFlags::RDONLY;

/// Opens the directory `name` in `from`, itself and no link to one.
pub(crate) fn step(
    from: BorrowedFd<'_>,
    name: impl rustix::path::Arg,
    how: OFlags,
) -> Result<OwnedFd, Errno> {
    // Linux ignores all flags but these beside `PATH`, and would open a link without
    // `DIRECTORY`.
    let flags = how | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    openat(from, name, flags, Mode::empty())
}

/// Opens the directory at the absolute `path`, from `/` and part by part.
pub(crate) fn absolute(path: &str, how: OFlags) -> Result<OwnedFd, Errno> {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let Some((last, above)) = parts.split_last() else {
        return step(CWD, "/", how);
    };
    let mut at = step(CWD, "/", PASS)?;
    for part in above {
        at = step(at.as_fd(), *part, PASS)?;
    }
    step(at.as_fd(), *last, how)
}

/// Checks that `directory` lists the very `name`; `NOENT` when it does not. A filesystem can
/// open an entry by another name than its own: in another case, by a short name, or with a
/// character it leaves out, by which some open a hidden file, or `..`. So no rule on the text of
/// a name can stand in for this.
pub(crate) fn listed(directory: &OwnedFd, name: &str) -> Result<(), Errno> {
    for entry in Dir::read_from(directory)? {
        if entry?.file_name().to_bytes() == name.as_bytes() {
            return Ok(());
        }
    }
    Err(Errno::NOENT)
}
