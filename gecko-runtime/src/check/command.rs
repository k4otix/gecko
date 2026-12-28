//! What a check starts: its program as a path, and the variables it is given.

use std::ffi::{CString, OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::{CheckConfig, check_field};
use crate::error::RuntimeError;

/// Where a bare program name is looked up when the check is not given `PATH`.
const DEFAULT_PATH: &str = "/usr/bin:/bin";

/// The parts of a check's command that depend on the host.
pub(super) struct Resolved<'a> {
    /// The program's path.
    pub(super) program: PathBuf,
    /// The variables the check names and the host has, sorted by name.
    pub(super) env: Vec<(&'a str, OsString)>,
}

impl<'a> Resolved<'a> {
    /// Finds the program of `check`, a valid table, and reads its variables. A refusal names
    /// the key alone, since every client of a host may read it; the host's log has the rest.
    pub(super) fn of(name: &str, check: &'a CheckConfig) -> Result<Self, RuntimeError> {
        let refuse = |key: &str, reason: &str, detail: String| {
            let field = check_field(name, key);
            tracing::warn!(key = %field, "a check cannot start: {detail}");
            let message = format!("{field} {reason}; the host's log says more");
            RuntimeError::config_message(Some(&field), message)
        };
        if !check.cwd.is_dir() {
            let detail = format!("`{}` is not a directory", check.cwd.display());
            return Err(refuse("cwd", "is not a directory", detail));
        }
        let env: Vec<(&str, OsString)> = check
            .env
            .iter()
            .filter_map(|var| Some((var.as_str(), std::env::var_os(var)?)))
            .collect();
        let path = env
            .iter()
            .find(|(var, _)| *var == "PATH")
            .map_or(OsStr::new(DEFAULT_PATH), |(_, value)| value);
        let program = &check.command[0];
        match find(program, &check.cwd, path) {
            Some(program) => Ok(Resolved { program, env }),
            None => {
                let place = if program.contains('/') {
                    format!("in `{}`", check.cwd.display())
                } else {
                    format!("on the path `{}`", path.display())
                };
                let detail = format!("no executable file `{program}` {place}");
                Err(refuse("command", "names no executable file", detail))
            }
        }
    }

    /// The command to start, with none of the host's environment but [`Self::env`].
    pub(super) fn build(&self, check: &CheckConfig) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(&check.command[1..])
            .current_dir(&check.cwd)
            .env_clear()
            .envs(self.env.iter().map(|(name, value)| (name, value)));
        command
    }
}

/// Whether this process may execute `path`. A path with a NUL byte names no file.
fn may_execute(path: &Path) -> bool {
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `access(2)` only reads the string, which is NUL-terminated and outlives the call.
    unsafe { libc::access(path.as_ptr(), libc::X_OK) == 0 }
}

/// The executable file `program` names: relative to `cwd` when it has a `/`, and otherwise
/// the first one in the directories of `path`.
fn find(program: &str, cwd: &Path, path: &OsStr) -> Option<PathBuf> {
    let executable = |file: &PathBuf| file.is_file() && may_execute(file);
    if program.contains('/') {
        return Some(cwd.join(program)).filter(executable);
    }
    std::env::split_paths(path)
        .map(|dir| cwd.join(dir).join(program))
        .find(executable)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;

    use super::*;

    /// catches: a program chosen for an execute bit that is another user's to use, which
    /// then fails to start in place of the one further along the path.
    #[test]
    fn a_program_this_user_cannot_execute_is_passed_over() {
        let dir = TempDir::new().unwrap();
        for (place, mode) in [("others-only", 0o001), ("mine", 0o755)] {
            let file = dir.path().join(place).join("tool");
            fs::create_dir(file.parent().unwrap()).unwrap();
            fs::write(&file, "#!/bin/sh\n").unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        }
        // SAFETY: `geteuid(2)` takes nothing and cannot fail.
        let root = unsafe { libc::geteuid() } == 0;
        // Root may execute a file that has any execute bit.
        let first = if root { "others-only" } else { "mine" };

        let found = find("tool", dir.path(), OsStr::new("others-only:mine"));
        assert_eq!(found, Some(dir.path().join(first).join("tool")));
    }
}
