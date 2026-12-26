//! What a check starts: its program as a path, and the variables it is given.

use std::ffi::{OsStr, OsString};
use std::os::unix::fs::PermissionsExt;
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
    /// Finds the program of `check`, a valid table, and reads its variables.
    pub(super) fn of(name: &str, check: &'a CheckConfig) -> Result<Self, RuntimeError> {
        let refuse = |key: &str, message: String| {
            let field = check_field(name, key);
            RuntimeError::config_message(Some(&field), format!("{field}: {message}"))
        };
        if !check.cwd.is_dir() {
            let message = format!("`{}` is not a directory", check.cwd.display());
            return Err(refuse("cwd", message));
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
                let message = format!("no executable file `{program}` {place}");
                Err(refuse("command", message))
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

/// The executable file `program` names: relative to `cwd` when it has a `/`, and otherwise
/// the first one in the directories of `path`.
fn find(program: &str, cwd: &Path, path: &OsStr) -> Option<PathBuf> {
    let executable = |file: &PathBuf| {
        file.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if program.contains('/') {
        return Some(cwd.join(program)).filter(executable);
    }
    std::env::split_paths(path)
        .map(|dir| cwd.join(dir).join(program))
        .find(executable)
}
