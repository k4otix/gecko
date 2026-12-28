//! The `[check.<name>]` tables: the commands the owner allows to be run as checks.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::RuntimeError;
use crate::policy::absolute_required;

/// The largest `max_output_bytes`: what is kept of a check's output is held in memory.
pub const MAX_CHECK_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// One `[check.<name>]` table: a command, and what it is run with. See
/// [`run_check`](crate::check::run_check).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CheckConfig {
    /// What the check is for, in the owner's words. The API shows it, and shows nothing
    /// else of the table but the name and `timeout_secs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The program and its arguments, passed on as they are: no shell reads them.
    ///
    /// A program given with a `/` is a path, relative to `cwd`. A bare name is looked up
    /// on `PATH` when `env` names it, and otherwise in `/usr/bin` and `/bin`.
    pub command: Vec<String>,
    /// The absolute directory the command runs in.
    pub cwd: PathBuf,
    /// How long the command may run before it is stopped. Default 300.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// The names of the host's environment variables the command sees. It sees no others,
    /// and one the host does not have is left out.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub env: BTreeSet<String>,
    /// How much of the end of the output is kept, at most [`MAX_CHECK_OUTPUT_BYTES`].
    /// Output beyond it is still read and digested, so it never changes the outcome.
    /// Default 65536.
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
}

fn default_timeout_secs() -> u64 {
    300
}

fn default_max_output_bytes() -> usize {
    64 * 1024
}

/// The name of `key` in the table of the check `name`, as errors give it.
pub(crate) fn check_field(name: &str, key: &str) -> String {
    format!("check.{name}.{key}")
}

impl CheckConfig {
    /// Refuses a table no command can be run from, naming its key under `check.<name>`.
    pub(crate) fn validate(&self, name: &str) -> Result<(), RuntimeError> {
        let refuse = |key: &str, problem: &str| {
            let field = check_field(name, key);
            let message = format!("{field} {problem}");
            Err(RuntimeError::config_message(Some(&field), message))
        };
        if name.trim().is_empty() {
            let message = "check: a check's name must not be blank";
            return Err(RuntimeError::config_message(
                Some("check"),
                message.to_string(),
            ));
        }
        if self
            .description
            .as_ref()
            .is_some_and(|d| d.trim().is_empty())
        {
            return refuse("description", "must not be blank; leave it out instead");
        }
        if self.command.first().is_none_or(String::is_empty) {
            return refuse("command", "must start with a program");
        }
        absolute_required(&check_field(name, "cwd"), &self.cwd)?;
        if self.timeout_secs == 0 {
            return refuse("timeout_secs", "must be at least 1");
        }
        if self.env.iter().any(|v| v.is_empty() || v.contains('=')) {
            return refuse("env", "holds the names of variables, never `NAME=value`");
        }
        if self.max_output_bytes > MAX_CHECK_OUTPUT_BYTES {
            return refuse(
                "max_output_bytes",
                &format!("must be at most {MAX_CHECK_OUTPUT_BYTES}"),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::GeckoConfig;

    fn parse(table: &str) -> Result<GeckoConfig, RuntimeError> {
        GeckoConfig::parse(table, Path::new("gecko.toml"))
    }

    #[test]
    fn a_check_table_is_read_with_its_defaults() {
        let cfg = parse(
            "[check.unit]\ncommand = [\"cargo\", \"test\"]\ncwd = \"/src\"\n\
             [check.lint]\ndescription = \"No warnings\"\ncommand = [\"lint\"]\ncwd = \"/\"\ntimeout_secs = 5\n\
             env = [\"PATH\", \"HOME\"]\nmax_output_bytes = 0\n",
        )
        .unwrap();
        assert_eq!(
            cfg.checks["unit"],
            CheckConfig {
                description: None,
                command: vec!["cargo".into(), "test".into()],
                cwd: "/src".into(),
                timeout_secs: 300,
                env: BTreeSet::new(),
                max_output_bytes: 65536,
            }
        );
        assert_eq!(
            cfg.checks["lint"],
            CheckConfig {
                description: Some("No warnings".into()),
                command: vec!["lint".into()],
                cwd: "/".into(),
                timeout_secs: 5,
                env: BTreeSet::from(["HOME".into(), "PATH".into()]),
                max_output_bytes: 0,
            }
        );
    }

    /// catches: a table that can never run, or that runs something other than its owner
    /// meant, accepted when the config is read and failing at the first run.
    #[test]
    fn an_unusable_check_table_is_refused_naming_its_key() {
        for (keys, field) in [
            ("command = []\ncwd = \"/\"", "command"),
            ("command = [\"\", \"x\"]\ncwd = \"/\"", "command"),
            ("command = [\"x\"]\ncwd = \"here\"", "cwd"),
            (
                "command = [\"x\"]\ncwd = \"/\"\ndescription = \" \"",
                "description",
            ),
            (
                "command = [\"x\"]\ncwd = \"/\"\ntimeout_secs = 0",
                "timeout_secs",
            ),
            ("command = [\"x\"]\ncwd = \"/\"\nenv = [\"\"]", "env"),
            ("command = [\"x\"]\ncwd = \"/\"\nenv = [\"A=b\"]", "env"),
            (
                "command = [\"x\"]\ncwd = \"/\"\nmax_output_bytes = 16777217",
                "max_output_bytes",
            ),
        ] {
            match parse(&format!("[check.unit]\n{keys}\n")) {
                Err(RuntimeError::Config {
                    field: Some(named), ..
                }) => assert_eq!(named, format!("check.unit.{field}"), "{keys}"),
                other => panic!("expected a Config error for {keys}, got {other:?}"),
            }
        }
    }

    /// catches: a check listed under a name that no request can ask for.
    #[test]
    fn a_blank_check_name_is_refused() {
        for name in ["", " "] {
            match parse(&format!(
                "[check.\"{name}\"]\ncommand = [\"x\"]\ncwd = \"/\"\n"
            )) {
                Err(RuntimeError::Config {
                    field: Some(named), ..
                }) => assert_eq!(named, "check"),
                other => panic!("expected a Config error for `{name}`, got {other:?}"),
            }
        }
    }

    /// catches: a misspelt key, such as a timeout that is then never applied, read as if it
    /// were not there.
    #[test]
    fn a_missing_or_unknown_check_key_is_refused() {
        for (keys, named) in [
            ("command = [\"x\"]\ncwd = \"/\"\ntimeout = 5", "timeout"),
            ("command = [\"x\"]", "cwd"),
            ("cwd = \"/\"", "command"),
        ] {
            match parse(&format!("[check.unit]\n{keys}\n")) {
                Err(RuntimeError::Config { message, .. }) => {
                    assert!(message.contains(&format!("field `{named}`")), "{message}");
                }
                other => panic!("expected a Config error for {keys}, got {other:?}"),
            }
        }
    }
}
