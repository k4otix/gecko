//! Startup checks shared by the hosts that serve a runtime.

use std::path::Path;

use crate::RuntimeError;
use crate::config::{GeckoConfig, PathEnv, path_sources};

/// Refuses a relative `path`, naming `field`.
pub fn absolute_required(field: &str, path: &Path) -> Result<(), RuntimeError> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err(RuntimeError::config_message(
            Some(field),
            format!(
                "{field} must be an absolute path, got `{}` (`~` is not expanded)",
                path.display()
            ),
        ))
    }
}

/// Checks that every configured path is absolute.
pub fn validate_absolute_paths(cfg: &GeckoConfig, env: &PathEnv) -> Result<(), RuntimeError> {
    for source in path_sources(cfg, env)? {
        absolute_required(source.source, &source.path)?;
    }
    Ok(())
}

/// Trims a database name and refuses an empty one or one with control characters.
pub fn validate_database_name(raw: &str) -> Result<String, RuntimeError> {
    let name = raw.trim();
    let problem = if name.is_empty() {
        Some("the database name is empty")
    } else if name.chars().any(char::is_control) {
        Some("the database name contains a control character")
    } else {
        None
    };
    match problem {
        Some(message) => Err(RuntimeError::InvalidInput {
            field: "database".to_string(),
            message: message.to_string(),
        }),
        None => Ok(name.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_names_are_trimmed_and_checked() {
        assert_eq!(validate_database_name(" db ").unwrap(), "db");
        for bad in ["", "   ", "a\nb"] {
            match validate_database_name(bad).unwrap_err() {
                RuntimeError::InvalidInput { field, .. } => assert_eq!(field, "database"),
                other => panic!("expected InvalidInput, got {other:?}"),
            }
        }
    }
}
