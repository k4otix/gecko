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

    fn indexed(dir: Option<&str>, model_path: Option<&str>) -> GeckoConfig {
        GeckoConfig {
            semantic_index: crate::config::SemanticIndexConfig {
                enabled: true,
                dir: dir.map(str::to_string),
                model_path: model_path.map(str::to_string),
                embedder: "candle".to_string(),
                ..crate::config::SemanticIndexConfig::default()
            },
            ..GeckoConfig::default()
        }
    }

    #[test]
    fn a_relative_configured_path_is_refused_naming_its_field() {
        let env = PathEnv {
            home: Some("/home/u".to_string()),
            ..PathEnv::default()
        };
        for (cfg, field) in [
            (indexed(Some("relative/index"), None), "semantic_index.dir"),
            (
                indexed(Some("/abs/index"), Some("models/bge")),
                "semantic_index.model_path",
            ),
        ] {
            match validate_absolute_paths(&cfg, &env).unwrap_err() {
                RuntimeError::Config {
                    field: Some(got),
                    message,
                    ..
                } => {
                    assert_eq!(got, field);
                    assert!(message.contains(field), "{message}");
                }
                other => panic!("expected a Config error, got {other:?}"),
            }
        }
    }

    #[test]
    fn all_absolute_configured_paths_pass() {
        let env = PathEnv {
            home: Some("/home/u".to_string()),
            ..PathEnv::default()
        };
        let cfg = indexed(Some("/abs/index"), Some("/abs/models/bge"));
        validate_absolute_paths(&cfg, &env).expect("absolute paths pass");
        validate_absolute_paths(&GeckoConfig::default(), &env).expect("no paths pass");
    }
}
