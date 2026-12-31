//! What `gecko-mcp` reads from `gecko.toml` at its start, and what a restart would change.

use std::path::Path;

use gecko_runtime::config::PathEnv;
use gecko_runtime::policy::{absolute_required, validate_absolute_paths};
use gecko_runtime::{GeckoConfig, RuntimeError, StartedWith};

use crate::config::McpConfig;

/// Reads the text of the `gecko.toml` at `path`, and refuses what the server does not start
/// with: every configured path must be absolute. Does no I/O, so whether a directory exists is
/// not checked here.
pub fn read(
    text: &str,
    path: &Path,
    env: &PathEnv,
) -> Result<(GeckoConfig, McpConfig), RuntimeError> {
    let gecko = GeckoConfig::parse(text, path)?;
    let mcp = McpConfig::parse(text, path)?;
    validate_absolute_paths(&gecko, env)?;
    for root in &mcp.sync_roots {
        absolute_required("mcp.sync_roots", root)?;
    }
    Ok((gecko, mcp))
}

/// The settings that a flag or a variable decides, so that the file's value changes nothing:
/// `address` is whether `--address` was given.
pub fn overridden(address: bool, env: &PathEnv) -> Vec<&'static str> {
    let cache = env
        .gecko_cache_dir
        .as_deref()
        .is_some_and(|d| !d.is_empty());
    [(address, "typedb.endpoint"), (cache, "cache_dir")]
        .into_iter()
        .filter_map(|(is_given, name)| is_given.then_some(name))
        .collect()
}

/// What a server started with, when `text` is what it read from `config`.
pub fn started_with(
    config: &Path,
    text: &str,
    overridden: Vec<&'static str>,
    env: PathEnv,
) -> Result<StartedWith, RuntimeError> {
    let path = config.to_path_buf();
    StartedWith::new(config, text, "mcp", overridden, move |text| {
        read(text, &path, &env)
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::num::NonZeroUsize;

    use gecko_runtime::PendingConfig;

    use super::*;

    /// What a server started with an empty file says once the file holds `after`.
    async fn edited(after: &str) -> PendingConfig {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("gecko.toml");
        let started =
            started_with(&config, "", vec![], PathEnv::default()).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(&config, after).unwrap();
        started.pending().await
    }

    /// catches: a later read that checks less than the start does.
    #[tokio::test]
    async fn the_programs_own_refusals_are_unusable() {
        for (after, setting) in [
            ("[mcp]\nallow_qurey = true\n", "mcp"),
            ("[mcp]\nsync_roots = [\"bundles\"]\n", "mcp.sync_roots"),
        ] {
            let setting = Some(setting.to_string());
            let expected = PendingConfig::Unusable { setting };
            assert_eq!(edited(after).await, expected, "{after}");
        }
    }

    /// catches: a setting hidden that a restart would change, or one named that none would.
    #[test]
    fn only_what_is_given_overrides() {
        for (address, dir, expected) in [
            (false, None, &[][..]),
            (false, Some(""), &[]),
            (false, Some("/c"), &["cache_dir"]),
            (true, None, &["typedb.endpoint"]),
        ] {
            let env = PathEnv {
                gecko_cache_dir: dir.map(str::to_string),
                ..PathEnv::default()
            };
            assert_eq!(overridden(address, &env), expected, "{address} {dir:?}");
        }
    }

    /// catches: a setting added later that is left out of the comparison. Every field is
    /// written here, so a new one does not compile until it is named below.
    #[tokio::test]
    async fn every_setting_is_compared() {
        let all = McpConfig {
            allow_query: true,
            allow_writes: true,
            sync_roots: vec!["/a".into()],
            max_concurrent_runs: NonZeroUsize::MIN,
        };
        let text = toml::to_string(&BTreeMap::from([("mcp", all)])).unwrap();
        let settings = [
            "mcp.allow_query",
            "mcp.allow_writes",
            "mcp.max_concurrent_runs",
            "mcp.sync_roots",
        ]
        .map(str::to_string)
        .to_vec();
        assert_eq!(edited(&text).await, PendingConfig::Changed { settings });
    }
}
