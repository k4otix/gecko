//! What `gecko-server` reads from `gecko.toml` at its start, and what a restart would change.

use std::path::{Path, PathBuf};

use gecko_runtime::config::{PathEnv, cache_root_in};
use gecko_runtime::policy::validate_absolute_paths;
use gecko_runtime::{GeckoConfig, RuntimeError, StartedWith};

use crate::config::ServerConfig;
use crate::token::check_cache_root;

/// The settings the server starts from.
pub struct Startup {
    pub gecko: GeckoConfig,
    pub server: ServerConfig,
    /// Where runtime assets go; `None` when nothing says.
    pub cache_root: Option<PathBuf>,
}

/// Reads the text of the `gecko.toml` at `path`, and refuses what the server does not start
/// with: every configured path must be absolute, and so must the cache root, whether or not the
/// semantic index is on. Does no I/O, so whether a directory exists is not checked here.
pub fn read(text: &str, path: &Path, env: &PathEnv) -> Result<Startup, RuntimeError> {
    let gecko = GeckoConfig::parse(text, path)?;
    let server = ServerConfig::parse(text, path)?;
    validate_absolute_paths(&gecko, env)?;
    let cache_root = cache_root_in(&gecko, env).ok();
    if let Some(root) = &cache_root {
        check_cache_root(root)?;
    }
    Ok(Startup {
        gecko,
        server,
        cache_root,
    })
}

/// Which of these the server was given outside `gecko.toml`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Given {
    /// `--port`.
    pub port: bool,
    /// `--address`.
    pub address: bool,
    /// `GECKO_SERVER_TOKEN`.
    pub token: bool,
}

/// The settings that a flag or a variable decides, so that the file's value changes nothing.
pub fn overridden(given: Given, env: &PathEnv) -> Vec<&'static str> {
    let cache = env
        .gecko_cache_dir
        .as_deref()
        .is_some_and(|d| !d.is_empty());
    [
        (given.port, "server.port"),
        (given.address, "typedb.endpoint"),
        (given.token, "server.token_file"),
        (cache, "cache_dir"),
    ]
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
    StartedWith::new(config, text, "server", overridden, move |text| {
        read(text, &path, &env).map(|startup| (startup.gecko, startup.server))
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::num::NonZeroUsize;

    use gecko_runtime::PendingConfig;

    use super::*;

    /// What a server started with an empty file says once the file holds `after`.
    async fn edited(after: &str, overridden: Vec<&'static str>) -> PendingConfig {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("gecko.toml");
        let started = started_with(&config, "", overridden, PathEnv::default())
            .unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(&config, after).unwrap();
        started.pending().await
    }

    fn changed(names: &[&str]) -> PendingConfig {
        PendingConfig::Changed {
            settings: names.iter().map(|name| name.to_string()).collect(),
        }
    }

    /// catches: a later read that checks less than the start does.
    #[tokio::test]
    async fn the_programs_own_refusals_are_unusable() {
        for (after, setting) in [
            ("[server]\nallow_qurey = true\n", "server"),
            ("[server]\ntoken_file = \"token\"\n", "server.token_file"),
            ("cache_dir = \"cache\"\n", "cache_dir"),
            ("cache_dir = \"/a/../b\"\n", "cache_dir"),
        ] {
            let setting = Some(setting.to_string());
            let expected = PendingConfig::Unusable { setting };
            assert_eq!(edited(after, vec![]).await, expected, "{after}");
        }
    }

    /// catches: a setting hidden that a restart would change, or one named that none would.
    #[test]
    fn only_what_is_given_overrides() {
        let none = Given::default();
        let cache = |dir: Option<&str>| PathEnv {
            gecko_cache_dir: dir.map(str::to_string),
            ..PathEnv::default()
        };
        for (given, dir, expected) in [
            (none, None, &[][..]),
            (none, Some(""), &[]),
            (none, Some("/c"), &["cache_dir"]),
            (Given { port: true, ..none }, None, &["server.port"]),
            (
                Given {
                    address: true,
                    ..none
                },
                None,
                &["typedb.endpoint"],
            ),
            (
                Given {
                    token: true,
                    ..none
                },
                None,
                &["server.token_file"],
            ),
        ] {
            assert_eq!(
                overridden(given, &cache(dir)),
                expected,
                "{given:?} {dir:?}"
            );
        }
    }

    /// catches: a setting added later that is left out of the comparison. Every field is
    /// written here, so a new one does not compile until it is named below.
    #[tokio::test]
    async fn every_setting_is_compared() {
        let all = ServerConfig {
            port: 1,
            token_file: Some("/t".into()),
            allowed_origins: vec!["http://x".into()],
            allow_query: true,
            allowed_roots: vec!["/a".into()],
            editable_roots: vec!["/a/e".into()],
            max_concurrent_runs: NonZeroUsize::MIN,
        };
        let text = toml::to_string(&BTreeMap::from([("server", all)])).unwrap();
        assert_eq!(
            edited(&text, vec![]).await,
            changed(&[
                "server.allow_query",
                "server.allowed_origins",
                "server.allowed_roots",
                "server.editable_roots",
                "server.max_concurrent_runs",
                "server.port",
                "server.token_file",
            ])
        );
    }
}
