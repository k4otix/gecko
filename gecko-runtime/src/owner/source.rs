//! The files the owner writes: read each time they are needed.

use std::path::{Path, PathBuf};

use crate::config::PathEnv;
use crate::files::config::{Folders, Protected};
use crate::http::config::Connections;
use crate::http::credentials::Credentials;

use super::approvals::Approvals;
use super::decision::{HostScope, Owned};

/// Where the connections, their keys, the folders and the approvals are read from, each time
/// they are needed.
#[derive(Debug, Clone, Default)]
pub enum OwnerFiles {
    /// There are none.
    #[default]
    None,
    /// The `[connection.<name>]` and `[folder.<name>]` tables of a `gecko.toml`, and the
    /// private files of a config directory.
    Files {
        /// The absolute path of `gecko.toml`.
        config: PathBuf,
        /// The config directory, or why none resolves.
        dir: Result<PathBuf, String>,
    },
}

impl OwnerFiles {
    /// The connections and folders of the `gecko.toml` at `config`, with the credentials and approvals
    /// of the config directory that `env` names. A relative path is made absolute now, so
    /// that a later read finds the same file.
    pub fn files(config: &Path, env: &PathEnv) -> std::io::Result<Self> {
        Ok(OwnerFiles::Files {
            config: std::path::absolute(config)?,
            dir: env.config_dir(),
        })
    }

    /// Reads what `wanted` asks for as it is now, and the approvals; no folder may reach
    /// `cache_root`. Does file I/O, so async callers run it off the async workers.
    pub(crate) fn load(
        &self,
        cache_root: Option<PathBuf>,
        wanted: impl Fn(HostScope<'_>) -> bool,
    ) -> Owned {
        let OwnerFiles::Files { config, dir } = self else {
            return Owned {
                connections: Connections::default(),
                folders: Folders::default(),
                approvals: Ok(Approvals::default()),
            };
        };
        let credentials = dir.clone().and_then(|dir| Credentials::read(&dir));
        let protected = Protected {
            config: config.clone(),
            config_dir: dir.clone().ok(),
            cache_root,
        };
        let (connections, folders) = match std::fs::read_to_string(config) {
            Ok(text) => (
                Connections::parse(&text, &credentials, |name| {
                    wanted(HostScope::Connection(name))
                }),
                Folders::parse(&text, &protected, |name| wanted(HostScope::Folder(name))),
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                (Connections::default(), Folders::default())
            }
            Err(e) => {
                let why = format!("`{}` cannot be read: {e}", config.display());
                (
                    Connections::unreadable(why.clone()),
                    Folders::unreadable(why),
                )
            }
        };
        Owned {
            connections,
            folders,
            approvals: dir.clone().and_then(|dir| Approvals::read(&dir)),
        }
    }

    /// The directory that holds the approvals.
    pub(crate) fn dir(&self) -> Result<&Path, String> {
        match self {
            OwnerFiles::None => Err("this host reads no connections and no folders".to_string()),
            OwnerFiles::Files { dir, .. } => dir.as_deref().map_err(Clone::clone),
        }
    }
}
