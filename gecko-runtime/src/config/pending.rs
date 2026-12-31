//! Which settings of `gecko.toml` differ from those a process started with, and so wait for
//! its restart. A setting is named, and its value is never given.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value as Json;

use super::GeckoConfig;
use crate::error::RuntimeError;
use crate::patience::ask_folder;

/// How long the file may take to answer.
const ANSWER_LIMIT: Duration = Duration::from_secs(3);

/// What a restart would change in the settings a process runs with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum PendingConfig {
    /// Nothing.
    Current,
    /// The settings named, which differ in the file.
    Changed {
        /// Each by its place in the file, as `typedb.endpoint`; a check that was added or
        /// removed is one name, `check.<name>`.
        settings: Vec<String>,
    },
    /// The process would not start with the file as it is: it is absent, cannot be read, does
    /// not parse, or holds a value that is refused.
    Unusable {
        /// The key or table at fault, or the environment variable that decides a path, when it
        /// is known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        setting: Option<String>,
    },
    /// The file did not answer in time, or the process does not know its file.
    Unknown,
}

/// Settings by name. Private to this module, since it holds their values.
struct Settings(BTreeMap<String, Json>);

type Read = dyn Fn(&str) -> Result<Settings, RuntimeError> + Send + Sync;

/// The settings a process started with, and how it reads them. Cloning it is cheap.
#[derive(Clone)]
pub struct StartedWith {
    inner: Arc<Inner>,
}

struct Inner {
    path: PathBuf,
    settings: Settings,
    overridden: Vec<&'static str>,
    read: Arc<Read>,
}

impl Settings {
    /// Those of `gecko` and of the program's own `[table]`.
    fn of(gecko: &GeckoConfig, table: &str, own: &impl Serialize) -> Result<Self, RuntimeError> {
        let json = |e| RuntimeError::internal("reading the settings by name", e);
        let mut found = Settings(BTreeMap::new());
        found.add("", serde_json::to_value(gecko).map_err(json)?);
        found.add(table, serde_json::to_value(own).map_err(json)?);
        Ok(found)
    }

    /// Adds `value` under `name`, or what it holds under names below it. A check stays whole,
    /// so that one which only one side has is one name.
    fn add(&mut self, name: &str, value: Json) {
        let is_check = name
            .strip_prefix(CHECKS)
            .is_some_and(|rest| rest.starts_with('.'));
        match value {
            Json::Object(entries) if !entries.is_empty() && !is_check => {
                for (key, value) in entries {
                    self.add(&joined(name, &key), value);
                }
            }
            value => {
                self.0.insert(name.to_string(), value);
            }
        }
    }

    /// The names whose values differ in `other`, sorted.
    fn differing(&self, other: &Settings) -> Vec<String> {
        let mut names = Vec::new();
        for name in self.0.keys().chain(other.0.keys()) {
            match (self.0.get(name), other.0.get(name)) {
                (Some(ours), Some(theirs)) if ours == theirs => {}
                // Only a check is kept whole.
                (Some(Json::Object(ours)), Some(Json::Object(theirs))) => names.extend(
                    ours.keys()
                        .chain(theirs.keys())
                        .filter(|key| ours.get(*key) != theirs.get(*key))
                        .map(|key| joined(name, key)),
                ),
                _ => names.push(name.clone()),
            }
        }
        names.sort();
        names.dedup();
        names
    }
}

/// The table that holds the checks by name.
const CHECKS: &str = "check";

fn joined(table: &str, key: &str) -> String {
    if table.is_empty() {
        key.to_string()
    } else {
        format!("{table}.{key}")
    }
}

impl StartedWith {
    /// `text` is the content of `config` that the process was configured from, and `read` how it
    /// reads one: the shared settings and those of its own `[table]`, or why it does not start
    /// with them. `overridden` names the settings that something else decides, such as a flag.
    /// A relative `config` is made absolute now, so that a later read finds the same file.
    pub fn new<T: Serialize>(
        config: &Path,
        text: &str,
        table: &'static str,
        overridden: Vec<&'static str>,
        read: impl Fn(&str) -> Result<(GeckoConfig, T), RuntimeError> + Send + Sync + 'static,
    ) -> Result<Self, RuntimeError> {
        let read = move |text: &str| {
            let (gecko, own) = read(text)?;
            Settings::of(&gecko, table, &own)
        };
        let path =
            std::path::absolute(config).map_err(|e| RuntimeError::io("finding gecko.toml", e))?;
        Ok(StartedWith {
            inner: Arc::new(Inner {
                path,
                settings: read(text)?,
                overridden,
                read: Arc::new(read),
            }),
        })
    }

    /// Reads the file as it is now, and says what a restart would change.
    pub async fn pending(&self) -> PendingConfig {
        self.pending_within(ANSWER_LIMIT).await
    }

    async fn pending_within(&self, limit: Duration) -> PendingConfig {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || inner.pending_within(limit))
            .await
            .unwrap_or(PendingConfig::Unknown)
    }
}

impl Inner {
    /// Blocks its thread for up to `limit`.
    fn pending_within(&self, limit: Duration) -> PendingConfig {
        let (path, read) = (self.path.clone(), Arc::clone(&self.read));
        let found = ask_folder(&self.path, limit, move || {
            let text = std::fs::read_to_string(path).map_err(|_| None)?;
            // The message is dropped: it can quote the file.
            read(&text).map_err(|e| match e {
                RuntimeError::Config { field, .. } => field,
                _ => None,
            })
        });
        match found {
            Err(_) => PendingConfig::Unknown,
            Ok(Err(setting)) => PendingConfig::Unusable { setting },
            Ok(Ok(now)) => {
                let mut settings = self.settings.differing(&now);
                settings.retain(|name| !self.overridden.contains(&name.as_str()));
                if settings.is_empty() {
                    PendingConfig::Current
                } else {
                    PendingConfig::Changed { settings }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::config::{
        CheckConfig, ExtSel, IdentityConfig, IntelConfig, PathEnv, SemanticIndexConfig,
        TypedbConfig, TypedbMode,
    };
    use crate::patience::held::Hold;
    use crate::policy::validate_absolute_paths;

    /// A program whose own table, `[own]`, has one setting.
    fn started(config: &Path, text: &str, overridden: Vec<&'static str>) -> StartedWith {
        let path = config.to_path_buf();
        StartedWith::new(config, text, "own", overridden, move |text| {
            let gecko = GeckoConfig::parse(text, &path)?;
            validate_absolute_paths(&gecko, &PathEnv::default())?;
            let raw: toml::Table = toml::from_str(text).unwrap();
            let size = raw.get("own").and_then(|own| own.get("size")).cloned();
            Ok((gecko, BTreeMap::from([("size", size)])))
        })
        .unwrap_or_else(|e| panic!("{e}"))
    }

    /// What a process started with `before` says once its file holds `after`.
    async fn edited(before: &str, after: &str, overridden: Vec<&'static str>) -> PendingConfig {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("gecko.toml");
        let started = started(&config, before, overridden);
        std::fs::write(&config, after).unwrap();
        started.pending().await
    }

    fn changed(names: &[&str]) -> PendingConfig {
        PendingConfig::Changed {
            settings: names.iter().map(|name| name.to_string()).collect(),
        }
    }

    #[tokio::test]
    async fn a_changed_setting_is_named_and_an_equal_one_is_not() {
        const CHECK: &str = "[check.\"a.b\"]\ncommand = [\"x\"]\ncwd = \"/\"\n";
        let slower = format!("{CHECK}timeout_secs = 9\n");
        let index = "[semantic_index]\nrecall_floor = nan\n";
        let two = "[typedb]\nendpoint = \"a:1\"\n[identity]\nactor = \"ann\"\n";
        let port = "[typedb]\nendpoint = \"b:1\"\n";
        let rows: &[(&str, &str, Vec<&'static str>, &[&str])] = &[
            (
                "",
                "# a comment\n[typedb]\nendpoint = \"localhost:1729\"\n",
                vec![],
                &[],
            ),
            (
                two,
                "[identity]\nactor = \"ann\"\n[typedb]\nendpoint = \"a:1\"\n",
                vec![],
                &[],
            ),
            (index, index, vec![], &[]),
            (
                "",
                "[connection.x]\nurl = \"https://x\"\n[folder.y]\npath = \"/y\"\n",
                vec![],
                &[],
            ),
            ("", "[other]\nsize = 1\n", vec![], &[]),
            ("", port, vec!["typedb.endpoint"], &[]),
            (two, port, vec![], &["identity.actor", "typedb.endpoint"]),
            ("", "cache_dir = \"/c\"\n", vec![], &["cache_dir"]),
            ("cache_dir = \"/c\"\n", "", vec![], &["cache_dir"]),
            (
                "",
                "[extensions]\nenabled = [\"cyber\"]\n",
                vec![],
                &["extensions.enabled"],
            ),
            (
                "[own]\nsize = 1\n",
                "[own]\nsize = 2\n",
                vec![],
                &["own.size"],
            ),
            ("", CHECK, vec![], &["check.a.b"]),
            (CHECK, "", vec![], &["check.a.b"]),
            (CHECK, &slower, vec![], &["check.a.b.timeout_secs"]),
        ];
        for (before, after, overridden, names) in rows {
            let expected = if names.is_empty() {
                PendingConfig::Current
            } else {
                changed(names)
            };
            let got = edited(before, after, overridden.clone()).await;
            assert_eq!(got, expected, "{before:?} -> {after:?}");
        }
    }

    /// catches: a setting added later that is left out of the comparison. Every field is
    /// written here, so a new one does not compile until it is named below.
    #[tokio::test]
    async fn every_setting_is_compared() {
        let all = GeckoConfig {
            extensions: ExtSel {
                enabled: vec!["cyber".into()],
            },
            semantic_index: SemanticIndexConfig {
                enabled: true,
                embedder: "candle".into(),
                recall_floor: Some(0.1),
                model_id: "m@1".into(),
                auto_fetch: true,
                model_path: Some("/m".into()),
                model_source: Some("https://s".into()),
            },
            typedb: TypedbConfig {
                endpoint: "a:1".into(),
                mode: TypedbMode::External,
            },
            identity: IdentityConfig {
                actor: "ann".to_string().try_into().unwrap(),
            },
            intel: IntelConfig {
                agents_read_restricted: true,
            },
            checks: BTreeMap::from([(
                "t".to_string(),
                CheckConfig {
                    description: Some("d".into()),
                    command: vec!["y".into()],
                    cwd: "/tmp".into(),
                    timeout_secs: 9,
                    env: BTreeSet::from(["E".to_string()]),
                    max_output_bytes: 9,
                },
            )]),
            cache_dir: Some("/c".into()),
        };
        let before = "[check.t]\ncommand = [\"x\"]\ncwd = \"/\"\n";
        assert_eq!(
            edited(before, &toml::to_string(&all).unwrap(), vec![]).await,
            changed(&[
                "cache_dir",
                "check.t.command",
                "check.t.cwd",
                "check.t.description",
                "check.t.env",
                "check.t.max_output_bytes",
                "check.t.timeout_secs",
                "extensions.enabled",
                "identity.actor",
                "intel.agents_read_restricted",
                "semantic_index.auto_fetch",
                "semantic_index.embedder",
                "semantic_index.enabled",
                "semantic_index.model_id",
                "semantic_index.model_path",
                "semantic_index.model_source",
                "semantic_index.recall_floor",
                "typedb.endpoint",
                "typedb.mode",
            ])
        );
    }

    /// catches: a file that no start accepts called `current`; a value of it in the answer.
    #[tokio::test]
    async fn a_file_no_start_accepts_is_unusable() {
        let rows = [
            ("typedb = marker", None),
            (
                "[semantic_index]\ndir = \"marker\"\n",
                Some("semantic_index.dir"),
            ),
            (
                "[semantic_index]\nenabled = true\nembedder = \"candle\"\nmodel_path = \"marker\"\n",
                Some("semantic_index.model_path"),
            ),
        ];
        for (after, setting) in rows {
            let got = edited("", after, vec![]).await;
            let shown = serde_json::to_string(&got).unwrap();
            assert!(!shown.contains("marker"), "{shown}");
            let setting = setting.map(str::to_string);
            assert_eq!(got, PendingConfig::Unusable { setting }, "{after}");
        }
        let dir = tempfile::tempdir().unwrap();
        let absent = started(&dir.path().join("gecko.toml"), "", vec![]);
        assert_eq!(
            absent.pending().await,
            PendingConfig::Unusable { setting: None }
        );
    }

    /// catches: an answer that waits for a drive that is gone, or a thread left behind for
    /// every question.
    #[tokio::test]
    async fn a_file_that_does_not_answer_is_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("gecko.toml");
        std::fs::write(&config, "").unwrap();
        let started = started(&config, "", vec![]);
        let hold = Hold::on(&config);
        for _ in 0..2 {
            let got = started.pending_within(Duration::from_millis(50)).await;
            assert_eq!(got, PendingConfig::Unknown);
        }
        assert_eq!(hold.begun(), 1);
    }
}
