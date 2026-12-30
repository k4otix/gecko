//! The tables of `gecko.toml` that give each thing a playbook can reach its name.

use std::collections::BTreeMap;

use gecko_extension_api::is_scope_part;
use serde::de::DeserializeOwned;

/// One of the things that a table `[<KIND>.<name>]` describes.
pub(crate) trait Kind {
    /// The first half of the table's name.
    const KIND: &'static str;
}

/// The things of one kind as the files have them now, by name: each one, or why it cannot be
/// used.
#[derive(Debug, Clone)]
pub(crate) struct Named<T> {
    by_name: BTreeMap<String, Result<T, String>>,
    /// Why nothing at all can be known of them.
    unreadable: Option<String>,
}

/// What is known of one of them.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Found<'a, T> {
    Ready(&'a T),
    /// It cannot be used. [`Named::problems`] says why.
    NotReady,
    Missing,
}

impl<T> Default for Named<T> {
    fn default() -> Self {
        Named {
            by_name: BTreeMap::new(),
            unreadable: None,
        }
    }
}

impl<T: Kind> Named<T> {
    /// One alone, that can be used.
    #[cfg(test)]
    pub(crate) fn of(name: &str, it: T) -> Self {
        Named {
            by_name: BTreeMap::from([(name.to_string(), Ok(it))]),
            unreadable: None,
        }
    }

    /// None can be used, and why.
    pub(crate) fn unreadable(why: String) -> Self {
        Named {
            by_name: BTreeMap::new(),
            unreadable: Some(why),
        }
    }

    /// The tables of `config` that `wanted` asks for by name, each made into what it describes
    /// by `make`. One with a mistake does not take the others.
    pub(crate) fn from_config<Table: DeserializeOwned>(
        config: &str,
        wanted: impl Fn(&str) -> bool,
        make: impl Fn(&str, Table) -> Result<T, String>,
    ) -> Self {
        let config: toml::Table = match toml::from_str(config) {
            Ok(config) => config,
            Err(e) => return Self::unreadable(format!("gecko.toml is not valid TOML: {e}")),
        };
        let tables = match config.get(T::KIND) {
            None => return Self::default(),
            Some(toml::Value::Table(tables)) => tables,
            Some(_) => {
                return Self::unreadable(format!("`{}` in gecko.toml is not a table", T::KIND));
            }
        };
        let by_name = tables.iter().filter(|(name, _)| wanted(name));
        let by_name = by_name.map(|(name, value)| {
            let made = if !is_scope_part(name) || name.contains('.') {
                Err("its name is empty, or holds a `:`, a `.` or a space".to_string())
            } else {
                let table: Result<Table, _> = value.clone().try_into();
                table
                    .map_err(|e| e.message().to_string())
                    .and_then(|table| make(name, table))
            };
            (name.clone(), made)
        });
        Named {
            by_name: by_name.collect(),
            unreadable: None,
        }
    }

    pub(crate) fn find(&self, name: &str) -> Found<'_, T> {
        if self.unreadable.is_some() {
            return Found::NotReady;
        }
        match self.by_name.get(name) {
            Some(Ok(it)) => Found::Ready(it),
            Some(Err(_)) => Found::NotReady,
            None => Found::Missing,
        }
    }

    /// Each one that can be used, by name.
    pub(crate) fn ready(&self) -> impl Iterator<Item = &T> {
        self.by_name.values().filter_map(|it| it.as_ref().ok())
    }

    /// Each one that cannot be used, and why, in words for the log.
    pub(crate) fn problems(&self) -> Vec<String> {
        let each = self.by_name.iter().filter_map(|(name, it)| {
            let why = it.as_ref().err()?;
            Some(format!("{} `{name}`: {why}", T::KIND))
        });
        self.unreadable.iter().cloned().chain(each).collect()
    }
}
