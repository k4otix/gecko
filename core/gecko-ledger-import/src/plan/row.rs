//! Reading one row of an export: its players and its attributes.

use std::collections::BTreeMap;

use gecko_extension_api::{DateTime, GraphValue};

use super::Placed;
use crate::file::Attrs;
use crate::{Player, Relation};

pub(super) fn text(value: &GraphValue) -> Option<&str> {
    match value {
        GraphValue::String(s) => Some(s),
        _ => None,
    }
}

pub(super) fn players<'a>(relation: &'a Relation, role: &str) -> Vec<&'a Player> {
    relation.players.iter().filter(|p| p.role == role).collect()
}

/// The ids of the players of `role`.
pub(super) fn ids<'a>(relation: &'a Relation, role: &str) -> impl Iterator<Item = &'a str> {
    players(relation, role)
        .into_iter()
        .filter_map(|p| text(&p.id))
}

/// The ids of the players of `role` that are of `kind`.
pub(super) fn ids_of<'a>(
    relation: &'a Relation,
    role: &str,
    kind: &str,
) -> impl Iterator<Item = &'a str> {
    let mut of_kind = players(relation, role);
    of_kind.retain(|p| p.kind == kind);
    of_kind.into_iter().filter_map(|p| text(&p.id))
}

pub(super) fn is(player: &Player, kind: &str, id: &str) -> bool {
    player.kind == kind && text(&player.id) == Some(id)
}

/// The id of `player`, which must be of one of `kinds`.
pub(super) fn id_of<'a>(player: &'a Player, kinds: &[&str]) -> Placed<&'a str> {
    match text(&player.id) {
        Some(id) if kinds.contains(&&*player.kind) => Ok(id),
        _ => Err(format!(
            "its {} is a {}, not a {}",
            player.role,
            player.kind,
            kinds.join(" or ")
        )),
    }
}

/// The id of the one player of `role`, which must be a `kind`.
pub(super) fn one<'a>(relation: &'a Relation, role: &str, kind: &str) -> Placed<&'a str> {
    match players(relation, role)[..] {
        [player] => id_of(player, &[kind]),
        _ => Err(format!("it has not exactly one {role}")),
    }
}

/// A relation as a message names it: by its kind and the items it links.
pub(super) fn name(relation: &Relation) -> String {
    let players: Vec<String> = relation
        .players
        .iter()
        .map(|p| match text(&p.id) {
            Some(id) => format!("{} `{id}`", p.role),
            None => format!("{} {:?}", p.role, p.id),
        })
        .collect();
    format!("{} ({})", relation.kind, players.join(", "))
}

/// The attributes of one row. Each is taken by the code that maps it; [`Fields::done`]
/// refuses a row with one that nothing took, so that none is lost unseen.
pub(super) struct Fields<'a>(BTreeMap<&'a str, &'a [GraphValue]>);

impl<'a> Fields<'a> {
    pub(super) fn new(attrs: &'a Attrs) -> Self {
        Self(attrs.iter().map(|(k, v)| (&**k, &**v)).collect())
    }

    fn optional(&mut self, label: &str) -> Placed<Option<&'a GraphValue>> {
        match self.0.remove(label) {
            None | Some([]) => Ok(None),
            Some([value]) => Ok(Some(value)),
            Some(_) => Err(format!("it has several values of {label}")),
        }
    }

    fn read<T>(
        &mut self,
        label: &str,
        read: impl FnOnce(&'a GraphValue) -> Option<T>,
    ) -> Placed<Option<T>> {
        let Some(value) = self.optional(label)? else {
            return Ok(None);
        };
        match read(value) {
            Some(value) => Ok(Some(value)),
            None => Err(format!("its {label} is {value:?}")),
        }
    }

    pub(super) fn string(&mut self, label: &str) -> Placed<&'a str> {
        self.read(label, text)?.ok_or_else(|| lacks(label))
    }

    pub(super) fn optional_string(&mut self, label: &str) -> Placed<Option<String>> {
        Ok(self.read(label, text)?.map(str::to_owned))
    }

    pub(super) fn strings(&mut self, label: &str) -> Placed<Vec<String>> {
        let values = self.0.remove(label).unwrap_or_default();
        values
            .iter()
            .map(|v| {
                text(v)
                    .map(str::to_owned)
                    .ok_or_else(|| format!("its {label} is {v:?}"))
            })
            .collect()
    }

    pub(super) fn datetime(&mut self, label: &str) -> Placed<DateTime> {
        self.optional_datetime(label)?.ok_or_else(|| lacks(label))
    }

    pub(super) fn optional_datetime(&mut self, label: &str) -> Placed<Option<DateTime>> {
        self.read(label, |value| match value {
            GraphValue::Datetime(at) => Some(*at),
            _ => None,
        })
    }

    pub(super) fn optional_double(&mut self, label: &str) -> Placed<Option<f64>> {
        self.read(label, |value| match value {
            GraphValue::Double(d) => Some(*d),
            _ => None,
        })
    }

    pub(super) fn optional_boolean(&mut self, label: &str) -> Placed<Option<bool>> {
        self.read(label, |value| match value {
            GraphValue::Boolean(b) => Some(*b),
            _ => None,
        })
    }

    /// Leaves out the attributes `labels`, which a run ledger does not store.
    pub(super) fn leave(&mut self, labels: &[&str]) {
        for label in labels {
            self.0.remove(*label);
        }
    }

    pub(super) fn done(&mut self) -> Placed<()> {
        match self.0.keys().next() {
            None => Ok(()),
            Some(label) => Err(format!("its attribute {label} has no place")),
        }
    }
}

fn lacks(label: &str) -> String {
    format!("it has no {label}")
}
