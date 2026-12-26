//! What became of each kind of row.

use std::collections::BTreeMap;
use std::fmt;

/// What an import made of an export.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// By the old database's kinds.
    pub kinds: BTreeMap<String, Tally>,
}

/// What became of the rows of one kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    pub read: u64,
    /// The rows written for them: more than were read when one became several.
    pub written: u64,
    /// How many were changed on the way, by the change.
    pub changed: BTreeMap<String, u64>,
    /// How many were not written, by the reason.
    pub dropped: BTreeMap<String, u64>,
}

impl Report {
    pub(crate) fn kind(&mut self, kind: &str) -> &mut Tally {
        self.kinds.entry(kind.to_owned()).or_default()
    }
}

impl Tally {
    pub(crate) fn change(&mut self, how: impl Into<String>) {
        *self.changed.entry(how.into()).or_default() += 1;
    }

    pub(crate) fn drop(&mut self, why: impl Into<String>) {
        *self.dropped.entry(why.into()).or_default() += 1;
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (kind, tally) in &self.kinds {
            writeln!(f, "{kind}: {} read, {} written", tally.read, tally.written)?;
            for (how, n) in &tally.changed {
                writeln!(f, "  changed {n}: {how}")?;
            }
            for (why, n) in &tally.dropped {
                writeln!(f, "  dropped {n}: {why}")?;
            }
        }
        writeln!(
            f,
            "not carried over: belief-state, salience, activation, last access and half-life, \
             which a run ledger does not store"
        )?;
        writeln!(
            f,
            "embeddings are not imported: `gecko index rebuild` makes them from the texts"
        )
    }
}
