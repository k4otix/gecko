//! Counters for the trigger classes the oracle must reach, so a generator change that
//! makes one unreachable fails the run instead of passing quietly.

use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trigger {}

impl Trigger {
    pub const ALL: [Trigger; 0] = [];
}

/// Per-test counts of each trigger class reached.
#[derive(Debug, Default)]
pub struct Coverage(Mutex<BTreeMap<Trigger, u32>>);

impl Coverage {
    /// Counts one occurrence of `t`.
    pub fn hit(&self, t: Trigger) {
        *self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(t)
            .or_default() += 1;
    }

    /// Every trigger's count, zeros included.
    pub fn counts(&self) -> BTreeMap<Trigger, u32> {
        let seen = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Trigger::ALL
            .iter()
            .map(|t| (*t, seen.get(t).copied().unwrap_or(0)))
            .collect()
    }
}
