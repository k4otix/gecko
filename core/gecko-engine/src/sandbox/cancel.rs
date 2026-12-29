//! What a run and those outside it tell each other: a one-shot request to stop, the record
//! that the sandbox did, and when the run ends at the latest.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// The control of one run. A caller requests a stop, and the sandbox stops the run at its
/// next checkpoint and records that it did; neither flag is ever lowered. The sandbox sets
/// the deadline once, when it starts the run's clock, for a host call that waits.
#[derive(Debug, Default)]
pub struct RunControl {
    requested: AtomicBool,
    stopped: AtomicBool,
    deadline: OnceLock<Instant>,
}

impl RunControl {
    /// Asks the run to stop at its next checkpoint.
    pub fn request(&self) {
        self.requested.store(true, Ordering::SeqCst);
    }

    /// Whether a stop was asked for.
    pub fn is_requested(&self) -> bool {
        self.requested.load(Ordering::SeqCst)
    }

    /// Whether the sandbox stopped the run because of the request.
    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// When the run times out; `None` before the sandbox has started it.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline.get().copied()
    }

    pub(crate) fn set_deadline(&self, deadline: Instant) {
        // One control serves one run; a second start would be a mistake of the caller's.
        let _ = self.deadline.set(deadline);
    }

    pub(crate) fn mark_stopped(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_cancel_is_neither_requested_nor_stopped() {
        let cancel = RunControl::default();
        assert!(!cancel.is_requested());
        assert!(!cancel.stopped());
        cancel.request();
        assert!(cancel.is_requested());
        assert!(!cancel.stopped(), "only the sandbox marks a run stopped");
    }
}
