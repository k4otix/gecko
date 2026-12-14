//! A one-shot request to stop a run, and the record that the sandbox did.

use std::sync::atomic::{AtomicBool, Ordering};

/// A run's cancel: a caller raises it, and the sandbox stops the run at its next
/// checkpoint and records that it did. Neither flag is ever lowered.
#[derive(Debug, Default)]
pub struct RunCancel {
    requested: AtomicBool,
    stopped: AtomicBool,
}

impl RunCancel {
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

    pub(crate) fn mark_stopped(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_cancel_is_neither_requested_nor_stopped() {
        let cancel = RunCancel::default();
        assert!(!cancel.is_requested());
        assert!(!cancel.stopped());
        cancel.request();
        assert!(cancel.is_requested());
        assert!(!cancel.stopped(), "only the sandbox marks a run stopped");
    }
}
