//! Sources of the current instant, so that hosts and tests choose what "now" reads.

use std::sync::Mutex;

use crate::ids::DateTime;

/// A source of the current instant.
pub trait WriteClock: Send + Sync {
    /// The instant now.
    fn now(&self) -> DateTime;
}

/// The wall clock.
pub struct SystemClock;

impl WriteClock for SystemClock {
    fn now(&self) -> DateTime {
        chrono::Utc::now()
    }
}

/// A clock that always reads the same instant.
pub struct FixedClock(pub DateTime);

impl WriteClock for FixedClock {
    fn now(&self) -> DateTime {
        self.0
    }
}

/// A clock that reads a scripted sequence of instants, then repeats the last.
pub struct StepClock {
    state: Mutex<StepState>,
}

struct StepState {
    steps: std::vec::IntoIter<DateTime>,
    last: Option<DateTime>,
}

impl StepClock {
    /// A clock reading `steps` in order. An empty list reads the epoch.
    pub fn new(steps: Vec<DateTime>) -> Self {
        Self {
            state: Mutex::new(StepState {
                steps: steps.into_iter(),
                last: None,
            }),
        }
    }
}

impl WriteClock for StepClock {
    fn now(&self) -> DateTime {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(next) = state.steps.next() {
            state.last = Some(next);
        }
        state.last.unwrap_or(DateTime::UNIX_EPOCH)
    }
}
