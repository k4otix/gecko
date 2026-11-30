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
    #[must_use]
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

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime {
        chrono::DateTime::parse_from_rfc3339(s)
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    #[test]
    fn an_empty_step_clock_reads_the_epoch() {
        let clock = StepClock::new(vec![]);
        assert_eq!(clock.now(), DateTime::UNIX_EPOCH);
        assert_eq!(clock.now(), DateTime::UNIX_EPOCH);
    }

    #[test]
    fn a_step_clock_reads_its_steps_then_repeats_the_last() {
        let (t1, t2) = (at("2026-03-08T07:30:00Z"), at("2026-01-01T00:00:00Z"));
        let clock = StepClock::new(vec![t1, t2]);
        assert_eq!(
            [clock.now(), clock.now(), clock.now(), clock.now()],
            [t1, t2, t2, t2]
        );
    }

    #[test]
    fn a_fixed_clock_always_reads_its_instant() {
        let t = at("2026-03-08T07:30:00Z");
        let clock = FixedClock(t);
        assert_eq!((clock.now(), clock.now()), (t, t));
    }
}
