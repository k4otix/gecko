//! A value that is loaded on first use and dropped once it has not been used for a while.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use gecko_extension_api::EpistemicError;
use tracing::{info, warn};

type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// Holds a value that is costly to keep and can be loaded again. A thread watches it only
/// while it is loaded, and never keeps it from being freed with the cell.
pub(crate) struct IdleCell<T> {
    idle: Duration,
    clock: Clock,
    loaded: Arc<AtomicBool>,
    state: Arc<Mutex<State<T>>>,
}

struct State<T> {
    value: Option<Arc<T>>,
    /// When the value was last handed out.
    last_used: Instant,
    /// Whether a watcher runs.
    watched: bool,
    /// Mirrors `value.is_some()` so [`IdleCell::is_loaded`] is lock-free.
    loaded: Arc<AtomicBool>,
}

/// What a watcher does next.
#[derive(Debug, PartialEq)]
enum Check<T> {
    /// The value may be idle after this long.
    Wait(Duration),
    /// The value was idle and is no longer in the cell. It is freed with its last handle.
    Expired(Arc<T>),
}

impl<T> State<T> {
    /// Takes the value out, and ends the watch, if nobody has used it for `idle` at `now`.
    /// `None` when there is no value.
    fn check(&mut self, idle: Duration, now: Instant) -> Option<Check<T>> {
        let left = idle.saturating_sub(now.saturating_duration_since(self.last_used));
        if self.value.is_some() && !left.is_zero() {
            return Some(Check::Wait(left));
        }
        self.watched = false;
        let expired = self.value.take().map(Check::Expired);
        if expired.is_some() {
            self.loaded.store(false, Ordering::Release);
        }
        expired
    }
}

impl<T: Send + Sync + 'static> IdleCell<T> {
    pub(crate) fn new(idle: Duration) -> Self {
        Self::with_clock(idle, Arc::new(Instant::now))
    }

    fn with_clock(idle: Duration, clock: Clock) -> Self {
        let loaded = Arc::new(AtomicBool::new(false));
        let state = State {
            value: None,
            last_used: clock(),
            watched: false,
            loaded: Arc::clone(&loaded),
        };
        IdleCell {
            idle,
            clock,
            loaded,
            state: Arc::new(Mutex::new(state)),
        }
    }

    pub(crate) fn is_loaded(&self) -> Result<bool, EpistemicError> {
        Ok(self.loaded.load(Ordering::Acquire))
    }

    /// The value, loaded if there is none. The lock is held while it loads, so concurrent
    /// callers load it once, and not while the caller uses it.
    pub(crate) fn get_or_load(
        &self,
        load: impl FnOnce() -> Result<T, EpistemicError>,
    ) -> Result<Arc<T>, EpistemicError> {
        let mut state = self.lock()?;
        let value = match &state.value {
            Some(value) => Arc::clone(value),
            None => {
                let value = Arc::clone(state.value.insert(Arc::new(load()?)));
                state.loaded.store(true, Ordering::Release);
                value
            }
        };
        // Read after the load, which may be a long download.
        state.last_used = (self.clock)();
        if !state.watched {
            state.watched = self.start_watcher();
        }
        Ok(value)
    }

    /// Whether a watcher was started. Without one the value stays, and the next use tries again.
    fn start_watcher(&self) -> bool {
        let (state, idle, clock) = (Arc::downgrade(&self.state), self.idle, self.clock.clone());
        std::thread::Builder::new()
            .name("idle-model".into())
            .spawn(move || watch(&state, idle, &clock))
            .inspect_err(|e| warn!(error = %e, "an idle embedding model will not be dropped"))
            .is_ok()
    }

    fn lock(&self) -> Result<MutexGuard<'_, State<T>>, EpistemicError> {
        self.state
            .lock()
            .map_err(|_| EpistemicError::Embedding("embedder mutex poisoned".into()))
    }
}

/// Sleeps until the value has been idle, drops it and ends. Ends too once the cell is gone.
fn watch<T>(state: &Weak<Mutex<State<T>>>, idle: Duration, clock: &Clock) {
    let mut wait = idle;
    loop {
        std::thread::sleep(wait);
        let Some(state) = state.upgrade() else { return };
        let next = state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check(idle, clock());
        match next {
            Some(Check::Wait(left)) => wait = left,
            Some(Check::Expired(value)) => {
                drop(value);
                info!(
                    idle_secs = idle.as_secs(),
                    "dropped the idle embedding model"
                );
                return;
            }
            None => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);
    const IDLE: Duration = Duration::from_secs(600);

    /// A cell with a clock that moves only by the returned function.
    fn cell_and_clock() -> (IdleCell<&'static str>, impl Fn(Duration)) {
        let now = Arc::new(Mutex::new(Instant::now()));
        let read = Arc::clone(&now);
        let cell = IdleCell::with_clock(IDLE, Arc::new(move || *read.lock().unwrap()));
        (cell, move |by| *now.lock().unwrap() += by)
    }

    fn check(cell: &IdleCell<&'static str>) -> Option<Check<&'static str>> {
        let now = (cell.clock)();
        cell.state.lock().unwrap().check(cell.idle, now)
    }

    /// Whether the value is freed within five seconds.
    fn is_freed<T>(value: &Weak<T>) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while value.strong_count() > 0 {
            if Instant::now() > deadline {
                return false;
            }
            std::thread::yield_now();
        }
        true
    }

    #[test]
    fn a_value_is_dropped_only_after_the_idle_time_since_its_last_use() {
        let (cell, advance) = cell_and_clock();
        cell.get_or_load(|| Ok("model")).unwrap();
        advance(5 * MINUTE);
        cell.get_or_load(|| panic!("it is loaded")).unwrap();

        advance(10 * MINUTE - Duration::from_secs(1));
        assert_eq!(check(&cell), Some(Check::Wait(Duration::from_secs(1))));
        assert!(cell.is_loaded().unwrap());

        advance(Duration::from_secs(1));
        assert_eq!(check(&cell), Some(Check::Expired(Arc::new("model"))));
        assert!(!cell.is_loaded().unwrap());
    }

    #[test]
    fn the_time_a_load_takes_is_not_idle_time() {
        let (cell, advance) = cell_and_clock();
        cell.get_or_load(|| {
            advance(11 * MINUTE);
            Ok("model")
        })
        .unwrap();
        assert_eq!(check(&cell), Some(Check::Wait(10 * MINUTE)));
    }

    #[test]
    fn an_unused_value_is_freed_and_the_next_use_loads_it_again() {
        let cell = IdleCell::new(Duration::from_millis(20));
        let mut loads = 0;
        for round in 1..=2 {
            let value = cell.get_or_load(|| {
                loads += 1;
                Ok("model")
            });
            let value = Arc::downgrade(&value.unwrap());
            assert!(is_freed(&value), "round {round}: the value is still held");
        }
        assert_eq!(loads, 2);
    }

    #[test]
    fn a_value_still_in_use_at_the_first_check_is_freed_later() {
        let start = Instant::now();
        let (reads, is_idle) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        let clock = {
            let (reads, is_idle) = (Arc::clone(&reads), Arc::clone(&is_idle));
            move || {
                reads.fetch_add(1, Ordering::SeqCst);
                start
                    + if is_idle.load(Ordering::SeqCst) {
                        MINUTE
                    } else {
                        Duration::ZERO
                    }
            }
        };
        let cell = IdleCell::with_clock(Duration::from_millis(1), Arc::new(clock));
        let value = Arc::downgrade(&cell.get_or_load(|| Ok("model")).unwrap());

        // Two reads are the cell's own, so the second one after them follows a whole check.
        let deadline = Instant::now() + Duration::from_secs(5);
        while reads.load(Ordering::SeqCst) < 4 {
            assert!(
                Instant::now() < deadline,
                "the watch ended at its first check"
            );
            std::thread::yield_now();
        }
        assert!(value.strong_count() > 0, "a value in use was dropped");
        is_idle.store(true, Ordering::SeqCst);
        assert!(is_freed(&value));
    }

    #[test]
    fn concurrent_first_uses_load_once() {
        let cell = IdleCell::new(IDLE);
        let loads = AtomicUsize::new(0);
        let start = Barrier::new(8);
        // Long enough that a second load, were it possible, would begin during the first.
        let load = || {
            loads.fetch_add(1, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_millis(100);
            while loads.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
                std::thread::yield_now();
            }
            Ok("model")
        };
        std::thread::scope(|threads| {
            for _ in 0..8 {
                threads.spawn(|| {
                    start.wait();
                    cell.get_or_load(load).unwrap();
                });
            }
        });
        assert_eq!(loads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn dropping_the_cell_frees_its_value() {
        let cell = IdleCell::new(Duration::from_secs(3600));
        let value = Arc::downgrade(&cell.get_or_load(|| Ok("model")).unwrap());
        drop(cell);
        assert!(is_freed(&value));
    }

    #[test]
    fn is_loaded_does_not_block_during_a_cold_load() {
        let cell = Arc::new(IdleCell::new(IDLE));
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));

        let (c, e, r) = (
            Arc::clone(&cell),
            Arc::clone(&entered),
            Arc::clone(&release),
        );
        let loader = std::thread::spawn(move || {
            c.get_or_load(|| {
                e.wait();
                r.wait();
                Ok("model")
            })
            .unwrap()
        });

        entered.wait();
        assert!(!cell.is_loaded().unwrap());
        release.wait();
        loader.join().unwrap();
        assert!(cell.is_loaded().unwrap());
    }
}
