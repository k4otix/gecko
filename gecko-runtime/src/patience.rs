//! Waiting for work that may never end: a server that does not answer, a drive that is gone.
//!
//! The work runs on a thread of its own, which is left behind when it is given up on. It is no
//! task of the runtime, whose shutdown would wait for it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

use gecko_engine::sandbox::RunControl;

/// How often a wait looks at the run's cancel, which is a flag.
const CANCEL_POLL: Duration = Duration::from_millis(20);

/// Why there is no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GaveUp {
    /// The work was not started.
    NotStarted(String),
    /// Its time ran out. It may still be going on.
    OutOfTime,
    /// The run was cancelled. The work may still be going on.
    Cancelled,
    /// It ended without a result.
    Died,
}

/// Runs `work`, and waits for its result, the run's `deadline` or its cancel, whichever is
/// first.
pub(crate) async fn wait<T: Send + 'static>(
    control: &RunControl,
    deadline: Instant,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, GaveUp> {
    if Instant::now() >= deadline {
        return Err(GaveUp::NotStarted("the run is out of time".to_string()));
    }
    let (done, mut result) = tokio::sync::oneshot::channel();
    start(move || {
        // Nobody listens any more once the run has stopped.
        let _ = done.send(work());
    })?;
    let mut poll = tokio::time::interval(CANCEL_POLL);
    loop {
        tokio::select! {
            result = &mut result => return result.map_err(|_| GaveUp::Died),
            () = tokio::time::sleep_until(deadline.into()) => return Err(GaveUp::OutOfTime),
            _ = poll.tick() => {
                if control.is_requested() {
                    return Err(GaveUp::Cancelled);
                }
            }
        }
    }
}

fn start(work: impl FnOnce() + Send + 'static) -> Result<(), GaveUp> {
    std::thread::Builder::new()
        .name("gecko-wait".to_string())
        .spawn(work)
        .map(drop)
        .map_err(|e| GaveUp::NotStarted(format!("no thread for it: {e}")))
}

/// The folders with work that was given up on and has not ended, and how much of it. It is the
/// process's: a run, a read of a playbook and `doctor` all touch the same folders.
static UNANSWERED: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());

fn unanswered() -> MutexGuard<'static, BTreeMap<PathBuf, usize>> {
    UNANSWERED.lock().unwrap_or_else(|e| e.into_inner())
}

/// One piece of work on a folder. Its flags change under the lock of [`UNANSWERED`] alone.
#[derive(Clone)]
struct Asked {
    folder: PathBuf,
    ended: Arc<AtomicBool>,
    given_up: Arc<AtomicBool>,
}

/// Held by the work, and dropped when it ends, by a panic too.
struct Working(Asked);

impl Asked {
    /// Refuses when earlier work on `folder` was given up on and has not ended.
    fn new(folder: &Path) -> Result<Asked, GaveUp> {
        if unanswered().contains_key(folder) {
            return Err(GaveUp::NotStarted(
                "the folder has not answered an earlier call yet".to_string(),
            ));
        }
        Ok(Asked {
            folder: folder.to_path_buf(),
            ended: Arc::default(),
            given_up: Arc::default(),
        })
    }

    /// `work`, which says when it has ended, by a panic too.
    fn watch<T, W: FnOnce() -> T>(&self, work: W) -> impl FnOnce() -> T + use<T, W> {
        let working = Working(self.clone());
        move || {
            #[cfg(test)]
            held::pass(&working.0.folder);
            let result = work();
            drop(working);
            result
        }
    }

    /// Enters the folder when `result` leaves its work behind.
    fn settle<T>(&self, result: Result<T, GaveUp>) -> Result<T, GaveUp> {
        if matches!(result, Err(GaveUp::OutOfTime | GaveUp::Cancelled)) {
            let mut unanswered = unanswered();
            if !self.ended.load(Ordering::Relaxed) {
                self.given_up.store(true, Ordering::Relaxed);
                *unanswered.entry(self.folder.clone()).or_default() += 1;
            }
        }
        result
    }
}

impl Drop for Working {
    fn drop(&mut self) {
        let Asked {
            folder,
            ended,
            given_up,
        } = &self.0;
        let mut unanswered = unanswered();
        ended.store(true, Ordering::Relaxed);
        if given_up.load(Ordering::Relaxed)
            && let Some(left) = unanswered.get_mut(folder)
        {
            *left -= 1;
            if *left == 0 {
                unanswered.remove(folder);
            }
        }
    }
}

/// [`wait`] for work on `folder`, which is not started while earlier work on it, given up on,
/// has not ended.
pub(crate) async fn wait_on_folder<T: Send + 'static>(
    folder: &Path,
    control: &RunControl,
    deadline: Instant,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, GaveUp> {
    let asked = Asked::new(folder)?;
    let result = wait(control, deadline, asked.watch(work)).await;
    asked.settle(result)
}

/// Runs `work` on `folder` and waits `limit` for it, by the rule of [`wait_on_folder`]. It
/// blocks its thread.
pub(crate) fn ask_folder<T: Send + 'static>(
    folder: &Path,
    limit: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, GaveUp> {
    let asked = Asked::new(folder)?;
    let work = asked.watch(work);
    let (done, result) = mpsc::channel();
    start(move || {
        let _ = done.send(work());
    })?;
    asked.settle(result.recv_timeout(limit).map_err(|e| match e {
        mpsc::RecvTimeoutError::Timeout => GaveUp::OutOfTime,
        mpsc::RecvTimeoutError::Disconnected => GaveUp::Died,
    }))
}

/// Folders that do not answer, for tests: work on one waits until its [`Hold`](held::Hold) is
/// dropped.
#[cfg(test)]
pub(crate) mod held {
    use super::*;
    use std::sync::Condvar;

    static HELD: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());
    static RELEASED: Condvar = Condvar::new();

    pub(crate) struct Hold(PathBuf);

    impl Hold {
        pub(crate) fn on(folder: &Path) -> Hold {
            HELD.lock().unwrap().insert(folder.to_path_buf(), 0);
            Hold(folder.to_path_buf())
        }

        /// How much work has begun on the folder.
        pub(crate) fn begun(&self) -> usize {
            HELD.lock().unwrap()[&self.0]
        }
    }

    impl Drop for Hold {
        fn drop(&mut self) {
            HELD.lock().unwrap().remove(&self.0);
            RELEASED.notify_all();
        }
    }

    pub(super) fn pass(folder: &Path) {
        let mut held = HELD.lock().unwrap();
        if let Some(begun) = held.get_mut(folder) {
            *begun += 1;
        }
        while held.contains_key(folder) {
            held = RELEASED.wait(held).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: one more thread left behind for each try at a drive that is gone; a folder that
    /// stays off once the drive is back.
    #[tokio::test]
    async fn a_folder_that_does_not_answer_is_not_asked_again() {
        let folder = Path::new("/a folder of this test");
        let control = RunControl::default();
        let soon = || Instant::now() + Duration::from_millis(50);
        for by_run in [true, false] {
            let (release, held) = mpsc::channel::<()>();
            let stuck = move || {
                let _ = held.recv();
            };
            let first = if by_run {
                wait_on_folder(folder, &control, soon(), stuck).await
            } else {
                ask_folder(folder, Duration::from_millis(50), stuck)
            };
            assert_eq!(first, Err(GaveUp::OutOfTime));
            let minute = Duration::from_secs(60);
            let again = wait_on_folder(folder, &control, Instant::now() + minute, || ()).await;
            assert!(matches!(again, Err(GaveUp::NotStarted(_))), "{again:?}");
            let again = ask_folder(folder, minute, || ());
            assert!(matches!(again, Err(GaveUp::NotStarted(_))), "{again:?}");
            assert_eq!(ask_folder(Path::new("/another"), minute, || 1), Ok(1));

            drop(release);
            let until = Instant::now() + minute;
            while unanswered().contains_key(folder) {
                assert!(Instant::now() < until, "the work has ended");
                std::thread::yield_now();
            }
            assert_eq!(ask_folder(folder, minute, || 2), Ok(2));
        }
    }
}
