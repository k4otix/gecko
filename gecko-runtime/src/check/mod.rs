//! Checks: the commands the owner names in `gecko.toml`, run on request and recorded.
//!
//! [`run_check`] runs one and returns its receipt, an [`ObservationDraft`] for a host run
//! to store. The caller asks for a check by its name and chooses nothing else: the
//! command, its directory, its environment and its limits are the owner's. A check always
//! ends, and what it started ends with it.
//!
//! A command runs in a process group of its own, and the group is what is stopped. A
//! process that moves to another group, as a daemon does, is not followed.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gecko_extension_api::ledger::ObservationDraft;

use crate::config::CheckConfig;
use crate::error::RuntimeError;

#[cfg(unix)]
mod command;
#[cfg(unix)]
mod group;
#[cfg(unix)]
mod supervisor;
#[cfg(all(test, unix))]
mod tests;

#[cfg(unix)]
use supervisor::supervise;

/// The most bytes of output text in a check's summary.
pub const MAX_SUMMARY_TAIL: usize = 4096;

/// What a check came to.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckRun {
    /// The receipt: a call of `gecko:check`.
    ///
    /// Its outcome is `ok` when the command exited by itself with code 0, and `error`
    /// otherwise.
    ///
    /// `args_digest` is the SHA-256 of the JSON array `[command, cwd, env]`: the command
    /// with the path its program was found at, the directory, and the sorted names of the
    /// variables it was given. The values of those are in no digest, so that none can be
    /// guessed from one.
    ///
    /// `result_digest` is the SHA-256, and `result_size` the length, of everything the
    /// command and its group wrote to stdout and stderr until they ended. Both streams are
    /// one pipe, so their bytes are in the order they were written.
    ///
    /// `summary` holds `name`, `exit_code` (`null` when a signal ended the command),
    /// `timed_out`, `cancelled`, `duration_ms` and `output_tail`, the last
    /// [`MAX_SUMMARY_TAIL`] bytes or fewer of `output` as text. The tail is whatever the
    /// command printed, secrets included: show it to the owner of the observation only.
    pub observation: ObservationDraft,
    /// As in the summary.
    pub exit_code: Option<i32>,
    /// As in the summary.
    pub timed_out: bool,
    /// As in the summary.
    pub cancelled: bool,
    /// As in the summary, and for the owner only.
    pub output_tail: String,
    /// The last `max_output_bytes` of the output, in the order of `result_digest`. For the
    /// owner only, like the tail in the summary.
    pub output: Vec<u8>,
}

/// Runs the check `name` as `check` says, until its command ends, its time is up or
/// `cancel` completes.
///
/// When the command has ended, what is left of its process group is killed. When it is
/// stopped, the whole group gets SIGTERM, then SIGKILL once it is done or a short grace
/// has passed. Dropping the future stops the check in the same way, in the background.
/// The host must keep running for that: a check is not stopped when the host is killed.
///
/// A command that ran has a receipt, however it ended, and so has a check cancelled before
/// its command started. A command that cannot start is an error naming the key at fault,
/// and so is every check where there are no process groups to stop, which is anywhere but
/// on Unix.
pub async fn run_check(
    name: &str,
    check: &CheckConfig,
    cancel: impl Future<Output = ()>,
) -> Result<CheckRun, RuntimeError> {
    let stop = StopOnDrop(Arc::default());
    let mut supervisor = tokio::task::spawn_blocking({
        let (name, check, stop) = (name.to_string(), check.clone(), Arc::clone(&stop.0));
        move || supervise(&name, &check, &stop)
    });
    let ended = tokio::select! {
        ended = &mut supervisor => ended,
        () = cancel => {
            stop.0.store(true, Ordering::SeqCst);
            supervisor.await
        }
    };
    ended.map_err(|e| RuntimeError::internal(&format!("running check `{name}`"), e))?
}

/// Tells the supervisor to stop its check, when dropped.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Refuses: without process groups a stopped check could leave processes behind.
#[cfg(not(unix))]
fn supervise(name: &str, _: &CheckConfig, _: &AtomicBool) -> Result<CheckRun, RuntimeError> {
    let field = crate::config::check_field(name, "command");
    let message = format!("{field} cannot run here: checks need the process groups of Unix");
    Err(RuntimeError::config_message(Some(&field), message))
}
