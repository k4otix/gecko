//! Runs a command in a process group of its own, to its end or to a stop, and leaves
//! nothing of the group behind.

use std::io::{self, PipeReader, Read};
use std::os::fd::AsRawFd;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::supervisor::{End, Ended};

/// How long a stopped group has between SIGTERM and SIGKILL.
const GRACE: Duration = Duration::from_secs(2);
/// How long to wait for a killed process to be gone.
const KILL_WAIT: Duration = Duration::from_secs(5);
/// How often the supervisor looks whether the command ended or has to be stopped.
const POLL: Duration = Duration::from_millis(10);

/// Runs `command` until it ends, `timeout` has passed or `stop` is set, giving `sink` all
/// that the group writes to stdout and stderr. Blocks the calling thread.
pub(super) fn run(
    mut command: Command,
    timeout: Duration,
    stop: &AtomicBool,
    sink: &mut dyn FnMut(&[u8]),
) -> io::Result<Ended> {
    use std::os::unix::process::CommandExt;

    let (reader, writer) = io::pipe()?;
    command
        .stdin(Stdio::null())
        .stdout(writer.try_clone()?)
        .stderr(writer)
        .process_group(0);
    let started = Instant::now();
    let group = Group::new(command.spawn()?);
    // It holds this process's own copies of the pipe's write end.
    drop(command);
    let mut output = Output::new(reader);

    let mut stopping: Option<(End, Instant)> = None;
    let end = loop {
        let exited = group.main_exited()?;
        match stopping {
            None if exited => break End::Exited,
            None => {
                let reason = if stop.load(Ordering::SeqCst) {
                    Some(End::Cancelled)
                } else if started.elapsed() >= timeout {
                    Some(End::TimedOut)
                } else {
                    None
                };
                if let Some(reason) = reason {
                    group.signal(libc::SIGTERM);
                    stopping = Some((reason, Instant::now()));
                }
            }
            // The closed pipe says that the others are done too: the main process often
            // ends first.
            Some((reason, since)) if (exited && output.at_end) || since.elapsed() >= GRACE => {
                break reason;
            }
            Some(_) => {}
        }
        output.read_for(POLL, sink)?;
    };
    let status = group.kill()?;
    output.read_rest(sink)?;
    Ok(Ended {
        end,
        code: status.code(),
        duration: started.elapsed(),
    })
}

/// A started command, the leader of its process group. Dropped before [`Group::kill`]
/// returned, it kills the group, and a thread reaps the main process.
///
/// The main process is reaped only once the group has been killed. Until then its pid,
/// which is the group's id, cannot come to name another process or group.
struct Group {
    /// `None` once reaped.
    main: Option<Child>,
    id: libc::pid_t,
}

impl Group {
    fn new(main: Child) -> Group {
        let id = libc::pid_t::try_from(main.id()).expect("a pid is a `pid_t`");
        Group {
            main: Some(main),
            id,
        }
    }

    /// Sends `signal` to every process of the group; `false` when there was none to
    /// send it to.
    fn signal(&self, signal: libc::c_int) -> bool {
        // SAFETY: `kill(2)` takes no pointers. `id` is the pid of a child, so it is above
        // 1 and its negative names that child's group alone.
        unsafe { libc::kill(-self.id, signal) == 0 }
    }

    /// Whether the main process has ended. It is not reaped.
    fn main_exited(&self) -> io::Result<bool> {
        loop {
            // SAFETY: `siginfo_t` is plain data, for which all zeroes is a valid value.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: `info` is valid for writes for the whole call.
            let done = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.id as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if done == 0 {
                // Left at zero while the process runs.
                return Ok(info.si_signo != 0);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    /// Sends SIGKILL to the group, and to the main process in case it moved to another.
    fn send_kill(&mut self) {
        self.signal(libc::SIGKILL);
        if let Some(main) = &mut self.main {
            let _ = main.kill();
        }
    }

    /// Kills what is left of the group and waits for it, and returns how the main process
    /// ended.
    fn kill(mut self) -> io::Result<ExitStatus> {
        self.send_kill();
        let since = Instant::now();
        while !self.main_exited()? {
            if since.elapsed() >= KILL_WAIT {
                return Err(io::Error::other(format!(
                    "process {} is still running {}s after SIGKILL",
                    self.id,
                    KILL_WAIT.as_secs()
                )));
            }
            std::thread::sleep(POLL);
        }
        let mut main = self.main.take().expect("the main process is reaped once");
        let status = main.wait()?;
        // The others are reaped by the system. Signal 0 only asks whether one is left.
        while self.signal(0) && since.elapsed() < KILL_WAIT {
            std::thread::sleep(POLL);
        }
        Ok(status)
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        // Once the main process is reaped, the id may name a group of someone else.
        if self.main.is_none() {
            return;
        }
        self.send_kill();
        if let Some(mut main) = self.main.take() {
            let reaper = std::thread::Builder::new().name(format!("check-reaper-{}", self.id));
            if let Err(e) = reaper.spawn(move || main.wait()) {
                tracing::warn!(pid = self.id, error = %e, "cannot start the reaper of a check");
            }
        }
    }
}

/// The read end of the pipe the group writes to.
struct Output {
    reader: PipeReader,
    /// Whether every write end is closed and everything was read.
    at_end: bool,
    buffer: Box<[u8]>,
}

impl Output {
    fn new(reader: PipeReader) -> Output {
        Output {
            reader,
            at_end: false,
            buffer: vec![0; 64 * 1024].into(),
        }
    }

    /// Reads once, waiting up to `wait` for something to read. At the end it only waits.
    fn read_for(&mut self, wait: Duration, sink: &mut dyn FnMut(&[u8])) -> io::Result<()> {
        if self.at_end {
            std::thread::sleep(wait);
            return Ok(());
        }
        let mut ready = libc::pollfd {
            fd: self.reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `ready` is one valid `pollfd` for the whole call.
        match unsafe { libc::poll(&mut ready, 1, wait.as_millis() as libc::c_int) } {
            0 => Ok(()),
            1.. => self.read_up_to(usize::MAX, sink).map(drop),
            _ => match io::Error::last_os_error() {
                e if e.kind() == io::ErrorKind::Interrupted => Ok(()),
                e => Err(e),
            },
        }
    }

    /// Reads what the pipe holds now, and no more: a process that left the group may hold
    /// it open, and write to it, for ever.
    fn read_rest(&mut self, sink: &mut dyn FnMut(&[u8])) -> io::Result<()> {
        let mut held: libc::c_int = 0;
        // SAFETY: `FIONREAD` writes one `int`, to `held`, which outlives the call.
        if unsafe { libc::ioctl(self.reader.as_raw_fd(), libc::FIONREAD, &mut held) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut left = usize::try_from(held).unwrap_or(0);
        while left > 0 && !self.at_end {
            left -= self.read_up_to(left, sink)?;
        }
        Ok(())
    }

    /// Reads at most `max` bytes, blocking while the pipe is empty and open.
    fn read_up_to(&mut self, max: usize, sink: &mut dyn FnMut(&[u8])) -> io::Result<usize> {
        let max = max.min(self.buffer.len());
        let read = loop {
            match self.reader.read(&mut self.buffer[..max]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                read => break read?,
            }
        };
        self.at_end = read == 0;
        sink(&self.buffer[..read]);
        Ok(read)
    }
}
