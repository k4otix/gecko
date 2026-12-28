//! The runner against real processes.

use std::future::pending;
use std::path::{Path, PathBuf};
use std::time::Duration;

use gecko_extension_api::ledger::CallOutcome;
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::supervisor::tail_text;
use super::*;

/// How long a wait for something certain to happen may take on a loaded machine.
/// The scripts' own `sleep`s are longer, so none ends by itself within it.
const PATIENCE: Duration = Duration::from_secs(60);

fn command(command: &[&str], cwd: &Path) -> CheckConfig {
    CheckConfig {
        description: None,
        command: command.iter().map(|s| s.to_string()).collect(),
        cwd: cwd.to_path_buf(),
        timeout_secs: 600,
        env: Default::default(),
        max_output_bytes: 65536,
    }
}

fn script(text: &str, cwd: &Path) -> CheckConfig {
    command(&["/bin/sh", "-c", text], cwd)
}

/// Runs `check` to its own end, which must come within [`PATIENCE`].
async fn finish(check: &CheckConfig) -> CheckRun {
    tokio::time::timeout(PATIENCE, run_check("probe", check, pending()))
        .await
        .expect("the runner returns")
        .expect("the program starts")
}

fn sha256(bytes: &[u8]) -> String {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// The pid that a script wrote to `file`, once it is there.
async fn pid_in(file: PathBuf) -> i32 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        // Whole only with its newline.
        if let Ok(text) = std::fs::read_to_string(&file)
            && let Some(pid) = text.strip_suffix('\n')
        {
            return pid.parse().expect("a pid");
        }
        assert!(Instant::now() < deadline, "no pid in {}", file.display());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Waits until no process has `pid`.
async fn gone(pid: i32) {
    let deadline = Instant::now() + PATIENCE;
    // SAFETY: `kill(2)` takes no pointers, and signal 0 is only an existence check.
    while unsafe { libc::kill(pid, 0) } == 0 {
        assert!(Instant::now() < deadline, "process {pid} is still running");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Runs `check`, and cancels it once its script has written a pid to `file` in its
/// directory. Returns that pid too.
async fn cancel_once_started(check: &CheckConfig, file: &str) -> (CheckRun, i32) {
    let (cancel, cancelled) = oneshot::channel::<()>();
    let file = check.cwd.join(file);
    let run = run_check("probe", check, async move {
        cancelled.await.expect("the test cancels");
    });
    let (run, pid) = tokio::join!(tokio::time::timeout(PATIENCE, run), async {
        let pid = pid_in(file).await;
        cancel.send(()).expect("the check is still running");
        pid
    });
    let run = run.expect("the runner returns").expect("the check started");
    (run, pid)
}

/// catches: a failed command recorded as a success, one stream missed, or a receipt whose
/// digests, size or summary are not those of the run.
#[tokio::test]
async fn a_receipt_says_how_the_command_ended() {
    let dir = TempDir::new().unwrap();
    for (last, exit_code, outcome) in [
        ("exit 0", Some(0), CallOutcome::Ok),
        ("exit 3", Some(3), CallOutcome::Error),
        ("kill -9 $$", None, CallOutcome::Error),
    ] {
        let text = format!("echo out; echo err >&2; echo again; {last}");
        let run = finish(&script(&text, dir.path())).await;

        let written = b"out\nerr\nagain\n";
        assert_eq!(run.output, written);
        let mut seen = run.observation;
        let summary = seen.summary.as_object_mut().expect("an object");
        let duration = summary.remove("duration_ms").expect("a duration");
        assert!(duration.is_u64(), "{duration}");
        let args = json!([["/bin/sh", "-c", text], dir.path(), []]).to_string();
        assert_eq!(
            seen,
            ObservationDraft {
                extension: "gecko".into(),
                function: "check".into(),
                args_digest: sha256(args.as_bytes()),
                result_digest: sha256(written),
                result_size: 14,
                outcome,
                summary: json!({
                    "name": "probe", "exit_code": exit_code, "timed_out": false,
                    "cancelled": false, "output_tail": "out\nerr\nagain\n",
                }),
            },
            "{last}"
        );
    }
}

/// catches: a timeout that is not applied or not recorded, or that leaves the processes
/// the command had started running.
#[tokio::test]
async fn a_timeout_ends_the_command_and_its_children() {
    let dir = TempDir::new().unwrap();
    // On a loaded machine the shell may not get to start its child in the first second.
    for timeout_secs in [1, 4, 16] {
        let check = CheckConfig {
            timeout_secs,
            ..script("sleep 120 & echo $!; wait", dir.path())
        };
        let run = finish(&check).await;
        assert_eq!(run.observation.outcome, CallOutcome::Error);
        let summary = &run.observation.summary;
        assert_eq!(summary["timed_out"], json!(true), "{summary}");
        assert_eq!(summary["cancelled"], json!(false), "{summary}");
        let took = summary["duration_ms"].as_u64().unwrap();
        assert!(took >= timeout_secs * 1000, "{summary}");
        if !run.output.is_empty() {
            let pid = String::from_utf8(run.output).unwrap();
            return gone(pid.trim_end().parse().unwrap()).await;
        }
    }
    panic!("the shell never started its child");
}

/// catches: a command that ignores SIGTERM outliving its cancellation, or one that blocks
/// the runtime, on whose only thread this test waits for the script.
#[tokio::test]
async fn cancelling_ends_a_group_that_ignores_sigterm() {
    let dir = TempDir::new().unwrap();
    let check = script("trap '' TERM; sleep 120 & echo $! > pid; wait", dir.path());
    let (run, pid) = cancel_once_started(&check, "pid").await;
    assert_eq!(run.observation.outcome, CallOutcome::Error);
    let summary = &run.observation.summary;
    assert_eq!(summary["cancelled"], json!(true), "{summary}");
    assert_eq!(summary["timed_out"], json!(false), "{summary}");
    assert_eq!(summary["exit_code"], json!(null), "{summary}");
    gone(pid).await;
}

/// catches: a main process that is never stopped because it moved to another group.
#[tokio::test]
async fn a_main_process_that_left_its_group_is_stopped() {
    let dir = TempDir::new().unwrap();
    let program = "setpgrp(0, getpgrp(getppid())) or die; \
                   open(F, '>', 'pid'); print F \"$$\\n\"; close(F); sleep 120;";
    let check = command(&["perl", "-e", program], dir.path());
    let (run, pid) = cancel_once_started(&check, "pid").await;
    assert_eq!(run.observation.summary["cancelled"], json!(true));
    gone(pid).await;
}

/// catches: a process killed before it could clean up, because it was never asked or
/// because the main process ended first; and a stopped command recorded as a success for
/// having exited with 0.
#[tokio::test]
async fn a_stopped_group_may_clean_up() {
    let dir = TempDir::new().unwrap();
    let polite = "trap 'sleep 0.1; echo bye; exit 0' TERM; sleep 120 & echo $$ > pid; wait";
    let run = cancel_once_started(&script(polite, dir.path()), "pid")
        .await
        .0;
    assert_eq!(run.output, b"bye\n");
    assert_eq!(run.observation.summary["exit_code"], json!(0));
    assert_eq!(run.observation.outcome, CallOutcome::Error);

    let dir = TempDir::new().unwrap();
    let child = format!("({polite}) & exec sleep 120");
    let run = cancel_once_started(&script(&child, dir.path()), "pid")
        .await
        .0;
    assert_eq!(run.output, b"bye\n");
}

/// catches: a runner that waits for the end of a pipe a background process holds, or
/// leaves that process running.
#[tokio::test]
async fn a_background_process_does_not_outlive_the_command() {
    let dir = TempDir::new().unwrap();
    let run = finish(&script("sleep 120 & echo $!", dir.path())).await;
    assert_eq!(run.observation.outcome, CallOutcome::Ok);
    let pid = String::from_utf8(run.output).unwrap();
    gone(pid.trim_end().parse().unwrap()).await;
}

/// catches: a runner that hangs on, or loses the output of, a command whose background
/// process moved to a group of its own and keeps the pipe open.
#[tokio::test]
async fn a_process_that_left_the_group_does_not_hold_the_runner() {
    let dir = TempDir::new().unwrap();
    // Job control gives a background job its own group.
    let check = command(
        &["/bin/bash", "-c", "set -m; sleep 120 & echo $!"],
        dir.path(),
    );
    let run = finish(&check).await;
    let pid: i32 = String::from_utf8(run.output)
        .unwrap()
        .trim_end()
        .parse()
        .unwrap();
    // SAFETY: `kill(2)` takes no pointers; `pid` is the `sleep` this test started.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0, "it had left");
    assert_eq!(run.observation.outcome, CallOutcome::Ok);
    gone(pid).await;
}

/// catches: the last output of a command lost because the command had ended before it was
/// read.
#[test]
fn output_left_in_the_pipe_at_the_end_is_read() {
    let dir = TempDir::new().unwrap();
    let mut command = std::process::Command::new("/bin/sh");
    let text = "echo $$; until [ -e go ]; do sleep 0.01; done; echo last";
    command.args(["-c", text]).current_dir(dir.path());
    let mut seen = Vec::new();
    let ended = group::run(command, PATIENCE, &AtomicBool::new(false), &mut |bytes| {
        let first = seen.is_empty();
        seen.extend_from_slice(bytes);
        if first {
            // Holds the reader until the command has written the rest and ended.
            let pid: libc::id_t = str::from_utf8(bytes).unwrap().trim_end().parse().unwrap();
            std::fs::write(dir.path().join("go"), "").unwrap();
            let flags = libc::WEXITED | libc::WNOWAIT;
            // SAFETY: `siginfo_t` is plain data, and `info` is valid for the whole call.
            let waited = unsafe {
                let mut info: libc::siginfo_t = std::mem::zeroed();
                libc::waitid(libc::P_PID, pid, &mut info, flags)
            };
            assert_eq!(waited, 0, "{}", std::io::Error::last_os_error());
        }
    })
    .unwrap();
    assert_eq!(ended.code, Some(0));
    assert!(seen.ends_with(b"\nlast\n"), "{seen:?}");
}

/// catches: a digest of the kept part alone, a cap that blocks or fails a talkative
/// command, or a receipt that grows with the output.
#[tokio::test]
async fn output_over_the_cap_is_digested_whole_and_kept_in_part() {
    let dir = TempDir::new().unwrap();
    // More than a pipe holds.
    let written: String = (1..=30_000).map(|n| format!("{n}\n")).collect();
    for cap in [0, 100, 10_000] {
        let check = CheckConfig {
            max_output_bytes: cap,
            ..script("seq 1 30000", dir.path())
        };
        let run = finish(&check).await;
        let end = |len: usize| &written[written.len() - len..];
        assert_eq!(run.observation.outcome, CallOutcome::Ok);
        assert_eq!(run.observation.result_digest, sha256(written.as_bytes()));
        assert_eq!(run.observation.result_size, written.len() as u64);
        assert_eq!(run.output, end(cap).as_bytes(), "{cap}");
        assert_eq!(
            run.observation.summary["output_tail"],
            json!(end(cap.min(4096))),
            "{cap}"
        );
    }
}

/// catches: the host's environment, which may hold secrets, reaching a command.
#[tokio::test]
async fn a_command_sees_only_the_variables_named() {
    let dir = TempDir::new().unwrap();
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    let check = CheckConfig {
        env: ["PATH".into(), "GECKO_TEST_NEVER_SET".into()].into(),
        ..command(&["/usr/bin/env"], dir.path())
    };
    let run = finish(&check).await;
    let path = std::env::var("PATH").unwrap();
    let output = String::from_utf8(run.output).unwrap();
    assert_eq!(output, format!("PATH={path}\n"));
    let args = json!([["/usr/bin/env"], dir.path(), ["PATH"]]).to_string();
    assert_eq!(run.observation.args_digest, sha256(args.as_bytes()));
}

/// catches: a command waiting for input nobody will type.
#[tokio::test]
async fn a_command_reads_no_input() {
    let dir = TempDir::new().unwrap();
    let run = finish(&command(&["cat"], dir.path())).await;
    assert_eq!(run.observation.outcome, CallOutcome::Ok);
    assert_eq!(run.observation.result_size, 0);
}

/// catches: a relative program looked up in the host's own directory, a command run there,
/// or a receipt that does not say which program ran.
#[tokio::test]
async fn a_relative_program_is_found_in_the_checks_directory() {
    let dir = TempDir::new().unwrap();
    let cwd = dir.path().canonicalize().unwrap();
    std::os::unix::fs::symlink("/bin/sh", cwd.join("probe")).unwrap();
    let run = finish(&command(&["./probe", "-c", "pwd -P"], &cwd)).await;
    let output = String::from_utf8(run.output).unwrap();
    assert_eq!(output, format!("{}\n", cwd.display()));
    let program = format!("{}/./probe", cwd.display());
    let args = json!([[program, "-c", "pwd -P"], cwd, []]).to_string();
    assert_eq!(run.observation.args_digest, sha256(args.as_bytes()));
}

/// catches: a command that never ran recorded as one that failed, or refused without
/// saying which key is wrong.
#[tokio::test]
async fn a_command_that_cannot_start_is_an_error_and_no_receipt() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("data"), "").unwrap();
    let missing = dir.path().join("missing");
    for (check, field) in [
        (command(&["gecko-no-such-program"], dir.path()), "command"),
        (command(&["./missing"], dir.path()), "command"),
        (command(&["./data"], dir.path()), "command"),
        (command(&["."], dir.path()), "command"),
        (command(&["/bin/sh"], &missing), "cwd"),
        (command(&["/bin/sh"], &dir.path().join("data")), "cwd"),
        (command(&[], dir.path()), "command"),
    ] {
        match run_check("probe", &check, pending()).await {
            Err(RuntimeError::Config {
                field: Some(named), ..
            }) => assert_eq!(named, format!("check.probe.{field}"), "{check:?}"),
            other => panic!("expected a Config error for {check:?}, got {other:?}"),
        }
    }
}

/// catches: a command left running because whoever asked for it went away.
#[tokio::test]
async fn dropping_the_future_ends_the_group() {
    let dir = TempDir::new().unwrap();
    let check = script(
        "sleep 120 & echo $! > child; echo $$ > main; wait",
        dir.path(),
    );
    let child = tokio::select! {
        run = run_check("probe", &check, pending()) => panic!("it ended: {run:?}"),
        child = pid_in(dir.path().join("child")) => child,
    };
    gone(child).await;
}

/// catches: a check that was given up while it waited for a thread being run after all.
#[test]
fn a_check_stopped_before_it_started_runs_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    // It passes for a program, and starting it is an error: its interpreter is missing.
    let program = dir.path().join("probe");
    std::fs::write(&program, "#!/gecko/no/such/interpreter\n").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let check = command(&["./probe"], dir.path());

    let err = supervise("probe", &check, &AtomicBool::new(false)).unwrap_err();
    assert!(matches!(err, RuntimeError::Orchestrator { .. }), "{err:?}");
    let run = supervise("probe", &check, &AtomicBool::new(true)).unwrap();
    assert_eq!(run.observation.outcome, CallOutcome::Error);
    assert_eq!(run.observation.summary["cancelled"], json!(true));
}

/// catches: a summary over its bound because replaced bytes grow, or a character cut in
/// two at its start.
#[test]
fn the_tail_is_bounded_text() {
    for (bytes, max, text) in [
        (&b"abc"[..], 3, "abc"),
        (b"abcd", 3, "bcd"),
        ("a\u{e9}b".as_bytes(), 2, "b"),
        ("a\u{e9}b".as_bytes(), 3, "\u{e9}b"),
        (b"\xffab", 5, "\u{fffd}ab"),
        (b"\xff\xff\xff\xff", 4, "\u{fffd}"),
        (b"abc", 0, ""),
    ] {
        assert_eq!(tail_text(bytes, max), text, "{bytes:?} within {max}");
    }
}
