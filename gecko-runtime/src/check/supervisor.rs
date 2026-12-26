//! Runs one check on a blocking thread and writes its receipt.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gecko_extension_api::ledger::{CallOutcome, ObservationDraft};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{CheckRun, MAX_SUMMARY_TAIL, command, group};
use crate::config::CheckConfig;
use crate::error::RuntimeError;

/// Why a check ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    /// The command ended by itself.
    Exited,
    /// Its time was up.
    TimedOut,
    /// It was stopped on request.
    Cancelled,
}

/// How a check ended.
pub(super) struct Ended {
    pub(super) end: End,
    /// The exit code; `None` when a signal ended the command or it never started.
    pub(super) code: Option<i32>,
    pub(super) duration: Duration,
}

/// Runs the check to its end on the calling thread, which it blocks. Once `stop` is set
/// the command is stopped, or not started at all.
pub(super) fn supervise(
    name: &str,
    check: &CheckConfig,
    stop: &AtomicBool,
) -> Result<CheckRun, RuntimeError> {
    check.validate(name)?;
    let command = command::Resolved::of(name, check)?;
    let args_digest = args_digest(&command, check);
    let mut output = Output::keeping(check.max_output_bytes);
    let ended = if stop.load(Ordering::SeqCst) {
        Ended {
            end: End::Cancelled,
            code: None,
            duration: Duration::ZERO,
        }
    } else {
        let timeout = Duration::from_secs(check.timeout_secs);
        group::run(command.build(check), timeout, stop, &mut |bytes| {
            output.push(bytes);
        })
        .map_err(|e| RuntimeError::Orchestrator {
            message: format!("cannot run check `{name}`: {e}"),
            source: Some(Box::new(e)),
        })?
    };
    Ok(output.receipt(name, args_digest, &ended))
}

fn args_digest(command: &command::Resolved, check: &CheckConfig) -> String {
    let mut words = vec![command.program.to_string_lossy()];
    words.extend(check.command[1..].iter().map(|arg| arg.as_str().into()));
    let names: Vec<&str> = command.env.iter().map(|(name, _)| *name).collect();
    let call = json!([words, check.cwd.to_string_lossy(), names]).to_string();
    sha256(Sha256::new_with_prefix(call))
}

/// `sha256:` and the digest of what `hasher` was given, in hexadecimal.
fn sha256(hasher: Sha256) -> String {
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// The output of a command: a digest of all of it, and its end.
struct Output {
    hasher: Sha256,
    size: u64,
    end: VecDeque<u8>,
    kept: usize,
}

impl Output {
    fn keeping(kept: usize) -> Output {
        Output {
            hasher: Sha256::new(),
            size: 0,
            end: VecDeque::new(),
            kept,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
        self.size += bytes.len() as u64;
        self.end.extend(bytes);
        let excess = self.end.len().saturating_sub(self.kept);
        self.end.drain(..excess);
    }

    fn receipt(self, name: &str, args_digest: String, ended: &Ended) -> CheckRun {
        let output = Vec::from(self.end);
        let output_tail = tail_text(&output, MAX_SUMMARY_TAIL);
        let succeeded = ended.end == End::Exited && ended.code == Some(0);
        CheckRun {
            observation: ObservationDraft {
                extension: "gecko".into(),
                function: "check".into(),
                args_digest,
                result_digest: sha256(self.hasher),
                result_size: self.size,
                outcome: if succeeded {
                    CallOutcome::Ok
                } else {
                    CallOutcome::Error
                },
                summary: json!({
                    "name": name,
                    "exit_code": ended.code,
                    "timed_out": ended.end == End::TimedOut,
                    "cancelled": ended.end == End::Cancelled,
                    "duration_ms": u64::try_from(ended.duration.as_millis()).unwrap_or(u64::MAX),
                    "output_tail": output_tail,
                }),
            },
            exit_code: ended.code,
            timed_out: ended.end == End::TimedOut,
            cancelled: ended.end == End::Cancelled,
            output_tail,
            output,
        }
    }
}

/// The end of `bytes` as at most `max` bytes of text, starting at a whole character. Bytes
/// that are not UTF-8 are replaced.
pub(super) fn tail_text(bytes: &[u8], max: usize) -> String {
    // A character is at most four bytes, so three more show where the first whole one
    // starts.
    let near = &bytes[bytes.len().saturating_sub(max.saturating_add(3))..];
    let text = String::from_utf8_lossy(near);
    let mut start = text.len().saturating_sub(max);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_string()
}
