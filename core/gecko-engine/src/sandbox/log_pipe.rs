//! The guest's stderr: its `console.log` lines, collected up to a cap.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::AsyncWrite;
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::p2::{OutputStream, Pollable, StreamResult};

/// The write permit the pipe always grants: it never refuses, so any size serves.
const WRITE_PERMIT: usize = 64 * 1024;

/// The most of a run's stderr kept as its logs (1 MiB).
pub const MAX_LOG_LEN: usize = 1024 * 1024;

/// The most lines a run's logs keep, so a log of short lines stays small once split.
pub const MAX_LOG_LINES: usize = 10_000;

/// A WASI stderr that keeps the first `capacity` bytes and drops the rest. It never
/// refuses a write, so a guest that logs past the cap keeps running. Its logs keep
/// at most `max_lines` lines. Clones share one buffer.
#[derive(Clone)]
pub(crate) struct CappedLogPipe {
    capacity: usize,
    max_lines: usize,
    state: Arc<Mutex<(Vec<u8>, bool)>>,
}

impl CappedLogPipe {
    pub(crate) fn new(capacity: usize, max_lines: usize) -> Self {
        Self {
            capacity,
            max_lines,
            state: Arc::new(Mutex::new((Vec::new(), false))),
        }
    }

    /// Keeps as much of `bytes` as fits under the cap and marks a cut if any was
    /// dropped.
    fn append(&self, bytes: &[u8]) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (buf, truncated) = &mut *state;
        let room = self.capacity.saturating_sub(buf.len());
        let kept = bytes.len().min(room);
        buf.extend_from_slice(&bytes[..kept]);
        if kept < bytes.len() {
            *truncated = true;
        }
    }

    /// The lines written so far, and whether any were dropped at the byte or line
    /// cap.
    pub(crate) fn logs(&self) -> (Vec<String>, bool) {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (buf, truncated) = &*state;
        let kept = if *truncated {
            &buf[..complete_utf8_len(buf)]
        } else {
            &buf[..]
        };
        let text = String::from_utf8_lossy(kept);
        let mut split = text.lines();
        let lines: Vec<String> = split
            .by_ref()
            .take(self.max_lines)
            .map(str::to_string)
            .collect();
        let past_line_cap = split.next().is_some();
        (lines, *truncated || past_line_cap)
    }
}

/// The length of `buf` without an incomplete UTF-8 sequence at its end.
fn complete_utf8_len(buf: &[u8]) -> usize {
    let len = buf.len();
    for back in 1..=len.min(4) {
        let byte = buf[len - back];
        if byte & 0b1100_0000 == 0b1000_0000 {
            continue; // a continuation byte: keep looking for its lead
        }
        // RFC 3629 lead bytes; any other byte (an invalid lead) decodes lossily.
        let needed = match byte {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => 1,
        };
        return if needed > back { len - back } else { len };
    }
    len
}

impl OutputStream for CappedLogPipe {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        self.append(&bytes);
        Ok(())
    }

    fn flush(&mut self) -> StreamResult<()> {
        Ok(())
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        Ok(WRITE_PERMIT)
    }
}

#[async_trait::async_trait]
impl Pollable for CappedLogPipe {
    async fn ready(&mut self) {}
}

impl AsyncWrite for CappedLogPipe {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.append(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl IsTerminal for CappedLogPipe {
    fn is_terminal(&self) -> bool {
        false
    }
}

impl StdoutStream for CappedLogPipe {
    fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
        Box::new(self.clone())
    }

    fn p2_stream(&self) -> Box<dyn OutputStream> {
        Box::new(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written(capacity: usize, writes: &[&[u8]]) -> (Vec<String>, bool) {
        written_lines(capacity, MAX_LOG_LINES, writes)
    }

    fn written_lines(capacity: usize, max_lines: usize, writes: &[&[u8]]) -> (Vec<String>, bool) {
        let pipe = CappedLogPipe::new(capacity, max_lines);
        let mut stream = pipe.clone();
        for w in writes {
            assert!(OutputStream::check_write(&mut stream).unwrap() > 0);
            OutputStream::write(&mut stream, Bytes::copy_from_slice(w)).unwrap();
        }
        assert!(OutputStream::check_write(&mut stream).unwrap() > 0);
        pipe.logs()
    }

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn lines_split_on_newlines() {
        assert_eq!(written(64, &[b"a\nb\n"]), (lines(&["a", "b"]), false));
    }

    #[test]
    fn an_empty_log_is_one_empty_line() {
        assert_eq!(written(64, &[b"\n"]), (lines(&[""]), false));
    }

    #[test]
    fn a_pipe_never_written_has_no_lines() {
        assert_eq!(written(64, &[]), (vec![], false));
    }

    #[test]
    fn crlf_is_one_line_break() {
        assert_eq!(written(64, &[b"a\r\nb"]), (lines(&["a", "b"]), false));
    }

    #[test]
    fn writes_past_the_cap_are_dropped_and_never_refused() {
        assert_eq!(
            written(8, &[b"1234\n", b"5678\n9"]),
            (lines(&["1234", "567"]), true)
        );
    }

    #[test]
    fn a_write_spanning_the_cap_keeps_its_head() {
        assert_eq!(written(4, &[b"abcdef"]), (lines(&["abcd"]), true));
    }

    #[test]
    fn a_cut_mid_codepoint_leaves_no_replacement_character() {
        let (logs, truncated) = written(4, &["ab€".as_bytes()]);
        assert_eq!((logs.clone(), truncated), (lines(&["ab"]), true));
        assert!(!logs.concat().contains('\u{FFFD}'));
    }

    #[test]
    fn a_cut_inside_a_four_byte_character_drops_all_of_it() {
        let text = "a😀".as_bytes(); // 1 + 4 bytes
        for cap in [2, 3, 4] {
            assert_eq!(written(cap, &[text]), (lines(&["a"]), true), "cap {cap}");
        }
    }

    #[test]
    fn a_four_byte_character_that_exactly_fills_the_cap_is_kept() {
        assert_eq!(written(5, &["a😀".as_bytes()]), (lines(&["a😀"]), false));
        assert_eq!(
            written(5, &["a😀".as_bytes(), b"b"]),
            (lines(&["a😀"]), true)
        );
    }

    #[test]
    fn a_stray_continuation_byte_at_the_cut_decodes_lossily() {
        assert_eq!(written(2, &[b"a\x80b"]), (lines(&["a\u{FFFD}"]), true));
    }

    #[test]
    fn an_invalid_lead_byte_at_the_cut_decodes_lossily() {
        for lead in [0xC0u8, 0xC1, 0xF5, 0xF7] {
            assert_eq!(
                written(2, &[&[b'a', lead, 0x80]]),
                (lines(&["a\u{FFFD}"]), true),
                "lead {lead:#x}"
            );
        }
    }

    #[test]
    fn lines_past_the_line_cap_are_dropped() {
        assert_eq!(
            written_lines(64, 2, &[b"a\nb\nc\n"]),
            (lines(&["a", "b"]), true)
        );
        assert_eq!(
            written_lines(64, 2, &[b"a\nb\n"]),
            (lines(&["a", "b"]), false)
        );
    }

    #[test]
    fn invalid_bytes_mid_log_decode_lossily() {
        assert_eq!(written(64, &[b"a\xffb\n"]), (lines(&["a\u{FFFD}b"]), false));
    }
}
