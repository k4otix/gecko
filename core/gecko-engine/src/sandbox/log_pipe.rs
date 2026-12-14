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

/// Receives a run's log lines while the guest runs. It must not block on a long-lived
/// host: it runs on the worker that runs the guest, which cannot be timed out or
/// cancelled until the call returns.
pub trait LogSink: Send + Sync {
    /// One complete line, in write order.
    fn line(&self, line: String);
    /// Lines were dropped at the byte or line cap. Sent once, after the last line.
    fn truncated(&self, limit_bytes: usize, limit_lines: usize);
}

/// A WASI stderr that keeps the first `capacity` bytes and drops the rest. It never
/// refuses a write, so a guest that logs past the cap keeps running. Its logs keep
/// at most `max_lines` lines. Clones share one buffer.
///
/// With a sink, each write sends the lines it completed, and the cut notice once a
/// cap makes the cut final; [`CappedLogPipe::finish`] sends an unterminated last
/// line. The sent lines always equal [`CappedLogPipe::logs`]. Writes are assumed
/// serial (a guest has one thread), and the sink is called with no lock held.
#[derive(Clone)]
pub(crate) struct CappedLogPipe {
    capacity: usize,
    max_lines: usize,
    state: Arc<Mutex<PipeState>>,
    sink: Option<Arc<dyn LogSink>>,
}

/// The kept bytes and how far the sink has been sent them.
#[derive(Default)]
struct PipeState {
    buf: Vec<u8>,
    /// Whether bytes were dropped at the byte cap.
    truncated: bool,
    /// The offset just after the last `\n` whose line was sent.
    line_start: usize,
    /// Lines sent.
    emitted: usize,
    /// The cut notice or the last line has been sent; nothing more is.
    closed: bool,
}

impl CappedLogPipe {
    pub(crate) fn new(capacity: usize, max_lines: usize, sink: Option<Arc<dyn LogSink>>) -> Self {
        Self {
            capacity,
            max_lines,
            state: Arc::new(Mutex::new(PipeState::default())),
            sink,
        }
    }

    /// Keeps as much of `bytes` as fits under the cap, marks a cut if any was
    /// dropped, and sends the sink the lines this write completed.
    fn append(&self, bytes: &[u8]) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let old_len = state.buf.len();
        let room = self.capacity.saturating_sub(old_len);
        let kept = bytes.len().min(room);
        state.buf.extend_from_slice(&bytes[..kept]);
        if kept < bytes.len() {
            state.truncated = true;
        }
        let Some(sink) = &self.sink else { return };
        if state.closed {
            return;
        }
        let mut lines = Vec::new();
        let mut at = old_len;
        while state.emitted < self.max_lines {
            let Some(pos) = state.buf[at..].iter().position(|&b| b == b'\n') else {
                break;
            };
            let nl = at + pos;
            let mut line = &state.buf[state.line_start..nl];
            if let [head @ .., b'\r'] = line {
                line = head;
            }
            lines.push(String::from_utf8_lossy(line).into_owned());
            state.line_start = nl + 1;
            state.emitted += 1;
            at = nl + 1;
        }
        let cut = state.truncated
            || (state.emitted == self.max_lines && state.buf.len() > state.line_start);
        if cut {
            lines.extend(tail(&state, self.max_lines));
            state.closed = true;
        }
        drop(state);
        for line in lines {
            sink.line(line);
        }
        if cut {
            sink.truncated(self.capacity, self.max_lines);
        }
    }

    /// Sends the sink an unterminated last line, once the guest has exited. Does
    /// nothing a second time, or once the cut notice was sent.
    pub(crate) fn finish(&self) {
        let Some(sink) = &self.sink else { return };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return;
        }
        state.closed = true;
        let last = tail(&state, self.max_lines);
        drop(state);
        if let Some(line) = last {
            sink.line(line);
        }
    }

    /// The lines written so far, and whether any were dropped at the byte or line
    /// cap.
    pub(crate) fn logs(&self) -> (Vec<String>, bool) {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (buf, truncated) = (&state.buf, &state.truncated);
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

/// The unterminated last line, if any is kept and under the line cap. A bare `\r`
/// stays: `str::lines` strips one only before a `\n`.
fn tail(state: &PipeState, max_lines: usize) -> Option<String> {
    let end = if state.truncated {
        complete_utf8_len(&state.buf)
    } else {
        state.buf.len()
    };
    (state.emitted < max_lines && state.line_start < end)
        .then(|| String::from_utf8_lossy(&state.buf[state.line_start..end]).into_owned())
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
        let pipe = CappedLogPipe::new(capacity, max_lines, None);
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

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Sent {
        Line(String),
        Cut(usize, usize),
    }

    /// Records what the pipe sends, in order.
    #[derive(Default)]
    struct Recorder(Mutex<Vec<Sent>>);

    impl Recorder {
        fn sent(&self) -> Vec<Sent> {
            self.0.lock().unwrap().clone()
        }
    }

    impl LogSink for Recorder {
        fn line(&self, line: String) {
            self.0.lock().unwrap().push(Sent::Line(line));
        }
        fn truncated(&self, limit_bytes: usize, limit_lines: usize) {
            self.0
                .lock()
                .unwrap()
                .push(Sent::Cut(limit_bytes, limit_lines));
        }
    }

    fn streaming(capacity: usize, max_lines: usize) -> (CappedLogPipe, Arc<Recorder>) {
        let recorder = Arc::new(Recorder::default());
        let sink: Arc<dyn LogSink> = recorder.clone();
        (
            CappedLogPipe::new(capacity, max_lines, Some(sink)),
            recorder,
        )
    }

    fn write(pipe: &CappedLogPipe, bytes: &[u8]) {
        let mut stream = pipe.clone();
        OutputStream::write(&mut stream, Bytes::copy_from_slice(bytes)).unwrap();
    }

    fn sent_lines(v: &[&str]) -> Vec<Sent> {
        v.iter().map(|s| Sent::Line(s.to_string())).collect()
    }

    #[test]
    fn a_line_split_across_writes_is_sent_once_whole() {
        let (pipe, rec) = streaming(64, MAX_LOG_LINES);
        write(&pipe, b"hel");
        assert_eq!(rec.sent(), vec![]);
        write(&pipe, b"lo\n");
        assert_eq!(rec.sent(), sent_lines(&["hello"]));
    }

    #[test]
    fn crlf_is_one_break_and_a_tails_bare_cr_is_kept() {
        let (pipe, rec) = streaming(64, MAX_LOG_LINES);
        write(&pipe, b"a\r\nb\n\r");
        pipe.finish();
        assert_eq!(rec.sent(), sent_lines(&["a", "b", "\r"]));
        assert_eq!(pipe.logs(), (lines(&["a", "b", "\r"]), false));
    }

    #[test]
    fn the_tail_is_sent_by_finish_not_before() {
        let (pipe, rec) = streaming(64, MAX_LOG_LINES);
        write(&pipe, b"a\nb");
        assert_eq!(rec.sent(), sent_lines(&["a"]));
        pipe.finish();
        assert_eq!(rec.sent(), sent_lines(&["a", "b"]));
    }

    #[test]
    fn finish_twice_sends_once() {
        let (pipe, rec) = streaming(64, MAX_LOG_LINES);
        write(&pipe, b"a");
        pipe.finish();
        pipe.finish();
        assert_eq!(rec.sent(), sent_lines(&["a"]));
    }

    #[test]
    fn the_line_cap_sends_the_cut_once_the_next_byte_arrives() {
        let (pipe, rec) = streaming(64, 2);
        write(&pipe, b"a\nb\n");
        assert_eq!(rec.sent(), sent_lines(&["a", "b"]));
        write(&pipe, b"c");
        let mut expected = sent_lines(&["a", "b"]);
        expected.push(Sent::Cut(64, 2));
        assert_eq!(rec.sent(), expected);
        write(&pipe, b"\nd\n");
        pipe.finish();
        assert_eq!(rec.sent(), expected);
    }

    #[test]
    fn exactly_max_lines_lines_is_not_a_cut() {
        let (pipe, rec) = streaming(64, 2);
        write(&pipe, b"a\nb\n");
        pipe.finish();
        assert_eq!(rec.sent(), sent_lines(&["a", "b"]));
        assert!(!pipe.logs().1);
    }

    #[test]
    fn max_lines_zero_sends_only_the_cut() {
        let (pipe, rec) = streaming(64, 0);
        write(&pipe, b"a\n");
        pipe.finish();
        assert_eq!(rec.sent(), vec![Sent::Cut(64, 0)]);
    }

    #[test]
    fn the_byte_cap_sends_the_kept_tail_then_the_cut_at_the_cut() {
        let (pipe, rec) = streaming(8, MAX_LOG_LINES);
        write(&pipe, b"1234\n");
        write(&pipe, b"5678\n9");
        let mut expected = sent_lines(&["1234", "567"]);
        expected.push(Sent::Cut(8, MAX_LOG_LINES));
        assert_eq!(rec.sent(), expected);
        pipe.finish();
        assert_eq!(rec.sent(), expected);
    }

    #[test]
    fn a_cut_mid_codepoint_sends_no_replacement_character() {
        let (pipe, rec) = streaming(4, MAX_LOG_LINES);
        write(&pipe, "ab€".as_bytes());
        assert_eq!(
            rec.sent(),
            vec![Sent::Line("ab".into()), Sent::Cut(4, MAX_LOG_LINES)]
        );
    }

    #[test]
    fn bytes_past_the_byte_cap_are_never_sent() {
        let (pipe, rec) = streaming(4, MAX_LOG_LINES);
        write(&pipe, b"abcd");
        write(&pipe, b"\nxyz\n");
        pipe.finish();
        assert_eq!(
            rec.sent(),
            vec![Sent::Line("abcd".into()), Sent::Cut(4, MAX_LOG_LINES)]
        );
    }

    #[test]
    fn no_sink_sends_nothing() {
        let pipe = CappedLogPipe::new(64, MAX_LOG_LINES, None);
        write(&pipe, b"a\nb");
        pipe.finish();
        assert_eq!(pipe.logs(), (lines(&["a", "b"]), false));
    }

    /// A sink that reads the pipe it hears from on every send.
    struct Reader(Mutex<Option<CappedLogPipe>>);

    impl Reader {
        fn read(&self) {
            let pipe = self.0.lock().unwrap().clone();
            if let Some(pipe) = pipe {
                let _ = pipe.logs();
            }
        }
    }

    impl LogSink for Reader {
        fn line(&self, _line: String) {
            self.read();
        }
        fn truncated(&self, _limit_bytes: usize, _limit_lines: usize) {
            self.read();
        }
    }

    fn reading(capacity: usize) -> CappedLogPipe {
        let reader = Arc::new(Reader(Mutex::new(None)));
        let sink: Arc<dyn LogSink> = reader.clone();
        let pipe = CappedLogPipe::new(capacity, MAX_LOG_LINES, Some(sink));
        *reader.0.lock().unwrap() = Some(pipe.clone());
        pipe
    }

    #[test]
    fn a_sink_that_reads_the_pipe_does_not_deadlock() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let cut = reading(4);
            write(&cut, b"ab\ncdef");
            let tail = reading(64);
            write(&tail, b"x");
            tail.finish();
            let _ = tx.send(());
        });
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("every send returned");
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2048))]

        #[test]
        fn streamed_lines_equal_logs(
            bytes in proptest::collection::vec(
                proptest::prop_oneof![
                    proptest::strategy::Just(b'\n'),
                    proptest::strategy::Just(b'\r'),
                    proptest::prelude::any::<u8>(),
                    proptest::strategy::Just(0xE2u8),
                    proptest::strategy::Just(0x82u8),
                    proptest::strategy::Just(0xACu8),
                ],
                0..64,
            ),
            mut splits in proptest::collection::vec(0..64usize, 0..8),
            capacity in 0..48usize,
            max_lines in 0..6usize,
        ) {
            let (pipe, rec) = streaming(capacity, max_lines);
            splits.retain(|&s| s <= bytes.len());
            splits.sort_unstable();
            let mut from = 0;
            for at in splits.into_iter().chain([bytes.len()]) {
                if at >= from {
                    write(&pipe, &bytes[from..at]);
                    from = at;
                }
            }
            pipe.finish();
            let (logs, truncated) = pipe.logs();
            let sent = rec.sent();
            let streamed: Vec<String> = sent
                .iter()
                .filter_map(|s| match s {
                    Sent::Line(l) => Some(l.clone()),
                    Sent::Cut(..) => None,
                })
                .collect();
            let cuts = sent.iter().filter(|s| matches!(s, Sent::Cut(..))).count();
            proptest::prop_assert_eq!(streamed, logs);
            proptest::prop_assert_eq!(cuts == 1, truncated);
            proptest::prop_assert!(cuts <= 1);
            if cuts == 1 {
                proptest::prop_assert!(matches!(sent.last(), Some(Sent::Cut(..))));
            }
        }
    }
}
