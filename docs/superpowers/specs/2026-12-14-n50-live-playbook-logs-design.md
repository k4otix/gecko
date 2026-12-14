# N50: live playbook log streaming

Ledger row: **N50** in `docs/refactor/OWED-WORK-LEDGER.md`. Spec review:
`.superpowers/sdd/N50/` (r1 Changes needed; four findings folded in below).

## Problem

A playbook's `console.log` lines reach the `Observer` only after the run ends. The guest
writes them to a WASI stderr, `CappedLogPipe` (`core/gecko-engine/src/sandbox/log_pipe.rs`),
which buffers them; the executor reads `logs()` once the guest exits
(`core/gecko-engine/src/sandbox/wasm_executor.rs:822`); and `close_run` → `emit_logs`
(`gecko-runtime/src/ops/run.rs:304-333`) sends one `PlaybookLog` per line after the run
settles. So a job's `/jobs/{id}/events` stream shows a running playbook's state changes and
no log lines until its result. `KNOWN-LIMITATIONS.md` §`gecko-server` jobs documents this.

## Decisions

- **The pipe streams lines to a sink as the guest writes them.** No channel and no task:
  a bounded channel would have to block the guest's write or drop lines, an unbounded one
  moves the memory bound off the 1 MiB cap, and draining on the epoch tick adds delay on
  the same thread.
- **`ExecutionOutcome.logs` is unchanged and is the oracle.** `CappedLogPipe` keeps its
  buffer and `logs()` exactly as today. The streamed lines, plus whether a cut notice was
  sent, always equal `logs()`; a proptest pins it.
- **A line is sent at its `\n`; an unterminated last line once, at the run's exit.** No
  partial line is flushed by length or time: the shipped guest's `console.log` is
  `eprintln!` (`core/js-sandbox/src/main.rs:425`), which always ends with `\n`, and a
  length flush would split a line `logs()` keeps whole.
- **The cut notice is sent the moment the cut is final** (review r1, Q3). Both caps make
  the cut final at once: when the byte cap drops a byte, the buffer is full and never
  changes again; when `max_lines` lines have been sent, any further kept byte is past the
  line cap. At that moment the pipe sends the kept tail (if any, and if under the line
  cap), then `PlaybookLogsTruncated`, and sends nothing more for the run. A live viewer
  learns at once that a flooding playbook is losing lines, and the notice still follows
  the last `PlaybookLog`.
- **The sink is called with no lock held** (review r1-F2). Under the pipe's mutex,
  `append` extracts the lines its write completed into a local `Vec<String>` (at most one
  64 KiB write's worth); it drops the guard, then calls the sink. A sink may therefore
  read the pipe, take its own locks or block without deadlocking against the pipe. Order
  is kept because one guest's writes are serial (a `wasm32-wasip1` guest has one thread)
  and the exit flush runs after `call_async` returns; the pipe documents that it assumes
  serial writes.
- **The sink must not block on a long-lived host.** It runs on the Tokio worker that runs
  the guest, and while it blocks the guest is outside WASM, so an epoch timeout or a
  cancel takes effect only once it returns. `JobObserver` already never blocks.
  `CliObserver` writes to stderr and may block on a stalled reader (`gecko run | less`);
  that is ordinary CLI backpressure in a one-shot process, so the CLI keeps writing
  directly. The non-blocking requirement is documented on `Observer::event` (review r1,
  Q1).

## Design

### `LogSink` (`gecko-engine`)

`gecko-engine` cannot see `gecko_runtime::Observer`, so it declares:

```rust
/// Receives a run's log lines while the guest runs. It must not block on a long-lived
/// host: it runs on the worker that runs the guest.
pub trait LogSink: Send + Sync {
    /// One complete line, in write order.
    fn line(&self, line: String);
    /// Lines were dropped at the byte or line cap. Sent once, after the last line.
    fn truncated(&self, limit_bytes: usize, limit_lines: usize);
}
```

`line` takes `String` so the runtime's adapter moves it into `RuntimeEvent::PlaybookLog`
without a copy (r1-F2). `SandboxRun` and `PlaybookRun` gain
`logs: Option<&'a Arc<dyn LogSink>>`; `None` sends nothing. Their
`#[derive(Debug)]` becomes a manual `fmt::Debug` that prints `logs` as `is_some()`, so
`LogSink` needs no `Debug` bound (r1-F3). `pipeline::execute_playbook` forwards
`run.logs`. Every struct literal of either type gains `logs: None`: `wasm_tests.rs`,
`pipeline_tests.rs`, `gecko-bin/tests/mem_recall_e2e_test.rs`,
`gecko-bin/tests/sandbox_test.rs`.

### `CappedLogPipe`

New fields under the existing mutex, next to `(buf, truncated)`:

- `line_start: usize`: the offset just after the last `\n` whose line was sent;
- `emitted: usize`: lines sent;
- `closed: bool`: the cut notice or the exit flush has been sent; nothing more is sent.

And `sink: Option<Arc<dyn LogSink>>`, fixed at construction.

**`append(bytes)`** (r1-F1). Keeps bytes exactly as today, recording `old_len` first.
Then, only when there is a sink and the pipe is not closed:

1. While `emitted < max_lines`, scan `buf[old_len..]` (only the newly kept bytes, so the
   whole run scans at most `capacity` bytes) for `\n`. For each at `nl`, take
   `buf[line_start..nl]`, strip one trailing `\r`, decode lossily, push it, set
   `line_start = nl + 1`, and increment `emitted`.
2. The cut is final when the byte cap dropped bytes (`truncated`), or when
   `emitted == max_lines` and `buf.len() > line_start`. Then compute the exit tail below,
   push it, set `closed`, and remember to send `truncated`.
3. Drop the guard; send the pushed lines, then `truncated` if remembered.

Decoding each line on its own gives the same text as decoding the whole buffer and then
splitting it, because `\n` is never inside a UTF-8 sequence and ends any invalid one.

**`finish()`**, called by the executor once, just before `logs()`. Returns at once if
`closed`; else sets `closed`, computes the tail and sends it (no `truncated`: an uncut run
has none, and a cut run closed in `append`).

**The tail.** `end = if truncated { complete_utf8_len(buf) } else { buf.len() }`. When
`emitted < max_lines` and `line_start < end`, the tail is `buf[line_start..end]` decoded
lossily *without* stripping `\r`: `str::lines()` strips `\r` only before a `\n`, so
`b"a\n\r"` is `["a", "\r"]`. `end >= line_start` always holds, because the byte before
`line_start` is a `\n`, which `complete_utf8_len` never trims. The truncated condition
matches `logs()`'s `truncated || split.next().is_some()`, including `max_lines == 0` and an
unterminated line past the line cap.

### The runtime

`run_playbook_cancellable` passes an `ObserverLogSink` (holding the run's observer) in
`PlaybookRun.logs` only when `observer.wants_events()`. The adapter maps `line` to
`RuntimeEvent::PlaybookLog` and `truncated` to `PlaybookLogsTruncated { limit_bytes:
MAX_LOG_LEN, limit_lines: MAX_LOG_LINES }`. `emit_logs` is cut and `close_run` sends only
the `IndexNotSaved` note. That note still follows the last line, because the executor's
`finish` runs before `execute_playbook` returns.

One change in what a caller sees: a run that ends in an error after the guest ran (for
example `TYPEDB_UNREACHABLE` from `settle_run`) has already streamed the lines it wrote.
Today `close_run` sent no logs when the run settled as an error.

### What does not change

- The guest: no `just build-guest`.
- `ExecutionOutcome.logs` and `logs_truncated`, so the job result, `gecko run --json`,
  MCP's run result and the run reads keep every kept line.
- The wire: `RuntimeEventView`'s descriptions only point at `RuntimeEvent`, so
  `openapi.json` does not change. `just openapi` confirms it.
- The server's limits. A guest that logs 10,000 lines in a burst outruns a 256-frame
  broadcast and a 1,000-frame job buffer, as it does today at the run's end; a lagged
  subscriber resubscribes and can miss frames the buffer evicted, while the job's result
  keeps every line. Out of scope (r1, Q4); a ledger row if Studio needs more.

## Docs

- `RuntimeEvent::PlaybookLog`: a line arrives as the guest writes it, an unterminated last
  line at the run's end, and a run that ends in an error has already sent its lines.
- `RuntimeEvent::PlaybookLogsTruncated`: sent once, when the cut is final, after the last
  line.
- `Observer::event`: must not block on a long-lived host; log lines arrive on the worker
  that runs the guest, which cannot be timed out or cancelled while the call blocks.
- `write_log_line` (`gecko-bin/src/render.rs:61-62`): drops "the run already finished".
- `KNOWN-LIMITATIONS.md` §`gecko-server` jobs: replace "A playbook run's logs arrive at
  the end" with the burst limit above.

## Tests

- **`log_pipe.rs` unit tests:** a line split across writes is sent once, whole; `\r\n` is
  one break and a tail's bare `\r` is kept; nothing is sent past `max_lines`; bytes past
  the byte cap are never sent; an unterminated tail is sent by `finish`, not before;
  `finish` twice sends once; the cut notice is sent at the cut, after the last line, and
  `finish` then sends nothing; `max_lines == 0`; no sink sends nothing; a sink that calls
  `pipe.logs()` does not deadlock.
- **Equality proptest:** random bytes (with `\n`, `\r`, multibyte, invalid and truncated
  sequences), random write chunkings and small caps; the sent lines equal `logs().0` and a
  cut notice was sent exactly when `logs().1`.
- **Executor (`core/gecko-engine/tests/wasm_tests.rs`, real guest):** a program that logs
  and then spins until its timeout, with a sink that requests the run's `RunCancel` on the
  line. The run ends cancelled, not timed out: the line arrived while the guest ran.
- **Ordering on a real run (r1-F4,
  `gecko-runtime/tests/playbook_logs_test.rs`, live TypeDB):** a run with an unsaved index
  change sends its `PlaybookLog`s before `IndexNotSaved`; a logging run with a
  `NoopObserver` is unaffected. `a_run_closes_with_its_logs_then_its_index_note`
  (`run.rs:954`) becomes a test that `close_run` sends no `PlaybookLog`, and
  `emit_logs_sends_each_line_then_the_cut_for_failed_runs_too` moves to the adapter.
- **Server (`gecko-server/tests/`, live TypeDB), the row's done-when:** subscribe to a
  running playbook's `/jobs/{id}/events`, receive a `playbook_log` frame while the job is
  still `running`, then cancel it and see the `cancelled` frame follow.
- **Mutation checks:** send only from `finish` (executor and server tests red); drop the
  tail (unit and proptest red); keep `emit_logs` in `close_run` (the duplicate check red);
  send the cut notice before the tail (unit red); scanning from `line_start` instead of
  `old_len` changes no output, only the cost, so it is held by review rather than a
  mutation check.

## Files

`core/gecko-engine/src/sandbox/{log_pipe,wasm_executor,wasm_pool,mod}.rs`,
`core/gecko-engine/src/pipeline.rs`, `core/gecko-engine/tests/{wasm_tests,pipeline_tests}.rs`,
`gecko-bin/tests/{mem_recall_e2e_test,sandbox_test}.rs`, `gecko-bin/src/render.rs`,
`gecko-runtime/src/ops/run.rs`, `gecko-runtime/src/observer.rs`,
`gecko-runtime/tests/playbook_logs_test.rs`, a new test in `gecko-server/tests/`,
`docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/OWED-WORK-LEDGER.md`.
