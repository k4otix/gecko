# N50: Live Playbook Log Streaming Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A running playbook's `console.log` lines reach the `Observer` (and so a job's SSE stream) as the guest writes them, while `ExecutionOutcome.logs` stays exactly as today.

**Architecture:** `CappedLogPipe` keeps its buffer and `logs()` unchanged and gains an optional `LogSink`. Each write sends the lines it completed, collected under the pipe's mutex and delivered after the guard drops. The cut notice goes out the moment either cap makes the cut final, and the unterminated tail goes out at exit. `gecko-runtime` adapts its `Observer` to the sink and stops replaying logs in `close_run`.

**Tech Stack:** Rust, wasmtime-wasi p2 `OutputStream`, proptest, Tokio.

**Spec:** `docs/superpowers/specs/2026-12-14-n50-live-playbook-logs-design.md` (approved in spec review r2). Read it first; this plan does not repeat its reasoning.

## Global Constraints

- `MAX_LOG_LEN` (1 MiB), `MAX_LOG_LINES` (10,000) and `WRITE_PERMIT` (64 KiB) keep their values. `CappedLogPipe::logs()` is not edited.
- `LogSink` lives in `gecko-engine` with exactly `fn line(&self, line: String)` and `fn truncated(&self, limit_bytes: usize, limit_lines: usize)`, bound `Send + Sync`, no `Debug` bound. Re-exported as `gecko_engine::sandbox::LogSink`.
- The sink is never called while the pipe's mutex is held.
- `PlaybookLogsTruncated` is sent at most once per run, after the run's last `PlaybookLog`. No `PlaybookLog` is sent twice.
- No guest change: nothing under `core/js-sandbox/` is edited, and `quickjs.wasm` is untouched.
- No wire change: `just openapi` must leave `gecko-server/openapi.json` unchanged.
- `ErrorCode`, `RuntimeError`, `FailureKind`, `RuntimeEvent`'s variants and `Database::run_playbook`'s signature are unchanged.
- Comments are greenfield (`CLAUDE.md`): no `N50` or `r1-F*` tags in code.
- Commands: unit tests `cargo nextest run -p <crate> --no-default-features --lib <filter>` (add `--features cyber` for `gecko-server`). Live-TypeDB tests add `-j 1 --test <file>`. Never touch the `gecko` database. After each task `just lint` exits 0.

## Review Focus

1. **One `console.log` reaches the host as two writes** (Rust's unbuffered `eprintln!` writes the message, then `\n`). It must arrive as one line. Task 1 `a_line_split_across_writes_is_sent_once_whole`; Task 2 `a_real_runs_streamed_lines_equal_its_logs`.
2. **A playbook that floods past 1 MiB, then keeps spinning.** The cut notice arrives while it still runs, not at the timeout. Task 2 `the_cut_notice_arrives_while_the_guest_runs`.
3. **A run that throws after logging.** The stream holds each logged line exactly once, equal to the outcome's logs, with no replay at the end. Task 3 `a_failed_runs_streamed_lines_equal_its_logs_once`.
4. **Two runs at once on one runtime, with different observers.** Each observer gets only its own run's lines. Task 3 `concurrent_runs_stream_only_their_own_lines`.
5. **A Studio client already subscribed to a slow run.** It sees the log frame while the job is `running`. Task 4 `a_running_playbooks_log_reaches_its_stream_before_it_ends`.

---

### Task 1: `LogSink` and the streaming `CappedLogPipe`

**Files:**
- Modify: `core/gecko-engine/src/sandbox/log_pipe.rs` (struct `:22-41`, `append` `:43-52`, new `finish`, tests `:154+`)
- Modify: `core/gecko-engine/src/sandbox/mod.rs:16` (re-export `LogSink`)
- Modify: `core/gecko-engine/src/sandbox/wasm_executor.rs:606` (`CappedLogPipe::new(MAX_LOG_LEN, MAX_LOG_LINES, None)`) and `:822` (`stderr.finish();` on the line before `stderr.logs()`, a no-op with no sink; without a caller `finish` is dead code and clippy's `-D warnings` fails `just lint`)

**Interfaces:**
- Produces:
  - `pub trait LogSink: Send + Sync { fn line(&self, line: String); fn truncated(&self, limit_bytes: usize, limit_lines: usize); }`. Its doc says it must not block on a long-lived host, and that it runs on the worker that runs the guest.
  - `CappedLogPipe::new(capacity: usize, max_lines: usize, sink: Option<Arc<dyn LogSink>>) -> Self`. Clones share the state and the sink.
  - `pub(crate) fn finish(&self)`: idempotent; sends the tail if the pipe is not closed.
  - Private state: `struct PipeState { buf: Vec<u8>, truncated: bool, line_start: usize, emitted: usize, closed: bool }` replacing the tuple. `logs()` reads `buf`/`truncated` as before.
  - Private `fn tail(state: &PipeState, max_lines: usize) -> Option<String>`, per the design's **The tail**.

- [ ] **Step 1: Write the failing tests** in `log_pipe.rs` `mod tests`. Use a `Recorder` sink: `Mutex<Vec<Sent>>` with `enum Sent { Line(String), Cut(usize, usize) }`. Use a helper `streamed(capacity, max_lines, writes, finish: bool) -> (Vec<Sent>, (Vec<String>, bool))`, which returns the sink's record and `pipe.logs()`.
  - `a_line_split_across_writes_is_sent_once_whole`: writes `b"hel"`, `b"lo\n"` → `[Line("hello")]` after the second write, nothing after the first.
  - `crlf_is_one_break_and_a_tails_bare_cr_is_kept`: `b"a\r\nb\n\r"` then finish → `[Line("a"), Line("b"), Line("\r")]`, equal to `logs().0`.
  - `the_tail_is_sent_by_finish_not_before`: `b"a\nb"` → `[Line("a")]` before finish, `[Line("a"), Line("b")]` after.
  - `finish_twice_sends_once`.
  - `the_line_cap_sends_the_cut_once_the_next_byte_arrives`: `max_lines = 2`. Writes `b"a\nb\n"` → two lines, no cut. Then `b"c"` → `Cut(capacity, 2)`. Then finish → no more sends.
  - `exactly_max_lines_lines_is_not_a_cut`: `max_lines = 2`, `b"a\nb\n"`, finish → no `Cut`, and `logs().1 == false`.
  - `max_lines_zero_sends_only_the_cut`: `b"a\n"` → `[Cut(..)]`.
  - `the_byte_cap_sends_the_kept_tail_then_the_cut_at_the_cut`: capacity 8, writes `b"1234\n"`, `b"5678\n9"` → `[Line("1234"), Line("567"), Cut(8, max)]` before finish. Finish adds nothing.
  - `a_cut_mid_codepoint_sends_no_replacement_character`: capacity 4, `"ab€"` → `[Line("ab"), Cut(..)]`.
  - `bytes_past_the_byte_cap_are_never_sent`: capacity 4, `b"abcd"`, then `b"\nxyz\n"` → `[Line("abcd"), Cut(..)]` only.
  - `no_sink_sends_nothing`: `new(.., None)` with writes and finish does not panic, and `logs()` is as before.
  - `a_sink_that_reads_the_pipe_does_not_deadlock`: the sink holds a clone of the pipe and calls `logs()` in both `line` and `truncated`. It drives three sends: a line from `append`, a byte-cap cut (capacity 4, `b"ab\ncdef"` → line, tail, cut), and, on a second pipe, a `finish` tail (`b"x"`). It runs on a spawned thread and the test waits with `mpsc::Receiver::recv_timeout(5 s)`, so a regression fails instead of hanging.
  - Every existing test keeps passing through `new(capacity, max_lines, None)`.

- [ ] **Step 2: Write the equality proptest** `streamed_lines_equal_logs` (the `proptest!` macro, `proptest.workspace` is already a dev-dependency).
  - Strategy: `bytes in vec(prop_oneof![Just(b'\n'), Just(b'\r'), any::<u8>(), Just(0xE2), Just(0x82), Just(0xAC)], 0..64)`, split points `vec(0..64usize, 0..8)`, `capacity in 0..48usize`, `max_lines in 0..6usize`.
  - Apply the writes, then call `finish()`, then compare. Assertion: the `Line`s sent equal `logs().0`; exactly one `Cut` was sent iff `logs().1`; any `Cut` is the last item.
  - `ProptestConfig::with_cases(2048)`.

- [ ] **Step 3: Run and watch them fail**
  Run: `cargo nextest run -p gecko-engine --no-default-features --lib log_pipe`
  Expected: compile failure (`new` takes 2 arguments, no `finish`, no `LogSink`).

- [ ] **Step 4: Implement** per the design's §`CappedLogPipe`.
  - `append` records `old_len`, keeps bytes as today, and returns early when there is no sink or the pipe is `closed`.
  - It scans only `buf[old_len..]`, and only while `emitted < max_lines`.
  - It strips one `\r` before a `\n`, decodes with `String::from_utf8_lossy(..).into_owned()`, and pushes into a local `Vec<String>`.
  - The cut is final when `truncated || (emitted == max_lines && buf.len() > line_start)`. Then it pushes `tail()` if `Some`, sets `closed`, and sets a local `cut = true`.
  - It drops the guard, sends the lines in order, then `truncated(self.capacity, self.max_lines)` if `cut`.
  - `finish` locks: if `closed`, return. Else set `closed`, take `tail()`, drop the guard, send it.
  - The struct doc says writes are assumed serial (one guest thread).

- [ ] **Step 5: Run the tests**
  Run: `cargo nextest run -p gecko-engine --no-default-features --lib log_pipe`
  Expected: PASS, the proptest included.

- [ ] **Step 6: Mutation checks.** Revert each change after its check, and record each red test in the SDD progress file.
  - (a) Send the cut before the tail in `append` → `the_byte_cap_sends_the_kept_tail_then_the_cut_at_the_cut` red.
  - (b) Strip `\r` in `tail` → `crlf_is_one_break_and_a_tails_bare_cr_is_kept` red.
  - (c) Drop the `emitted == max_lines && buf.len() > line_start` clause → `the_line_cap_sends_the_cut_once_the_next_byte_arrives` red.
  - (d) Set `line_start = old_len` at the start of each `append` (forgetting a partial line's head) → `a_line_split_across_writes_is_sent_once_whole` red.
  - (e) Make `tail()` always return `None` → `the_tail_is_sent_by_finish_not_before` and the proptest red.

- [ ] **Step 7: Commit**
  ```bash
  git add core/gecko-engine/src/sandbox/log_pipe.rs core/gecko-engine/src/sandbox/mod.rs core/gecko-engine/src/sandbox/wasm_executor.rs
  git commit -m "feat(engine): the guest's log pipe streams complete lines to a sink"
  ```

### Task 2: The sink through `SandboxRun`, `PlaybookRun` and the executor

**Files:**
- Modify: `core/gecko-engine/src/sandbox/wasm_executor.rs` (`SandboxRun` `:83-102` and its derive, destructure `:531-538`, pipe construction `:606`)
- Modify: `core/gecko-engine/src/pipeline.rs` (`PlaybookRun` `:27+` and its derive, pass-through `:117-124`)
- Modify (add `logs: None`): every `SandboxRun {` / `PlaybookRun {` literal: `core/gecko-engine/src/sandbox/{wasm_executor,wasm_pool}.rs`, `core/gecko-engine/tests/{wasm_tests,pipeline_tests}.rs`, `gecko-bin/tests/{mem_recall_e2e_test,sandbox_test}.rs`, `gecko-runtime/src/ops/run.rs:613` (`None` until Task 3). Expected counts: `wasm_tests.rs` 10, `wasm_executor.rs` tests 5, `wasm_pool.rs` 1, `pipeline.rs` 1, `pipeline_tests.rs` 2, `mem_recall_e2e_test.rs` 8, `sandbox_test.rs` 1, `run.rs` 1. List them with `grep -rn 'SandboxRun {\|PlaybookRun {' --include='*.rs' core gecko-bin gecko-runtime` (never `.worktrees/` or `target/`).
- Test: `core/gecko-engine/tests/wasm_tests.rs`

**Interfaces:**
- Consumes: Task 1's `LogSink`, `CappedLogPipe::new(.., Some(sink))`, `finish()`.
- Produces: `SandboxRun.logs` / `PlaybookRun.logs: Option<&'a Arc<dyn LogSink>>`, plus a manual `impl fmt::Debug` for each that prints `logs` as `&self.logs.is_some()` and every other field as the derive did. Both stay `Clone, Copy`.

- [ ] **Step 1: Write the failing tests** in `wasm_tests.rs`. They use the real guest, through the file's existing `WasmExecutor` setup (see `eval_with_timeout`, `:138`).
  - Add a test sink `struct Watch { lines: Mutex<Vec<String>>, cut: AtomicBool, cancel: Arc<RunCancel>, on_line: bool }`, local to the test file. It records each line and the cut. It calls `cancel.request()` on its first line when `on_line` is set, and on `truncated` otherwise.
  - `a_line_reaches_the_sink_while_the_guest_runs`: code `console.log("up"); while (true) {}`, `timeout_ms: Some(30_000)`. The sink requests the run's `RunCancel` when it gets `"up"`. Assert the failure message is `"the run was cancelled"` (not a timeout), `cancel.stopped()`, and `result.logs == ["up"]`. No wall-clock bound: cancelled-not-timed-out is the proof.
  - `the_cut_notice_arrives_while_the_guest_runs`: code `const s = "x".repeat(1023); for (let i = 0; i < 2048; i++) console.log(s); while (true) {}`, `timeout_ms: Some(30_000)`. The sink requests cancel on `truncated`. Assert cancelled (not `Timeout`), `result.logs_truncated`, and the sink's `Line`s equal `result.logs`.
  - `a_real_runs_streamed_lines_equal_its_logs`: code `console.log("a", 1); console.log(""); console.log("é€😀"); ({})`. Assert the sink's lines equal `["a 1", "", "é€😀"]` and equal `result.logs`, with no cut.

- [ ] **Step 2: Run and watch them fail**
  Run: `cargo nextest run -p gecko-engine --no-default-features --test wasm_tests`
  Expected: compile failure (no `logs` field).

- [ ] **Step 3: Implement.**
  - Add the field and the manual `Debug` impls.
  - Construct the pipe with `logs.map(Arc::clone)`.
  - `stderr.finish()` already runs before `stderr.logs()` (Task 1). That is the single exit after `call_async`; every earlier `return` precedes the pipe's creation or any guest write.
  - `execute_playbook` forwards `run.logs`.
  - Update every literal.

- [ ] **Step 4: Run the tests**
  Run: `cargo nextest run -p gecko-engine --no-default-features --test wasm_tests` and `--lib`
  Expected: PASS.

- [ ] **Step 5: Mutation check.** Move the sends out of `append` so only `finish` sends (comment out the scan) → `a_line_reaches_the_sink_while_the_guest_runs` and `the_cut_notice_arrives_while_the_guest_runs` time out at 30 s, red. Revert.

- [ ] **Step 6: Commit**
  ```bash
  git add core/gecko-engine/src/sandbox/wasm_executor.rs core/gecko-engine/src/sandbox/wasm_pool.rs core/gecko-engine/src/pipeline.rs core/gecko-engine/tests/wasm_tests.rs core/gecko-engine/tests/pipeline_tests.rs gecko-bin/tests/mem_recall_e2e_test.rs gecko-bin/tests/sandbox_test.rs gecko-runtime/src/ops/run.rs
  git commit -m "feat(engine): a run's log sink hears each line while the guest runs"
  ```

### Task 3: The runtime streams through its observer

**Files:**
- Modify: `gecko-runtime/src/ops/run.rs` (`close_run` `:304-316`, `emit_logs` `:318-333` cut, new `ObserverLogSink`, `run_playbook_cancellable` `:553-651`, the `PlaybookRun` literal `:613`, tests `:953-1030`)
- Modify: `gecko-runtime/src/observer.rs` (`PlaybookLog`/`PlaybookLogsTruncated` docs `:103-111`, `Observer::event` doc `:311-313`)
- Modify: `gecko-bin/src/render.rs:60-62` (`write_log_line` doc drops "the run already finished")
- Test: `gecko-runtime/tests/playbook_logs_test.rs`, `gecko-runtime/tests/index_lock_test.rs`

**Interfaces:**
- Consumes: Task 2's `PlaybookRun.logs`; `gecko_engine::sandbox::LogSink`.
- Produces: private `struct ObserverLogSink(Arc<dyn Observer>)` with `impl LogSink`. `line` → `RuntimeEvent::PlaybookLog { line }`; `truncated(b, l)` → `PlaybookLogsTruncated { limit_bytes: b, limit_lines: l }`. Use the observer type `Database` already holds. If `self.observer` is not an `Arc<dyn Observer>`, wrap whatever it is so the sink can be `Arc<dyn LogSink>`.

- [ ] **Step 1: Write the failing tests.**
  - In `run.rs` `mod tests`, delete `a_run_closes_with_its_logs_then_its_index_note` (`close_run` no longer sees logs, so it cannot fail; the ordering is pinned on a real run below). Update `a_run_that_ends_in_an_error_still_sends_its_index_note` (`:971`) to `close_run`'s new signature.
  - Replace `emit_logs_sends_each_line_then_the_cut_for_failed_runs_too` with `the_observer_sink_maps_lines_and_the_cut`. `line("a")`, `line("b")`, `truncated(MAX_LOG_LEN, MAX_LOG_LINES)` on an `ObserverLogSink` over a `RecordingObserver` record `[PlaybookLog a, PlaybookLog b, PlaybookLogsTruncated { MAX_LOG_LEN, MAX_LOG_LINES }]`.
  - In `playbook_logs_test.rs` (live TypeDB), add the `PlaybookLog` filter helper `fn logged(events) -> Vec<String>`.
    - `a_failed_runs_streamed_lines_equal_its_logs_once`: run `fail`; `logged(events) == run.execution.logs == ["before"]`.
    - `concurrent_runs_stream_only_their_own_lines`: sync once; two `Database` handles on one runtime with two recorders; `tokio::join!` runs `say` and `fail`. Recorder 1 has logged `["hello"]`, recorder 2 `["before"]`.
    - `an_observer_that_wants_no_events_gets_no_logs`: an `Uninterested` observer (records every event, `wants_events() == false`) runs `say`; it records no `PlaybookLog`, and `run.execution.logs == ["hello"]`.
  - In `index_lock_test.rs`, change `derive.md`'s code to start with `console.log("deriving"); `. In `only_the_lock_holder_saves_and_the_other_run_says_so`, assert that in `r2`'s events the `PlaybookLog { line: "deriving" }` comes before the `IndexNotSaved`.

- [ ] **Step 2: Run and watch them fail**
  Run: `cargo nextest run -p gecko-runtime --no-default-features --lib run::tests`, then (TypeDB up) `cargo nextest run -p gecko-runtime --no-default-features -j 1 --test playbook_logs_test --test index_lock_test`
  Expected:
  - unit: compile failure (no `ObserverLogSink`);
  - `a_failed_runs_streamed_lines_equal_its_logs_once`: passes against today's code. Label it a **regression test** in the SDD progress file; Step 5's mutation (b) is what makes it fail;
  - the ordering assertion, `concurrent_runs_stream_only_their_own_lines` and `an_observer_that_wants_no_events_gets_no_logs`: pass today too. Regression tests, each pinned by a Step 5 mutation.

- [ ] **Step 3: Implement.**
  - Build `Some(Arc::new(ObserverLogSink(..)) as Arc<dyn LogSink>)` only when `self.observer.wants_events()`, and pass `logs: sink.as_ref()` in `PlaybookRun`.
  - Cut `emit_logs` and `close_run`'s `execution` parameter, keeping its `IndexNotSaved` report and updating its doc and callers. Remove the now-unused `MAX_LOG_LEN`/`MAX_LOG_LINES` import if clippy says so.
  - Docs per the design's §Docs.

- [ ] **Step 4: Run the tests**
  Same commands as Step 2, plus `cargo nextest run -p gecko-bin --no-default-features -j 1 --test mem_recall_e2e_test --test sandbox_test`.
  Expected: PASS.

- [ ] **Step 5: Mutation checks.** Revert each change after its check.
  - (a) Make `ObserverLogSink` buffer its lines and send them from `Drop`; the sink then drops after `close_run`, so the lines land after `IndexNotSaved` → the ordering assertion red.
  - (d) Cache the first run's sink in a `static OnceLock<Arc<dyn LogSink>>` and reuse it for every run → `concurrent_runs_stream_only_their_own_lines` red.
  - (e) Build the sink whatever `wants_events()` says → `an_observer_that_wants_no_events_gets_no_logs` red.
  - (b) Re-add a replay of `execution.logs` in `close_run` → `a_failed_runs_streamed_lines_equal_its_logs_once` red ("before" twice).
  - (c) Pass `logs: None` → the playbook_logs tests red.

- [ ] **Step 6: Commit**
  ```bash
  git add gecko-runtime/src/ops/run.rs gecko-runtime/src/observer.rs gecko-bin/src/render.rs gecko-runtime/tests/playbook_logs_test.rs gecko-runtime/tests/index_lock_test.rs
  git commit -m "feat(runtime): a playbook's logs reach the observer while it runs"
  ```

### Task 4: The server done-when, docs and ledger

**Files:**
- Test: `gecko-server/tests/run_jobs_test.rs`
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md:884-885`, `docs/refactor/OWED-WORK-LEDGER.md` (move N50 to **Landed since the review**, refresh the "Last reconciled" line)

**Interfaces:**
- Consumes: the file's `synced()`, `state()`, `run()`, `accepted()`, `cancel()`, `finished()`, `REMEMBER_THEN_LOOP` (which logs `"looping"` first).

- [ ] **Step 1: Write the test** `a_running_playbooks_log_reaches_its_stream_before_it_ends`. It reads the real SSE route, so it also proves the live framing end to end.
  - Start `playbooks/remember_then_loop`.
  - Open `GET /api/v0/jobs/{id}/events` through `gecko_server::app(state.clone()).oneshot(..)`, with the `Host`/`Authorization` headers `common::send` uses (`common::PORT`, `common::TOKEN`). Assert `200` and `text/event-stream`.
  - Read the body incrementally with `http_body_util::BodyExt::frame()` (not `collect()`, which waits for the stream's end). Append the data chunks to a `String` until a complete block (ending `\n\n`) has `event: progress` and `data:` JSON with `"name": "playbook_log"` and `"line": "looping"`. Bound the whole read with `tokio::time::timeout(20 s)`.
  - Then assert `state.jobs.get(&id)`'s state is `JobState::Running { .. }`.
  - Then `cancel` and `finished` → `JobState::Cancelled { .. }`.
  - Keep reading the same body to its end, under a timeout: its last block is `event: cancelled`.
  - Put a small `sse_blocks(&str) -> Vec<(String, Value)>` parser (event name, data) in the test file. `jobs_test.rs`'s `parse` (`:77-100`) is the model.
- [ ] **Step 2: Watch it fail, then pass.** Temporarily pass `logs: None` in `run_playbook_cancellable` (Task 3's wiring): FAIL, with no `playbook_log` block within 20 s. Restore it: PASS. Record this as the test's failing-first run in the SDD progress file.
  Run: `cargo nextest run -p gecko-server --no-default-features --features cyber -j 1 --test run_jobs_test a_running_playbooks_log`
- [ ] **Step 3: Docs.**
  - In `KNOWN-LIMITATIONS.md`, replace the "A playbook run's logs arrive at the end" bullet with the burst limit from the design's §What does not change, and keep the N49 cancel bullet's "logs so far" sentence true.
  - Add the ledger's Landed row: what landed, the design doc, and the pinning tests (Task 1's proptest and unit tests, Task 2's two `wasm_tests`, Task 3's runtime tests, Task 4's server test). Any test count comes from `just test-counts -p gecko-engine -p gecko-runtime -p gecko-server`.
- [ ] **Step 4: Gates.** `just openapi` leaves `git status` clean for `gecko-server/openapi.json`. `just pre-review` exits 0. With TypeDB up, `just pre-review-it` exits 0.
- [ ] **Step 5: Commit**
  ```bash
  git add gecko-server/tests/run_jobs_test.rs docs/refactor/KNOWN-LIMITATIONS.md docs/refactor/OWED-WORK-LEDGER.md
  git commit -m "test(server): a running playbook's log reaches its stream; close N50"
  ```
