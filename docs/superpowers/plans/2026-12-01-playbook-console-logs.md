# N17 — Playbook `console.log` Reaches the Host — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A playbook's `console.log` lines are returned on every `RunOutcome` as
`execution.logs`, and the CLI prints them to stderr in human mode.

**Architecture:**
- `gecko-engine`: a capped, never-failing WASI stderr pipe collects the guest's log lines.
  `ExecutionResult` carries them on every run that started the guest.
- `gecko-runtime`: copies them onto `ExecutionOutcome` and sends one `RuntimeEvent` per line
  before `run_playbook` returns.
- `gecko-bin`: `CliObserver` prints those events to stderr.

**Tech Stack:** Rust, wasmtime 51 / wasmtime-wasi 51 (`StdoutStream`, p2 `OutputStream`), serde,
TypeDB 3.15 (live tests only).

**Spec:** `docs/superpowers/specs/2026-12-01-playbook-console-logs-design.md`

## Global Constraints

- `MAX_LOG_LEN = 1024 * 1024`. Bytes past it are dropped and `logs_truncated` is set. A write
  to the pipe never fails, and the pipe never refuses one.
- No guest rebuild: `core/js-sandbox` and `quickjs.wasm` are not touched.
- Lines come from `String::from_utf8_lossy` and then `str::lines()`. When the logs were cut, any
  incomplete trailing UTF-8 sequence is removed first.
- Logs never change a run's `output`, `success`, `failure_kind` or error.
- The logs are everything the guest wrote to stderr. That includes the Rust runtime's panic
  text when the guest aborts, for example "failed printing to stdout" on the output limit. It
  is not filtered: filtering would need a guest rebuild, and on a trap it is the clue to the
  cause. Tests on a trapped run assert on the leading lines only.
- A log of only newlines can be about 1 Mi entries, each with its own event and CLI line. That
  is accepted, because it stays bounded by the cap. There is no separate line-count cap.
- `RuntimeEvent` derives only `Debug` and `Clone`, so event assertions use `matches!(.., RuntimeEvent::PlaybookLog { line } if line == "..")`.
- Every result of a run that called `_start` carries its logs. A `Setup` failure before `_start`
  carries `[]` and `false`.
- Serialization always emits `logs` and `logs_truncated`. Deserialization defaults both
  (`#[serde(default)]`). This holds on both `ExecutionResult` and `ExecutionOutcome`.
- `run_playbook` sends the events for a failed run as well as a successful one, before it
  returns. A `RuntimeError` return sends none.
- Under `--json`, no log line appears on stderr.
- `gecko-runtime` keeps `#![deny(clippy::print_stdout, clippy::print_stderr)]`.
- Comments are greenfield, per CLAUDE.md.
- Gates:
  - `cargo fmt --all -- --check`;
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`, once as written and once with `--features cyber`;
  - `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`.

## Review Focus

These are input classes no task's spec-named tests cover. Each line has its pinning test added
to the task that owns it.

1. **One write that spans the cap.** A single write that crosses the cap keeps the bytes up to
   the cap exactly and sets truncated. It doesn't drop the whole write.
   - Pinned by Task 1: `a_write_spanning_the_cap_keeps_its_head`.
2. **Invalid UTF-8 in the middle of the logs** (not at a cut). It decodes lossily to U+FFFD and
   is kept. It is never dropped and never fails the run.
   - Pinned by Task 1: `invalid_bytes_mid_log_decode_lossily`.
3. **A guest that hit the stdout `OutputLimit`.** It still returns the lines it logged before
   that.
   - Pinned by Task 2: `an_output_limit_run_keeps_its_logs`.
4. **Logs and output are separate.** A `console.log` of JSON text never becomes the run's
   output, and the output's one line never shows up in the logs.
   - Pinned by Task 2: `logs_never_mix_with_output`.
5. **A failed run's events are sent before the return.** That is what lets the CLI print them
   ahead of `Execution failed!`.
   - The order of events is pinned by Task 3's `emit_logs` unit test.
   - That `run_playbook` calls it before returning, for a failed run too, is pinned only by
     the live test (Tier 2).
   - The CLI writes logs to stderr and `Execution failed!` to stdout. A captured `Output`
     cannot order the two streams, so the CLI test checks only which stream each line lands
     on.

---

### Task 1: The capped log pipe

**Files:**
- Create: `core/gecko-engine/src/sandbox/log_pipe.rs`
- Modify: `core/gecko-engine/src/sandbox/mod.rs` (add `mod log_pipe;` and re-export `MAX_LOG_LEN`)
- Modify: `core/gecko-engine/Cargo.toml`, adding `bytes = "1"`, and `Cargo.lock`. `OutputStream::write` takes `bytes::Bytes`, and `wasmtime-wasi` does not re-export it.

**Interfaces:**
- Produces:
  - `pub const MAX_LOG_LEN: usize = 1024 * 1024;`
  - `#[derive(Clone)] pub(crate) struct CappedLogPipe`, built with `CappedLogPipe::new(capacity: usize)`. Clones share one buffer.
  - `CappedLogPipe::logs(&self) -> (Vec<String>, bool)`, returning the lines and whether they were cut.
  - `CappedLogPipe` implements `wasmtime_wasi::cli::StdoutStream` and `IsTerminal`, so it can be passed to `WasiCtxBuilder::stderr`.

- [ ] **Step 1: Write the failing tests** in `log_pipe.rs`'s `#[cfg(test)] mod tests`. They write through the pipe's `p2::OutputStream` (`write(Bytes)`) the way WASI does.
  - `lines_split_on_newlines`: writing `"a\nb\n"` gives `(vec!["a","b"], false)`.
  - `an_empty_log_is_one_empty_line`: writing `"\n"` gives `vec![""]`.
  - `a_pipe_never_written_has_no_lines`: gives `(vec![], false)`.
  - `crlf_is_one_line_break`: writing `"a\r\nb"` gives `vec!["a","b"]`.
  - `writes_past_the_cap_are_dropped_and_never_refused`:
    - with capacity 8, write `"1234\n"` and then `"5678\n9"`;
    - every `write` returns `Ok` and `check_write` stays `Ok(n)` with `n > 0`;
    - the result is `(vec!["1234","567"], true)`.
  - `a_write_spanning_the_cap_keeps_its_head`: with capacity 4, writing `"abcdef"` gives `(vec!["abcd"], true)`.
  - `a_cut_mid_codepoint_leaves_no_replacement_character`:
    - with capacity 4, write `"ab€"` (`€` is 3 bytes, so the cut lands inside it);
    - the result is `(vec!["ab"], true)` and contains no `'\u{FFFD}'`.
  - `invalid_bytes_mid_log_decode_lossily`: an uncut write of `b"a\xffb\n"` gives `(vec!["a\u{FFFD}b"], false)`.

- [ ] **Step 2: Run to verify failure**
  - Run: `cargo test -p gecko-engine --no-default-features --lib log_pipe`
  - Expected: compile failure, because `CappedLogPipe` is not defined.

- [ ] **Step 3: Implement `CappedLogPipe`**
  - Use the set of impls `MemoryOutputPipe` has (wasmtime-wasi 51 `p2/pipe.rs`): `OutputStream`, `Pollable` and `AsyncWrite`. Add `StdoutStream` and `IsTerminal` (returning `false`). In `StdoutStream`, `async_stream` (required) and `p2_stream` (overridden) both return a boxed clone. WASI p1 reaches stderr only through `p2_stream`. Imports: `wasmtime_wasi::p2::{OutputStream, Pollable, StreamResult}` and `wasmtime_wasi::cli::{StdoutStream, IsTerminal}`.
  - The shared state is `Arc<Mutex<(Vec<u8>, bool)>>`. Lock it with `.unwrap_or_else(|e| e.into_inner())`.
  - `write` appends `min(len, cap - buf.len())` bytes. When it can't take all of them it sets truncated, and it always returns `Ok(())`.
  - `check_write` always returns `Ok(64 * 1024)`.
  - `AsyncWrite::poll_write` goes through the same capped-append helper as `write`, then returns `Ready(Ok(buf.len()))`.
  - `logs()`:
    - when truncated, drops an incomplete trailing UTF-8 sequence: from the end, step back over at most 3 continuation bytes (`0b10xx_xxxx`) to a lead byte, and cut at that lead when the sequence it starts is longer than the bytes left after it;
    - then decodes lossily and collects `lines()` into owned strings.

- [ ] **Step 4: Run to verify pass**
  - Run: the same command as Step 2.
  - Expected: all 8 tests pass.

- [ ] **Step 5: Commit**
  ```bash
  git add core/gecko-engine/src/sandbox/log_pipe.rs core/gecko-engine/src/sandbox/mod.rs core/gecko-engine/Cargo.toml Cargo.lock
  git commit -m "A capped stderr pipe that never refuses the guest's write"
  ```

### Task 2: Logs on `ExecutionResult`, collected by the executor

**Files:**
- Modify: `core/gecko-engine/src/sandbox/engine.rs` (`ExecutionResult`, `ExecutionRecord`, `ExecutionRecordRef`, and the `TryFrom`)
- Modify: `core/gecko-engine/src/sandbox/wasm_executor.rs` (`evaluate`, which connects stderr; and its tests)
- Modify: `docs/refactor/guest-wasm.md` ("Run output": `console.log` writes to stderr, which the host returns as the run's logs, capped at 1 MiB)

**Interfaces:**
- Consumes: Task 1's `CappedLogPipe` and `MAX_LOG_LEN`.
- Produces:
  - `ExecutionResult` gains `pub logs: Vec<String>` and `pub logs_truncated: bool`. `succeeded` and `failed` set them to `vec![]` and `false`.
  - `ExecutionResult::with_logs(self, logs: Vec<String>, truncated: bool) -> Self`.
  - Serialized, the result carries `"logs"` and `"logs_truncated"`, after `failure_kind`.

- [ ] **Step 1: Write the failing tests.** The engine tests go in `engine.rs` and the executor tests in `wasm_executor.rs`. Executor tests use the existing `evaluate_with`.
  - `engine.rs`, `a_result_serializes_its_logs_and_defaults_them_when_absent`:
    - `succeeded(json!(1), 1).with_logs(vec!["x".into()], true)` round-trips, and its JSON has `"logs":["x"]` and `"logs_truncated":true`;
    - JSON without either key deserializes to `logs == []` and `!logs_truncated`.
  - `wasm_executor.rs`:
    - `console_log_lines_reach_the_result`: `console.log("one"); console.log("two", 2); ({ok: true})` gives logs `["one", "two 2"]`, succeeds, and its output is `{"ok": true}`.
    - `an_embedded_newline_splits_and_an_empty_log_is_one_empty_line`: `console.log("a\nb"); console.log(); 1` gives `["a","b",""]`.
    - `a_run_with_no_logs_has_none`: `1` gives `[]` and `false`.
    - `logs_past_the_cap_are_dropped_and_the_run_still_succeeds`:
      - the script is `for (let i = 0; i < 20000; i++) console.log("x".repeat(100)); ({done: true})`;
      - it succeeds, its output is `{"done": true}`, and `logs_truncated` is true;
      - the joined length of `logs` is `<= MAX_LOG_LEN`.
    - `a_timed_out_run_keeps_its_logs`: `console.log("before"); while (true) {}` with `Some(200)` fails as `Timeout`, with logs `["before"]`.
    - `a_thrown_error_keeps_its_logs`: `console.log("before"); throw new Error("boom")` fails and has logs `["before"]`.
    - `an_output_limit_run_keeps_its_logs`: `console.log("before"); "x".repeat(11 * 1024 * 1024)` fails as `OutputLimit`. Its `logs[0] == "before"`, and some line contains `failed printing to stdout`: the guest's abort text is kept, per Global Constraints.
    - `logs_never_mix_with_output`: `console.log('{"a":1}'); ({b: 2})` has output `{"b": 2}` and logs `['{"a":1}']`.
    - `a_setup_failure_has_no_logs`: `Some(0)` as the timeout fails as `Setup`, with `[]` and `false`.

- [ ] **Step 2: Run to verify failure**
  - Run: `cargo test -p gecko-engine --no-default-features --lib sandbox::`
  - Expected: compile failure on `with_logs` and `logs`.

- [ ] **Step 3: Implement**
  - **Fields and serialization.** Add the fields, `with_logs`, and the record fields: `#[serde(default)]` on `ExecutionRecord`, always present on `ExecutionRecordRef`.
  - **Pinned strings.** Update the pinned strings in `engine.rs`'s `execution_result_wire_format_is_pinned_and_roundtrips` (about `:207` and `:216`): each gains `,"logs":[],"logs_truncated":false` after `failure_kind`. Also update the `ExecutionResult` doc comment ("It serializes as …").
  - **The pipe.** In `evaluate`, create `CappedLogPipe::new(MAX_LOG_LEN)` next to `stdout` and pass a clone to `wasi_builder.stderr(..)`.
  - **Which returns carry logs.** Every return from the `start_func.call_async` arm onward chains `.with_logs(..)` from `pipe.logs()`: timeout, stop, output limit, trap and the parsed result. Earlier `fail(..)` returns stay without logs.

- [ ] **Step 4: Run to verify pass**
  - Run: the same command as Step 2, then `cargo test -p gecko-engine --no-default-features --lib`.
  - Expected: the new tests pass and the crate's lib tests are green.

- [ ] **Step 5: Commit**
  ```bash
  git add core/gecko-engine/src/sandbox/engine.rs core/gecko-engine/src/sandbox/wasm_executor.rs docs/refactor/guest-wasm.md
  git commit -m "The executor returns a run's console.log lines, success or failure"
  ```

### Task 3: Logs on `ExecutionOutcome`, events, and the CLI

**Files:**
- Modify: `gecko-runtime/src/ops/run.rs`:
  - `ExecutionOutcome`, its record and view;
  - `execution_outcome`;
  - `run_playbook`;
  - a new `fn emit_logs(observer: &dyn Observer, execution: &ExecutionOutcome)`.
- Modify: `gecko-runtime/src/observer.rs` (the two variants)
- Modify: `gecko-bin/src/render.rs` (`CliObserver`)
- Create: `gecko-runtime/tests/playbook_logs_test.rs`, live TypeDB, modelled on `builder_test.rs`'s `unique` and `Cleanup` helpers and its bundle writer.
- Modify: `gecko-bin/tests/run_args_cli_test.rs` (two CLI tests)
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (N17 moves to Landed with its tests, and "Last reconciled" is updated)

**Interfaces:**
- Consumes: Task 2's `ExecutionResult.logs` and `.logs_truncated`, and `gecko_engine::sandbox::MAX_LOG_LEN`.
- Produces:
  - `ExecutionOutcome`:
    - gains `pub logs: Vec<String>` and `pub logs_truncated: bool`;
    - `succeeded` and `failed` set `[]` and `false`;
    - `with_logs(self, logs: Vec<String>, truncated: bool) -> Self`.
  - The view serializes `logs` and `logs_truncated` always, after `duration_ms` and before `failure`.
  - `RuntimeEvent::PlaybookLog { line: String }`.
  - `RuntimeEvent::PlaybookLogsTruncated { limit_bytes: usize }`.

- [ ] **Step 1: Write the failing tests**
  - **`run.rs` unit tests:**
    - `execution_outcome_carries_logs`: `execution_outcome(ExecutionResult::failed(..).with_logs(vec!["a".into()], true))` has `logs == ["a"]` and `logs_truncated`.
    - Existing pinned shapes gain `"logs":[],"logs_truncated":false` after `duration_ms`. These are `assert_shape` at about `run.rs:766`, `ok_text` and `bad_text` at about `:779` and `:789`, and the borrowed wire-format test at about `:882`. Also update the `ExecutionOutcome` doc comment ("It serializes as …") and `CliObserver`'s doc in `render.rs` (about `:41`) to mention playbook logs on stderr.
    - `an_outcome_always_serializes_its_logs` (if the updated `:779`/`:882` pins already cover it, fold its deserialize-defaults half into them instead):
      - a plain `succeeded(json!(1), 1)` serializes to exactly `{"success":true,"output":1,"duration_ms":1,"logs":[],"logs_truncated":false}`;
      - `{"success":true,"output":1,"duration_ms":1}` deserializes with empty logs.
    - Update the existing failed-outcome `starts_with` assertion to `{"success":false,"output":null,"duration_ms":9,"logs":[],"logs_truncated":false,"failure":{`.
  - **`emit_logs` unit test,** `emit_logs_sends_each_line_then_the_cut_for_failed_runs_too`. For a failed outcome with `["a","b"]` and truncated, a `RecordingObserver` sees:
    - `PlaybookLog{"a"}`;
    - `PlaybookLog{"b"}`;
    - `PlaybookLogsTruncated{limit_bytes: MAX_LOG_LEN}`.

    An untruncated outcome with no logs sends no events.
  - **Live,** `playbook_logs_test.rs`. `RecordingObserver` is `cfg(test) pub(crate)`, so define a local `Recorder(Mutex<Vec<RuntimeEvent>>)` that implements `gecko_runtime::Observer`, and attach it with `Database::with_observer`:
    - `a_run_returns_and_announces_its_logs`: a `log.md` playbook does `console.log("hello"); ({ok: true})`. The `RecordingObserver` events end with `PlaybookLog{"hello"}`, and `run.execution.logs == ["hello"]`.
    - `a_failed_run_returns_and_announces_its_logs`: a `fail.md` playbook does `console.log("before"); throw new Error("boom")`. The run is `Ok` with `!success()`, its logs are `["before"]`, and the events end with `PlaybookLog{"before"}`.
  - **CLI,** `run_args_cli_test.rs`:
    - `a_failed_run_prints_its_logs_on_stderr`: a playbook does `console.log("trace-line"); throw new Error("boom")`. Human-mode stderr contains `trace-line`, stdout doesn't, and stdout contains `Execution failed!`. The cross-stream order the spec names can't be observed in a captured `Output`; the live runtime test stands in for it. This is a ledgered deviation.
    - `a_successful_run_prints_its_logs_on_stderr`: `console.log("ok-line"); ({ok: true})`. stderr contains `ok-line`, and stdout contains `Execution successful!` and not `ok-line`.
    - `json_mode_returns_logs_and_keeps_them_off_stderr`: the same playbook with `--json` gives `execution.logs == ["trace-line"]` and `execution.logs_truncated == false`, and stderr doesn't contain `trace-line`.

- [ ] **Step 2: Run to verify failure**
  - Run: `cargo test -p gecko-runtime --no-default-features --lib ops::run`
  - Expected: compile failure on `with_logs` and the variants.

- [ ] **Step 3: Implement**
  - **Outcome fields.** Add them, `with_logs`, and the serde fields: `#[serde(default)]` on the record, always present on the view.
  - **`execution_outcome`** copies the logs from the engine result.
  - **`emit_logs`** sends the events in order.
  - **`run_playbook`** calls `emit_logs(&*self.observer, &execution)` on the converted outcome, after `settle_run` returns `Ok` and before `Ok(RunOutcome { .. })`.
  - **`CliObserver`** prints:
    - `PlaybookLog` with `eprintln!("{line}")`;
    - `PlaybookLogsTruncated` with `eprintln!("… (logs truncated at {} MiB)", limit_bytes / (1024 * 1024))`.

- [ ] **Step 4: Run to verify pass**
  - Run:
    - `cargo test -p gecko-runtime --no-default-features --lib ops::run`;
    - `cargo test -p gecko-runtime --no-default-features --test playbook_logs_test -- --test-threads=1`;
    - `cargo test -p gecko-bin --no-default-features --test run_args_cli_test -- --test-threads=1`.
  - Expected: all pass.

- [ ] **Step 5: Gates and full suite.** Run the Global Constraints gates.
  - Expected: fmt and both clippy runs are clean, and nextest passes with 0 failures.

- [ ] **Step 6: Commit**
  ```bash
  git add gecko-runtime/src/ops/run.rs gecko-runtime/src/observer.rs gecko-bin/src/render.rs \
    gecko-runtime/tests/playbook_logs_test.rs gecko-bin/tests/run_args_cli_test.rs docs/refactor/OWED-WORK-LEDGER.md
  git commit -m "Run outcomes carry and announce playbook logs; the CLI prints them to stderr"
  ```
