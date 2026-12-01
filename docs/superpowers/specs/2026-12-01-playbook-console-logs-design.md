# N17 — A playbook's `console.log` reaches the host — Design

**Status:** Approved 2026-12-01
**Ledger:** N17 (`docs/refactor/OWED-WORK-LEDGER.md`)
**Implements:** the "host stderr pipe in `wasm_executor.rs` for playbook `console.log`" part of
Stage 2 in `2026-11-29-gecko-runtime-and-cli-json-design.md`.

## Intent

A playbook's `console.log` lines are lost. The guest writes each one to WASI stderr
(`core/js-sandbox/src/main.rs:420`), but the executor connects only stdin and stdout
(`wasm_executor.rs:392`). WASI's default stderr is a sink, so the writes succeed and the
lines are thrown away. The person debugging a playbook, and the agent that ran it, both
need those lines, and most of all when the run failed.

## Goals, non-goals, anti-goals

- **Goals:**
  - the lines reach the caller on every `RunOutcome`, whether the run succeeded or failed;
  - the CLI prints them to stderr in human mode;
  - `--json`, and later MCP and HTTP, get them in the result;
  - no guest rebuild.
- **Non-goals:**
  - lines that appear live while the run is going;
  - writing the logs to the graph's execution record;
  - a per-consumer cap. N19's `gecko-mcp` may summarize or cap further, because 1 MiB is
    a lot of an LLM's context.
- **Anti-goals:**
  - a run that fails because it logged too much;
  - logs that change a run's output, its success, or its `failure_kind`;
  - logs that are missing from a failed run.

## Approaches

1. **At the end (chosen).** A capped buffer collects stderr. When the run ends, its lines
   go on the result, and `run_playbook` sends one `RuntimeEvent` per line before it
   returns.
   - Size S.
   - A slow observer (such as a future Stage 3 SSE stream) can never stall the guest's
     stderr writes.
   - Observer events are already shaped for streaming, so going live later only means
     replacing the pipe. The observer and the DTO stay the same.
2. **Live.** The pipe calls a line callback as the guest writes.
   - The run shows progress as it happens.
   - It needs a sink passed down into `gecko-engine` and line splitting across writes.
   - It couples the guest's write path to the speed of whoever consumes the lines.
   - Rejected for now.

The first plan was wasmtime's `MemoryOutputPipe` with a capacity. That doesn't work: once the
pipe is full it refuses the write with `StreamError::Trap` (wasmtime-wasi 51
`p2/pipe.rs`), and the guest's `eprintln!` panics, so a chatty playbook would be killed by its own
logging. stdout keeps that behaviour on purpose (`FailureKind::OutputLimit`), but stderr
must not.

## Design

### The pipe (`gecko-engine`, `sandbox/`)

- `MAX_LOG_LEN = 1024 * 1024`, the same size as `MAX_RUN_ARGS_LEN`.
- `MAX_LOG_LINES = 10_000`. Without it, 1 MiB of bare newlines would become about a million
  lines, a million events and a million CLI writes. Lines past it are dropped and
  `logs_truncated` is set, the same as bytes past `MAX_LOG_LEN`.
- A small `OutputStream` with a shared buffer, `CappedLogPipe`, is wired with
  `wasi_builder.stderr(..)`.
  - It keeps bytes up to the cap.
  - It accepts every later write, drops its bytes and sets `truncated`.
  - `check_write` always reports room and `write` never fails, so the guest never sees an
    error.
- When the run ends, the buffer becomes the run's logs:
  - If it was truncated, any incomplete UTF-8 sequence at the end is removed first, so the
    last line doesn't end in U+FFFD.
  - The bytes are decoded with `String::from_utf8_lossy` and split with `str::lines()`:
    - `console.log("a\nb")` gives `["a", "b"]`;
    - `console.log()` gives `[""]`;
    - an empty buffer gives `[]`;
    - a trailing `\r` is stripped along with the `\n`.

- The logs are all of the guest's stderr, so a guest that aborts also leaves the Rust
  runtime's panic text there, for example "failed printing to stdout" on the output limit.
  It is kept: filtering it would need a guest rebuild, and on a trap it shows the cause.

### The engine result

- `ExecutionResult` gains `logs: Vec<String>` and `logs_truncated: bool`.
- Both are set on every path that ran the guest: success, script failure, timeout, trap,
  stop, output limit and invalid output.
- A `Setup` failure before the guest starts carries `[]` and `false`. That covers bad run
  settings and linking failures in the executor, and the pool's setup error
  (`wasm_pool.rs:69`).
- Serialized, both fields always appear. Deserializing uses `#[serde(default)]` on both.

### The runtime

- `ExecutionOutcome` gains the same two fields, copied by `execution_outcome`.
  - Serialized, both always appear (`"logs": []`, `"logs_truncated": false`), the same way
    `QueryOutcome`'s `"truncated": false` always appears.
  - `ExecutionOutcomeRecord` takes `#[serde(default)]` on both.
- The JSON path is `execution.logs` and `execution.logs_truncated`.
- `RuntimeEvent` gains:
  - `PlaybookLog { line: String }`;
  - `PlaybookLogsTruncated { limit_bytes: usize, limit_lines: usize }`.
- After `settle_run` returns an outcome, `run_playbook` sends one `PlaybookLog` per line,
  in order, then `PlaybookLogsTruncated` if the logs were cut.
  - This happens whether `execution.success()` is true or false.
  - It happens before `run_playbook` returns, so the CLI prints the logs before
    `Execution failed!` or the output.
- A run that ends in a `RuntimeError` produces no `RunOutcome` and sends no log events. One
  example is `TYPEDB_UNREACHABLE` from `settle_run`, whatever the script logged. Every
  failure that is an `ExecutionOutcome` carries its logs.

### The CLI

`CliObserver` prints each `PlaybookLog` to stderr. Every control character except tab
is shown escaped, because the playbook is untrusted and must not drive the terminal or
forge a line. The run summary's `Output:` and `Error:` lines are escaped the same way. It prints `PlaybookLogsTruncated` to stderr as
`… (logs truncated: a run keeps at most 1 MiB and 10000 lines)`. A write to a closed stderr
drops the line and never panics. Under `--json` the observer is `NoopObserver`, and the
lines are only in the JSON, unescaped.

## Tests

Each is watched failing first.

- **Engine:**
  - `console_log_lines_reach_the_result`;
  - `an_embedded_newline_splits_and_an_empty_log_is_one_empty_line`;
  - `a_run_with_no_logs_has_none`;
  - `logs_past_the_cap_are_dropped_and_the_run_still_succeeds` (the guest logs more than
    1 MiB, then returns its output);
  - `a_cut_mid_codepoint_leaves_no_replacement_character` (on the pipe directly);
  - `a_timed_out_run_keeps_its_logs`;
  - `a_thrown_error_keeps_its_logs`.
- **Runtime:**
  - `execution_outcome_carries_logs`;
  - the JSON shape always has `logs` and `logs_truncated`;
  - a record without them deserializes with the defaults;
  - `run_playbook` sends `PlaybookLog` events in order, for a failed run as well as a
    successful one.
- **CLI:**
  - a human-mode run prints the lines on stderr, not stdout, with a failing run's lines
    before `Execution failed!`;
  - `--json` has `execution.logs`, and stderr carries none of the lines.

## Left to the builder

- The pipe's name and file.
- Whether the line splitting is a function on the pipe or on `ExecutionResult`.
- The variant field names, if clearer ones fit `RuntimeEvent`'s style.
