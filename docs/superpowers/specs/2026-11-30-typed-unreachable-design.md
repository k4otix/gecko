# A lost TypeDB server is reported as `TYPEDB_UNREACHABLE` (N15)

Ledger row: **N15** in `docs/refactor/OWED-WORK-LEDGER.md`. Size S.

## Intent

A host that keeps a `GeckoRuntime` across runs, first the Stage 2 MCP server, branches on the
error code. When TypeDB goes away during a graph read or write, that host must get
`TYPEDB_UNREACHABLE` (with the `gecko up` hint in orchestrated mode), the same code it gets
when TypeDB is down before the operation starts. Today it gets `STORAGE_ERROR` from
`sync-sensors` and from index reconciliation. From a run it gets an ordinary playbook
failure, or even a success when the script caught the host call's exception.

## Goals

- A lost server inside any `RouterGraphStore` operation becomes
  `EpistemicError::Unreachable`, and the runtime maps it to `RuntimeError::TypeDbUnreachable`.
- A run whose graph store lost the server returns `Err(TYPEDB_UNREACHABLE)`, whatever the
  script did with the error. The script stops at the failing host call.

## Non-goals

- Credential and configuration failures (`DbError::Auth`, `DbError::ConnectionConfig`) met
  inside a graph operation keep today's `Storage` text. They never get the `gecko up` hint.
- No retry and no reconnect within a run. A run's `GraphHandle` holds a lease on the driver it
  began with, so a run cannot recover from a lost server; the client retries the run.
- No undo of what a run committed before the loss. Each host call commits on its own, as it
  does when a run times out.

## Anti-goals

- Matching on error text to recognize a lost server.
- Changing the `ExtensionCallback` signature that every extension bridge implements.

## Approaches

1. **Record, then check after the run.** The smallest change. A script that catches the error
   keeps running against a dead lease, possibly until `timeout_ms`, and a script that then
   reports success is logged as recorded before the run is turned into an error.
2. **Record, and stop the script at the failing call.** *Picked.* The same record, plus a stop
   flag the sandbox checks after each host call. No guest code runs after the loss, no time is
   spent, and the pipeline sees a failed execution, so nothing is recorded.
3. **Mark the error text and look for it.** Rejected: it is string matching, and an extension
   that rewords or wraps the error silently breaks it.

## Design

- **`EpistemicError::Unreachable(String)`** in `gecko-extension-api`, documented in one sentence:
  the graph server could not be reached. Implementers that match `EpistemicError`
  exhaustively gain an arm.
- **One mapper in `RouterGraphStore`** turns a `DbError` into an `EpistemicError`: `Unreachable`
  becomes `EpistemicError::Unreachable` carrying the variant's own message, not its `Display`
  (which prefixes `TypeDB connection error:`, and would repeat when the runtime rebuilds a
  `DbError::Unreachable` from it); every other class becomes `Storage` as today. A
  driver error is first classified with the handle's `connection_failure`. All six places that
  flatten an error use it: the lazy `handle()`, `begin_write`, `commit`, both `begin_read`s, and
  `GraphOpError::into_error_on`.
- **The store records the first lost-server error.** `RouterGraphStore` holds the first
  `DbError::Unreachable` it maps in a `Mutex<Option<DbError>>`, set only when empty (`DbError` is
  not `Clone`, and the runtime needs to own it) and, when given one, raises a stop flag. It exposes the record
  with a `take_unreachable()`-style accessor.
- **The stop flag rides on the run.** `PlaybookRun` and `SandboxRun` gain
  `stop: Option<&'a Arc<AtomicBool>>`, so both stay `Copy` and existing callers pass `None`. The
  executor clones it into `ExecutorCtx`. `host_call_extension` checks it right after the
  callback returns and, when raised, returns a trap. The run unwinds as a failed execution, so
  `execute_playbook` records nothing.
- **`run_playbook` checks the store first.** After `execute_playbook` returns, and before it
  looks at the outcome or its `FailureKind`, it takes the store's record. A recorded loss
  returns `self.inner.db_error(DbError::Unreachable(..), context)`, whose context names the
  concept and the run id, so a client can find what the run committed before the loss. This
  also covers a host call that crosses `timeout_ms`.
- **The runtime maps the new variant once.** Where it turns an `EpistemicError` into a
  `RuntimeError` (`storage_error`, used by reconciliation, and the sensor-check path through
  `SensorError::GraphRead`), `EpistemicError::Unreachable(msg)` goes through `db_error` with
  `DbError::Unreachable(msg)`, so the mode's hint applies.

## Tests (each watched failing first)

- The mapper: `DbError::Unreachable` → `EpistemicError::Unreachable`; `Auth`, `ConnectionConfig`
  and others → `Storage`.
- The store records only the first loss and raises the flag; a non-loss error records nothing.
- The executor: a raised flag after a host call traps the guest, and the script's later code
  does not run (a guest test whose script catches the error and would print success).
- The runtime: `storage_error`/the sensor path map `Unreachable` to `TypeDbUnreachable`; a run
  whose store recorded a loss is `Err(TypeDbUnreachable)` even when the script caught the error.
- Live, with `connection_test.rs`'s `Relay`: take a `GraphHandle` through the relay, build
  `RouterGraphStore::from_handle`, `cut()` the relay, then drive the store directly, plus
  `sensors::check_attack` and `MemWriter::reconcile_index` over it. This proves the real
  driver error becomes `EpistemicError::Unreachable`, is recorded and raises the flag, with no
  timing race. (Observer events fire before the run's `graph_handle()`, so cutting on one would
  not land mid-operation.)
- In process: a run whose script catches the failing host call's error is stopped at that call
  and returns `Err(TypeDbUnreachable)`, with a bridge that reports a loss.

## Left to the builder

- Names (`take_unreachable`, the trap's message).
- Whether `SensorError::GraphRead` keeps its `EpistemicError` and the runtime matches through
  it, or the sensor path converts earlier.
- Ledger: move N15 to Landed with its tests, and update the KNOWN-LIMITATIONS section on a
  long-lived host if it mentions the wrong code.
