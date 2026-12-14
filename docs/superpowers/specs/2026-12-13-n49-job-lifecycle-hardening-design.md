# N49: `gecko-server` job lifecycle hardening

Ledger row: **N49** in `docs/refactor/OWED-WORK-LEDGER.md`. Spec review:
`.superpowers/sdd/N49/` (r1 Needs the user's ruling; six findings folded in below, three
rulings recorded).

## Problem

Three gaps in the job store, to close before Studio drives syncs, fetches and runs over
`/jobs`:

1. **Drain race.** `begin_draining` (`gecko-server/src/jobs/store.rs:250-252`) only makes
   `create` refuse. A playbook run queued on `state.runs` is still woken when another run
   frees its permit during the 10 s `JOB_GRACE`, and `run_job`
   (`gecko-server/src/jobs/runner.rs:78-112`) starts it with no check, only for it to be
   abandoned at the deadline.
2. **Idle eviction.** `Inner::evict` (`store.rs:287-318`) runs only in `create`, so an idle
   server keeps every finished job (up to 128 jobs and 256 MiB of results), and
   `GET /jobs/{id}` serves a job past `FINISHED_RETENTION`.
3. **No cancel.** A long or hung job keeps its `DbLocks` holds and its permit until it
   returns or the server restarts.

## Decisions

- **Route** (user ruling, 2026-12-13): `POST /api/v0/jobs/{id}/cancel`, no body. The job
  record stays readable after a cancel, so not `DELETE`.
- **Terminal state** (user ruling, 2026-12-13): a fifth state, `cancelled`, with its own
  terminal frame. `gecko-runtime` reports a cancelled run as a distinct exit, not an
  error, so `ErrorCode` (shared with the CLI and MCP) is unchanged.
- **Scope** (user ruling, 2026-12-13): queued jobs of every kind, and running
  `playbook_run` jobs, are cancellable. A running `sync_okf`, `sync_stix`, `sync_sensors`,
  `model_fetch`, `typedb_up` or `typedb_down` is refused: aborting it cannot stop its
  `spawn_blocking` work or undo the transactions it already committed, so its holds would
  be released while it runs on. A ledger row is added only if Studio needs those cancelled
  mid-run.
- **A cancel never overwrites an outcome.** A run that returned before it saw the cancel
  keeps its result. Only work that stopped *because of* the cancel ends `cancelled`.
- **Cancel is separate from the lost-server `stop` flag** (`graph_store.rs:82-85`). When
  both happen in the same host call, the lost server wins: the job fails with
  `TYPEDB_UNREACHABLE`, as `settle_run` (`gecko-runtime/src/lib.rs:325-327`) already
  orders it.
- **No work is dropped at an `await`.** The playbook stops only at cooperative
  checkpoints, so no `spawn_blocking` task (index open, embedder, guest compile) outlives
  the holds that cover it.
- **Shutdown cancels queued jobs; running jobs are abandoned at the deadline, as today**
  (`sigterm_with_an_open_stream_exits_within_the_deadline`,
  `gecko-server/tests/server_test.rs:582-616`).

## Wire

- `JobState::Cancelled { created_at, started_at?, finished_at }`. `finished_at` is when
  the job reached `cancelled`; there is no separate `cancelled_at`. `started_at` is absent
  for a job cancelled while queued. `JobStatus::Cancelled`, so `?status=cancelled` works;
  `JobSummary` is unchanged (it already carries `status` and `finished_at`).
- `JobFrame::Cancelled { record }`, SSE `event: cancelled`, terminal. `is_terminal`,
  `Job::terminal`, `sse_frame` and `subscribe`'s finished check (`store.rs:226-229`, which
  becomes `!job.record.state.is_active()`) all gain it.
- `POST /api/v0/jobs/{id}/cancel` (`cancelJob`) answers with the job's record:
  - **`200`** when the returned record is terminal: a queued job just cancelled (its holds
    already released), or a job that had already finished in any state (idempotent; the
    record is unchanged);
  - **`202`** when the returned record is still running: a running playbook run whose
    cancel is now requested, or a repeat cancel while it stops. A queued job is always
    ended within the one call, so it is never `202`;
  - **`409 NOT_CANCELLABLE`** (a new `ServerErrorCode`) for a running job of a kind that
    cannot be cancelled, naming the kind; the job and its holds are untouched. `CONFLICT`
    is not reused: its `details` are always the hold holders (`locks.rs:85-95`);
  - **`404 NOT_FOUND`** for an unknown or evicted id. The route runs `evict_expired`
    first, as `get` does, so the two agree.
- The 200-or-202 answer is its own response type with a `DescribeOutput` impl, modelled
  on `JobEventsResponse` (`gecko-server/src/routes/jobs.rs:114-140`). `cancelJob`'s
  errors are `INVALID_INPUT`, `NOT_FOUND` and `NOT_CANCELLABLE`.
  `ServerErrorCode::NotCancellable` maps to `409` / `"NOT_CANCELLABLE"`
  (`gecko-server/src/error.rs:54`, `:213`), and `ServerErrorCode::ALL` grows to 12.
- A running record does not show that a cancel was requested; a repeat cancel's `202`
  and the terminal frame are how a client follows it.
- Regenerate `gecko-server/openapi.json` (`just openapi`) and add contract fixtures for
  `cancelJob`, the `cancelled` state and frame, and `NOT_CANCELLABLE`.

## The job store and runner

### Holds live in the store while a job is queued (r1-F1)

Today the holds ride on the runner's `Finisher`, so a cancel that ends a queued job in
the store would publish `cancelled` while the holds are still taken, and `running()`
(`store.rs:398-409`) silently ignores a job that is no longer queued, so the runner would
start the work of a cancelled job anyway.

- **Lock order.** The store's lock may be held while a `HoldGuard` drops (which takes the
  `DbLocks` mutex). Nothing takes the `DbLocks` mutex and then the store's
  (`gecko-server/src/locks.rs:141-176` never calls into the store), so this cannot
  deadlock. Every queued-job ending below is therefore one critical section, with no
  intermediate state another caller can see.
- `create` takes the plan's `Vec<HoldGuard>` and keeps it on the `Job` while it is
  queued. When `create` refuses (`503`, `429`, duplicate id), it drops the holds after
  releasing the store's lock, before the error returns, so
  `a_refused_job_releases_its_holds` (`runner.rs:519`) still holds.
- `create` gives every job a per-job `Arc<Notify>`, since any queued job may be waiting
  on a permit (`start_job` still takes `plan.permit`). For a job started cancellable it
  also makes its `Arc<RunCancel>` and keeps it on the `Job`.
- `JobHandle::try_start(&self) -> Option<Started>`, where `Started { holds, cancel:
  Option<Arc<RunCancel>> }`, is the only `Queued → Running` transition (it replaces
  `running`). Under the store lock it succeeds only when the store is not draining and
  the job is still `Queued`; it then sets `Running`, emits the `state` frame and hands the
  holds and the cancel to the runner. `None` means the store has ended, or is about to
  end, the job: `run_job` drops any permit, marks its `Finisher` finished (so neither
  `finish` nor its `Drop` runs) and returns without spawning the work.
- `JobStore::cancel(id) -> CancelOutcome`, with `CancelOutcome = Ended(JobRecord)` (200),
  `Requested(JobRecord)` (202), `NotCancellable(JobKind)` (409) and `NotFound` (404). On
  a queued job, in one critical section: take its holds and drop them, set `Cancelled`,
  emit the terminal frame, run the full eviction exempting this job, wake `idle` if no job
  is active, and wake the job's `Notify` with `notify_one`, which stores a permit when the
  runner is not yet waiting, so a cancel that lands before `run_job` first polls is not
  lost.
- `JobHandle::finish(outcome: JobOutcome)`, with `JobOutcome = Succeeded(JobResult) |
  Failed(ErrorEnvelope) | Cancelled`, ignores a job that has already ended, as today. On a
  job still holding holds in the store (the closed-semaphore path, `runner.rs:86-90`, or
  the runtime-shutdown `Finisher::drop` of a never-started job), it drops them in the same
  critical section before the terminal frame. Whichever of `cancel` and `finish` takes
  the lock first ends the job; the other sees it ended and does nothing.
- `run_job` waits for its permit with `tokio::select! { biased; () = notify.notified() =>
  …, acquired = semaphore.acquire_owned() => … }`, the `Notify` first, so a cancel that
  arrived before the first poll wins even when a permit is free. On the `Notify` it
  behaves as when `try_start` returns `None`: the store has already ended
  the job.

### Draining (gap 1)

`begin_draining`, in one critical section, sets `draining` and ends every queued job as
`cancel` does. `try_start` refuses while draining, which closes the window between a
permit being granted and the job starting; since both run under the store's lock, a job
`try_start` refuses for draining has already been cancelled. `drain_jobs` then waits only
on running jobs. A drain-cancelled job is never evicted by the drain's own
over-budget pass: it carries 0 bytes and is the newest finished job (eviction removes the
oldest first, by `finished_at` then ordinal, `store.rs:305`), and at most
`MAX_ACTIVE_JOBS` (16) end in the drain, far fewer than the 128 it would take to reach
it.

### Running playbook runs

- `start_job` keeps its signature (`FnOnce(Arc<dyn Observer>) -> Fut`, `Fut: Future<Output
  = Result<JobResult, RuntimeError>>`), so `sync_job`, `lifecycle_job` and
  `gecko-server/tests/lifecycle_jobs_test.rs` are unchanged (r1-F6). Jobs started through
  it are not cancellable while running.
- `start_cancellable_job` takes `FnOnce(JobContext) -> Fut` with
  `Fut: Future<Output = Result<JobExit, RuntimeError>>`, where
  `JobContext { observer, cancel: Arc<RunCancel> }` and
  `JobExit = Done(JobResult) | Cancelled`. The run route uses it. `create` records which
  entry point started the job, and `cancel` on a running job answers `409` unless it was
  started cancellable.
- `JobStore::cancel` on a running cancellable job raises its `RunCancel` and returns the
  running record (`202`). When the work returns `Cancelled`, the `Finisher` releases the
  permit and holds, then `finish` records `Cancelled`.

### Eviction (gap 2, r1-F2, r1-F4)

`Inner::evict` splits in two:

- `evict_expired(now)`: finished jobs older than `FINISHED_RETENTION`. Run by `get`,
  `list`, `subscribe` and `sweep`. Reads add no jobs or bytes, so they never need the
  budgets, and they never remove a job a client just saw finish unless it has expired.
- `evict_over_budget(exempt)`: the oldest finished jobs beyond `MAX_FINISHED_JOBS` or the
  byte budget. `exempt` counts toward both totals but is never removed: the loop skips it
  and goes on to the next oldest. A job within the budget therefore leaves the store
  within both caps after its own `finish`; a single job whose outcome alone exceeds the
  byte budget evicts the older finished jobs and survives until it expires or the next
  `create`. `create` runs both with no exemption; `finish` (and a
  queued cancel) runs both exempting the job it just finished, so a job whose own outcome
  exceeds the budget survives until it expires or another job is created or finishes.

`JobStore::sweep()` runs `evict_expired` with the store's clock (tests drive it with the
manual clock). `JobStore::spawn_sweeper(interval, stop: CancellationToken) ->
JoinHandle<()>` runs `sweep` every `interval` until `stop` is cancelled. `main.rs`
spawns it with 60 s and a child token of `state.shutdown`, held by a drop guard so it
also stops when `serve` exits on its own. Nothing is spawned in `AppState::new`, which
sync tests call with no runtime.

## The sandbox and the runtime (r1-F3)

### `RunCancel`, in `gecko-engine`

```rust
pub struct RunCancel { requested: AtomicBool, stopped: AtomicBool }
// request(), is_requested(), stopped(); mark_stopped() is pub(crate), so only the
// executor sets it. One-shot: there is no reset.
```

`SandboxRun` and `PlaybookRun` gain `cancel: Option<&Arc<RunCancel>>`. Every existing
literal passes `None`. `gecko-runtime` re-exports `RunCancel`, since `gecko-server`
depends only on `gecko-runtime`.

### Checkpoints in `WasmExecutor::evaluate`

- At entry, after the pool has built the executor and before `instantiate_async`.
- In the epoch callback, every 10 ms tick: a requested cancel returns
  `Err(RunCancelled)`, which traps the guest with that error, not with the timeout's
  `Trap::Interrupt`. The timeout is checked first, so a run past its deadline is still a
  timeout.
- In `host_call_extension`, after the S3 scope check and before the args are read (an
  ungranted call still fails as ungranted), and again after the callback returns, after
  the `stop` check (so a lost server wins). Both are traps, not guest-visible replies:
  the call's inner closure (`wasm_executor.rs:604-645`) gains a third outcome beside
  `Ok`/`Err`, which the outer code turns into `Err(RunCancelled)` as it does for
  `RunStopped` (`:647-653`). A host call already in the callback finishes; it is
  synchronous and bounded by its TypeDB query.

Each checkpoint that stops the run sets `stopped` (the entry check included, which is not
a trap), and the executor returns a failed `ExecutionResult` of `FailureKind::Trap` with
the message "the run was cancelled", carrying the logs captured so far. `FailureKind` is
unchanged on the wire. `stopped` is the typed carrier: it is set only by the executor at
a checkpoint, never by the request, so a guest that traps for another reason while a
cancel lands is not misreported (the race r1-F3 describes).

### `gecko-runtime`

- `Database::run_playbook_cancellable(&self, concept_id, args, cancel: &Arc<RunCancel>)
  -> Result<PlaybookRunExit, RuntimeError>`, with `PlaybookRunExit = Completed(RunOutcome)
  | Cancelled`. `run_playbook` calls it with a flag nothing raises and maps `Cancelled` to
  `RuntimeError::Internal` ("a run nothing cancelled reported a cancel"), so its signature
  and every CLI and MCP caller are unchanged.
- Checkpoints before the sandbox: after `fetch_playbook` (skipping `build_host_bridge` and
  any index reconcile) and after `build_host_bridge`. Each returns `Cancelled` after the
  steps before it have finished, so nothing in `spawn_blocking` is left running. The
  check after `build_host_bridge` calls `close_run(.., run_index, None)` first, so the
  run's unsaved index changes are still reported, as on every other settled exit
  (`gecko-runtime/src/ops/run.rs:293-307`).
- After `execute_playbook`, `settle_run` runs first (a lost server wins). Then, if
  `cancel.stopped()`, `close_run` still emits the run's logs to the observer, so the job's
  stream shows what the playbook logged before the `cancelled` frame, and the call returns
  `Cancelled`.

## Docs

- `KNOWN-LIMITATIONS.md` §`gecko-server` jobs: eviction runs on reads and every 60 s;
  queued jobs and running playbook runs can be cancelled; the other kinds cannot once
  running; a cancelled run stops at its next 10 ms tick or after its in-flight host call;
  the "no cancel route" and "a job that hangs keeps its holds" bullets are rewritten for
  the non-cancellable kinds.
- `gecko-server/CLAUDE.md` §Jobs: the cancel route and the `cancelled` state.
- The ledger row moves to Landed in the item's PR.

## Tests

Each is watched failing first, or labelled a regression test.

- **Store** (`store.rs`):
  - cancelling a queued job: it ends `cancelled` with no `started_at`, and its holds are
    gone when the terminal frame is published (clock-probe pattern of
    `a_job_runs_to_success_and_releases_its_holds_before_finishing`);
  - `try_start` after a cancel, and while draining, returns `None`;
  - cancel twice; cancel a finished job (record unchanged);
  - `begin_draining` cancels queued jobs and leaves running jobs to finish
    (`draining_refuses_new_jobs` updated, r1-F6);
  - with 128 finished jobs and 16 queued, `begin_draining` leaves all 16 cancelled jobs
    readable (r2-F3);
  - with no `create`, `sweep` removes finished jobs older than an hour, and `get` never
    returns one;
  - a just-finished job over the byte budget survives its own `finish` and a following
    `get`, `list` and `subscribe`, and is evicted by the next `create`;
  - `subscribe` after a cancelled job's terminal seq is `Finished`;
  - a cancel and a `finish` of the same queued job, in either order, end it once, with
    one terminal frame and no holds left;
  - with 128 finished jobs, a 129th `finish` leaves 128, and two jobs each within the
    byte budget but together over it leave one after the second `finish`;
  - a `create` refused for `429` drops the plan's holds;
  - the `store_matches_a_job_model` proptest (`store.rs:1340`) gains `Cancel` and `Sweep`
    ops; its `Running` op moves to `try_start`, its model `evict` (`store.rs:1301`)
    splits like the store's, and the `start` helper (`store.rs:555`) takes holds.
- **Runner** (`runner.rs`):
  - a run queued on a zero-permit semaphore and then cancelled never runs its work, and
    its holds are released before the terminal frame;
  - a permit-less sync cancelled before `run_job` is polled never runs its work;
  - a run waiting on a permit, cancelled before its task first polls, never takes a
    permit (the `notify_one` case);
  - cancelling a running sync is `409` and keeps its holds;
  - a cancellable work returning `Cancelled` ends `cancelled`, and one returning `Done`
    after a cancel was requested ends `succeeded`;
  - the clock-count expectation in
    `a_job_runs_to_success_and_releases_its_holds_before_finishing` is updated for the
    reads' expiry check (r1-F6).
- **Executor** (`wasm_executor.rs`):
  - a raised cancel stops a guest spinning with no host calls within a few ticks, as
    `stopped`, not `Timeout`;
  - raised during a host call, the call completes and the guest stops after it;
  - an ungranted call with a raised cancel still fails as ungranted;
  - a cancel never raised changes nothing; a run past its timeout with a cancel raised is
    still a timeout.
- **Runtime** (`gecko-runtime/tests/`, live TypeDB): a cancel raised before the run
  returns `Cancelled` without building the bridge; a looping playbook cancelled mid-run
  returns `Cancelled` and its logs reach the observer.
- **Server** (`gecko-server/tests/`, live TypeDB): `POST /cancel` on a looping playbook is
  `202`, the stream ends with `event: cancelled`, the shared hold is gone, and a following
  `schema-init` is admitted; on a queued run it is `200 cancelled`; on a running sync it is
  `409 NOT_CANCELLABLE`; on an unknown id `404`.
- **Contract:** `server_contract` / OpenAPI drift through `just pre-review`.
- **Mutation checks:** remove the `try_start` draining check, the queued-cancel hold
  release, the epoch-callback check, the post-host-call check, `evict_expired` in `get`,
  and the sweeper, and confirm a test goes red for each.

## Not in scope

- Cancelling a running sync, model fetch, `up` or `down` (user ruling; a ledger row if
  Studio needs it).
- Cancelling running playbook runs at the shutdown deadline.
- Persisting jobs across a restart.
