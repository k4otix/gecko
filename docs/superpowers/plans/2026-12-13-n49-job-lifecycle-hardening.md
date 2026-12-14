# N49: Job Lifecycle Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `gecko-server` jobs can be cancelled (queued: any kind; running: playbook runs), a run can never start during the shutdown drain, and finished jobs expire while the server is idle.

**Architecture:** A one-shot `RunCancel` flag in `gecko-engine` is checked at cooperative checkpoints (executor entry, every 10 ms epoch tick, around host calls, and twice in `run_playbook` before the sandbox); `gecko-runtime` reports a stopped run as `PlaybookRunExit::Cancelled`. In `gecko-server`, eviction first splits into age-only (reads, a 60 s sweeper) and over-budget (`create`, `finish`, exempting the job just finished). Then a queued job's holds move into the `JobStore`, `try_start` becomes the only `Queued → Running` transition, and `cancel`/`begin_draining`/`finish` each end a job in one critical section.

**Tech Stack:** Rust, Tokio (`Notify`, `select!`, `CancellationToken`), wasmtime 51 epoch callbacks, axum + the typed OpenAPI registry.

**Spec:** `docs/superpowers/specs/2026-12-13-n49-job-lifecycle-hardening-design.md` (approved in spec review r3). Read it first; this plan does not repeat its reasoning.

## Global Constraints

- Route: `POST /api/v0/jobs/{id}/cancel`, operation id `cancelJob`, no body. `200` iff the returned record is terminal; `202` iff it is running; `409 NOT_CANCELLABLE` for a running job not started cancellable; `404 NOT_FOUND` for an unknown or expired id. Errors listed: `INVALID_INPUT`, `NOT_FOUND`, `NOT_CANCELLABLE`.
- New state `JobState::Cancelled { created_at, started_at: Option, finished_at }` (no `cancelled_at`), `JobStatus::Cancelled`, `JobFrame::Cancelled { record }`, SSE `event: cancelled`. `JobSummary` unchanged.
- `ServerErrorCode::NotCancellable` → `409`, `"NOT_CANCELLABLE"`; `ServerErrorCode::ALL` has 12 entries.
- `ErrorCode`, `RuntimeError`, `FailureKind` and `Database::run_playbook`'s signature are unchanged.
- Cancellable while running: only jobs started through `start_cancellable_job` (the run route). `start_job`, `sync_job` and `lifecycle_job` keep their signatures.
- A lost server wins over a cancel. A cancel never overwrites an outcome the work returned.
- No work is dropped at an `await`: no `AbortHandle` is used for cancellation.
- Sweeper interval 60 s, spawned in `main.rs` only (never in `AppState::new`). `FINISHED_RETENTION`, `MAX_FINISHED_JOBS`, `MAX_FINISHED_BYTES`, `MAX_ACTIVE_JOBS`, `JOB_GRACE` keep their values.
- Lock order: the store's lock may be held while a `HoldGuard` drops; `DbLocks` never calls into the store. A job's `finished_at` is read from the clock *after* its holds have dropped.
- Comments are greenfield (`CLAUDE.md`): no `N49` or `r1-F*` tags in code.
- Every wire change: `just openapi`, commit `gecko-server/openapi.json` in the same commit.
- Commands: unit tests `cargo nextest run -p <crate> --no-default-features --features cyber --lib <filter>` (`--features cyber` only for `gecko-server`); live-TypeDB tests add `-j 1` and `--test <file>`. Never touch the `gecko` database. After each task `just lint` exits 0.
- If clippy's `large_enum_variant` fires on `PlaybookRunExit`, `JobExit` or `JobOutcome`, box the large variant's payload.

## Review Focus

1. **A run cancelled after it wrote memory** — the writes it committed stay, and the job ends `cancelled`. Task 6 `cancelling_a_running_playbook_keeps_what_it_committed`.
2. **A queued run cancelled while others wait for the same permits** — the next queued run still starts when a permit frees. Task 5 `a_cancelled_queued_run_leaves_the_permit_to_the_next`.
3. **Two cancels of one running run** — both `Requested`, exactly one terminal frame. Task 6 `two_cancels_of_one_run_end_it_once` (runner, gated work).
4. **`?status=cancelled` on the job list** — cancelled jobs only, never failed ones. Task 3 `list_filters_cancelled_apart_from_failed`.
5. **A client resuming a cancelled job's stream at its last seq** — `Finished` (`204`), as for any finished job. Task 3 `subscribe_at_a_cancelled_jobs_last_seq_is_finished`.

## Test patterns used below

- **Mid-run marker.** A playbook is "mid-run" only once it has written something. `remember_then_loop.md`: `scopes: [mem:remember]`, `timeout-ms: 60000`, body `console.log("looping"); mem.remember("before the cancel"); while (true) {}`. Tests poll `db.query("match $e isa episode; select $e;", QueryOpts::default())` every 50 ms (up to 20 s) until one row exists, then cancel. Never cancel on a timer or on the `running` state: either can land on a pre-sandbox checkpoint.
- **Task-exit wait.** To prove a spawned `run_job` ended without running its work, the work closure captures `let alive = Arc::new(())` clone; the test loops `tokio::task::yield_now().await` (up to 1000 times) until `Arc::strong_count(&alive) == 1`, then asserts. `wait_idle` alone is not enough: a synchronous cancel makes the store idle before the task is ever polled.
- **Clock probe.** The pattern of `runner.rs:282-292`: the store's clock records `locks.holders(Some(DB)).len()` on each read. Assert on the *last* read (the one stamping `finished_at`), which must be 0.
- **Recorder.** `gecko-runtime`'s `RecordingObserver` is `pub(crate)`; integration tests use the `Recorder` of `gecko-runtime/tests/playbook_logs_test.rs:49-60` (copy it into the test file).

---

### Task 1: `RunCancel` and the executor's checkpoints

**Files:**
- Create: `core/gecko-engine/src/sandbox/cancel.rs`
- Modify: `core/gecko-engine/src/sandbox/mod.rs` (declare, re-export), `core/gecko-engine/src/sandbox/wasm_executor.rs` (`SandboxRun` `:84-98`, `evaluate` `:458+`, epoch callback `:563-573`, host call `:585-660`, trap classification `:706-722`), `core/gecko-engine/src/pipeline.rs` (`PlaybookRun`; pass-through `:113-119`)
- Modify (add `cancel: None`): every `SandboxRun {` / `PlaybookRun {` literal in `core/gecko-engine/src/sandbox/{wasm_executor,wasm_pool}.rs`, `core/gecko-engine/tests/{wasm_tests,pipeline_tests}.rs`, `gecko-bin/tests/{mem_recall_e2e_test,sandbox_test}.rs`, `gecko-runtime/src/ops/run.rs:571` (`None` for now; Task 2 wires it)

**Interfaces:**
- Produces:
  - `pub struct RunCancel` (`Default`, `Debug`): `pub fn request(&self)`, `pub fn is_requested(&self) -> bool`, `pub fn stopped(&self) -> bool`, `pub(crate) fn mark_stopped(&self)`. `SeqCst`, no reset.
  - `SandboxRun.cancel` / `PlaybookRun.cancel: Option<&'a Arc<RunCancel>>`.
  - Private pure helpers: `fn tick(now: Instant, deadline: Instant, cancel: Option<&RunCancel>) -> Tick` with `enum Tick { Timeout, Cancel, Yield }` (timeout checked first); `fn call_gate(scopes: &[Scope], ext: &str, func: &str, cancel: Option<&RunCancel>) -> CallGate` with `enum CallGate { Proceed, Refuse(String), Cancelled }` (name check, then S3, then cancel).
  - A stopped run's `ExecutionResult`: `FailureKind::Trap`, message `"the run was cancelled"`, logs captured so far.

- [ ] **Step 1: Failing tests** in `wasm_executor.rs` `mod tests` (beside `a_raised_stop_flag_traps_the_guest_at_that_host_call`, `:982`, reusing its helpers):
  - `tick_checks_the_timeout_before_the_cancel`: past deadline + requested → `Timeout`; before deadline + requested → `Cancel`; before deadline + none → `Yield`.
  - `call_gate_refuses_an_ungranted_call_before_checking_cancel`: ungranted + requested → `Refuse("scope 'ext:b' not granted to this concept")` (today's text); granted + requested → `Cancelled`; granted + none → `Proceed`; `"bad name"` + requested → the name-refusal text.
  - `a_raised_cancel_stops_a_spinning_guest`: `console.log("before"); while (true) {}`, `timeout_ms: Some(60_000)`, a task raising the flag after 50 ms. Returns within 5 s; `Trap`; error contains `"the run was cancelled"`; logs contain `"before"`; `stopped()`.
  - `a_cancel_raised_before_the_run_stops_it_at_entry`: raised before `evaluate`; program `console.log("ran")`; stopped, no `"ran"`.
  - `a_cancel_raised_during_a_host_call_stops_after_it`: callback raises the flag and returns `{"ok":true}`; program calls it then `console.log("after")`; callback ran once, no `"after"`, `stopped()`.
  - `a_lost_server_wins_over_a_cancel_at_the_same_call`: callback raises `stop` and `cancel`; error is the `RunStopped` text, `!stopped()`.
  - `a_cancel_never_raised_changes_nothing`: a successful program with `cancel: Some(&flag)` succeeds.
- [ ] **Step 2:** `cargo nextest run -p gecko-engine --no-default-features --lib cancel` — FAIL to compile.
- [ ] **Step 3: Implement.** `RunCancelled` error type beside `RunStopped` (`:103`). Entry: requested → `mark_stopped`, return the cancelled result. Epoch callback: `tick(..)` → `Timeout` = today's `Interrupt`, `Cancel` = `mark_stopped` + `Err(RunCancelled)`, `Yield` = today's yield. Host call: the existing name and S3 checks move into `call_gate`; `Refuse` stays a guest-visible reply, `Cancelled` becomes `mark_stopped` + `Err(RunCancelled)` before the args are read; after the callback, the existing `stop` check runs first, then the cancel check. Classification: `RunCancelled` → the cancelled result. Thread `cancel` through `pipeline.rs`.
- [ ] **Step 4:** `cargo nextest run -p gecko-engine --no-default-features` PASS; `cargo build -p gecko-bin --no-default-features --tests` builds.
- [ ] **Step 5: Mutations** (each must go red, then restore): swap `tick`'s two checks; move the cancel check in `call_gate` before S3; delete the post-callback cancel check; delete the epoch `Cancel` arm (make it `Yield`).
- [ ] **Step 6: Commit** `feat(engine): a run cancel the sandbox checks at entry, every tick and around host calls`.

### Task 2: `run_playbook_cancellable` in `gecko-runtime`

**Files:**
- Modify: `gecko-runtime/src/ops/run.rs` (`run_playbook` `:518-600`), `gecko-runtime/src/lib.rs` (re-exports)
- Test: `gecko-runtime/tests/playbooks_test.rs`

**Interfaces:**
- Consumes: Task 1.
- Produces: `pub use gecko_engine::sandbox::RunCancel;`; `pub enum PlaybookRunExit { Completed(RunOutcome), Cancelled }`; `Database::run_playbook_cancellable(&self, concept_id: &str, args: Option<&Map<String, Json>>, cancel: &Arc<RunCancel>) -> Result<PlaybookRunExit, RuntimeError>`. `run_playbook` delegates with a fresh `RunCancel` and maps `Cancelled` to `RuntimeError::internal("a run nothing cancelled reported a cancel", …)`.

- [ ] **Step 1: Failing tests** (live), with `remember_then_loop.md` (Test patterns) and the `Recorder`:
  - `a_cancel_raised_before_the_run_returns_cancelled_without_resolving`: raise first; `Ok(Cancelled)`; the recorder saw `ExecutingPlaybook` but no `PlaybookResolved` and no `PlaybookLog`.
  - `a_playbook_cancelled_mid_run_returns_cancelled_with_its_logs`: spawn the run; wait for the marker episode; raise; `Ok(Cancelled)` within 10 s; recorder saw `PlaybookLog` with `"looping"`; the episode still exists.
  - `run_playbook_is_unchanged_for_a_normal_run`: an echo playbook through `run_playbook` succeeds.
- [ ] **Step 2:** `cargo nextest run -p gecko-runtime --no-default-features -j 1 --test playbooks_test cancel` — FAIL.
- [ ] **Step 3: Implement.** Checkpoint 1 right after `fetch_playbook` and *before* the `PlaybookResolved` emit (`run.rs:534-540`): return `Cancelled`. Checkpoint 2 after `build_host_bridge`: `close_run(&*self.observer, &self.name, run_index.as_ref(), None)`, return `Cancelled`. `PlaybookRun.cancel: Some(cancel)`. After `execute_playbook`: `settle_run` first (a lost server stays `Err`); then if `cancel.stopped()`, `close_run` with the execution (logs reach the observer) and return `Cancelled`; else `Completed`.
- [ ] **Step 4:** `cargo nextest run -p gecko-runtime --no-default-features -j 1 --test playbooks_test --test playbook_logs_test --test runs_test` PASS.
- [ ] **Step 5: Mutation:** delete checkpoint 1 → the first test fails on `PlaybookResolved`. Restore.
- [ ] **Step 6: Commit** `feat(runtime): run a playbook with a cancel, reported as its own exit`.

### Task 3: The `cancelled` state, frame and finish outcome

**Files:**
- Modify: `gecko-server/src/jobs/model.rs` (`JobStatus` `:89`, `JobState` `:151-226`, `JobFrame` `:255-271`), `gecko-server/src/jobs/store.rs` (`subscribe` `:226-229`, `Job::terminal` `:359-370`, `JobHandle::finish` `:437`; test helpers `ok()`/`failed()` `:520-537`, proptest), `gecko-server/src/jobs/runner.rs` (`Finisher::finish`), `gecko-server/src/jobs/mod.rs`, `gecko-server/src/routes/jobs.rs` (`sse_frame` `:228`; tests `:404-681`), `gecko-server/tests/jobs_test.rs` (`finish` callers), `gecko-server/src/openapi/contract_tests.rs` (status loop `:2681`), `gecko-server/openapi.json`

**Interfaces:**
- Produces: `pub enum JobOutcome { Succeeded(JobResult), Failed(ErrorEnvelope), Cancelled }`; `JobHandle::finish(&self, outcome: JobOutcome)`; `JobState::Cancelled`, `JobStatus::Cancelled`, `JobFrame::Cancelled { record }` (terminal).

- [ ] **Step 1: Failing tests** in `store.rs` `mod tests`:
  - `a_cancelled_finish_is_terminal_with_no_result`: `running()`, `finish(Cancelled)`; `Cancelled` with `started_at: Some`; the stream ends with `JobFrame::Cancelled`; `active_count() == 0`.
  - `subscribe_at_a_cancelled_jobs_last_seq_is_finished`.
  - `list_filters_cancelled_apart_from_failed`.
  - `contract_tests.rs`: `JobStatus::Cancelled` in the `:2681` loop; a `cancelled` `JobRecord` and a `JobEvent { frame: Cancelled }` fixture validate.
- [ ] **Step 2:** `cargo nextest run -p gecko-server --no-default-features --features cyber --lib cancelled` — FAIL.
- [ ] **Step 3: Implement** the variants and their `status`/`created_at`/`started_at`/`finished_at` arms, `is_terminal`, `sse_frame` (`"cancelled"`), `subscribe` on `!job.record.state.is_active()`, `terminal()`. Change `finish` to `JobOutcome` at every caller listed under Files. Proptest `Life::Done` gains an outcome that can be cancelled only in Task 5; here only the type changes. `just openapi`.
- [ ] **Step 4:** `cargo nextest run -p gecko-server --no-default-features --features cyber --lib` PASS; `… -j 1 --test jobs_test` PASS.
- [ ] **Step 5: Commit** `feat(server): a cancelled job state and terminal frame`.

### Task 4: Split eviction and the idle sweeper

**Files:**
- Modify: `gecko-server/src/jobs/store.rs` (`FINISHED_RETENTION` doc `:25-27`, `Inner::evict` `:287-318`, `create`, `get`/`list`/`subscribe`, `finish`; tests `finished_jobs_expire_after_an_hour` `:905-925`, `finished_jobs_beyond_the_byte_budget_are_evicted_oldest_first` `:980-993`; proptest model `evict` `:1301-1326` and its op loop), `gecko-server/src/main.rs` (spawn before `serve`, `:270`), `gecko-server/src/jobs/runner.rs` (`a_job_runs_to_success_and_releases_its_holds_before_finishing` `:282-320`)

**Interfaces:**
- Produces: `Inner::evict_expired(&mut self, now)`; `Inner::evict_over_budget(&mut self, exempt: Option<JobId>)`; `pub fn sweep(&self)`; `pub fn spawn_sweeper(&self, interval: Duration, stop: CancellationToken) -> JoinHandle<()>`; `pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);`.

- [ ] **Step 1: Failing tests** (manual clock):
  - `finished_jobs_expire_after_an_hour` rewritten: after 61 min, `get(old)` is `None` with no `create`; `recent` survives.
  - `finished_jobs_beyond_the_byte_budget_are_evicted_oldest_first` rewritten: eviction now happens on the `finish` that crosses the budget.
  - `sweep_removes_expired_jobs_with_no_read`: finish, advance 61 min, `sweep()`, then assert `store.lock().jobs.len() == 0` (not through `get`, which expires on its own).
  - `a_129th_finish_leaves_128`; `two_jobs_over_the_byte_budget_together_leave_one` (`with_finished_bytes(ok_bytes() + 1)`).
  - `an_oversized_job_survives_its_finish_and_reads`: `with_finished_bytes(10)`; `get`, `list`, `subscribe` see it; the next `create` evicts it.
  - `spawn_sweeper_sweeps_and_stops_when_cancelled` (tokio, 10 ms interval, manual clock): an expired job leaves `store.lock().jobs` within 1 s; after `stop.cancel()` the handle finishes within 1 s.
  - `a_job_runs_to_success…`: subscribe (via `state.jobs.subscribe`) *before* `gate.notify_one()`, and assert the *last* clock-probe value is 0 instead of the whole vector.
- [ ] **Step 2:** `cargo nextest run -p gecko-server --no-default-features --features cyber --lib jobs::` — FAIL.
- [ ] **Step 3: Implement.** `evict_over_budget` counts every finished job (exempt included) and skips only removing `exempt`. `get`/`list`/`subscribe`/`sweep` → `evict_expired`; `create` → both with `None`; `finish` → both exempting its job. `main.rs`: `let sweeper_stop = state.shutdown.child_token(); let _sweeper = sweeper_stop.clone().drop_guard(); state.jobs.spawn_sweeper(SWEEP_INTERVAL, sweeper_stop);`. Proptest model: expire on every op (reads included), and over-budget on `Create` and on each finish with the exemption.
- [ ] **Step 4:** all `gecko-server` lib tests PASS; `… -j 1 --test server_test --test jobs_test` PASS.
- [ ] **Step 5: Mutations:** drop `evict_expired` from `get` → `finished_jobs_expire_after_an_hour` red; make `sweep` a no-op → `sweep_removes_expired_jobs_with_no_read` red; drop the exempt skip → `an_oversized_job_survives_its_finish_and_reads` red; leave exempt out of the totals → `a_129th_finish_leaves_128` red. Restore. (The `main.rs` spawn has no test; check it in review.)
- [ ] **Step 6: Commit** `feat(server): finished jobs expire on reads and on a 60 s sweep`.

### Task 5: Holds in the store, `try_start`, `cancel`, and the drain

**Files:**
- Modify: `gecko-server/src/jobs/store.rs` (`Job`, `create` `:143-195`, `running` `:398` → `try_start`, `begin_draining` `:250`, new `cancel`; `start` helper `:555`; proptest), `gecko-server/src/jobs/runner.rs` (`start_job` `:54-76`, `run_job` `:78-112`, `Finisher`, `finisher()` helper `:554-568`), `gecko-server/src/jobs/mod.rs`, `gecko-server/src/routes/jobs.rs` tests (`:404-681`), `gecko-server/tests/jobs_test.rs` (`create`/`running` callers)

**Interfaces:**
- Consumes: Task 3 `JobOutcome`; Task 4 eviction functions; Task 1 `RunCancel` (via `gecko_runtime::RunCancel`).
- Produces:
  - `JobStore::create(&self, id, kind, database, holds: Vec<HoldGuard>, cancellable: bool) -> Result<(JobHandle, JobRecord), ApiError>`; makes the per-job `Arc<Notify>` always and an `Arc<RunCancel>` when `cancellable`. On refusal the holds drop after the store's lock is released.
  - `pub struct Started { pub holds: Vec<HoldGuard>, pub cancel: Option<Arc<RunCancel>> }`; `JobHandle::try_start(&self) -> Option<Started>` (replaces `running`).
  - `JobHandle::notify(&self) -> Arc<Notify>`.
  - `pub enum CancelOutcome { Ended(JobRecord), Requested(JobRecord), NotCancellable(JobKind), NotFound }`; `JobStore::cancel(&self, id: &JobId) -> CancelOutcome` (runs `evict_expired` first).
  - A queued ending (`cancel`, `begin_draining`, `finish` on a queued job): one critical section — `mem::take` the holds and drop them, read the clock, set the state, emit the terminal frame, `evict_over_budget(Some(id))`, notify `idle` if no job is active, `notify.notify_one()`.
  - `run_job` with a permit: `tokio::select! { biased; () = notify.notified() => …, acquired = semaphore.acquire_owned() => … }`; on the `Notify`, or when `try_start` returns `None`: drop any permit, set `finished = true`, return.

- [ ] **Step 1: Failing tests.** Store (`start` helper takes holds from a local `DbLocks`):
  - `cancelling_a_queued_job_releases_its_holds_before_the_terminal_frame`: `Ended`, `Cancelled`, `started_at: None`, last clock probe 0.
  - `try_start_after_a_cancel_is_none`; `try_start_while_draining_is_none`.
  - `cancel_twice_and_cancel_a_finished_job_change_nothing`.
  - `cancelling_a_running_job_not_started_cancellable_is_not_cancellable` (holds remain).
  - `cancelling_a_running_cancellable_job_requests_it`: `Requested(running)`, `is_requested()`, holds remain; a second cancel is `Requested` again.
  - `cancel_and_finish_of_one_queued_job_end_it_once`: both orders; one terminal frame; no holders.
  - `a_refused_create_drops_its_holds`: the 17th `create` is `429` and its holds are gone.
  - `cancel_of_an_expired_job_is_not_found`.
  - `draining_refuses_new_jobs` updated: a queued job is `Cancelled`, a running one finishes `Succeeded`.
  - `the_drain_leaves_every_cancelled_job_readable`: 128 finished, advance 1 s, 16 queued, `begin_draining`; all 16 `get` as `Cancelled`.
  - Runner (Test patterns: task-exit wait):
    - `a_cancelled_queued_run_never_runs_its_work`: zero-permit semaphore; cancel; task exits; work never called; holders empty.
    - `a_permitless_job_cancelled_before_it_is_polled_never_runs`: current-thread test; `start_job` then `cancel` with no `.await` between; task exits; work never called.
    - `a_cancel_before_the_first_poll_is_not_lost`: current-thread; a zero-permit semaphore; `start_job`, `cancel` with no `.await` between; the task exits (with `notify_waiters` it would wait forever on the semaphore).
    - `a_cancelled_queued_run_leaves_the_permit_to_the_next`: one permit held by a gated job, two queued; cancel the first queued; open the gate; the second succeeds.
    - `a_refused_job_releases_its_holds` (`:519`) unchanged and passing.
  - Proptest `store_matches_a_job_model`: `Running` op → `try_start`; new `Cancel(i)` op (queued → cancelled; running → `NotCancellable`, since the model's jobs are not cancellable); `Drain` cancels queued jobs; `Life` gains a cancelled outcome; new `Sweep` op.
- [ ] **Step 2:** `cargo nextest run -p gecko-server --no-default-features --features cyber --lib jobs::` — FAIL.
- [ ] **Step 3: Implement** per Interfaces. `start_job` passes the plan's holds and `cancellable: false`; the `Finisher` takes its holds from `Started`. `biased;` is required by the spec but no test can observe its absence (a permit taken then dropped in one poll leaves no trace); keep it.
- [ ] **Step 4:** `gecko-server` lib tests PASS; `… -j 1 --test lifecycle_jobs_test --test run_jobs_test --test sync_jobs_test --test jobs_test --test server_test` PASS.
- [ ] **Step 5: Mutations:** drop `try_start`'s draining check → `try_start_while_draining_is_none` red; drop the queued-cancel hold release → its clock-probe test red; `notify_one` → `notify_waiters` → `a_cancel_before_the_first_poll_is_not_lost` hangs (bound it with a 5 s timeout, so red). Restore.
- [ ] **Step 6: Commit** `feat(server): queued jobs keep their holds in the store and can be cancelled; the drain cancels them`.

### Task 6: `start_cancellable_job`, the run route, and `POST /jobs/{id}/cancel`

**Files:**
- Modify: `gecko-server/src/jobs/runner.rs` (`start_cancellable_job`, `JobContext`, `JobExit`), `gecko-server/src/jobs/mod.rs`, `gecko-server/src/routes/run.rs` (`run_work` `:59-70`, `run` `:72-100`), `gecko-server/src/routes/jobs.rs` (routes `:150-181`; handler; response type modelled on `JobEventsResponse` `:114-140`), `gecko-server/src/error.rs` (`:14-30`, `:54`, `:213`), `gecko-server/src/openapi/contract_tests.rs`, `gecko-server/openapi.json`
- Test: `runner.rs` `mod tests`, `gecko-server/tests/jobs_test.rs`, `gecko-server/tests/run_jobs_test.rs`

**Interfaces:**
- Consumes: Task 2 `run_playbook_cancellable`, `PlaybookRunExit`; Task 5 `create(.., cancellable)`, `Started`, `CancelOutcome`.
- Produces: `pub struct JobContext { pub observer: Arc<dyn Observer>, pub cancel: Arc<RunCancel> }`; `pub enum JobExit { Done(JobResult), Cancelled }`; `pub fn start_cancellable_job<F, Fut>(state: &AppState, plan: JobPlan, work: F) -> Result<JobRecord, ApiError>` with `F: FnOnce(JobContext) -> Fut + Send + 'static`, `Fut: Future<Output = Result<JobExit, RuntimeError>> + Send + 'static`; `ServerErrorCode::NotCancellable`.

- [ ] **Step 1: Failing tests.**
  - Runner (gated cancellable work that loops until `cancel.is_requested()`, then returns `Cancelled`):
    - `a_cancellable_work_returning_cancelled_ends_cancelled`: last clock probe 0.
    - `a_cancellable_work_that_returns_done_after_a_cancel_succeeds`.
    - `two_cancels_of_one_run_end_it_once`: two `cancel` → both `Requested`; one terminal frame in the backlog.
    - `cancelling_a_running_job_started_by_start_job_is_not_cancellable`: gated `start_job` work; `NotCancellable(kind)`; holders unchanged; the work still succeeds.
  - `jobs_test.rs` (serviceless): `cancel_of_an_unknown_job_is_404`; `cancel_of_a_queued_job_is_200_cancelled` (a run queued behind a zero-permit `state.runs`, built with `AppState` from `common::state` and `max_concurrent_runs` filled); `cancel_of_a_running_non_cancellable_job_is_409` (`start_job` with gated work, then `POST`; body `code: "NOT_CANCELLABLE"`).
  - `run_jobs_test.rs` (live; `remember_then_loop.md` and the mid-run marker):
    - `cancelling_a_running_playbook_ends_it_and_frees_its_hold`: `POST /cancel` → `202` with `status: "running"`; `finished(..)` is `Cancelled`; `state.locks.holders(Some(db))` empty; then `POST /api/v0/db/{db}/schema-init` is not `409`.
    - `cancelling_a_running_playbook_keeps_what_it_committed`: after `Cancelled`, the marker episode still exists.
    - `the_stream_of_a_cancelled_run_ends_with_cancelled`: the backlog's last event is `Cancelled`, and an earlier `Progress` event carries the `"looping"` log.
    - `cancel_after_a_run_finished_is_200_unchanged` (echo playbook).
  - Contract fixtures: a `200` and a `202` `cancelJob` response, and a `NOT_CANCELLABLE` error envelope, validate against `openapi.json`.
- [ ] **Step 2:** run them — FAIL.
- [ ] **Step 3: Implement.** `run_job` becomes generic over a mapping from the work's output to `JobOutcome`, shared by both entry points; `start_cancellable_job` calls `create(.., true)` and hands `Started.cancel` to the work as `JobContext.cancel`; it maps `Ok(Done(r))` → `Succeeded(r)`, `Ok(Cancelled)` → `Cancelled`, `Err(e)` → `Failed(e.to_envelope())`. `run.rs` uses `start_cancellable_job` and `run_playbook_cancellable`. Handler maps `CancelOutcome` → `200`/`202`/`409`/`404`; summary `"Cancel a job: a queued job ends at once and a running playbook run stops at its next checkpoint; other running jobs cannot be cancelled"`. `NotCancellable` in `ALL`, status and name. `just openapi`.
- [ ] **Step 4:** `cargo nextest run -p gecko-server --no-default-features --features cyber --lib` PASS; `… -j 1 --test jobs_test --test run_jobs_test` PASS.
- [ ] **Step 5: Mutation:** the run route back on `start_job` (work adapted) → `cancelling_a_running_playbook_ends_it_and_frees_its_hold` gets `409`. Restore.
- [ ] **Step 6: Commit** `feat(server): cancel a job with POST /jobs/{id}/cancel`.

### Task 7: Docs and the ledger

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (§`gecko-server` jobs `:858-884`), `gecko-server/CLAUDE.md` (§Jobs), `docs/refactor/OWED-WORK-LEDGER.md` (N49 row → Landed; header "Last reconciled")

- [ ] **Step 1:** `KNOWN-LIMITATIONS.md`: retitle to "`gecko-server` jobs are in memory; only some can be cancelled". Eviction bullet: expiry on reads and every 60 s; budgets on create and finish; one oversized outcome survives until it expires or the next create. Replace "There is no cancel route" and "A job that hangs keeps its holds…" with: queued jobs of every kind and running playbook runs can be cancelled; a cancelled run stops at its next 10 ms tick or after its in-flight host call, keeping what it committed; a running sync, model fetch, `up` or `down` cannot be cancelled and keeps its holds until it returns. Shutdown bullets: add that the drain cancels queued jobs.
- [ ] **Step 2:** `gecko-server/CLAUDE.md` §Jobs: one sentence on `POST /jobs/{id}/cancel`, the `cancelled` state, and which jobs it applies to.
- [ ] **Step 3:** `just test-counts -p gecko-server -p gecko-runtime -p gecko-engine`; move the N49 row to Landed naming the design doc, the pinning tests, and counts from that output only.
- [ ] **Step 4:** `just pre-review` exits 0; with TypeDB up, `just pre-review-it` exits 0.
- [ ] **Step 5: Commit** `docs: close N49, job cancellation, drain guard and idle eviction`.
