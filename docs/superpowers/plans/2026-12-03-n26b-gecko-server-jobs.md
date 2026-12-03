# N26b: `gecko-server` jobs and SSE — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run every long operation (TypeDB up/down, model fetch, OKF/STIX/sensor
syncs, playbook runs) as a server-side job that returns `202` at once, survives a page
reload, and streams its progress over SSE without gaps or repeats.

**Architecture:** An in-memory `JobStore` holds each job's typed record, a bounded
event buffer with per-job sequence numbers, and a broadcast channel. A `JobObserver`
feeds runtime events into it without blocking. Each job route validates everything,
mints the job id, and takes its `DbLocks` holds naming that id before the job exists;
the work then runs on its own task. `AllowedRoots` moves from `gecko-mcp` into
`gecko-runtime` and guards the sync paths.

**Tech Stack:** Rust 2024, axum 0.8 (`axum::response::sse`), tokio (`broadcast`,
`Semaphore`, `Notify`), tokio-util (`CancellationToken`), futures-util (`stream::unfold`),
uuid, schemars 1.

**Spec:** `docs/superpowers/specs/2026-12-03-gecko-server-design.md` §7 (and §5.5 for
holds). Builds on N26a (`docs/superpowers/plans/2026-12-03-n26a-gecko-server-core.md`):
`AppState`, `ApiRouter`/`Op`/`DescribeInput`/`DescribeOutput`/`Schemas`,
`DbLocks`/`Holder`/`HoldKind`/`LifecycleScope`/`try_named`,
`ApiError`/`ServerErrorCode`, `TargetDb`/`PlainDb`, `IdQuery`/`required_id`,
`openapi.json` and its contract tests. N26a already derived `JsonSchema` on every
runtime type a `JobResult` carries.

## Global Constraints

- Branch `n26b-gecko-server-jobs` from a fresh `main` **after N26a has merged**.
- All of N26a's global constraints hold.
- Job routes return `202` with a `JobRecord`; one response shape per route; no `?wait=true`.
- No cancellation route in v0.
- No token in a query string; SSE is read with `fetch()`, so `Authorization` works.
- Bounds: buffer 1,000 events per job; at most 16 queued+running jobs (`429 TOO_MANY_JOBS`); finished jobs kept 1 hour, at most 128; active jobs never evicted. Shutdown grace for running jobs: 10 s. Broadcast capacity 256.
- `[server] allowed_roots` empty → every sync route `403 FEATURE_DISABLED`; configured → one uniform `400 INVALID_INPUT` refusal for any bad path.
- `max_concurrent_runs` default 4 (`NonZeroUsize`).
- `/model/fetch` takes no body: it fetches the configured model to the configured path.
- Job tests gate work on a `tokio::sync::Notify` (or take holds directly on `state.locks`), never on timing.
- **No test posts the real `/typedb/up`, `/typedb/down` or `/model/fetch` routes**, except `typedb_up_in_external_mode_succeeds_as_a_job` (Task 7), which runs against an external-mode config. Their work would start or stop a TypeDB server or download the model.
- Every task that adds or changes a route, a request type, a response type or a `ServerErrorCode` runs `just openapi` and commits `gecko-server/openapi.json` with the change, and adds its new types' fixtures to `contract_tests.rs`'s `fixtures()` table, so the contract tests are never red between tasks.
- Commits that change dependencies include `Cargo.lock`.
- New `AppState` fields are initialized inside `AppState::new` (N26a Task 9), so no existing caller changes.

## Review Focus

1. **A client that connects to `/events` after the job finished and its buffer was trimmed** — what remains of the buffer, then the terminal frame, then close; never a hang. Test in Task 4: `finished_job_with_trimmed_buffer_still_ends_the_stream`.
2. **`Last-Event-ID` that is not a number, or beyond the last seq** — a stream that replays from the start in both cases, and ends with the job, never a 4xx. Test in Task 6: `odd_last_event_ids_are_tolerated`.
3. **A sync whose bundle directory is removed between the 202 and the job starting** — the job fails with the uniform path refusal via `recheck()`, not a panic or an `IO_ERROR` revealing the path. Test in Task 8: `a_bundle_removed_after_acceptance_fails_the_job_uniformly`.
4. **A job requested while the server is shutting down** — `503 SHUTTING_DOWN`, not a job abandoned at once. Test in Task 4: `draining_refuses_new_jobs`.
5. **One job watched from two tabs while a model fetch emits thousands of progress events** — both streams end with the same terminal frame; neither blocks the work. Test in Task 4: `two_lagging_subscribers_both_get_the_terminal_frame`.

---

## File map

| File | Responsibility |
|---|---|
| `gecko-runtime/src/observer.rs` | `RuntimeEventView` |
| `gecko-runtime/src/policy.rs` | `AllowedRoots`, `CheckedDir`, `CheckedFile` |
| `gecko-runtime/src/lib.rs` | re-export `MAX_RUN_ARGS_LEN` |
| `gecko-mcp/src/server.rs`, `gecko-mcp/src/config.rs` | use `AllowedRoots` |
| `gecko-server/src/config.rs`, `main.rs`, `state.rs` | `allowed_roots`, `max_concurrent_runs`, `--allow-root`, shutdown |
| `gecko-server/src/jobs/{mod,model,store,observer,runner}.rs` | the job machinery |
| `gecko-server/src/routes/{jobs,lifecycle,sync,run}.rs` | routes |
| `gecko-server/openapi.json`, `src/openapi/contract_tests.rs` | contract |

---

### Task 0: Branch

- [ ] **Step 1:** Confirm N26a merged: `git fetch && git cat-file -e origin/main:gecko-server/openapi.json` succeeds; else stop.
- [ ] **Step 2:** `git switch main && git pull && git switch -c n26b-gecko-server-jobs`.

### Task 1: `RuntimeEventView`

**Files:** Modify `gecko-runtime/src/observer.rs`, `gecko-runtime/src/lib.rs` (re-export).

**Interfaces:**
- Produces: `#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))] #[serde(tag = "name", rename_all = "snake_case")] pub enum RuntimeEventView { … }` — one variant per `RuntimeEvent` variant, same field names, `PathBuf` fields as `String` (`display().to_string()`), and `BundleKind` gaining `Serialize`/`Deserialize` (`rename_all = "snake_case"`) and the schema derive. `SyncCompleted` carries `SyncResult` (schema derived in N26a).
- Produces: `impl From<&RuntimeEvent> for RuntimeEventView` — an exhaustive `match` with no `_` arm.

- [ ] **Step 1: Write the failing test** `runtime_event_views_serialize_tagged`: `ParsingBundle { kind: Okf, path: "/a/b" }` → `{"name":"parsing_bundle","kind":"okf","path":"/a/b"}`; `ModelFileProgress { total: None }` → `"total": null`; `PlaybookLog` → `{"name":"playbook_log","line":…}`.
- [ ] **Step 2:** `cargo test -p gecko-runtime --no-default-features --lib runtime_event_views` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run → PASS; `--features schema` builds.
- [ ] **Step 5:** Commit: "gecko-runtime: a serializable view of runtime events".

### Task 2: `AllowedRoots`

**Files:** Modify `gecko-runtime/src/policy.rs`, `gecko-mcp/src/server.rs` (replace `check_bundle_path`/`recheck_bundle_dir`), `gecko-mcp/src/config.rs` (canonicalize `sync_roots` through `AllowedRoots::new`).

**Interfaces:**
- Produces: `pub struct AllowedRoots(Vec<PathBuf>)` with `pub fn new(field: &str, roots: &[PathBuf]) -> Result<Self, RuntimeError>` (blocking: each root absolute, canonicalized, an existing directory; else `CONFIG_ERROR` with `field`), `pub fn is_empty(&self) -> bool`, `pub fn roots(&self) -> &[PathBuf]`, `pub async fn check_dir(&self, raw: &str) -> Result<CheckedDir, RuntimeError>`, `pub async fn check_file(&self, raw: &str) -> Result<CheckedFile, RuntimeError>`.
- Produces: `pub struct CheckedDir(PathBuf)` / `pub struct CheckedFile(PathBuf)` with `pub fn path(&self) -> &Path` and `pub async fn recheck(&self) -> Result<(), RuntimeError>` (leaf still a dir / regular file, not a symlink).
- Every refusal (relative, missing, wrong kind, outside roots, recheck failure) is `RuntimeError::InvalidInput { field: "path", message: PATH_REFUSED }`, `pub const PATH_REFUSED: &str = "the path is not an allowed directory or file under the configured roots"`. `gecko-mcp` keeps `check_bundle_path` and `recheck_bundle_dir` as thin wrappers over `AllowedRoots` that map the error to its own `field: "bundle_path"` and existing message, so its tests (`gecko-mcp/src/server.rs:1333-1414`) stay unchanged.

- [ ] **Step 1: Write the failing tests** (serviceless, `tempfile`): `dir_under_root_is_accepted`, `file_under_root_is_accepted_by_check_file_only`, `outside_root_is_refused`, `symlink_escaping_root_is_refused`, `relative_is_refused`, `missing_is_refused`, `every_refusal_has_the_same_message`, `recheck_catches_a_leaf_swapped_for_a_symlink`, `recheck_catches_a_removed_leaf`, `new_refuses_a_relative_root`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement; switch `gecko-mcp` over.
- [ ] **Step 4:** `cargo nextest run -p gecko-runtime -p gecko-mcp --no-default-features --features cyber` and `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber` → PASS.
- [ ] **Step 5:** Commit: "gecko-runtime: allowed roots for directories and files, shared with gecko-mcp".

### Task 3: Config: `allowed_roots`, `max_concurrent_runs`, `--allow-root`

**Files:** Modify `gecko-server/src/config.rs`, `main.rs`, `state.rs`; update `default_gecko_toml()`'s commented `[server]` block.

**Interfaces:**
- Produces: `ServerConfig { …, pub allowed_roots: Vec<PathBuf>, pub max_concurrent_runs: NonZeroUsize }` (default empty, 4); `pub fn merged_roots(cfg: &[PathBuf], flags: &[PathBuf]) -> Vec<PathBuf>`; `--allow-root <DIR>` (repeatable) appends. `main` builds `AllowedRoots::new("server.allowed_roots", …)` in `spawn_blocking`.
- Produces: `AppState` gains `pub roots: Arc<AllowedRoots>` and `pub runs: Arc<Semaphore>`. `AppState::new` keeps its signature: `roots` defaults to empty (every sync route then answers `FEATURE_DISABLED`) and `runs` is built from `cfg.max_concurrent_runs`. `pub fn with_roots(mut self, roots: AllowedRoots) -> Self` sets them; `main` and the sync tests use it.

- [ ] **Step 1: Write the failing tests:** `allowed_roots_default_empty`, `max_concurrent_runs_zero_is_refused`, `allow_root_flag_appends`.
- [ ] **Step 2–4:** FAIL; implement; PASS.
- [ ] **Step 5:** Commit: "gecko-server: allowed roots and run permits in [server]".

### Task 4: `JobStore`

**Files:** Create `gecko-server/src/jobs/mod.rs`, `jobs/model.rs`, `jobs/store.rs`; modify `gecko-server/src/error.rs` (add `ServerErrorCode::ShuttingDown` → 503, `SHUTTING_DOWN`) and `state.rs` (`pub jobs: JobStore`).

**Interfaces:**
- Produces (`model.rs`, all `Serialize + JsonSchema + Clone`):
  - `pub struct JobId(Uuid)`: `JobId::new()` (v4), `Display`/`FromStr`, serialized as a string, with a manual `JsonSchema` (`{ "type": "string", "format": "uuid" }`).
  - `#[serde(rename_all = "snake_case")] pub enum JobKind { TypedbUp, TypedbDown, ModelFetch, SyncOkf, SyncStix, SyncSensors, PlaybookRun }`.
  - `#[serde(rename_all = "snake_case")] pub enum JobStatus { Queued, Running, Succeeded, Failed }` (also the `?status=` filter).
  - `pub struct JobRecord { pub id: JobId, pub kind: JobKind, #[serde(skip_serializing_if = "Option::is_none")] pub database: Option<String>, #[serde(flatten)] pub state: JobState }`.
  - `#[serde(tag = "status", rename_all = "snake_case")] pub enum JobState { Queued { created_at: DateTime<Utc> }, Running { created_at, started_at }, Succeeded { created_at, started_at, finished_at, result: JobResult }, Failed { created_at, started_at: Option<DateTime<Utc>>, finished_at, error: ErrorEnvelope } }`.
  - `#[serde(tag = "kind", content = "value", rename_all = "snake_case")] pub enum JobResult { TypedbUp(UpReport), TypedbDown(DownReport), ModelFetch(ModelFetchOutcome), SyncOkf(SyncOkfOutcome), SyncStix(SyncStixOutcome), SyncSensors(SyncSensorsOutcome), PlaybookRun(RunOutcome) }`.
  - `pub struct JobEvent { pub seq: u64, #[serde(flatten)] pub frame: JobFrame }`; `#[serde(tag = "type", rename_all = "snake_case")] pub enum JobFrame { Progress { event: RuntimeEventView }, State { record: JobRecord }, Result { record: JobRecord }, Error { record: JobRecord } }`. `Result`/`Error` are terminal and carry the final record.
- Produces (`store.rs`): `pub struct JobStore` (`Clone`, `Arc<Mutex<Inner>>`, poison-tolerant):
  - `JobStore::new(broadcast_capacity: usize)`; `Default` uses 256. Each job's buffer is a `VecDeque<JobEvent>` (a run's log burst can be 10,000 lines, so trimming is O(1)).
  - `pub fn create(&self, id: JobId, kind: JobKind, database: Option<String>) -> Result<JobHandle, ApiError>` — runs eviction first (eviction runs only here); refuses `503 SHUTTING_DOWN` when draining and `429 TOO_MANY_JOBS` at 16 active.
  - `pub fn get(&self, id: &JobId) -> Option<JobRecord>`; `pub fn list(&self, database: Option<&str>, status: Option<JobStatus>) -> Vec<JobRecord>` (newest first).
  - `pub fn subscribe(&self, id: &JobId, after: Option<u64>) -> Option<Subscription>`; `Subscription { pub backlog: Vec<JobEvent>, pub live: Option<broadcast::Receiver<JobEvent>> }`. `after` beyond the job's last seq is treated as `None` (a stale or foreign `Last-Event-ID` replays from the start). Under the job's lock: if the job is finished, `backlog` is the buffered events with `seq > after` **ending with the terminal frame** and `live` is `None`; otherwise it subscribes first, then copies the buffered events with `seq > after`, and `live` is `Some`.
  - `pub fn begin_draining(&self)`; `pub fn active_count(&self) -> usize`.
  - `JobHandle`: `id()`, `running()`, `progress(RuntimeEventView)`, `finish(Result<JobResult, ErrorEnvelope>)`. **Each of these does seq assignment, the buffer update, the record update and `broadcast::send` inside one critical section of the store's mutex**, so live events leave in seq order. A `broadcast::send` error (no receivers) is ignored. `finish` writes the terminal state into the record and appends the terminal frame, which is never trimmed; trimming drops the oldest non-terminal event past 1,000. `progress` for a `ModelFileProgress` event replaces the job's single latest-progress entry (removed from its old position, appended with its new seq) instead of adding one.
  - Eviction: finished jobs older than 1 h, then the oldest finished beyond 128; never `Queued`/`Running`.
  - Clock injectable: `JobStore::with_clock(Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>)`.
- Stream rule (for Task 6): a stream drops any frame with `seq` ≤ the last it sent, and ends when it **sees** a `Result`/`Error` frame (sending it unless already sent), on `RecvError::Closed`, or when a resubscribe returns `None` (the job was evicted). On `RecvError::Lagged` it calls `subscribe(id, Some(last_sent))` again.

- [ ] **Step 1: Write the failing tests** (serviceless): `seqs_are_monotonic_per_job`, `subscribe_mid_job_sees_backlog_then_live_without_gap_or_repeat`, `subscribe_after_last_event_id_skips_earlier`, `concurrent_progress_from_threads_arrives_in_seq_order` (`JobStore::new(1024)`; 8 `std::thread`s × 100 events; one live receiver sees strictly increasing seqs), `a_last_event_id_beyond_the_end_replays_from_the_start`, `a_finished_job_subscription_has_no_live_receiver_and_ends_with_the_terminal_frame`, `two_lagging_subscribers_both_get_the_terminal_frame` (overflow 256 → `Lagged` → resubscribe → terminal), `model_progress_is_coalesced`, `buffer_is_bounded_at_1000_and_keeps_the_terminal_frame`, `finished_job_with_trimmed_buffer_still_ends_the_stream`, `sixteen_active_jobs_then_429`, `finished_jobs_expire_after_an_hour` (advance the injected clock, then `create` to trigger eviction), `at_most_128_finished_jobs_kept`, `active_jobs_are_never_evicted`, `list_filters_by_database_and_status`, `draining_refuses_new_jobs`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit: "gecko-server: in-memory job store with sequenced replay".

### Task 5: `JobObserver` and `start_job`

**Files:** Create `gecko-server/src/jobs/observer.rs`, `jobs/runner.rs`; extend `openapi/describe.rs` (`DescribeOutput` for `Accepted`).

**Interfaces:**
- Produces: `pub struct JobObserver(JobHandle)` implementing `gecko_runtime::Observer`: `event()` calls `handle.progress(RuntimeEventView::from(&e))` — no `.await`, no blocking send.
- Produces: `pub struct JobPlan { pub id: JobId, pub kind: JobKind, pub database: Option<String>, pub holds: Vec<HoldGuard>, pub permit: Option<Arc<Semaphore>> }`. **Every job route follows one sequence:** validate the request → `let id = JobId::new()` → take its holds with `Holder::job(kind, id.to_string())` (a conflict returns 409 and nothing else exists) → `start_job(state, JobPlan { … }, work)`.
- Produces: `pub fn start_job<F, Fut>(state: &AppState, plan: JobPlan, work: F) -> Result<JobRecord, ApiError> where F: FnOnce(Arc<dyn Observer>) -> Fut + Send + 'static, Fut: Future<Output = Result<JobResult, RuntimeError>> + Send + 'static`:
  1. `state.jobs.create(plan.id, plan.kind, plan.database)` (on refusal the holds drop as the error returns).
  2. Spawn a task that: acquires a permit from `plan.permit` if present (the job stays `Queued` meanwhile); calls `running()`; runs `work` in a nested `tokio::spawn` so a panic is caught from its `JoinHandle` (→ `INTERNAL`); **drops the permit and the holds**; then calls `finish(..)` (`RuntimeError::to_envelope()` on failure). Holds are released before the terminal frame is published, so a client chaining on `result` never meets its own finished job in a 409.
  3. Return the `Queued` record.
- Produces: `pub struct Accepted<T>(pub T)` → `202` JSON; `DescribeOutput for Result<Accepted<JobRecord>, ApiError>` documents `202` with `$ref JobRecord`.

- [ ] **Step 1: Write the failing tests** (serviceless; `#[tokio::test(flavor = "multi_thread")]`): `a_job_runs_to_success_and_releases_its_holds_before_finishing` (in a subscriber, on the `result` frame, `state.locks.holders(Some(db))` is empty), `a_failing_job_records_the_envelope`, `a_panicking_job_fails_with_internal`, `observer_events_become_progress_frames`, `a_permit_job_stays_queued_until_a_permit_frees` (semaphore of 1 held by the test → `get` says `queued`; release → `running`), `closing_every_subscriber_does_not_cancel_the_work`.
- [ ] **Step 2–4:** FAIL; implement; PASS.
- [ ] **Step 5:** Commit: "gecko-server: run jobs on their own tasks with runtime progress".

### Task 6: Job routes and SSE

**Files:** Create `gecko-server/src/routes/jobs.rs`; extend `openapi/describe.rs`; add `tokio-util = { version = "0.7", features = [] }` (for `tokio_util::sync::CancellationToken`) to `gecko-server/Cargo.toml` and `Cargo.lock`; test `gecko-server/tests/jobs_test.rs` (serviceless parts in the module).

**Interfaces:**
- Produces extractors with `DescribeInput` impls: `pub struct JobIdPath(pub JobId)` (path parameter `id`, `format: uuid`; bad uuid → 400 `field: "id"`), `pub struct LastEventId(pub Option<u64>)` (header `Last-Event-ID`, optional; an unparsable value is `None`, never an error).
- Produces: `#[derive(Deserialize, JsonSchema)] JobListQuery { database: Option<String>, status: Option<JobStatus> }`; `JobList { jobs: Vec<JobRecord> }`.
- Produces routes: `GET /api/v0/jobs` → `JobList`; `GET /api/v0/jobs/{id}` → `JobRecord` (unknown → 404 `NOT_FOUND`); `GET /api/v0/jobs/{id}/events` → `axum::response::sse::Sse` with `KeepAlive::default()`, built with `futures_util::stream::unfold` over the `Subscription` and Task 4's stream rule. Each frame: `id: <seq>`, `event: progress|state|result|error`, `data: <JobEvent JSON>`. The stream also ends when `state.shutdown` (a `CancellationToken`, added to `AppState` here) is cancelled.
- Produces: a `DescribeOutput` impl for the SSE response type documenting `200` `text/event-stream` with schema `$ref JobEvent`; `JobEvent`, `JobFrame`, `RuntimeEventView`, `JobRecord`, `JobResult`, `JobStatus` land in `components.schemas`.

- [ ] **Step 1: Write the failing tests:** `lists_and_gets_jobs`, `unknown_job_is_404`, `bad_job_id_is_400`, `events_stream_replays_then_ends_with_result`, `events_resume_after_last_event_id`, `odd_last_event_ids_are_tolerated` (non-numeric and too-large ids on a running job; after the job finishes, each stream has ended), `events_for_a_finished_job_replay_and_close`, `sse_frames_carry_id_and_event_name`, `events_need_the_bearer_token`, `streams_end_when_shutdown_is_signalled`.
- [ ] **Step 2–4:** FAIL; implement; PASS.
- [ ] **Step 5:** Commit: "gecko-server: job listing and SSE event streams".

### Task 7: Lifecycle jobs: TypeDB up/down, model fetch

**Files:** Create `gecko-server/src/routes/lifecycle.rs`; test `gecko-server/tests/lifecycle_jobs_test.rs`.

**Interfaces:**
- Produces: `pub(crate) fn lifecycle_job<F, Fut>(state: &AppState, kind: JobKind, take_hold: impl FnOnce(&DbLocks, Holder) -> Result<HoldGuard, Conflict>, work: F) -> Result<JobRecord, ApiError>` (Task 5's sequence: mint id, `take_hold(&state.locks, Holder::job(kind, id))`, `start_job`). The three handlers are one line each over it:
  - `POST /api/v0/typedb/up`: hold `|l, h| l.try_lifecycle(LifecycleScope::Up, h)`, work `rt.up()`;
  - `POST /api/v0/typedb/down`: `LifecycleScope::Down`, work `rt.down()`;
  - `POST /api/v0/model/fetch`: `|l, h| l.try_named("model", h)`, work `rt.model_fetch(None, None)`; its `Op` summary says to fetch before a present-state recall.

- [ ] **Step 1: Write the failing tests:** serviceless, calling `lifecycle_job` directly with the real hold closures and a `Notify`-gated `work`: `up_while_down_runs_is_409_naming_the_job`, `model_fetch_twice_is_409`, `model_fetch_during_up_is_allowed`, `a_refused_job_leaves_no_record`. Live (external-mode config, so `up` returns `ExternalManaged` without spawning anything): `typedb_up_in_external_mode_succeeds_as_a_job`.
- [ ] **Step 2–4:** FAIL; implement; PASS.
- [ ] **Step 5:** Commit: "gecko-server: TypeDB lifecycle and model fetch as jobs".

### Task 8: Sync jobs

**Files:** Create `gecko-server/src/routes/sync.rs`; test `gecko-server/tests/sync_jobs_test.rs` (`cyber` parts `required-features`).

**Interfaces:**
- Produces: `POST /api/v0/sync/okf`, body `#[serde(deny_unknown_fields)] OkfSyncBody { path: String, database: Option<String> }`. Preflight in order: `state.roots.is_empty()` → 403 `FEATURE_DISABLED`; `roots.check_dir(path)`; `database` given → `validate_database_name`, else `gecko_runtime::bundle_name(checked.path())` then validate; `id = JobId::new()`; `try_exclusive(db, Holder::job(SyncOkf, id))`; `start_job` with `database = Some(db)`. Work: `pub(crate) async fn okf_sync_work(rt: GeckoRuntime, db: String, checked: CheckedDir, obs: Arc<dyn Observer>) -> Result<JobResult, RuntimeError>` — `checked.recheck()`, then `rt.database(db).with_observer(obs).sync_okf(checked.path())`.
- Produces: `POST /api/v0/db/{db}/cyber/sync-stix`, body `StixSyncBody { path, bundle_name: Option<String> }` (`TargetDb`, `check_file`, exclusive `SyncStix`); `POST /api/v0/db/{db}/cyber/sync-sensors`, body `SensorsSyncBody { path, bundle_name: Option<String> }` (`PlainDb`, `check_file`, exclusive `SyncSensors`). cyber disabled → 403 `FEATURE_DISABLED`: `db.cyber_enabled()` on the `PlainDb` handle, and `state.rt.database(&name).cyber_enabled()` for `TargetDb` (building a handle does no I/O).

- [ ] **Step 1: Write the failing tests:** serviceless, in `routes/sync.rs`: `sync_without_roots_is_feature_disabled`, `path_outside_roots_is_the_uniform_400`, `a_bundle_removed_after_acceptance_fails_the_job_uniformly` (`check_dir` succeeds, the directory is removed, then `okf_sync_work(rt, db, checked, Arc::new(NoopObserver))` with a runtime at `127.0.0.1:1` returns the uniform `PATH_REFUSED` error before any database call). Live: `okf_sync_defaults_its_database_to_the_bundle_name` (record `database` equals `bundle.json`'s name; job succeeds; `GET /jobs?database=` finds it), `okf_sync_into_a_named_database`, `a_write_during_a_sync_is_409_naming_the_job` (take `try_exclusive(db, Holder::job(SyncOkf, "<id>"))` on `state.locks` directly; a memory write → 409 listing that holder),  `stix_sync_runs_as_a_job` (small STIX fixture from `cyber_stix_sync_test`), `sensors_sync_needs_an_existing_database`.
- [ ] **Step 2–4:** FAIL; implement; PASS.
- [ ] **Step 5:** Commit: "gecko-server: OKF, STIX and sensor syncs as jobs".

### Task 9: Playbook runs

**Files:** Create `gecko-server/src/routes/run.rs`; modify `gecko-runtime/src/lib.rs` (`pub use gecko_engine::…::MAX_RUN_ARGS_LEN`, from where `ops/run.rs` imports it); test `gecko-server/tests/run_jobs_test.rs` (`#[tokio::test(flavor = "multi_thread")]`).

**Interfaces:**
- Produces: `POST /api/v0/db/{db}/playbooks/run?id=`, body `#[serde(deny_unknown_fields)] RunBody { args: Option<serde_json::Map<String, Value>> }`. Preflight: `PlainDb`, `required_id`, serialized args over `MAX_RUN_ARGS_LEN` → 400 `field: "args"`, `id = JobId::new()`, `try_shared(db, Holder::job(PlaybookRun, id))`, `start_job` with `permit: Some(state.runs.clone())`. Work: `run_playbook(concept_id, args.as_ref())`. A failed program is `Succeeded` with `execution.success == false`.

- [ ] **Step 1: Write the failing tests** (live): `a_run_job_returns_the_run_outcome`, `a_failing_program_is_a_succeeded_job`, `oversized_args_are_refused_before_a_job_exists`, `two_runs_on_one_database_proceed_together` (neither is 409 and both succeed), `runs_beyond_the_permits_stay_queued` (`max_concurrent_runs = 1`; hold the one permit from the test → second job `queued`), `a_sync_during_a_run_is_409`.
- [ ] **Step 2–4:** FAIL; implement; PASS.
- [ ] **Step 5:** Commit: "gecko-server: playbook runs as jobs".

### Task 10: Shutdown with jobs

**Files:** Modify `gecko-server/src/main.rs`.

**Interfaces:**
- On signal, in order:
  1. `jobs.begin_draining()` (new jobs → 503 `SHUTTING_DOWN`).
  2. Fire `axum::serve`'s graceful-shutdown future: no new connections; open streams stay alive.
  3. Wait up to 10 s for `jobs.active_count() == 0`.
  4. Cancel `state.shutdown`, ending any stream still open (on an abandoned job or an idle client), and wait for `serve` to return within N26a's bounded timeout.
  5. `evict_all_indexes`; return from `block_on`; N26a's `runtime.shutdown_timeout(5 s)` stops waiting for blocking-pool work. A job still running at the deadline is abandoned.

- [ ] **Step 1: Write the failing tests** (live, binary over `ureq`, SIGTERM via `libc::kill`): `sigterm_waits_for_a_short_running_job` (a playbook that busy-loops ~1 s; SIGTERM; the job's `result` arrives on an open SSE stream; exit 0), `sigterm_with_an_open_stream_exits_within_the_deadline` (a stream on a job running a playbook that busy-loops for 60 s with a matching `timeout-ms`; SIGTERM; exit 0 within 20 s).
- [ ] **Step 2–4:** FAIL; implement; PASS.
- [ ] **Step 5:** Commit: "gecko-server: drain jobs before shutting down".

### Task 11: Contract, docs, final verification

**Files:** `gecko-server/src/openapi/contract_tests.rs` (check the earlier tasks' fixtures cover `JobRecord` in every `JobState`, one `JobResult` per variant, a `JobEvent` of every `JobFrame`, several `RuntimeEventView` variants and `JobList`; `every_response_schema_has_a_fixture` must already be green), `README.md` (jobs, SSE with `fetch()`, `allowed_roots`), `docs/refactor/KNOWN-LIMITATIONS.md` (jobs are in memory; no cancel; playbook logs arrive at the end; jobs abandoned at the shutdown deadline; a job that hangs keeps its holds until the server restarts), `docs/refactor/OWED-WORK-LEDGER.md` (mark N26b done the way the ledger marks rows), `CLAUDE.md` (one sentence on jobs).

- [ ] **Step 1:** Run the contract tests (`just openapi` should produce no diff) → PASS.
- [ ] **Step 2:** Run N26a Task 19's full CI set → all PASS.
- [ ] **Step 3:** Commit: "gecko-server: job contract and docs".
- [ ] **Step 4:** Request the final branch review (Fable) before opening the PR.
