# N18 — `<db>.hnsw.lock` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** At most one handle, across processes, saves a database's `.hnsw` file; every other run commits to TypeDB, keeps its index changes in memory, and says so only when it changed the index.

**Architecture:** `gecko-semantic-index` gains an `IndexLock` (an exclusive `File::try_lock` on `<db>.hnsw.lock`) owned by `HnswIndex`'s persist state, so `detach()` releases it atomically. `gecko-runtime` takes the lock before reading the snapshot, caches detached handles, promotes them when the lock frees, and reports `IndexNotSaved` at the end of a run whose writer changed the index on a non-saving handle. `drop_database` cleans up only under the lock.

**Tech Stack:** Rust (stable 1.97, `std::fs::File::try_lock`), tokio, wasmtime sandbox, TypeDB 3.15 for live tests.

**Spec:** `docs/superpowers/specs/2026-12-01-hnsw-index-lock-design.md`

## Global Constraints

- No new crate: locking is `std::fs::File::try_lock` (`TryLockError::WouldBlock` = contended).
- Lock file `<dir>/<db>.hnsw.lock`, opened `read(true).write(true).create(true)`, never `truncate`, never read-only; never deleted by anything.
- Lock/index-dir I/O happens on the blocking pool (`ops::blocking`), never on an async worker.
- A lock failure never fails a run (invariant 8): an I/O error warns and opens detached. A `config::index_file` error stays fatal, as today.
- Lock poisoning on these paths uses `.unwrap_or_else(|e| e.into_inner())`.
- `RunOutcome` and the `--json` DTO do not change.
- Note copy: `note: index changes for '<db>' were kept in memory only: <reason>`; reasons `another process holds its lock`, `the index was evicted`, or the lock's I/O error text.
- Drop warning copy: `index cleanup for '<db>' was skipped: another process holds its lock` / `index cleanup for '<db>' was skipped: <error>`.
- Comments are greenfield (no `N18`, no "now"/"used to"). Stage named paths only.
- Gates: `cargo fmt --all -- --check`; `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings` (and again with `--features cyber`); `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`.

## Review Focus

1. An unwritable index dir (or a filesystem without locks): the run still succeeds, detached — Task 4 `a_lock_io_error_opens_detached_and_the_index_still_serves`.
2. A long-lived runtime while another process holds the lock: every run probes, none reopens or rebuilds — Task 4 `a_cached_detached_handle_is_served_without_reopening`.
3. The runtime gone while a post-commit save is in flight: the lock lives until the last `Arc<HnswIndex>` drops — Task 2 `the_lock_lives_as_long_as_the_index`.
4. `gecko drop` of a database that never had an index: no lock file and no index dir appear — Task 6 `a_drop_without_an_index_creates_no_lock_file`.
5. A promotion while a run is still on the old handle: the old handle never writes the file again — Task 4 `a_promotion_detaches_nothing_but_the_old_handle_never_saves`.

---

### Task 1: `IndexLock`

**Files:**
- Create: `core/gecko-semantic-index/src/lock.rs`
- Modify: `core/gecko-semantic-index/src/lib.rs` (`mod lock; pub use lock::{IndexLock, LockAttempt, ExistingLockAttempt, index_lock_path};`)

**Interfaces:**
- Produces:
  - `pub fn index_lock_path(index_file: &Path) -> PathBuf` — appends `.lock` to the full file name (`d.hnsw` → `d.hnsw.lock`), never `with_extension`.
  - `pub struct IndexLock(File)` (no public constructor besides below; `Debug`).
  - `pub enum LockAttempt { Acquired(IndexLock), Contended }`
  - `pub enum ExistingLockAttempt { Acquired(IndexLock), Contended, NotFound }`
  - `IndexLock::try_acquire(path: &Path) -> io::Result<LockAttempt>` — creates the parent dir and the file.
  - `IndexLock::try_acquire_existing(path: &Path) -> io::Result<ExistingLockAttempt>` — `create(false)`; a missing file is `NotFound`; creates nothing.

- [ ] **Step 1: Write the failing tests** (in `lock.rs`, `tempfile` dev-dep if absent):
  - `the_lock_path_keeps_the_hnsw_extension`: `index_lock_path(Path::new("/x/d.hnsw")) == PathBuf::from("/x/d.hnsw.lock")`.
  - `a_held_lock_is_contended_until_dropped`: first `try_acquire` → `Acquired(a)`; second → `Contended`; `drop(a)`; third → `Acquired`.
  - `acquiring_creates_the_directory_and_file`: path under `tmp/sub/d.hnsw.lock` → `Acquired`, file exists, length 0.
  - `acquiring_never_truncates`: write `b"x"` to the lock file first; after `Acquired`, contents still `b"x"`.
  - `acquiring_an_existing_lock_creates_nothing`: on `tmp/missing/d.hnsw.lock` → `NotFound`, and `tmp/missing` does not exist.
  - `an_existing_lock_held_elsewhere_is_contended`: hold via `try_acquire`; `try_acquire_existing` → `Contended`; after drop → `Acquired`.
- [ ] **Step 2: Run** `cargo test -p gecko-semantic-index --no-default-features lock` — Expected: FAIL to compile (`IndexLock` missing).
- [ ] **Step 3: Implement** per Interfaces. `TryLockError::WouldBlock` → `Contended`; `TryLockError::Error(e)` → `Err(e)`; `NotFound` from the open in `try_acquire_existing` → `NotFound`.
- [ ] **Step 4: Run** the same command — Expected: 6 passed.
- [ ] **Step 5: Commit** `core/gecko-semantic-index/src/lock.rs`, `src/lib.rs`, `Cargo.toml` (if a dev-dep was added): "An index lock file that exists only while held".

### Task 2: `HnswIndex` owns its lock

**Files:**
- Modify: `core/gecko-semantic-index/src/index.rs`

**Interfaces:**
- Consumes: `IndexLock` (Task 1).
- Produces:
  - `HnswIndex::open_locked(path, model_id: &str, dim: usize, lock: IndexLock) -> Result<Self>`
  - `HnswIndex::open_detached(path, model_id: &str, dim: usize) -> Result<Self>`
  - `HnswIndex::open` unchanged in signature and behaviour (`Unlocked`: saves, no lock).
  - `HnswIndex::is_detached(&self) -> bool` — reads a lock-free `AtomicBool` mirror; never touches the `RwLock`.
  - `HnswIndex::detach(&self)` — unchanged signature; drops the lock under the write lock.
- Internals: `inner: RwLock<Inner>` becomes `state: RwLock<IndexState>`, `struct IndexState { inner: Inner, persist: PersistMode }`, `enum PersistMode { Unlocked, Locked(IndexLock), Detached }`. `persist(&self, state: &IndexState)` saves unless `Detached`. `remove_many`/`reset` assign `state.inner` only. `detached: AtomicBool` stays only as the mirror `is_detached` reads, set inside `detach()` while the write lock is held.

- [ ] **Step 1: Write the failing tests** (in `index.rs` tests):
  - `a_locked_index_saves_and_holds_its_lock`: acquire `lock_path`, `open_locked`, upsert → file exists; `IndexLock::try_acquire(lock_path)` → `Contended`.
  - `detaching_a_locked_index_releases_its_lock`: after `detach()`, `try_acquire` → `Acquired`; `is_detached()` is true; a later upsert does not change the file's bytes.
  - `an_index_opened_detached_never_saves`: `open_detached`, upsert → file absent; `is_detached()` true.
  - `compaction_and_reset_keep_the_lock`: locked index; `remove_many` of one id, then `reset()`; `try_acquire` still `Contended`; a following upsert still writes the file.
  - `the_lock_lives_as_long_as_the_index`: `open_locked` into an `Arc`, clone it, drop one clone → still `Contended`; drop the last → `Acquired`.
  - `a_locked_open_reads_the_snapshot`: write a snapshot via an `open` handle with one entry, then `open_locked` on the same path → `len() == 1`.
- [ ] **Step 2: Run** `cargo test -p gecko-semantic-index --no-default-features` — Expected: FAIL to compile (`open_locked` missing).
- [ ] **Step 3: Implement** per Interfaces. Keep `hold_as_persist` (test-hooks) working on the new `state` lock. Existing tests `a_detached_index_never_persists` and `two_handles_on_one_path_persist_valid_json` stay unchanged and green.
- [ ] **Step 4: Run** the same command — Expected: all pass.
- [ ] **Step 5: Commit** `core/gecko-semantic-index/src/index.rs`: "An index holds its file's lock and releases it when detached".

### Task 3: A writer records that it changed the index

**Files:**
- Modify: `core/mem-gecko/src/writer/index.rs`, `core/mem-gecko/src/writer/mod.rs`, `core/mem-gecko/src/lib.rs`
- Test: `core/mem-gecko/src/writer/tests.rs`

**Interfaces:**
- Produces:
  - `pub struct IndexChanged(AtomicBool)` (`Default`, `Debug`) with `pub fn mark(&self)` and `pub fn is_marked(&self) -> bool`; exported from `mem_gecko`.
  - `MemWriter::with_index_changed(self, changed: Arc<IndexChanged>) -> Self` (mirrors `with_index_drift`); the default is a private fresh flag.
  - `MemWriter::index_changed(&self) -> bool`.
  - `spawn_hook` marks the flag before spawning its work, so every post-commit upsert/remove/replace counts, whatever the outcome. `reconcile_index` does not mark it.

- [ ] **Step 1: Write the failing tests** (`RecordingGraphStore`, `OkEmbedder`, `OkIndex` as in `a_post_commit_index_update_that_succeeds_raises_no_drift`):
  - `a_belief_write_marks_the_index_changed`: `assert_belief` → `w.index_changed()`.
  - `a_bound_edge_writer_marks_the_index_changed`: through `edge_writer_for(...).assert_belief_with_edges(...)` (setup as at `tests.rs:808`) → marked.
  - `reconciling_does_not_mark_the_index_changed`: `reconcile_index()` on a writer whose graph has a belief the index lacks → not marked (reconcile adds it).
  - `writes_without_an_index_do_not_mark_it`: writer with `index: None`, `assert_belief` → not marked.
- [ ] **Step 2: Run** `cargo test -p mem-gecko --no-default-features --lib index_changed` — Expected: FAIL to compile.
- [ ] **Step 3: Implement** per Interfaces.
- [ ] **Step 4: Run** `cargo test -p mem-gecko --no-default-features --lib` — Expected: all pass.
- [ ] **Step 5: Commit** the three source files and `tests.rs`: "A writer records that a run changed its index".

### Task 4: The runtime locks, caches and promotes index handles

**Files:**
- Modify: `gecko-runtime/src/ops/resources.rs`, `gecko-runtime/src/config/paths.rs`

**Interfaces:**
- Consumes: Tasks 1–2.
- Produces:
  - `config::index_lock_file(cfg, database) -> Result<PathBuf, RuntimeError>` = `index_lock_path(&index_file(cfg, database)?)`; creates nothing.
  - `pub(crate) enum OpenMode { Locked, Detached(DetachReason) }`, `pub(crate) enum DetachReason { Contended, Io(String) }`.
  - `OpenIndex` gains `pub(crate) mode: OpenMode` and `superseded: AtomicBool` (`pub(crate) fn is_superseded(&self) -> bool`), plus `pub(crate) fn saves(&self) -> bool` = `matches!(mode, Locked) && !index.is_detached()`, and `pub(crate) fn not_saved_reason(&self) -> Option<String>` returning the Global Constraints reason copy (`Locked` + detached → "the index was evicted").
  - `OpenIndex::new(path, index, mode, drift: Arc<IndexDrift>)` (tests that build one pass `OpenMode::Locked` and `Arc::new(IndexDrift::raised())`).
  - `RunResources::index` unchanged in signature.
  - `async fn swap_in(&self, database: &str, old: &Arc<OpenIndex>, fresh: OpenIndex) -> Arc<OpenIndex>`: the promotion's swap. Installs `fresh` in a new slot and sets `old.superseded` only if the cache's slot for `database` still holds `old` (`Arc::ptr_eq`); otherwise detaches `fresh` on the blocking pool and returns what the cache holds, or `old` when evicted.
- Behaviour:
  - `open_index` (blocking pool): resolve file → `IndexLock::try_acquire(lock path)` → `Acquired` ⇒ `open_locked`, `Contended` ⇒ `open_detached` + `debug!`, `Err(e)` ⇒ `warn!` + `open_detached` with `DetachReason::Io(e.to_string())`.
  - In `index()`, after the slot yields `open`: if `open.mode` is `Detached`, take a per-slot probe mutex (add `probe: tokio::sync::Mutex<()>` to `OpenIndex`), re-check the cache with `Arc::ptr_eq` on the slot's handle; if replaced or evicted, release and re-run `index()` from the cache; else probe `try_acquire` on the blocking pool: `Contended`/`Err` ⇒ return `open`; `Acquired(lock)` ⇒ `open_locked` a fresh handle carrying `Arc::clone(&open.drift)` raised, then under the cache lock swap a new `IndexSlot` holding it only if the cache still holds the old slot — on success set `open.superseded`, on failure `detach()` the fresh handle; return whichever the cache now holds (or the old handle if evicted).

- [ ] **Step 1: Write the failing tests** (in `resources.rs`, two runtimes via `runtime_at("127.0.0.1:1", indexed(dir))` on one dir; helper `upsert`):
  - `a_second_runtime_opens_detached_and_never_changes_the_file`: rt1 opens `d`, upserts (file bytes B); rt2 opens `d` → `mode` is `Detached(Contended)`, upsert on rt2's handle; file bytes still B.
  - `a_cached_detached_handle_is_served_without_reopening`: as above, call rt2 `index()` three times → same `Arc`, `index_opens` on rt2 stays 1.
  - `a_detached_handle_is_promoted_once_the_lock_frees`: rt1 `evict_index("d")`; rt2 `index()` → a different handle, `mode` `Locked`, its drift raised, old handle `is_superseded()`, an upsert on the new handle changes the file.
  - `a_promotion_detaches_nothing_but_the_old_handle_never_saves`: after the promotion above, upsert on the old handle → file bytes unchanged by it.
  - `runs_waiting_on_one_probe_all_get_the_promoted_handle`: rt1 evicts; `join_all` of 4 rt2 `index()` calls → all `Arc::ptr_eq` to one `Locked` handle; `index_opens` grew by exactly 1.
  - `an_eviction_racing_a_promotion_leaves_no_second_holder`: rt2 holds a detached `old`; rt1 evicts; the test acquires the lock, `open_locked`s a `fresh` with it, then `rt2.evict_index("d")`, then `swap_in("d", &old, fresh)` → returns `old`, `cached_index("d")` is `None`, `old` is not superseded, and `IndexLock::try_acquire(lock path)` → `Acquired` (fresh released it).
  - `a_lock_io_error_opens_detached_and_the_index_still_serves`: make the lock path a directory (`create_dir_all(dir/d.hnsw.lock)`) → `index()` is `Ok`, `mode` is `Detached(Io(_))`, upsert/query on it work.
  - Update existing tests to the new `OpenIndex::new` signature; `an_open_in_flight_across_an_eviction_is_detached_and_not_cached` and `an_evicted_handle_no_longer_writes_its_file` stay green, and the latter also asserts the lock is free after `evict_index`.
- [ ] **Step 2: Run** `cargo test -p gecko-runtime --no-default-features --lib resources` — Expected: FAIL to compile.
- [ ] **Step 3: Implement** per Interfaces.
- [ ] **Step 4: Run** the same command — Expected: all pass.
- [ ] **Step 5: Commit** `resources.rs`, `config/paths.rs`: "Runtimes take a database's index lock, and a detached handle is promoted when it frees".

### Task 5: A run reports changes it could not save

**Files:**
- Modify: `gecko-runtime/src/observer.rs`, `gecko-runtime/src/ops/mod.rs`, `gecko-runtime/src/ops/run.rs`, `gecko-bin/src/render.rs`

**Interfaces:**
- Consumes: Task 3 (`IndexChanged`, `with_index_changed`), Task 4 (`OpenIndex::saves`, `not_saved_reason`, `is_superseded`, `drift`).
- Produces:
  - `RuntimeEvent::IndexNotSaved { database: String, reason: String }`.
  - `pub(crate) struct RunIndex { open: Arc<OpenIndex>, changed: Arc<IndexChanged> }` in `ops/mod.rs`, with `fn report(&self, observer: &dyn Observer, database: &str)` (sends the event when `changed.is_marked() && !open.saves()`) and `impl Drop` (raises `open.drift` when `changed.is_marked() && open.is_superseded()`).
  - `build_epistemic_writer` returns `(Arc<MemWriter>, Option<RunIndex>)` (`None` when the index is disabled); `build_host_bridge` returns `(ExtensionCallback, Option<RunIndex>)`.
  - The reconcile `info!` gains `saves = open.saves()`.
  - `run_playbook` binds the `RunIndex` before the pipeline (so its `Drop` runs on every exit, `?` included) and calls `report` right after `emit_logs`.
  - `CliObserver`: `IndexNotSaved` → `eprintln!("note: index changes for '{database}' were kept in memory only: {reason}")`, both strings through `terminal_safe`.

- [ ] **Step 1: Write the failing tests:**
  - `ops/mod.rs`: `a_run_that_changed_a_non_saving_index_reports_it` (detached `OpenIndex`, marked flag, `RecordingObserver` → one `IndexNotSaved { database: "d", reason: "another process holds its lock" }`); `a_run_that_changed_nothing_reports_nothing` (unmarked → no event); `a_saving_index_reports_nothing` (locked + marked → none); `an_evicted_locked_handle_reports_eviction` (locked, `detach()`, marked → reason `"the index was evicted"`); `a_superseded_handle_raises_the_shared_drift_when_dropped` (drift lowered via `take()`, superseded, marked → after `drop(run_index)` drift is raised; unmarked → not raised).
  - `render.rs`: `the_index_not_saved_note_names_the_database_and_reason` (factor a `index_not_saved_note(database, reason) -> String` helper and assert the exact copy, escaping a `\x1b` in `database`).
- [ ] **Step 2: Run** `cargo test -p gecko-runtime --no-default-features --lib run_index` and `cargo test -p gecko-bin --no-default-features --bin gecko index_not_saved` — Expected: FAIL to compile.
- [ ] **Step 3: Implement** per Interfaces; fix `two_runs_on_one_runtime_share_the_embedder_and_index` for the new return type.
- [ ] **Step 4: Run** both commands, then `cargo test -p gecko-runtime --no-default-features --features cyber --lib` — Expected: all pass.
- [ ] **Step 5: Commit** the four files: "A run that changed an index it cannot save says so".

### Task 6: `drop_database` cleans up only under the lock

**Files:**
- Modify: `gecko-runtime/src/ops/lifecycle.rs` (`remove_index_file`)

**Interfaces:**
- Consumes: `IndexLock::try_acquire_existing`, `config::index_lock_file`.
- Behaviour: before removing anything, `try_acquire_existing(lock path)`: `Acquired(guard)` ⇒ remove as today while holding `guard`; `NotFound` ⇒ remove as today; `Contended` ⇒ push `IndexCleanup::Warning` with the Global Constraints copy and return; `Err(e)` ⇒ same with `<error>`. The lock file itself is never removed (the `.tmp` sweep already skips it: it doesn't end in `.tmp`).

- [ ] **Step 1: Write the failing tests** (beside the test at `lifecycle.rs:823`):
  - `a_drop_while_another_process_holds_the_lock_keeps_the_files`: write `d.hnsw` and a `d.hnsw.1.0.tmp`; hold `IndexLock::try_acquire(d.hnsw.lock)`; `remove_index_file` → exactly one `Warning("index cleanup for 'd' was skipped: another process holds its lock")`; both files remain.
  - `a_drop_without_an_index_creates_no_lock_file`: config dir `tmp/idx` absent → `remove_index_file` returns no steps; `tmp/idx` still absent.
  - `a_drop_under_a_free_lock_removes_the_index_and_keeps_the_lock_file`: lock file exists, free; `d.hnsw` removed; `d.hnsw.lock` still exists.
  - `a_drop_whose_lock_cannot_be_opened_is_skipped_with_a_warning`: make `d.hnsw.lock` a directory → one `Warning` starting `index cleanup for 'd' was skipped: `; `d.hnsw` remains.
- [ ] **Step 2: Run** `cargo test -p gecko-runtime --no-default-features --lib drop` — Expected: the Contended and Err tests FAIL (files removed); the others may pass already — note which.
- [ ] **Step 3: Implement** per Behaviour.
- [ ] **Step 4: Run** the same command — Expected: all pass.
- [ ] **Step 5: Commit** `lifecycle.rs`: "A drop leaves an index another process holds".

### Task 7: Live proof, CLI proof, docs

**Files:**
- Create: `gecko-runtime/tests/index_lock_test.rs`
- Modify: `gecko-bin/tests/index_per_database_cli_test.rs`, `gecko-bin/Cargo.toml` (dev-dep `gecko-semantic-index` if absent), `docs/refactor/KNOWN-LIMITATIONS.md` ("Semantic index files"), `docs/refactor/OWED-WORK-LEDGER.md` (N18 → Landed, "Last reconciled" to the N17 merge `6c2d7ea`), `docs/superpowers/specs/2026-12-01-hnsw-index-lock-design.md` (Status: Approved)

**Interfaces:**
- Consumes: everything above. Live tests follow `playbook_logs_test.rs` (unique database, `Cleanup`, `Recorder`), with `[semantic_index] enabled = true`, `embedder = "stub"`, `dir` a tempdir shared by both runtimes.

- [ ] **Step 1: Write the failing tests:**
  - `index_lock_test.rs`, two `GeckoRuntime`s on one index dir, one database, bundle with playbooks `derive.md` (`scopes: [mem:derive]`, calls `mem.derive({...}, [])`) and `recall.md` (`scopes: [mem:recall]`, calls `mem.recall(...)`):
    - `only_the_lock_holder_saves_and_the_other_run_says_so`: rt1 runs `derive` (file bytes B1); rt2 runs `derive` → both succeed, both beliefs in TypeDB (a `query` count of 2), file bytes still B1, rt2's recorder has exactly one `IndexNotSaved`, rt1's none.
    - `a_run_that_changes_no_index_says_nothing`: rt2 runs `recall` while rt1 holds → no `IndexNotSaved`.
    - `a_promoted_runtime_saves_every_belief`: rt1 runs `derive`; rt2 runs `derive` (not saved); `rt1.evict_index(db)`; rt2 runs `derive` (promotes, reconciles) → no `IndexNotSaved` for that run, and the file's snapshot `entries` length equals the belief count in TypeDB (3). The late-write-after-swap path is pinned at unit level in Task 5 (`a_superseded_handle_raises_the_shared_drift_when_dropped`).
  - `index_per_database_cli_test.rs`: `a_run_whose_index_lock_is_held_prints_the_note`: the test holds `IndexLock::try_acquire` on the rig's `<db>.hnsw.lock`; `gecko run` of a `mem:derive` playbook → exit 0, stderr contains `note: index changes for '<db>' were kept in memory only: another process holds its lock`, the index file is unchanged; the same with `--json` → stdout parses as before and stderr lacks `note:`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --no-default-features --test index_lock_test -j 1` and `cargo nextest run -p gecko-bin --no-default-features --test index_per_database_cli_test -j 1` — Expected: PASS if Tasks 1–6 are right (these are acceptance tests over finished code). Mutation check: comment out the `report` call in `run_playbook` → `only_the_lock_holder…` and the CLI test FAIL; restore.
- [ ] **Step 3: Docs.** KNOWN-LIMITATIONS: the four bullets in the spec's Docs section. Ledger: move N18 to Landed with its tests. Spec status Approved.
- [ ] **Step 4: Run all gates** (Global Constraints) — Expected: fmt clean, both clippy runs clean, nextest all pass.
- [ ] **Step 5: Commit** the named files: "Two runtimes on one index: only the holder saves (live and CLI proof); docs".
