# Keep the async runtime unblocked — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** No playbook guest, embed or index file write can hold a Tokio async worker:
a spinning guest yields at every epoch tick, and every embed and index call in the mem
write, recall, reconcile and detach paths runs on the blocking pool.

**Architecture:** The executor installs an `epoch_deadline_callback` that yields through
`tokio::task::yield_now` and interrupts at a wall-clock deadline. `MemWriter`'s index
hooks become `async fn`s that spawn one blocking task each, which logs, raises
`IndexDrift` and carries a drop guard, so a dropped caller or a panic still flags the
index. Recall, reconcile and the runtime's `detach` calls go through `spawn_blocking`.

**Tech Stack:** Rust, Tokio, wasmtime 51.0.0, `mem-gecko`, `gecko-runtime`.

**Spec:** `docs/superpowers/specs/2026-11-29-async-runtime-unblocked-design.md`

## Global Constraints

- wasmtime and wasmtime-wasi stay at 51.0.0.
- `run_playbook`'s multi-thread requirement and the bridge's `block_in_place` are unchanged.
- Hooks stay post-commit and best-effort (invariant 8): a hook failure warns and raises
  `IndexDrift`, never fails the graph write.
- The timeout error keeps its text `execution timed out after <ms> ms` and its
  `FailureKind::Timeout`.
- Use `UpdateDeadline::YieldCustom(1, Box::pin(tokio::task::yield_now()))`, never
  `UpdateDeadline::Yield`.
- Lock poisoning on best-effort and `Drop` paths uses `.unwrap_or_else(|e| e.into_inner())`.
- No change to `core/js-sandbox` (no guest rebuild) and none to `CandleEmbedder`.
- Comments are greenfield (`CLAUDE.md`): no plan tags, no "now"/"no longer".
- Gates before every commit, each checked by its own exit code:
  `cargo fmt --all -- --check`;
  `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`;
  the same with `--features cyber`.
- Stage named paths only. Commit messages end with
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

**The liveness probe** (used by Tasks 1–4): a spawned task that ticks a
`tokio::time::interval(Duration::from_millis(5))` with
`MissedTickBehavior::Skip`, incrementing an `Arc<AtomicUsize>`. Read the count
immediately after the awaited work returns, with no await in between. On
`#[tokio::test]` (current-thread) the probe and the work share the one thread, so the
work may be awaited in the test body. On `#[tokio::test(flavor = "multi_thread",
worker_threads = 1)]` the test body runs on the test thread, not the worker, so the work
under test **must be `tokio::spawn`ed** (and its join handle awaited) or the probe owns
the worker and can never be starved. Assert "at least N ticks" with N about a third of
what is achievable (Task 1: one tick per 10 ms yield at most), never an exact count. Each
task defines the probe in its own test module; a three-line helper duplicated across two
crates is fine. Where a test waits for background work (a dropped caller's hook), poll
the condition every 10 ms with a 5 s cap instead of sleeping a fixed time.

## Review Focus

1. **A guest that mixes host calls with a spin.** A playbook calls `mem.*` (through
   `block_in_place`) and then loops; the yield and the bridge must coexist on a
   one-worker multi-thread runtime, and the run must still time out. → Task 1,
   `a_guest_spinning_after_a_host_call_still_yields_and_times_out` (regression).
2. **A run future dropped mid-guest.** A Stage 2 host drops a run (timeout, disconnect)
   while the guest is suspended at a yield; the executor must stay usable for the next
   run. → Task 1, `dropping_a_spinning_run_leaves_the_executor_usable`.
3. **The smallest timeout.** `timeout-ms: 1` must still time out promptly, not hang or
   run unbounded. → Task 1, `a_one_ms_timeout_times_out`.
4. **Index disabled.** With no embedder or no index the hooks spawn nothing and the
   write still succeeds; existing `no_index_configured_skips_embed`,
   `supersede_without_embedder_never_removes`, `retract_without_embedder_never_removes`
   stay green (Task 2 must keep the both-present gate before spawning).
5. **Read-your-write.** A write's vector is in the index when the write returns, so a
   recall right after it surfaces the item; existing `semantic_index_integration.rs`
   stays green (Task 2 awaits the hook).

---

### Task 1: The guest yields its worker and times out on the wall clock (N12)

**Files:**
- Modify: `core/gecko-engine/src/sandbox/wasm_executor.rs` (`timeout_epochs` at `:54`,
  the deadline at `:411-412`, the test `a_timeout_never_fires_before_its_time` at
  `:566-580`)
- Test: the `#[cfg(test)] mod tests` in the same file

**Interfaces:**
- Consumes: nothing new.
- Produces: no new public items. `timeout_epochs` is deleted.

- [ ] **Step 1: Write the failing tests** (in `wasm_executor.rs` tests, using the
  existing `evaluate_with`)

```rust
#[tokio::test]
async fn a_spinning_guest_leaves_other_tasks_running() {
    let guest = WasmExecutor::new().unwrap();
    let ticks = probe(); // spawns the liveness probe, returns Arc<AtomicUsize>
    let r = evaluate_with(&guest, "while (true) {}", Some(300)).await;
    let seen = ticks.load(Ordering::SeqCst);
    assert_eq!(r.failure_kind(), Some(FailureKind::Timeout));
    assert!(seen >= 5, "the probe ticked {seen} times beside a 300 ms spin");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_spinning_guest_leaves_the_one_worker_to_other_tasks() {
    // The only test that pins YieldCustom(tokio::task::yield_now) over
    // UpdateDeadline::Yield: the current-thread scheduler has no LIFO slot.
    // guest = Arc::new(WasmExecutor::new().unwrap()); ticks = probe();
    // tokio::spawn a 300 ms "while (true) {}" run on a clone of `guest`; await it
    assert_eq!(r.failure_kind(), Some(FailureKind::Timeout));
    assert!(seen >= 5);
}

#[tokio::test]
async fn several_spinning_guests_each_time_out_on_time() {
    // three 200 ms spins on one executor via tokio::join!; each yields once per
    // three ticks, so counting callbacks would stretch each to ~600 ms.
    // assert every result is Timeout with duration_ms < 450 (200 ms + three ticks
    // of lateness + margin)
}

#[tokio::test]
async fn dropping_a_spinning_run_leaves_the_executor_usable() {
    // select! { _ = 2 s spin => panic!("finished"), _ = sleep(50 ms) => {} };
    // then evaluate "({ result: 1 })" on the same executor and assert success
}
```

  Regression tests (they pass before the fix; label them so in a comment):

```rust
#[tokio::test]
async fn a_spin_never_times_out_before_its_timeout() {
    // timeout 100 ms; assert Timeout and r.duration_ms >= 100
}

#[tokio::test]
async fn a_one_ms_timeout_times_out() {
    // timeout 1 ms; assert Timeout and elapsed < 1000 ms
}

#[tokio::test]
async fn a_neighbour_that_holds_the_thread_does_not_stretch_the_timeout() {
    // pins the wall-clock deadline over counting callbacks: a spawned task loops
    // { std::thread::sleep(40ms); tokio::task::yield_now().await } beside a
    // 200 ms spin; assert Timeout and elapsed < 500 ms (counting callbacks
    // would give ~1000 ms)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_guest_spinning_after_a_host_call_still_yields_and_times_out() {
    // bridge and yield coexist: extension callback
    // block_in_place(|| std::thread::sleep(20ms)), returns json!({});
    // scopes: ["t:f"]; code: gecko.callExtension("t","f",{}); while (true) {}
    // spawned, timeout 300 ms; assert Timeout
}
```

  Elapsed time is `r.duration_ms` (the public field on `ExecutionResult`).

- [ ] **Step 2: Run them and watch the liveness, several-guests and drop tests fail**

Run: `cargo nextest run -p gecko-engine --no-default-features -j 1 -E 'test(spinning) | test(timeout) | test(neighbour)'`
Expected: `a_spinning_guest_leaves_other_tasks_running` and
`a_spinning_guest_leaves_the_one_worker_to_other_tasks` FAIL with
`the probe ticked 0 times`; `dropping_a_spinning_run_leaves_the_executor_usable` FAILS
with `finished` (the spin never yields, so the timer cannot win).
`several_spinning_guests_each_time_out_on_time` passes before the fix (the guests run one
after another) and pins the wall clock once yielding lands. The regression tests pass.
After Step 3, also check that `several_spinning_guests_each_time_out_on_time` fails if the
callback counts calls instead of reading the clock (a quick local edit, reverted).

- [ ] **Step 3: Implement**

  In `evaluate`, replace `store.set_epoch_deadline(timeout_epochs(timeout_ms))` with a
  `deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms)` (std, not
  `tokio::time::Instant`, which freezes under the `test-util` paused clock),
  `store.set_epoch_deadline(1)`, and an `epoch_deadline_callback` that returns
  `UpdateDeadline::Interrupt` at or past `deadline`, else
  `UpdateDeadline::YieldCustom(1, Box::pin(tokio::task::yield_now()))`. Take `deadline`
  next to `start_time` (`:344`) or at the deadline site, whichever reads more truly as
  "the run's clock"; both are before `_start`. Delete `timeout_epochs` and
  `a_timeout_never_fires_before_its_time`. Update the `EPOCH_TICK_MS` doc to say the
  tick paces yields and timeout checks.

- [ ] **Step 4: Run the new tests and the existing executor tests**

Run: `cargo nextest run -p gecko-engine --no-default-features -j 1`
Expected: all pass, including `failure_kind_distinguishes_script_invalid_output_and_timeout`.

- [ ] **Step 5: Run the timeout tests across the workspace**

Run: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1 -E 'test(timeout)'`
Expected: all pass (`a_playbook_times_out_at_its_timeout_ms` included; needs TypeDB).

- [ ] **Step 6: Gates, then commit**

```bash
git add core/gecko-engine/src/sandbox/wasm_executor.rs
git commit -m "A spinning guest yields its worker and times out on the wall clock"
```

---

### Task 2: The index hooks run on the blocking pool and survive their caller (N13)

**Files:**
- Modify: `core/mem-gecko/src/writer/index.rs:189-223` (the hooks)
- Modify: `core/mem-gecko/src/writer/beliefs.rs` (call sites at `:192`, `:217`,
  `:274-277`, `:300`, `:428`)
- Modify: `core/mem-gecko/src/writer/edges.rs:114`
- Test: `core/mem-gecko/src/writer/tests.rs`

**Interfaces:**
- Consumes: `IndexDrift::raise`, `MemWriter::with_index_drift(Arc<IndexDrift>)`.
- Produces (all `pub(super)` in `index.rs`):
  - `async fn best_effort_index(&self, id: &MemId, text: &str, meta: FilterMeta)`
  - `async fn best_effort_remove(&self, id: ConceptId)`
  - `async fn best_effort_replace(&self, old: ConceptId, new: &MemId, text: &str, meta: FilterMeta)`
    — `supersede`'s one hop: remove `old`, then embed and upsert `new`; a failed remove
    warns and raises drift and the upsert still runs (not chained with `and_then`).
  - private `struct RaiseOnDrop(Option<Arc<IndexDrift>>)` with `fn new(Arc<IndexDrift>) -> Self`,
    `fn disarm(mut self)`, and `Drop` that raises the drift unless disarmed.
  - private `async fn spawn_hook(&self, id: String, work: impl FnOnce(&IndexDrift) + Send + 'static)`:
    builds the `RaiseOnDrop` **before** `spawn_blocking` and moves it into the closure
    (so a closure that never runs, as at runtime shutdown, still raises drift), runs
    `work(&drift)`, then disarms; awaits the handle; a `JoinError` warns with `id`. The spawn happens before
    the function's first await, so the caller's first poll after the commit starts it.
    `work` warns with the `id` field and calls `drift.raise()` on each failure.
  - The both-present gate (`embedder` and `index`) is checked before spawning; with
    either missing nothing is spawned.

- [ ] **Step 1: Write the failing tests** (add slow and panicking doubles beside
  `OkEmbedder`: `SlowEmbedder { delay: Duration, fail: bool }` that sleeps with
  `std::thread::sleep` then returns `Ok(vec![0.1,0.2,0.3])` or an `Embedding` error, and
  `PanickingEmbedder` that sleeps then panics, and `SlowRemoveIndex { delay }` whose
  `remove` sleeps then counts and whose `upsert` records the id; waits on a dropped
  caller poll the condition, as the probe paragraph says)

```rust
#[tokio::test]
async fn a_slow_index_update_leaves_other_tasks_running() {
    // MemWriter over RecordingGraphStore, SlowEmbedder{300ms, ok}, OkIndex
    // probe; w.assert_belief(&ctx(), belief(), &[], LlmSynthesis).await.unwrap()
    assert!(seen >= 20);
    assert_eq!(idx.upserts.lock().unwrap().len(), 1, "read-your-write");
}

#[tokio::test]
async fn a_slow_supersede_leaves_other_tasks_running() { /* same, via supersede */ }

#[tokio::test]
async fn a_dropped_write_still_raises_drift_when_its_update_fails() {
    // drift = Arc::new(IndexDrift::default()); writer.with_index_drift(drift.clone())
    // SlowEmbedder{200ms, fail}; select! { _ = w.assert_belief(..) => panic!("finished"),
    //   _ = tokio::time::sleep(50ms) => {} }; poll until drift.is_raised()
    assert!(drift.is_raised());
}

#[tokio::test]
async fn a_dropped_write_is_still_indexed() {
    // SlowEmbedder{200ms, ok}, OkIndex; drop as above; poll until upserts == 1
    assert_eq!(idx.upserts.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_dropped_supersede_still_indexes_the_new_belief() {
    // pins the one hop: OkEmbedder and SlowRemoveIndex{200ms} (remove sleeps, upsert
    // records); drop supersede at 50 ms, inside the remove; poll until upserts == 1
    assert_eq!(idx.upserts.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_slow_retract_leaves_other_tasks_running() {
    // SlowRemoveIndex{300ms}; w.retract(..).await.unwrap()
    assert!(seen >= 20);
}

#[tokio::test]
async fn a_dropped_retract_still_removes_the_vector() {
    // SlowRemoveIndex{200ms}; drop retract at 50 ms; poll until removes == 1
}

#[tokio::test]
async fn a_hook_that_panics_after_its_caller_left_raises_drift() {
    // PanickingEmbedder{200ms}; drop as above; poll until drift.is_raised()
    assert!(drift.is_raised());
}

#[tokio::test]
async fn a_hook_that_panics_raises_drift_and_the_write_succeeds() {
    // PanickingEmbedder{0ms}; assert_belief returns Ok; drift raised
}

#[tokio::test]
async fn supersede_indexes_the_new_belief_when_the_remove_fails() {
    // an index whose remove fails and upsert succeeds (count both);
    // after supersede: removes == 1, upserts == 1, drift raised
}
```

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo nextest run -p mem-gecko --no-default-features -j 1 -E 'test(slow) | test(dropped) | test(panics) | test(remove_fails)'`
Expected: the liveness tests FAIL (`0` ticks); the dropped-write tests FAIL (the sync
hook finishes inside the select, so `panic!("finished")`); the panic tests FAIL (the
panic reaches the test). `supersede_indexes_the_new_belief_when_the_remove_fails` passes
before the fix (regression: it pins that the combined hook keeps today's behaviour).

- [ ] **Step 3: Implement the hooks and await them at every call site**

  `observe`, `assert_belief`, `retract`, `resolve_prediction` and
  `assert_belief_with_edges` `.await` the hook they call today; `supersede` replaces its
  remove + index pair with `best_effort_replace(...).await`. Keep every existing hook doc
  accurate (greenfield) and say in `best_effort_index`'s doc that a dropped caller still
  gets its update or its drift.

- [ ] **Step 4: Run the `mem-gecko` unit tests**

Run: `cargo nextest run -p mem-gecko --no-default-features -j 1 --lib`
Expected: all pass, including `assert_belief_survives_failing_index`,
`supersede_survives_a_failing_remove`, `no_index_configured_skips_embed`.

- [ ] **Step 5: Gates, then commit**

```bash
git add core/mem-gecko/src/writer/index.rs core/mem-gecko/src/writer/beliefs.rs core/mem-gecko/src/writer/edges.rs core/mem-gecko/src/writer/tests.rs
git commit -m "Index hooks run on the blocking pool and survive a dropped caller"
```

---

### Task 3: Recall embeds and queries on the blocking pool (N13)

**Files:**
- Modify: `core/mem-gecko/src/writer/reader.rs:189-199` (`recall_indexed`)
- Test: `core/mem-gecko/src/writer/tests.rs`

**Interfaces:**
- Consumes: Task 2's `SlowEmbedder`, `PanickingEmbedder`.
- Produces: no new items. `recall_indexed` keeps its signature.

- [ ] **Step 1: Write the failing tests** (add `SlowQueryIndex { delay }`, whose `query`
  sleeps then returns `Ok(vec![])`; panicking doubles panic in `embed_query`)

```rust
#[tokio::test]
async fn a_slow_query_embed_leaves_other_tasks_running() {
    // SlowEmbedder{300ms} (embed_query sleeps too), OkIndex; w.recall(..).await.unwrap()
    assert!(seen >= 20);
}

#[tokio::test]
async fn a_slow_index_query_leaves_other_tasks_running() {
    // OkEmbedder, SlowQueryIndex{300ms}
    assert!(seen >= 20);
}

#[tokio::test]
async fn a_recall_whose_embed_panics_is_an_index_error() {
    let err = w.recall(..).await.expect_err("a panicking embed fails recall");
    assert!(matches!(err, EpistemicError::Index(_)), "{err:?}");
}
```

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo nextest run -p mem-gecko --no-default-features -j 1 -E 'test(query) | test(embed_panics)'`
Expected: FAIL (`0` ticks; the panic reaches the test).

- [ ] **Step 3: Implement**

  One `spawn_blocking` closure (cloned `Arc`s, owned query text, the `pre` filter and
  `k`) runs `embed_query` then `query` and returns `Result<Vec<(ConceptId, f32)>>`; a
  `JoinError` maps to `EpistemicError::Index(format!("recall's embed and index query failed: {e}"))`.
  The gated fetches after it are unchanged.

- [ ] **Step 4: Run the `mem-gecko` unit tests**

Run: `cargo nextest run -p mem-gecko --no-default-features -j 1 --lib`
Expected: all pass, including `a_retrieval_event_mismatch_names_the_event`.

- [ ] **Step 5: Gates, then commit**

```bash
git add core/mem-gecko/src/writer/reader.rs core/mem-gecko/src/writer/tests.rs
git commit -m "Recall embeds its query and queries the index on the blocking pool"
```

---

### Task 4: Reconciliation reads the index off the async thread (N13)

**Files:**
- Modify: `core/mem-gecko/src/writer/index.rs:116-167` (`reconcile`)
- Test: `core/mem-gecko/src/writer/tests.rs`

**Interfaces:**
- Consumes: the existing `on_blocking_pool` pattern.
- Produces: no new public items. Every `idx.ids()`, `idx.len()` and `idx.is_empty()`
  in `reconcile` runs through `spawn_blocking`, grouped so each decision point takes one
  hop (for example the first hop returns `(held, len)` and the match guard reads
  `len == 0`). `idx.model_id()` stays inline. A value-returning helper is needed
  (`on_blocking_pool` returns only a count). A `JoinError` is warned and:
  - on the first hop (the held ids and length): `reconcile` returns the report with
    `failures = 1` and touches nothing (treating it as `ids() == None` would fall into
    the reset arm and rebuild the index);
  - on a later read (the `after` ids or length): adds one failure and leaves
    `added`/`removed` at zero.

- [ ] **Step 1: Write the failing tests** (add `SlowReadIndex { delay, model: &'static str }`
  whose `ids` and `len` sleep, returning an empty set and `0`)

```rust
#[tokio::test]
async fn reconciling_a_slow_index_leaves_other_tasks_running() {
    // model "test-embedder" (matches OkEmbedder): exercises ids()
    w.reconcile_index().await.unwrap();
    assert!(seen >= 20);
}

#[tokio::test]
async fn rebuilding_a_slow_index_leaves_other_tasks_running() {
    // model "another-model": exercises len() on the rebuild path
    assert!(seen >= 20);
}

#[tokio::test]
async fn reconciling_a_slow_index_without_ids_leaves_other_tasks_running() {
    // matching model, ids() sleeps then returns None: exercises is_empty()/len()
    assert!(seen >= 20);
}

#[tokio::test]
async fn a_panicking_first_read_leaves_the_index_alone() {
    // ids() panics; reconcile_index() returns Ok with failures == 1, drift raised,
    // and the index saw no reset, remove or upsert
}
```

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo nextest run -p mem-gecko --no-default-features -j 1 -E 'test(slow_index) | test(panicking_first_read)'`
Expected: FAIL (`0` ticks; the panic reaches the test).

- [ ] **Step 3: Implement** as in the Interfaces block.

- [ ] **Step 4: Run the `mem-gecko` tests, unit and integration**

Run: `cargo nextest run -p mem-gecko --no-default-features -j 1`
Expected: all pass, including every `reconcile_*` unit test and
`semantic_index_integration.rs` (needs TypeDB).

- [ ] **Step 5: Gates, then commit**

```bash
git add core/mem-gecko/src/writer/index.rs core/mem-gecko/src/writer/tests.rs
git commit -m "Reconciliation reads the index on the blocking pool"
```

---

### Task 5: The runtime detaches on the blocking pool

**Files:**
- Modify: `gecko-runtime/src/ops/resources.rs` (`settle` at `:188-197`, `evict_index`
  at `:211-220`, the `settle` call at `:132`, the test call at `:480`)
- Modify: `gecko-runtime/src/ops/lifecycle.rs:417-419` (`drop_database`)
- Modify: `gecko-runtime/src/lib.rs:212-221` (`GeckoRuntime::evict_index` doc only)

**Interfaces:**
- Consumes: `ops::blocking(what, work) -> Result<T, RuntimeError>` (`ops/mod.rs:30`).
- Produces:
  - `pub(crate) fn take_index(&self, database: &str) -> Option<Arc<OpenIndex>>` on
    `RunResources`: removes the slot and returns its opened handle, detaching nothing.
  - `pub(crate) fn evict_index(&self, database: &str) -> bool` stays synchronous:
    `take_index` then `detach`.
  - `async fn settle(&self, database: &str, slot: &IndexSlot, open: &Arc<OpenIndex>)`:
    detaches through `blocking("index detach", …)`; a failure warns.
  - `drop_database` calls `take_index` and awaits the detach through `blocking` before
    the file is removed, keeping the quiescence `detach` exists for. If the detach task
    fails, it pushes a warning onto `DropOutcome.warnings` and skips the file removal,
    since quiescence is not proven.

  No failing-first test: a persist cannot be held in flight deterministically
  (`HnswIndex`'s lock is private). The existing tests pin the behaviour and are this
  task's regression tests: `an_open_in_flight_across_an_eviction_is_detached_and_not_cached`
  (settle) and the `drop_database` steps of `gecko-runtime/tests/connection_test.rs:262`
  (the drop evicts the index; needs TypeDB), and
  `gecko-bin/tests/index_per_database_cli_test.rs`'s
  `drop_removes_only_that_databases_index_file` (the file is gone after `drop`).

- [ ] **Step 1: Implement** as in the Interfaces block; `GeckoRuntime::evict_index`'s doc
  gains one sentence: it may wait for an index save already under way.

- [ ] **Step 2: Run the runtime tests**

Run: `cargo nextest run -p gecko-runtime --no-default-features -j 1`
Expected: all pass, including
`an_open_in_flight_across_an_eviction_is_detached_and_not_cached` (now awaiting
`settle`) and the `drop_database` tests.

- [ ] **Step 3: Gates, then commit**

```bash
git add gecko-runtime/src/ops/resources.rs gecko-runtime/src/ops/lifecycle.rs gecko-runtime/src/lib.rs
git commit -m "The runtime detaches index handles on the blocking pool"
```

---

### Task 6: Close N12–N14 in the docs and run the whole suite

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (a new section after "Semantic index
  files": "A long-lived host's async workers")
- Modify: `docs/refactor/OWED-WORK-LEDGER.md`

- [ ] **Step 1: Write the `KNOWN-LIMITATIONS.md` section.** It says, greenfield:
  - a spinning guest yields its worker at every 10 ms tick and is stopped at its
    `timeout-ms` on the wall clock, time queued or in host calls included;
  - nothing caps concurrent runs or total sandbox CPU: with 50 spinning guests on 4
    workers another task waits about 125 ms to be scheduled; a host that needs a bound
    adds one (a semaphore around `run_playbook`);
  - concurrent first embeds wait on blocking-pool threads while the model loads, or
    fetches with `auto_fetch`, and if a fetch fails while runs wait, each retries it in
    turn;
  - `GeckoRuntime::evict_index` may wait for an index save already under way.

- [ ] **Step 2: Update the ledger.**
  - Move N12, N13 and N14 to "Landed since the review" as one row **N12–N14**, naming
    the design doc and the pinning tests from Tasks 1–4, and saying N14 closed with no
    change to `CandleEmbedder` and no Tier-3 run, because only the calling thread
    changed and the stub embedder pins it (state whether a local Tier-3 run happened).
  - Drop the N12–N14 row from "Next up"; N15 stays.
  - In "Open work", leave only N15 and reword the intro paragraph to one item.

- [ ] **Step 3: Run the whole suite**

Run: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`
Expected: all pass (TypeDB 3.15 on `127.0.0.1:1729`).

- [ ] **Step 4: Gates, then commit**

```bash
git add docs/refactor/KNOWN-LIMITATIONS.md docs/refactor/OWED-WORK-LEDGER.md
git commit -m "Close N12–N14: the async runtime stays unblocked"
```
