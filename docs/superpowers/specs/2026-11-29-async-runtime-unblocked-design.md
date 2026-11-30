# Keep the async runtime unblocked — design

Closes owed-work ledger items **N12**, **N13** and **N14**, one workstream because they
break the same rule (`CLAUDE.md`, "Don't block the async runtime") and are pinned by the
same kind of test. It is an M item, so this is the full design.

## Intent

Runtime Stage 1 (N11) made `gecko-runtime` a library a long-lived host can keep across
runs. The first such host is the MCP server of Stage 2
(`2026-11-29-gecko-runtime-and-cli-json-design.md`, Part I). In that host one Tokio
runtime serves many runs at once, so anything that holds an async worker for long stalls
every other run, its timers and its I/O. The CLI does not see this: one process serves one
run.

Three places hold a worker today:

- **A CPU-bound guest (N12).** `SandboxPool::execute` (`wasm_pool.rs:57`) awaits
  `WasmExecutor::evaluate`, which drives the guest with `call_async` on the calling
  worker. The store only sets an epoch deadline (`wasm_executor.rs:412`), which traps at
  the timeout; a guest that spins without a host call never returns the worker before
  then, which can be `MAX_TIMEOUT_MS` (600000 ms). Any guest is untrusted, so any playbook
  can do this.
- **Index work on the write and recall paths (N13).** `MemWriter::best_effort_index`
  (`mem-gecko/src/writer/index.rs:195`) embeds the text and upserts synchronously, and
  `best_effort_remove` (`:215`) removes synchronously; each upsert or remove rewrites the
  whole index snapshot under the index's write lock. `recall_indexed`
  (`writer/reader.rs:190`) embeds the query and queries the index on the async thread.
  Reconciliation also reads the index's id set (`ids()`, `len()`, `is_empty()`,
  `index.rs:124-167`) on the async thread, and those reads wait on the same lock while
  another task persists. `detach()` (`gecko-semantic-index/src/index.rs:173`) takes the
  write lock on purpose, to wait out a persist in flight, and is reached from async code
  through `RunResources::settle` (`gecko-runtime/src/ops/resources.rs:195`) and
  `drop_database` (`ops/lifecycle.rs:418`, through `evict_index`).
- **The model load (N14).** `CandleEmbedder` loads under its `Mutex`
  (`candle_embedder.rs:171-177`), so concurrent first embeds wait for the load. Once every
  embed runs on the blocking pool (N13), that wait parks blocking-pool threads, never async
  workers, and the waiters need the model anyway. A failed load already leaves the slot
  `None`, so it is not cached.

Done when:

- a guest spinning in pure JS gives its worker back at every epoch tick, and other tasks on
  the runtime, timers included, keep running beside it;
- a run's `timeout-ms` is measured on the wall clock, so contention does not stretch it;
- no embed, index upsert, remove, query, id read or detach runs on an async worker in the
  paths above;
- N14 is closed with no change to `CandleEmbedder` and an honest note in
  `KNOWN-LIMITATIONS.md`.

## Goals, non-goals, anti-goals

- **Goal:** no task in the paths above can hold a Tokio async worker for longer than one
  epoch tick (10 ms) of guest CPU, or for any embed or index file write.
- **Non-goal:** bounding total sandbox CPU or the number of concurrent runs. A spinning
  guest still uses CPU on the shared workers, fairly with everything else, until its
  `timeout-ms`. A cap (a `tokio::sync::Semaphore` on top of this design) is Stage 2's
  decision, once the server defines its concurrency and backpressure.
- **Non-goal:** relaxing `run_playbook`'s multi-thread requirement. The host bridge's
  `block_in_place` stays as it is.
- **Non-goal:** single-flight coalescing of a failed model load. With `auto_fetch` on and
  a fetch failing, each run waiting on the load retries it in turn. `auto_fetch` defaults
  to false, and even `OnceCell::get_or_try_init` retries serially on failure; coalescing
  failures needs custom machinery an opt-in failure path does not justify.
- **Anti-goal:** changing what a run observes. Timeout errors keep their text
  (`execution timed out after <ms> ms`) and their `FailureKind::Timeout`; index hooks stay
  post-commit and best-effort (invariant 8); a hook failure still warns and raises
  `IndexDrift`, never fails the graph write; recall returns the same chunks.

## Approaches

For N12, the one real choice:

- **Chosen, with the user: the guest yields at every epoch tick.** The engine is already
  async (`func_wrap_async`, the async WASI linker, a 10 ms epoch ticker). wasmtime 51's
  `Store::epoch_deadline_callback` runs whenever the deadline is reached and can return
  `YieldCustom` (yield to the executor, then extend the deadline) or `Interrupt` (trap
  with `Trap::Interrupt`, `libcalls.rs:762`). About twenty lines in `wasm_executor.rs`;
  the host bridge, `block_in_place` and `require_multi_thread_runtime` are unchanged, and
  a semaphore can cap runs later without a new pool.
- **Rejected: run each guest on the blocking pool.** Every run would pin a blocking thread
  for its whole life, including its DB waits, `SandboxRun`'s borrowed inputs would all
  become owned, and the bridge's `block_in_place` would run on a blocking thread, which
  works but muddies the threading model. More change for nothing A lacks today.
- **Rejected for now: a dedicated sandbox pool with a concurrency cap.** It also bounds
  total sandbox CPU, but sizing it belongs to the Stage 2 server design, and A does not
  rule it out.

N13 has one sensible way (the blocking pool, as `embed_batch` and `on_blocking_pool`
already do), and N14 dissolves into it.

## Design

### N12 — the guest yields its worker

In `WasmExecutor::evaluate`, where `store.set_epoch_deadline(timeout_epochs(timeout_ms))`
is set today:

```rust
let deadline = Instant::now() + Duration::from_millis(timeout_ms);
store.set_epoch_deadline(1);
store.epoch_deadline_callback(move |_| {
    if Instant::now() >= deadline {
        Ok(UpdateDeadline::Interrupt)
    } else {
        Ok(UpdateDeadline::YieldCustom(1, Box::pin(tokio::task::yield_now())))
    }
});
```

- **`YieldCustom` with `tokio::task::yield_now`, never `UpdateDeadline::Yield`.**
  wasmtime 51's own yield (`store.rs:2419`) wakes itself and returns `Pending`; on Tokio
  the task lands back in the worker's LIFO slot and can starve other tasks and the I/O
  and timer drivers. Tokio's `yield_now` defers the wake, so ready tasks and the drivers
  run first. wasmtime's doc on `YieldCustom` recommends exactly this.
- **The deadline is wall-clock.** The callback runs once per check, not once per elapsed
  epoch: a guest queued behind other tasks, or inside a host call, lets several epochs
  pass between calls. Counting calls would stretch a 30 s timeout to minutes under
  contention. Time spent queued or in host calls counts toward `timeout-ms`, as the
  absolute epoch deadline does today.
- **Precision.** The interrupt fires at the first check at or after the deadline: never
  early, and late by at most about one tick plus the time the guest waits to be
  scheduled. `timeout_epochs` and its test `a_timeout_never_fires_before_its_time` become
  dead and are removed; the never-early property moves to an executor test (below).
- **The trap path is unchanged.** `Interrupt` raises `Trap::Interrupt`, which `evaluate`
  already maps to `FailureKind::Timeout` with the same message (`wasm_executor.rs:529`).
- **Scheduling latency, honestly.** A spinning guest runs up to one tick per slice. With
  50 spinning guests on 4 workers, another task waits about 125 ms to be scheduled: slow,
  but never starved. That figure is the trigger for Stage 2's concurrency cap, and goes in
  `KNOWN-LIMITATIONS.md`.

### N13 — embeds and index work go to the blocking pool

- **The two hooks become `async fn`** and each runs one `spawn_blocking` hop:
  `best_effort_index` runs `embed_document` and `upsert` together in one closure (owned
  `String` text, cloned `Arc`s), and `best_effort_remove` runs `remove`. `supersede`
  calls neither: one hook runs its remove and its index in a single closure, so it too
  is one hop. As today (`beliefs.rs:274-277`), a failed remove warns and raises
  `IndexDrift` and the closure still embeds and upserts the new belief; the two steps are
  not chained with `and_then`. All six call sites are already in `async fn`s and await the hook in the
  order they call it today (`beliefs.rs` `observe`, `assert_belief`, `supersede`,
  `retract`, `resolve_prediction`; `edges.rs:114` `assert_belief_with_edges`), so a test
  that reads the index right after a write still sees it.
- **A hook survives its caller being dropped.** Today the hook runs synchronously right
  after the commit, so nothing can cancel it; as an `async fn` it adds an await point
  after the commit, and a Stage 2 host may drop a run's future (a request timeout, a
  client disconnect), which N12 makes possible at every epoch yield. So the hook spawns
  its blocking task before its first await, and the closure itself logs the failure and
  raises `IndexDrift` (it captures a clone of the writer's `Arc<IndexDrift>`). A
  `spawn_blocking` task runs to completion even when its `JoinHandle` is dropped, so a
  dropped caller still gets its index update or its drift flag. This is why `supersede`
  takes one hop, not two: between two hops, a drop would leave the new belief unindexed
  with no drift raised.
- **A panic raises the flag too, caller or no caller.** The closure holds a small drop
  guard over the `Arc<IndexDrift>` that raises it in `Drop` and is disarmed just before
  the closure returns normally, so a panicking embedder or index raises `IndexDrift` even
  when the awaiting side is gone. The awaiting side still handles a `JoinError` without
  unwrapping: it warns with the same `id` field the hook logs today (the guard has
  already raised the flag).
- **`recall_indexed` runs `embed_query` and `idx.query` in one `spawn_blocking` hop.** A
  failure keeps its `EpistemicError` as today; a `JoinError` becomes
  `EpistemicError::Index(...)`. The concurrent gated fetches after it stay on the async
  path.
- **Reconciliation reads the index off the async thread.** The `ids()`, `len()` and
  `is_empty()` reads in `reconcile` (`writer/index.rs:124-167`) go through
  `spawn_blocking`, grouped so each decision point takes one hop. `model_id()` reads no
  lock and stays where it is.
- **Async callers detach on the blocking pool.** `RunResources::settle` and
  `drop_database`'s eviction run `detach()` through `spawn_blocking`, still awaited before
  the file is removed, so the quiescence `detach` exists for is kept. `RunResources`
  gains an async eviction used by `drop_database`; the public `GeckoRuntime::evict_index`
  stays synchronous (our call: it is a host-facing API, and making it async for one
  persist's wait is not worth the change), and its doc says it may wait out one persist
  in flight.

### N14 — closed by N13

No change to `CandleEmbedder`. `KNOWN-LIMITATIONS.md` records that concurrent first embeds
wait on blocking-pool threads while the model loads (or fetches, with `auto_fetch`), and
that if an `auto_fetch` download fails while runs wait, each retries it in turn.

The ledger row said N14 needs a Tier-3 real-model run to verify. That was for a change to
the load; with `CandleEmbedder` untouched and N13 changing only which thread calls it,
the stub embedder pins the threading, so closing N14 does not wait on a Tier-3 run (our
call). The "Landed" entry says so. A local Tier-3 run is still worth doing if a model is
staged, and the PR reports whether one ran.

## Tests

Each test is watched failing before its fix. The liveness probe is a spawned task driven by
`tokio::time::interval` (so it needs the timer driver, not just the scheduler), counting
ticks while the work under test runs. The tests run on one worker: `#[tokio::test]`
(current-thread) for direct `WasmExecutor` and `MemWriter` tests that never reach
`block_in_place`, and `#[tokio::test(flavor = "multi_thread", worker_threads = 1)]` for
anything that does. On a default multi-worker runtime one stuck task would not starve the
probe, and the test could not fail first.

- **N12, `wasm_executor.rs` tests:**
  - a guest spinning in `while (true) {}` with a timeout of a few hundred ms leaves the
    probe ticking throughout (before the fix: no ticks until the trap);
  - several spinning guests on one worker each time out within their `timeout-ms` plus a
    small slack, not at a multiple of it (pins the wall-clock deadline; a call counter
    would fail it);
  - a spinning guest never times out before its `timeout-ms` (replaces
    `a_timeout_never_fires_before_its_time`);
  - the existing timeout tests (`failure_kind_distinguishes_script_invalid_output_and_timeout`,
    `a_playbook_times_out_at_its_timeout_ms`, …) stay green unchanged.
- **N13, `mem-gecko` tests** with a slow embedder and a slow index test double (each call
  sleeps):
  - `assert_belief`, and `supersede` (remove, then index), leave the probe ticking;
  - a panicking embedder in a hook raises `IndexDrift` and the graph write succeeds;
  - dropping a write's future while its hook is in flight (for example, a `select!`
    against a short timer, with a slow embedder that fails) still raises `IndexDrift`,
    and with an embedder that succeeds the item is still indexed afterwards; the same
    for `supersede`;
  - a hook whose embedder panics after its caller was dropped still raises `IndexDrift`
    (pins the drop guard);
  - `recall` leaves the probe ticking with the slow embedder, and separately with the
    slow index (pinning `idx.query` as well as `embed_query`), and a panicking embedder
    returns `EpistemicError::Index`;
  - reconciliation with a slow index leaves the probe ticking.
- **Detach:** `settle` and `drop_database` with a persist in flight leave the probe
  ticking, and the file is still gone afterwards. If a persist cannot be held in flight
  deterministically, the builder labels this a regression test (see below).
- The existing suite stays green, `semantic_index_integration.rs` and the guest tests in
  particular.

## Constraints

- wasmtime and wasmtime-wasi stay at 51.0.0 (lockstep; no upgrade in this item).
- The multi-thread requirement of `run_playbook` and the bridge's `block_in_place` are
  unchanged.
- Hooks stay post-commit and best-effort (invariant 8); `upsert_many` stays the bulk path.
- Lock-poisoning on best-effort paths keeps `.unwrap_or_else(|e| e.into_inner())`.
- No change to `core/js-sandbox`, so no guest rebuild.

## Closing the item

In the item's PR: move N12, N13 and N14 to "Landed since the review" with this doc and the
pinning tests, drop the N12–N14 row from "Next up", and add to `KNOWN-LIMITATIONS.md`
(under "Semantic index files" or a new section on long-lived hosts) the scheduling
latency of spinning guests, the absence of a run cap, the first-embed wait and the
`auto_fetch` serial retry.

## Left to the builder

- The slow test doubles: their shape, and where they live (a test-only `Embedder` and
  `SemanticIndex` in `mem-gecko`'s tests, or shared from `gecko-semantic-index`).
- The probe's thresholds and timings, chosen so the tests are not flaky on a loaded CI
  runner (prefer "ticked at least N times" over exact counts, with generous slack).
- How to hold a persist in flight for the detach test; if it can't be done
  deterministically, a regression test is acceptable, labelled as such.
- Whether the reconcile reads become one helper or stay inline.
- Splitting into two PRs (N12, then N13/N14) if one grows hard to review.
