# A lost TypeDB server is reported as `TYPEDB_UNREACHABLE` (N15) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A server lost inside a graph operation reaches every runtime caller as `RuntimeError::TypeDbUnreachable`, and a run that loses it stops at the failing host call.

**Architecture:** `RouterGraphStore` maps every `DbError` through one method that turns `DbError::Unreachable` into the new `EpistemicError::Unreachable`, records the first loss and raises a stop flag. The sandbox traps when the flag is up after a host call. The runtime maps the new variant through `db_error`, and `run_playbook` reports a recorded loss before it looks at the run's outcome.

**Tech Stack:** Rust, tokio, wasmtime, typedb-driver 3.15.

**Spec:** `docs/superpowers/specs/2026-11-30-typed-unreachable-design.md`

## Global Constraints

- Only `DbError::Unreachable` becomes `EpistemicError::Unreachable`; `Auth`, `ConnectionConfig` and every other class stay `EpistemicError::Storage` with today's text.
- `EpistemicError::Unreachable` carries the `DbError::Unreachable` variant's inner message, never its `Display` (which adds `TypeDB connection error: `).
- The `ExtensionCallback` signature does not change. No error text is matched to recognize a loss.
- The store records the first loss only, in a `Mutex<Option<DbError>>`, set only when empty. Lock poisoning uses `.unwrap_or_else(|e| e.into_inner())`.
- `PlaybookRun` and `SandboxRun` stay `Copy`; the new field is `stop: Option<&'a Arc<AtomicBool>>`, and every existing construction passes `None`.
- Comments are greenfield (CLAUDE.md). Integration tests use throwaway databases and never touch `gecko`; run them with `-j 1`.

## Review Focus

1. A credential or config failure mid-operation must not read as unreachable (no `gecko up` hint): Task 1 pins `Auth`/`ConnectionConfig` → `Storage`.
2. A script that catches the failing call's error and reports success must still yield `Err(TYPEDB_UNREACHABLE)` and run no further guest code: Task 2 (trap) and Task 3 (store record wins).
3. The rebuilt message must say `TypeDB connection error:` once, not twice: Task 3 asserts the count.
4. A later non-loss error must not replace or hide the first loss, and the record is taken once: Task 1.
5. A lazy store that cannot connect at all (startup reconciliation against a stopped server) must also be `Unreachable`: Task 1 pins the lazy `handle()` path.

---

### Task 1: The graph store maps, records and flags a lost server

**Files:**
- Modify: `core/gecko-extension-api/src/error.rs` (new variant)
- Modify: `core/gecko-engine/src/db/graph_store.rs` (the mapper, the record, the six sites)
- Test: `core/gecko-engine/src/db/graph_store.rs` (unit tests), `gecko-runtime/tests/connection_test.rs` (live, with `Relay`)

**Interfaces:**
- Produces:
  - `EpistemicError::Unreachable(String)`, `#[error("graph server unreachable: {0}")]`, doc: "The graph server could not be reached."
  - `RouterGraphStore::stop_flag(&self) -> &Arc<AtomicBool>`: raised on the first recorded loss.
  - `RouterGraphStore::take_unreachable(&self) -> Option<DbError>`: the first loss, at most once.
  - `fn epistemic_error(&self, err: DbError) -> EpistemicError` (private to the store): records and flags `Unreachable`, maps the rest to `Storage(err.to_string())`.

- [ ] **Step 1: Write the failing unit tests** in `graph_store.rs`'s test module, over a lazy store (`RouterGraphStore::new` over an unreachable router config, as the existing tests build one):
  - `a_lost_server_is_unreachable_and_recorded`: `store.epistemic_error(DbError::Unreachable("refused".into()))` matches `EpistemicError::Unreachable(m)` with `m == "refused"`; `store.stop_flag().load(SeqCst)` is true; `take_unreachable()` is `Some(DbError::Unreachable(m))` with `m == "refused"`, and a second `take_unreachable()` is `None`.
  - `credentials_and_config_stay_storage_errors`: `DbError::Auth("x")` and `DbError::ConnectionConfig("x")` each map to `EpistemicError::Storage`, the flag stays down and nothing is recorded.
  - `only_the_first_loss_is_recorded`: map `Unreachable("first")`, then `Unreachable("second")`, then `Query("q")`; `take_unreachable()` holds `"first"`.
  - `a_lazy_store_that_cannot_connect_is_unreachable`: `store.read("match entity $t; fetch {};", &[], &[])` against an address with nothing listening returns `EpistemicError::Unreachable(_)` and the flag is raised.

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo nextest run -p gecko-engine --no-default-features --lib graph_store`
Expected: compile errors (no variant, no methods), then FAIL.

- [ ] **Step 3: Implement.**
  - Add the variant.
  - Add the `unreachable: Mutex<Option<DbError>>` and `stop: Arc<AtomicBool>` fields to `RouterGraphStore`, initialized by both constructors.
  - Route every site through `epistemic_error`:
    - the lazy `handle()`;
    - `begin_write`;
    - `commit`;
    - both `begin_read`s;
    - `GraphOpError::into_error_on`, which becomes a store method `op_error(&self, handle, e: GraphOpError) -> EpistemicError`. It sends `handle.connection_failure(&e)` through `epistemic_error`, maps any other driver error to `Storage` and passes `Refused` through.
  - `store_err` remains only for `GraphOpError::into_error` and non-`DbError` causes.

- [ ] **Step 4: Run them and watch them pass** (same command). Expected: PASS.

- [ ] **Step 5: Write the failing live test** `a_cut_connection_mid_store_is_unreachable_and_flagged` in `gecko-runtime/tests/connection_test.rs`:
  - start a `Relay`, open a `SharedConnection` through it, create a throwaway database and apply `CORE_SCHEMA`;
  - build `RouterGraphStore::from_handle(router.graph_handle())`, read once successfully, then `relay.cut().await`;
  - `store.read(...)` is `Err(EpistemicError::Unreachable(_))`, `stop_flag()` is raised and `take_unreachable()` is `Some(DbError::Unreachable(_))`.

  Run: `cargo nextest run -p gecko-runtime --no-default-features --test connection_test a_cut_connection -j 1`. Before Step 3 it fails; after it, it passes. If Steps 1–4 already landed, comment out the `epistemic_error` call in `op_error` to watch it fail, then restore it.

- [ ] **Step 6: Make the workspace build.** `cargo clippy --workspace --exclude js-sandbox --no-default-features --features cyber --all-targets -- -D warnings`. Add an arm wherever a match on `EpistemicError` is now non-exhaustive. Each new arm keeps that site's current `Storage` behaviour unless a later task says otherwise.

- [ ] **Step 7: Commit** the named files: "A graph store records a lost server as EpistemicError::Unreachable".

---

### Task 2: The sandbox stops a run at a host call once the stop flag is up

**Files:**
- Modify: `core/gecko-engine/src/sandbox/wasm_executor.rs` (`SandboxRun.stop`, `ExecutorCtx.stop`, the check in `host_call_extension`)
- Modify: `core/gecko-engine/src/pipeline.rs` (`PlaybookRun.stop`, passed through to `SandboxRun`)
- Modify: every `SandboxRun { .. }` / `PlaybookRun { .. }` construction (pass `stop: None`)
- Test: `core/gecko-engine/src/sandbox/wasm_executor.rs` test module

**Interfaces:**
- Consumes: nothing from Task 1 (the flag is a plain `Arc<AtomicBool>`).
- Produces: `PlaybookRun { .., stop: Option<&'a Arc<AtomicBool>> }` and `SandboxRun { .., stop: Option<&'a Arc<AtomicBool>> }`. When `stop` is raised after the callback returns, the guest traps with a message naming the extension and function (`"<ext>.<func>: the graph server was lost; the run stops"`). The result is a failed execution with `FailureKind::Trap`.

- [ ] **Step 1: Write the failing test** `a_raised_stop_flag_traps_the_guest_at_that_host_call`:
  - The callback raises the flag, counts its calls and returns `Err("lost".into())`.
  - The script is `try { gecko.callExtension("t","f",{}); } catch (e) {} gecko.callExtension("t","f",{}); ({ success: true })`, with scope `t:f`.
  - Assert: `!r.success()`, `r.failure_kind() == Some(FailureKind::Trap)`, the error contains `"t.f"`, and the callback ran exactly once.
  - A second test, `a_stop_flag_that_stays_down_changes_nothing`, runs the same script with the flag never raised and the callback returning `Ok(json!({}))`, and expects success with two calls.

- [ ] **Step 2: Run it and watch it fail**

Run: `cargo nextest run -p gecko-engine --no-default-features --lib stop_flag`
Expected: compile error (no `stop` field), then FAIL (the guest succeeds).

- [ ] **Step 3: Implement.** Clone `run.stop.cloned()` into `ExecutorCtx.stop: Option<Arc<AtomicBool>>`. In `host_call_extension`, after `stash_outcome`, return `Err(wasmtime::Error::msg(..))` when the flag is up; the reply does not need stashing. Confirm that a trap raised from a host function classifies as `FailureKind::Trap` in the executor's existing mapping. If it doesn't, map it there.

- [ ] **Step 4: Run it and watch it pass** (same command), then `cargo nextest run -p gecko-engine --no-default-features --lib` for the whole crate. Expected: PASS.

- [ ] **Step 5: Commit**: "A run stops at the host call that lost the graph server".

---

### Task 3: The runtime reports a lost server as `TYPEDB_UNREACHABLE`

**Files:**
- Modify: `gecko-runtime/src/lib.rs` (`RuntimeInner::epistemic_error`)
- Modify: `gecko-runtime/src/ops/mod.rs:200,570` (reconciliation), `gecko-runtime/src/ops/sync.rs:339-364,427-441` (`sensor_check_error` takes `&RuntimeInner`)
- Modify: `gecko-runtime/src/ops/run.rs:~496-525` (keep the store, pass its flag, check its record)
- Test: `gecko-runtime/src/lib.rs` or `error.rs` tests, `ops/sync.rs` tests (`a_failed_sensor_read_is_a_storage_error_with_its_cause` and siblings), `gecko-runtime/tests/connection_test.rs`

**Interfaces:**
- Consumes:
  - from Task 1: `EpistemicError::Unreachable(String)`, `RouterGraphStore::{stop_flag, take_unreachable}`;
  - from Task 2: `PlaybookRun.stop`.
- Produces:
  - `RuntimeInner::epistemic_error(&self, err: EpistemicError, context: Option<&str>) -> RuntimeError`. `Unreachable(m)` becomes `self.db_error(DbError::Unreachable(m), context)`; anything else becomes what `storage_error` gives today, with `context` prefixed when present.
  - `RuntimeInner::lost_server(&self, store: &RouterGraphStore, concept_id: &str, run_id: &str) -> Option<RuntimeError>`. It takes the store's record and returns `db_error(lost, Some(&format!("running {concept_id} (run {run_id})")))`.

- [ ] **Step 1: Write the failing tests.**
  - `an_unreachable_epistemic_error_is_typedb_unreachable`: `inner.epistemic_error(EpistemicError::Unreachable("refused".into()), Some("reconciling the semantic index"))` is `RuntimeError::TypeDbUnreachable`. Its `to_string()` contains `"TypeDB connection error: refused"`, and `matches("TypeDB connection error").count() == 1`. Its envelope code is `TypedbUnreachable`. In orchestrated mode, `orchestrated_hint` is true.
  - `other_epistemic_errors_stay_storage`: `EpistemicError::Storage("x")` gives `RuntimeError::Storage`.
  - In `ops/sync.rs`: `a_lost_server_during_a_sensor_check_is_typedb_unreachable` passes `SensorError::GraphRead(EpistemicError::Unreachable("refused".into()))` and expects `TypeDbUnreachable` whose context is the `reading` string. Update the existing `sensor_check_error` tests for the new `&RuntimeInner` parameter.
  - Live, in `connection_test.rs`: `a_run_store_that_lost_the_server_reports_it_with_the_run`. Over a `Relay`, cut a `from_handle` store as in Task 1 Step 5, read once (recorded), then call `runtime_inner.lost_server(&store, "playbooks/x", "r1")`. Expect `Some(TypeDbUnreachable)` whose message contains `"playbooks/x"` and `"r1"`; a second call returns `None`. If `RuntimeInner` isn't reachable from an integration test, write this one as a unit test in `ops/run.rs` with a lazy store over an address with nothing listening, which records through the Task 1 path.
  - Live (`#[cfg(feature = "cyber")]`): `a_cut_store_fails_a_sensor_check_and_reconcile_as_unreachable`. Over a cut store, `cyber_gecko::sensors::check_attack(&store)` returns `SensorError::GraphRead(EpistemicError::Unreachable(_))`, and `MemWriter` over that store returns `EpistemicError::Unreachable(_)` from `reconcile_index()` (stub embedder and an index, so reconcile reads).

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo nextest run -p gecko-runtime --no-default-features --features cyber --lib` and `cargo nextest run -p gecko-runtime --no-default-features --features cyber --test connection_test -j 1`
Expected: compile errors, then FAIL.

- [ ] **Step 3: Implement.**
  - Add `epistemic_error` and `lost_server`.
  - Reconciliation (`ops/mod.rs:200,570`) maps through `inner.epistemic_error(e, None)`.
  - `sensor_check_error(inner, err, field, rejected, reading)` sends `SensorError::GraphRead(EpistemicError::Unreachable(_))` through `inner.epistemic_error(.., Some(reading))`. Other cases are unchanged.
  - In `run_playbook`, keep an `Arc` clone of the store, pass `stop: Some(store.stop_flag())` on the `PlaybookRun`, and after `execute_playbook` returns (`Ok` or `Err`), return `Err` from `lost_server` before anything else.
  - `ops/resources.rs:171` (index open) keeps `storage_error`.

- [ ] **Step 4: Run them and watch them pass** (same commands). Expected: PASS.

- [ ] **Step 5: Commit**: "The runtime reports a lost graph server as TYPEDB_UNREACHABLE".

---

### Task 4: Docs and the whole suite

**Files:**
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (N15 moves from Next up and Open work to Landed, with its tests; Next up says what's next or that nothing is queued)
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (if a section names `STORAGE_ERROR` for a lost server, it now names `TYPEDB_UNREACHABLE`, with the run behaviour: the run stops at the failing call, and what it committed before stays)

- [ ] **Step 1: Update the two docs.**
- [ ] **Step 2: Run the CI gate.** `cargo fmt --all -- --check`; clippy with and without `--features cyber` (`-D warnings`); `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1` against the live TypeDB; `cargo tree -p gecko-bin --no-default-features --features cyber | grep -c candle` prints `0`. Expected: all green.
- [ ] **Step 3: Commit**: "N15 lands: ledger and limitations".
