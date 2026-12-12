# N39 Concurrency Models and Fuzzing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Quint models of the index-handle, write-stamp and sync-vs-belief protocols, and a cargo-fuzz harness over four untrusted parsers, both opt-in, with every defect they find pinned by a failing-first Rust test.

**Architecture:** Three Quint specs under `verification/quint/`, each with a witness file, run by `just verify-models`. A `fuzz/` cargo-fuzz crate outside the workspace, run by `just fuzz`/`just fuzz-all`. A dispatch-only workflow runs both. Production code changes only to add two byte entry points (`parse_concept_source`, `HnswIndex::replay_snapshot_bytes`) and to fix what a model or fuzzer finds.

**Tech Stack:** Quint 0.35.0 (`npx @informalsystems/quint@0.35.0`; `quint verify` fetches Apalache, needs Java 17+), cargo-fuzz + libFuzzer on the nightly toolchain, TypeDB 3.15 for one live test.

**Spec:** `docs/superpowers/specs/2026-12-11-n39-concurrency-models-and-fuzzing-design.md` (spec review: `.superpowers/sdd/N39/`, approved r2).

## Global Constraints

- N39 is verification-only: production code changes are the two entry points and fixes for defects a model, fuzzer or the live test finds, each with a Rust test watched failing first.
- Per-push CI (`ci.yml`, `scripts/ci-checks.sh`) gains no Node, JVM, Quint, nightly or cargo-fuzz step. Model checking and fuzzing run from `just` recipes and `.github/workflows/verification.yml` (`workflow_dispatch` only).
- `fuzz/` is listed in the root `Cargo.toml` `[workspace] exclude`, has its own `[workspace]` table and committed `fuzz/Cargo.lock`, and depends on workspace crates with `default-features = false` (no candle).
- No crate-private type appears in a `pub` signature (`private_interfaces` under `clippy -D warnings`). New `pub` fuzz entry points are `#[doc(hidden)]`.
- Quint: version pinned to 0.35.0 (`npx --yes @informalsystems/quint@0.35.0`; its `run`/`test` fetch an evaluator and `verify` fetches Apalache on first use); every model has its bounds as constants at the top of the file; `quint run` uses `--seed=0x4e3339` (N39), `--n-threads=1`, and per-model `--max-steps`/`--max-samples` from `verification/quint/manifest.tsv`; witness names end in `Test`.
- Fuzz run bar: 10 minutes per target, `-rss_limit_mb=2048`, from the committed seed corpus, zero panics and OOMs. `hnsw_snapshot` passes `max_bytes = 1 << 20` and `dim = 4`.
- R2 (user): stamp step-back is modelled and documented only; no write-path change. A sync-vs-edge gap the live test shows is documented and gets a new ledger row; no fix in N39.
- Comments are greenfield (CLAUDE.md). All TQL in the live test uses the fixture's raw helpers as the surrounding tests do. The live test runs with `--test-threads=1`, on throwaway databases only; never touch the database named `gecko`.
- Stage named paths only; never `git add -A <dir>`.

## Review Focus

- A fuzzed OKF file over `MAX_FRONTMATTER_BYTES` or with invalid YAML returns `Err`, not a panic; the target treats `Err` as a normal outcome (Task 1 test `parse_concept_source_returns_the_parse_error`).
- A snapshot written for another `dim` or model is rejected by `replay_snapshot_bytes` with `0` and builds no index, just as a truncated one is (Task 2 test `replay_rejects_another_dim_without_building`).
- A non-UTF-8 or frontmatter-less file is `Ok(None)` from `parse_concept_source`, matching `ParsedFile::NotAConcept` (Task 1 test `parse_concept_source_is_none_for_a_non_concept`).
- The excluded `fuzz/` crate changes nothing in the workspace build: `just pre-review` (including `no-candle`) passes unchanged after Task 3.
- A model whose action guard is unsatisfiable passes vacuously: every scenario in the design has a `quint test` witness (Tasks 5–7), and `just verify-models` fails if any witness fails or fewer witnesses run than the file defines.

---

### Task 1: OKF byte entry point

**Files:**
- Modify: `core/gecko-engine/src/okf/parser.rs` (`parse_concept` at :284; tests module from :1250)

**Interfaces:**
- Produces: `pub(crate) fn parse_concept_bytes(bytes: &[u8], file_path: &Path, bundle_root: &Path) -> Result<ParsedFile, ParseError>` (everything `parse_concept` does after `std::fs::read`, with `std::str::from_utf8` in place of `String::from_utf8`); `parse_concept` becomes the read plus this call.
- Produces: `#[doc(hidden)] pub fn parse_concept_source(bytes: &[u8], file_path: &Path, bundle_root: &Path) -> Result<Option<OkfConcept>, ParseError>`: `Concept { concept, .. }` → `Some(*concept)`, `NotAConcept(_)` → `None`. Re-exported where `OkfConcept`/`ParseError` are reachable (`gecko_engine::okf::parser::parse_concept_source`).

- [ ] **Step 1: Write the failing tests** in the parser's `tests` module:
  - `parse_concept_source_agrees_with_parse_concept`: for the fixture strings of `a_numeric_type_is_read_as_written` and `a_bom_before_frontmatter_is_ignored`, plus every file in `core/gecko-engine/tests/okf_v02/`, call `super::parse_concept(path, root)` directly (the module's `parse_concept` wrapper panics on a non-concept) and compare with `parse_concept_source(&bytes, path, root)`: a `Concept` must equal `Some` of it, compared as `serde_json::to_value` (`OkfConcept` has no `PartialEq`, and its `extra_metadata` `HashMap` makes `Debug` order-unstable); `NotAConcept` must be `None` (`okf_v02/index.md` has no `type`).
  - `parse_concept_source_is_none_for_a_non_concept`: `b"\xff\xfe"`, `b"no frontmatter"`, and `b"---\ntitle: x\n---\n"` (no `type`) each give `Ok(None)`.
  - `parse_concept_source_returns_the_parse_error`: frontmatter of `MAX_FRONTMATTER_BYTES + 1` bytes gives `Err(ParseError::FrontmatterTooLarge { .. })`; `b"---\ntype: [\n---\n"` gives `Err(ParseError::Yaml { .. })`.
- [ ] **Step 2: Run** `cargo test -p gecko-engine --lib --no-default-features parse_concept_source` — expected: FAIL to compile, `parse_concept_source` not found.
- [ ] **Step 3: Implement** the split and `parse_concept_source` as in Interfaces. `parse_concept`'s body after the read moves unchanged; `concept_file_hash` stays on the bytes.
- [ ] **Step 4: Run** the three tests and `cargo test -p gecko-engine --lib --no-default-features okf::parser` — expected: all PASS.
- [ ] **Step 5: Run** `just lint` — expected: exit 0 (no `private_interfaces`).
- [ ] **Step 6: Commit** `core/gecko-engine/src/okf/parser.rs` — `feat(okf): a byte entry point for parsing one concept`.

### Task 2: HNSW snapshot byte entry point

**Files:**
- Modify: `core/gecko-semantic-index/src/index.rs` (`load_snapshot` :56, `open_with` :280, tests incl. `load_snapshot_accepts_only_sound_snapshots` :1406)

**Interfaces:**
- Produces: private `fn parse_snapshot_bytes(bytes: &[u8], model_id: &str, dim: usize, max_bytes: u64) -> Result<Vec<SnapEntry>, NoWarmStart>`. It rejects `bytes.len() > max_bytes` with the same `Unusable("… over the …-byte cap")` message `load_snapshot` gives, then parses. `load_snapshot` keeps its file handling (missing → `Missing`, the metadata length check, the bounded read) and calls it, so both report the cap identically.
- Produces: `#[doc(hidden)] pub fn HnswIndex::replay_snapshot_bytes(bytes: &[u8], model_id: &str, dim: usize, max_bytes: u64) -> usize`. Parses first; on `Err` returns `0` without calling `Inner::empty`. On `Ok(entries)` builds `Inner::empty(dim)`, inserts each through `insert_entry`, and, only when `!inner.entries.is_empty()`, runs one search with the first entry's vector and `k = 1` (same `knbn`/`ef` clamp `query` uses); returns `inner.entries.len()` (what `len()` reports, so duplicate ids count once). `open_with` is unchanged.

- [ ] **Step 1: Write the failing tests:**
  - `replay_agrees_with_open_detached`: write a snapshot with three `SemanticIndex::upsert`s through `HnswIndex::open` on a temp path (an `open`ed, unlocked handle persists on every upsert); `replay_snapshot_bytes(&std::fs::read(path)?, model, dim, MAX_SNAPSHOT_BYTES)` returns `3`, equal to `SemanticIndex::len(&HnswIndex::open_detached(path, ..)?)`.
  - `replay_rejects_a_truncated_snapshot_without_building`: the same bytes cut to half → `0`. Prove no build with a `#[cfg(test)] thread_local!` `Cell<usize>` incremented in `Inner::empty`, read before and after on the test's thread: unchanged. (Not a global atomic: `Inner::empty` is also called by `open_with`, `:461` and `:551`, and `cargo test` runs tests as threads of one process. `replay_snapshot_bytes` is synchronous, so the thread-local sees exactly its own builds.)
  - `replay_rejects_another_dim_without_building`: same bytes, `dim + 1` → `0`, counter unchanged.
  - `replay_of_an_empty_snapshot_runs_no_search`: a snapshot left with zero entries (one `upsert`, then `SemanticIndex::remove` of it, both persisting) → `0`, no panic.
  - Extend `load_snapshot_accepts_only_sound_snapshots` (the proptest) with: `parse_snapshot_bytes(&bytes, "m", DIM, cap)` agrees with `got` on every generated case, including `cap_below`.
- [ ] **Step 2: Run** `cargo test -p gecko-semantic-index --no-default-features replay` — expected: FAIL to compile.
- [ ] **Step 3: Implement** `parse_snapshot_bytes`, the `load_snapshot` call, `replay_snapshot_bytes`, and the test-only build counter.
- [ ] **Step 4: Run** `cargo test -p gecko-semantic-index --no-default-features` — expected: all PASS.
- [ ] **Step 5: Run** `just lint` — expected: exit 0.
- [ ] **Step 6: Commit** `core/gecko-semantic-index/src/index.rs` — `feat(semantic-index): replay a snapshot from bytes`.

### Task 3: The fuzz crate

**Files:**
- Create: `fuzz/Cargo.toml`, `fuzz/Cargo.lock`, `fuzz/.gitignore` (`target/`, `artifacts/`, `coverage/`, `corpus/`), `fuzz/fuzz_targets/{okf_parse_concept,okf_resolve_path,stix_to_okf,hnsw_snapshot}.rs`, `fuzz/seeds/<target>/…` (committed, hand-written), `fuzz/README.md`
- Modify: `Cargo.toml` (`[workspace] exclude = ["fuzz"]`), `justfile`

**Interfaces:**
- Consumes: `parse_concept_source` (Task 1), `HnswIndex::replay_snapshot_bytes` (Task 2), `gecko_engine::okf::linker::{resolve_path, extract_links, footnote_labels}`, `cyber_gecko::stix::to_okf`.
- Produces: recipes `just fuzz <target> secs="60"` and `just fuzz-all secs="600"`, each `cargo +nightly fuzz run <target> fuzz/corpus/<target> fuzz/seeds/<target> -- -max_total_time={{secs}} -rss_limit_mb=2048 -seed=1` (libFuzzer writes new units into the first directory, which is ignored; the committed seeds are read only).

Targets:
- `okf_parse_concept`: `parse_concept_source(data, Path::new("b/page.md"), Path::new(""))`; on `Ok(Some(c))` also `extract_links(&c.body, &c.concept_id)` and `footnote_labels(&c.body)`. `Err` is a normal outcome.
- `okf_resolve_path`: `data` as UTF-8 (lossy) `value`, against each of `"b"`, `"a/b"`, `"a/b/c"`; on `Some(p)`: `assert!(!p.starts_with('/'))`, and when `!p.is_empty()`, no segment is `""`, `"."` or `".."`.
- `stix_to_okf`: UTF-8 (lossy) `data` into `to_okf`; result ignored.
- `hnsw_snapshot`: `HnswIndex::replay_snapshot_bytes(data, "fuzz-model", 4, 1 << 20)`.

Seeds, all committed as files (no generator binary: `cargo fuzz build` would build it under sanitizer flags too): `okf_parse_concept` ← copies of `sample-bundle/**/*.md` and `core/gecko-engine/tests/okf_v02/*.md`; `okf_resolve_path` ← the 8 values of `resolve_path_fixed_cases`; `stix_to_okf` ← two or three small STIX bundles written by hand in the shape of the `detection_bundle`/`strategy_bundle` test helpers (`stix/mod.rs:1412`, `:1552`; private, so their output is copied, not called); `hnsw_snapshot` ← 0-, 1- and 5-entry snapshots for `("fuzz-model", 4)`, written once by a throwaway local run of `HnswIndex::open` + `upsert`/`remove` (the format is JSON) and committed.

- [ ] **Step 1:** `cargo install cargo-fuzz --locked` if absent; add the `exclude`; scaffold the crate (`cargo fuzz init` layout, then edit), path deps on `gecko-engine`, `gecko-semantic-index`, `cyber-gecko`, `gecko-extension-api` with `default-features = false`.
- [ ] **Step 2:** Write the four targets, the recipes, and the seeds.
- [ ] **Step 3: Run** `cargo +nightly fuzz build` (in `fuzz/`) — expected: all four targets build.
- [ ] **Step 4: Run** `just fuzz <target> 30` for each target — expected: libFuzzer reports `Done`, no crash artifact. A crash here goes to Task 8's procedure.
- [ ] **Step 5: Run** `just pre-review` — expected: exit 0, test count unchanged from the Task 2 baseline (the workspace does not see `fuzz/`).
- [ ] **Step 6:** `fuzz/README.md`: what each target feeds, the run bar, how a crash becomes a regression test, and that `fuzz/Cargo.lock` sits outside `cargo audit`/`cargo deny`/Dependabot (which cover `/` only): refresh it with `cargo update` in `fuzz/` before a dispatch run.
- [ ] **Step 7: Commit** the named files — `test(fuzz): cargo-fuzz targets for the untrusted parsers`.

### Task 4: The delete-vs-edge commit race on TypeDB 3.15

**Files:**
- Modify: `core/mem-gecko/tests/writer_reader_integration/concurrency.rs`
- Modify: `docs/refactor/TYPEDB-NOTES.md` (beside the `[STC2]` entry, :112)

**Interfaces:**
- Produces: two observed outcomes, one per commit order, which Task 7 encodes as `conflictDeleteFirst: bool` and `conflictEdgeFirst: bool`.

Both orders matter: the likelier real race is edge-first (a short belief write commits during a long sync transaction, whose delete commits last).

- [ ] **Step 1: Write the tests** `a_concept_delete_committed_before_a_racing_source_link` and `a_source_link_committed_before_a_racing_concept_delete` (plain `#[tokio::test]`; both transactions are driven from one task), sharing one helper `race_delete_and_link(delete_first: bool) -> (Result<(), _>, Result<(), _>)`:
  - `Fixture::new()`; `raw_write("insert $c isa concept, has concept-id \"race/c\";")`; a belief `b` from `assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "race")`.
  - Two `TypeDbRouter::new(DbConfig{ database: fx.name.clone(), .. })` (as `racing_writers` builds them). Router A `begin_write`, query `match $c isa concept, has concept-id "race/c"; delete $c;` (the delete `delete_concepts_gc` runs, `syncer/bundle.rs:826`). Router B `begin_write`, query `match $m isa memory-item, has concept-id "<b>"; $c isa concept, has concept-id "race/c"; insert source-link (memory: $m, origin: $c);`. Both queries run before either commits; then commit in the order the test names.
  - Probe for a dangling edge: `match $m isa memory-item, has concept-id "<b>"; $s isa source-link, links (memory: $m); not { $s links (origin: $o); };` (count rows), and whether `race/c` still exists.
  - For each order, assert the outcome 3.15 shows: either the second commit fails with an isolation conflict (`[STC2]` or the message's own code) and no dangling edge exists, or both commit and the probe finds the dangling edge (or `race/c` survives with the link, if TypeDB orders it that way). Assert the observed case only, with the other case described in the failure message, so a TypeDB upgrade that changes the behaviour fails here.
  - `fx.drop_db()`.
- [ ] **Step 2: Run** with TypeDB up: `cargo test -p mem-gecko --test writer_reader_integration racing_ --no-default-features -- --test-threads=1`. These tests cannot fail first (they pin engine behaviour); label them regression tests in their doc comments. Expected: PASS with both outcomes recorded.
- [ ] **Step 3:** TYPEDB-NOTES entry: what was run, both outcomes, "Observed on 3.15.0, <date>".
- [ ] **Step 4: Run** `just lint` — expected: exit 0.
- [ ] **Step 5: Commit** both files — `test(mem): pin TypeDB's commit outcome for a concept delete racing an edge`.

### Task 5: `open_index.qnt`

**Files:**
- Create: `verification/quint/open_index.qnt`, `verification/quint/open_index_test.qnt`, `verification/quint/manifest.tsv`, `verification/quint/README.md`, `scripts/verify-models.sh`
- Modify: `justfile` (`verify-models: scripts/verify-models.sh`)

**Interfaces:**
- Produces: `verification/quint/manifest.tsv`, one row per property: `model	invariant	expect(hold|fail)	max_steps	verify(yes|no)`. Tasks 6 and 7 add their rows.
- Produces: `scripts/verify-models.sh` (bash, `set -euo pipefail`), with `QUINT="npx --yes @informalsystems/quint@0.35.0"`:
  1. For each `*_test.qnt`: `$QUINT test <file>`; fail unless it exits 0 and reports as many passing tests as the file defines `run …Test` (quint 0.35 runs only names ending in `Test`, and errors when none match).
  2. For each manifest row: `$QUINT run --seed=0x4e3339 --n-threads=1 --max-samples=20000 --max-steps=<max_steps> --invariant=<invariant> <model>.qnt`; a `hold` row must exit 0, a `fail` row must report a violation (a pass is an error: the model lost the behaviour). Save each `fail` row's trace with `--out-itf verification/quint/traces/<model>-<invariant>.itf.json`.
  3. For each `verify=yes` row: `$QUINT verify --max-steps=<max_steps> --invariant=<invariant> <model>.qnt`, same expectation.
  `max_steps` per model is at least its longest witness's step count plus 5; record both in the README.
- Model state (names fixed so witnesses and README agree): `cache: str -> SlotId`, `slots: SlotId -> Option[HandleId]`, `slotRefs: SlotId -> int` (Arc strong count), `handles: HandleId -> {mode: Locked|Detached, detached: bool, superseded: bool, drift: DriftId, cachedWm: Option[int]}`, `drifts: DriftId -> bool`, `fileLock: Option[Holder]` where `Holder = This(HandleId) | Other` (the other process is one abstract holder; no `PROCESSES` constant), `watermark: int`, `nextHandleId: int`, per-task `pc` and `heldProbes: List[HandleId]`, per-run `changed: bool`. `detach` of a `Locked` handle releases `fileLock` (`PersistMode::Detached` drops the `IndexLock`).
- Ghost variables (exist only for the invariants): `owed: Set[HandleId]` (handles whose next `reconcileIfStale` must reconcile: added by a failed update, an abandoned writer, a successful write on a superseded handle at `runIndexDrop`, and a promotion; removed by a reconcile that completes clean), `wmReadAtCheck: HandleId -> Option[int]` (the watermark the in-flight reconcile read), `waiters: SlotId -> int` (tasks inside `get_or_try_init` on the slot), `removed: Set[HandleId]` (handles taken out by `takeIndex`, `settle` or a lost `swap_in`, with their removing action finished).
- Constants: `TASKS = 3`, `MAX_HANDLES = 5`, one database.
- Invariants (all state invariants over the variables above):
  - `I1_oneSaver`: at most one handle has `mode == Locked and not detached`, and if one does, `fileLock == Some(This(it))`.
  - `I2a_noSaveAfterDetach`: no `persist` step is enabled for a handle with `detached`; checked by making `persist` record `lastSaver` and asserting `lastSaver` is never detached at that step.
  - `I2b_removedEndsDetached`: every handle in `removed` is `detached` and is not `fileLock`'s holder.
  - `I3_noLostDrift`: every handle in `owed` that is the cached handle has its drift raised or is superseded, or a reconcile on it is in flight.
  - `I4_emptySlotReused`: at most one `HandleId` is ever installed per `SlotId`, and the cached slot for the database is unique.
  - `I4strong_noEmptySlotWithoutWaiter` (**expected to fail** under cancellation): every slot in `cache` with `slots[s] == None` has `waiters[s] > 0`.
  - `I5_watermarkOnlyAfterCleanReconcile`: whenever `cachedWm[h] == Some(w)` changed in the last step, `w == wmReadAtCheck[h]` and the drift read at the check was lowered.
  - `I6_probeOrder`: every task's `heldProbes` is strictly increasing.
  - `I7_unlockBeforeRecurse`: a task at `pc == promoteRecursed` has its `fresh` handle `detached` and `fileLock != Some(This(fresh))`.

Actions, one per await point of the Rust they name (README maps each to its function): `index` (slot take/add, `get_or_try_init`, `opened_here`), `openIndexOk`/`openIndexContended`/`openIndexFail`, `forgetUnopened`, `settle`, `promoteIfFree` (probe lock, recheck, lock probe), `swapInWin`/`swapInLose` (detach fresh, then recurse), `takeIndex`, `detach`, `persist`, `reconcileIfStale` (lock, read watermark, take/recheck, reconcile ok/fail, store), `spawnHook` (`AbandonGuard`/`RaiseOnDrop`, update ok/fail, mark `changed`), `runIndexDrop`, `cancel(task)` at any await, `otherProcessLock`/`otherProcessUnlock`, `commitElsewhere` (watermark moves).

Witnesses (`open_index_test.qnt`, one `run` each, every name ending in `Test`): `contentionThenPromotionTest`, `evictionDuringOpenTest`, `lostPromotionRecursesTest`, `supersededWriteReconciledViaDropTest`, `reconcileCancelledMidwayTest`, `cancelledOpenLeavesEmptySlotTest`.

- [ ] **Step 1:** Write the witnesses first; `npx --yes @informalsystems/quint@0.35.0 test verification/quint/open_index_test.qnt` — expected: FAIL (module/actions not defined).
- [ ] **Step 2:** Write the model, the manifest rows, `scripts/verify-models.sh`, and the README mapping.
- [ ] **Step 3: Run** `quint test` — expected: six passing tests.
- [ ] **Step 4: Run** `just verify-models` — expected: exit 0, with `I4strong` failing as its row expects. Any other violation: keep the saved trace and follow Task 8.
- [ ] **Step 5:** Record in the README which invariants `quint verify` checks within the bound and how long each took; set `verify` in the manifest accordingly.
- [ ] **Step 6: Commit** the named files — `test(verification): Quint model of the index-handle protocol`.

### Task 6: `stamps.qnt`

**Files:**
- Create: `verification/quint/stamps.qnt`, `verification/quint/stamps_test.qnt`; Modify: `verification/quint/README.md`

**Interfaces:**
- State: per process `last: Option[int]`, `clock: int`, `pending: Option[{kind, belief, stamp}]`; database `rows: Set[{belief, recordedFrom, recordedTo: Option[int]}]`, `edges: Set[{kind, createdAt}]`. Stamping and committing are **separate steps**, as in the Rust: a process takes its stamp under its own in-process gate (`write_lane`), and no gate spans processes, so another process can stamp and commit in between. Actions: `tick`, `stepBack(p, d)` (d ≤ `MAX_STEP = 3`), `restart(p)` (drops `last` and `pending`), `begin(p, kind, belief)` taking `stamp = max(clock, last + 1)` (or `clock` with no `last`), `commit(p)` applying `pending` with its guard: none for `assertBelief`, `contest`, `restsOn`; `skew_guard` for `supersede`, `retract` (refused when an open row of the belief has `recordedFrom > stamp`; equal passes), evaluated against the database at commit. Constants: `PROCESSES = 2`, `BELIEFS = 2`, `CLOCK_MAX = 8`.
- Invariants: `S1_noInvertedWindow` (holds), `S2_noStampBeforeStoredInstant` (**expected to fail**; three counterexample shapes: `assertBelief` after a `restart` with a stepped-back clock, two processes with skewed clocks, and two processes with **equal** clocks whose stamp and commit interleave).
- Witnesses (names end in `Test`): `stepBackAcrossRestartRefusedBySkewGuardTest`, `stepBackAcrossRestartAcceptedByAssertTest`, `twoProcessesWithSkewedClocksTest`, `interleavedStampAndCommitWithSyncedClocksTest`.

- [ ] **Step 1:** Witnesses first; `quint test` — expected: FAIL.
- [ ] **Step 2:** The model; README rows for `WriteStamper::stamp`, `write_lane`, `skew_guard`.
- [ ] **Step 3:** Manifest rows for S1 (`hold`) and S2 (`fail`). **Run** `quint test` and `just verify-models` — expected: four passing witnesses, exit 0, S2's trace saved by the script.
- [ ] **Step 4: Commit** — `test(verification): Quint model of write stamps across restarts and processes`.

### Task 7: `sync_vs_beliefs.qnt`

**Files:**
- Create: `verification/quint/sync_vs_beliefs.qnt`, `verification/quint/sync_vs_beliefs_test.qnt`; Modify: `verification/quint/README.md`

**Interfaces:**
- Consumes: Task 4's outcomes as `pure val conflictDeleteFirst: bool` and `pure val conflictEdgeFirst: bool`.
- State: committed `concepts`, `edges`; two transactions with `snapshot`, `writes`, `status`. Sync tx: reads whether an edge on C is visible in its snapshot → `retire` or `deleteGc`; belief tx: insert edge on C. `commit` applies snapshot isolation: the second commit of an overlapping delete-vs-edge pair fails iff the constant for that commit order is `true`.
- Invariant: `Y1_noEdgeOnDeletedConcept`. Its manifest row is `hold` iff both constants are `true`, else `fail`.
- Witnesses (names end in `Test`): `syncSeesEdgeAndRetiresTest`, `deleteCommitsFirstTest`, `edgeCommitsFirstTest`.

- [ ] **Step 1:** Witnesses first; `quint test` — expected: FAIL.
- [ ] **Step 2:** The model; README rows for `sync_in_one_transaction`, `retire_concepts`, `delete_concepts_gc`.
- [ ] **Step 3: Run** `quint test` and `just verify-models` — expected: as encoded.
- [ ] **Step 4: Commit** — `test(verification): Quint model of sync racing a belief edge`.

### Task 8: Findings → failing-first tests (runs whenever Tasks 3–7 find something)

**Files:** the module that owns the defect, and its test module.

Procedure, per finding (a fuzz crash artifact, or an invariant violation other than the expected failures):
- [ ] **Step 1:** Reproduce in Rust. Fuzz: a unit test feeding the artifact's bytes to the same entry point (name: `<target>_<what>_does_not_panic`). Model: a deterministic test in the owning module's tests, driving the trace's interleaving with the existing hooks (`hold_as_persist`, `persist_under_way`, the `promoted_pair`/`probe` helpers, tokio barriers, task abort for cancellation).
- [ ] **Step 2: Run** it — expected: FAIL with the panic or the broken invariant. A model trace the Rust cannot reach is a model bug: fix the model, record it in the README, no Rust test.
- [ ] **Step 3:** Fix; record a `Ruling:` in `.superpowers/sdd/N39/progress.md` when the fix makes a choice.

`I4strong` is an expected failure, not a finding, unless its trace also breaks `I4_emptySlotReused` or the leaked slot grows without bound: one empty slot per database name, reused by the next `index` call and listed by `open_index_names`, is accepted and recorded in the README. A slot that is not reused, or a second handle for one slot, is a finding and gets a drop guard in `index()` through this procedure.
- [ ] **Step 4: Run** the test and the crate's suite — expected: PASS. Add the fuzz input to `fuzz/seeds/<target>/`.
- [ ] **Step 5: Commit** the fix with its test.

### Task 9: The verification workflow and the full runs

**Files:**
- Create: `.github/workflows/verification.yml`

**Interfaces:**
- `on: workflow_dispatch` with an input `fuzz_seconds` (default `600`). `permissions: contents: read`. Every action pinned by commit SHA with a version comment, and `just` installed through `taiki-e/install-action`, as `ci.yml` does (reuse its pinned SHAs for `checkout`, `dtolnay/rust-toolchain`, `taiki-e/install-action`). Jobs: `models` (setup-node 22, Java 17 Temurin, `just verify-models`) and `fuzz` (nightly toolchain, `cargo-fuzz` via `taiki-e/install-action` or `cargo install cargo-fuzz --locked`, matrix over the four targets, `just fuzz ${{ matrix.target }} ${{ inputs.fuzz_seconds }}`, upload `fuzz/artifacts/` on failure).

- [ ] **Step 1:** Write the workflow; check it with `actionlint` if installed, else by reading it against `model-integration.yml`'s layout.
- [ ] **Step 2: Run** locally `just fuzz-all 600` — expected: each target `Done`, no artifacts. Crashes go to Task 8, then rerun.
- [ ] **Step 3: Run** `just verify-models` — expected: exit 0 with the expected failures failing.
- [ ] **Step 4:** Record each target's executions and corpus size, and each model's run time, in `fuzz/README.md` and `verification/quint/README.md`.
- [ ] **Step 5: Commit** — `ci: dispatch-only workflow for models and fuzzing`.

### Task 10: Documents and closing the row

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (§Bitemporal recall stamp bullet, :541–558; a sync-race bullet if Task 4 showed a gap), `docs/refactor/OWED-WORK-LEDGER.md`, `CLAUDE.md` only if a recipe or the opt-in verification belongs in its Build section (one line under "Test tiers").

- [ ] **Step 1:** KNOWN-LIMITATIONS: replace "owed to N39" with the modelled statement: which writes S2 fails for, its three counterexample shapes (a restart with a stepped-back clock, two processes with skewed clocks, and two processes with synchronised clocks whose stamp and commit interleave, so the current wording "a wall clock that went backwards" is too narrow for the cross-process case), that S1 holds, and the model's name. Add the delete-vs-edge outcomes if either is a gap.
- [ ] **Step 2:** Ledger: move N39 to Landed since the review, naming the design doc, the models and their invariants, the four fuzz targets and the live test; new rows for (a) a stamp step-back fix (R2), (b) the sync-vs-edge gap if found, (c) fuzzing the guest-JSON decoders and `sensors::parse`. Test counts from `just test-counts -p gecko-engine -p gecko-semantic-index -p mem-gecko`.
- [ ] **Step 3: Run** `just pre-review` and `just pre-review-it` (TypeDB up) — expected: both exit 0.
- [ ] **Step 4: Commit** the named docs — `docs: close N39`.
