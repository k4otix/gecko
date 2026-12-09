# N38a Memory Differential Oracle Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Tier-2 proptest that drives random multi-actor memory-write sequences through the real `MemWriter` against live TypeDB and checks every outcome and the listed read paths against an independent pure-Rust model.

**Architecture:** One new test binary, `core/mem-gecko/tests/memory_oracle/`. A pure model (`model.rs`) predicts each op's outcome and every read; symbolic ops (`ops.rs`) are generated without live ids and resolved into the model's `ResolvedOp`; the harness (`harness.rs`) owns one throwaway database, wipes it per case, and applies each op through a `MemWriter` on a fresh fixed-clock handle; `check.rs` and `recall.rs` compare; `coverage.rs` proves the trigger classes were reached. No production code changes, except fixes the findings rule admits.

**Tech Stack:** Rust 2024, `proptest` (`TestRunner::run`, shrinking), a `tokio` runtime owned by a plain `#[test]`, TypeDB 3.15 via `gecko_engine::db::router::{TypeDbRouter, GraphHandle}` and `gecko_engine::db::RouterGraphStore`, `gecko_engine::db::write_stamp::FixedClock`, `mem_gecko::{MemWriter, reads}`.

**Spec:** `docs/superpowers/specs/2026-12-08-n38a-mem-differential-oracle-design.md`

## Global Constraints

- TypeDB on `localhost:1729`, admin/password. Database name `memoracle_<ulid lowercase>`. Never touch `gecko`; never stop a TypeDB this session did not start.
- The model never imports or copies `mem_gecko` internals (`precheck_assert`, `world_change_kept_rows`, `refusal_reason`, `tql::*`). Its rules are the spec's "The model" section, which cites the design docs and the public doc comments of `gecko_extension_api::{validation, write_policy, epistemic}`.
- Raw seed writes pass values as `given` parameters (`GraphWrite`, as `tests/common/provenance.rs` does), never interpolated.
- Every op runs with `RunContext::new(actor, ProvenanceSource::Manual, t)`, so `occurred_at == t`, `last-access == t`, and a draft with no `valid_from` starts at `t`.
- Instants: whole seconds from base `2026-01-01T00:00:00Z`.
- Proptest config: seed `0x6e33_375f_6765_636b`, `failure_persistence: None`, `cases` from `PROPTEST_CASES` else the CI default (Task 7), `max_shrink_iters = 64`, `max_shrink_time = 120_000`.
- Checks return `TestCaseError` (`prop_assert!`, `prop_assert_eq!`); no property failure panics. Every test in the binary is a plain `#[test]` (a `rt.block_on` inside `#[tokio::test]` panics).
- Findings rule (spec, "What a finding becomes"): small unambiguous violations of a stated rule are fixed test-first in their own commit; anything changing an error contract, guard precedence, schema or wire shape becomes a named ruling in the spec plus a new ledger row, and the model pins today's behaviour; anything unexpected or large stops for the user.
- Comments are greenfield (`CLAUDE.md`). Gates before each commit, each by its own exit code: `cargo fmt --all -- --check`; `cargo +1.100.1 clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`; the same with `--features cyber`.
- Run the binary: `cargo nextest run -p mem-gecko --no-default-features --test memory_oracle -j 1`.
- Stage named paths only.

## Review Focus

1. **A read that silently uses the wall clock** makes the oracle flaky: the same seed must give the same reads. Task 4 adds `a_sequence_reads_the_same_twice`, comparing digests in model indices.
2. **TypeDB unreachable mid-case** must stop the run at once and fail naming the error, not shrink against a dead server: a shared infrastructure-fault cell (Task 3) makes every later case return `Ok(())` immediately, and the test panics with the stored message after `TestRunner::run` returns. Test `an_infrastructure_fault_stops_the_run`.
3. **A panic or failed property leaks the database,** and a panicking drop inside unwinding aborts the process: the guard deletes without panicking (Task 1 test `the_guard_drops_the_database_after_a_panic`).
4. **Degenerate targets:** `Target::Live(i)` with no beliefs, `SameStamp` on the first op, `StepBack` below the base: each resolves deterministically (to missing, to the base stamp, clamped at the base). Task 3 test `degenerate_steps_resolve_deterministically`.
5. **Parallel CI load:** the binary runs beside other Tier-2 tests under nextest; it touches only its own database, and its timing target is measured under that load (Task 7).

---

### Task 1: Test binary, runner and per-case reset

**Files:**
- Create: `core/mem-gecko/tests/memory_oracle/main.rs`, `core/mem-gecko/tests/memory_oracle/harness.rs`
- Reuse by `#[path]`: `core/mem-gecko/tests/common/provenance.rs`

**Interfaces:**
- Produces:
  - `pub fn oracle_config(default_cases: u32) -> proptest::test_runner::Config` (main.rs; the `prop_config` rule plus the shrink bounds; a comment names `src/prop.rs` as its source).
  - `pub struct Db { pub rt: Arc<tokio::runtime::Runtime>, pub router: Arc<tokio::sync::Mutex<TypeDbRouter>>, pub name: String }`; `Db::create() -> Db` applies core + mem schema; `impl Drop` calls `router.delete_database` with up to 30 retries on "in use", and `eprintln!`s any failure (never panics).
  - `impl Db { pub async fn reset(&self) -> Result<(), EpistemicError>; pub async fn seed_concepts(&self) -> Result<(), EpistemicError> /* oracle/k0..k3 */; pub async fn counts(&self) -> Result<(usize, usize), EpistemicError> /* (entities, relations) */ }`.

- [ ] **Step 1: Write the failing tests** in `main.rs`:
  - `the_reset_leaves_no_instances`: create `Db`; write one belief through a `MemWriter` (which writes `agent` and `doc-run`); `reset()`; assert `counts() == (0, 0)`.
  - `the_guard_drops_the_database_after_a_panic`: `catch_unwind` around creating a `Db`, recording its name, and panicking; afterwards list databases and assert the name is absent.
- [ ] **Step 2: Run** the binary. Expected: FAIL (compile error: `Db` undefined).
- [ ] **Step 3: Implement `Db`.** `reset` is one write transaction: `match relation $t; $r isa! $t; delete $r;`, then the same for `entity`, then `attribute` (the kind form `graph_store.rs:563` uses). Record anything surprising about the 3.15 syntax in `docs/refactor/TYPEDB-NOTES.md`.
- [ ] **Step 4: Run.** Expected: both PASS.
- [ ] **Step 5: Commit** `test(mem): memory oracle binary with per-case reset`.

### Task 2: The reference model

**Files:**
- Create: `core/mem-gecko/tests/memory_oracle/model.rs`

**Interfaces:**
- Produces (all `pub`, `T = chrono::DateTime<Utc>`):
  - Op types the model consumes, defined here: `enum ResolvedOp { Assert{..}, Supersede{..}, Retract{..}, Contest{..}, RestsOn{..}, Observe{..}, SeedMultiInterval{..}, SeedResolution{..} }` with the spec's fields, targets resolved to `Option<usize>` (beliefs) and `Option<ItemRef>` (`None` = missing), actor as `String`, `policy: WritePolicy`, `mode: SupersedeMode`.
  - `struct Interval { valid_from: T, valid_to: Option<T>, recorded_from: T, recorded_to: Option<T> }`; `enum Mode { WorldChange { eff: T }, Correction }`; `enum Lineage { Asserted, Superseded { by: usize, mode: Mode }, Retracted }`; `enum ItemRef { Belief(usize), Episode(usize) }`.
  - `struct ModelBelief { owner: String, visibility: Visibility, resolves: Option<(usize, usize)>, tier: Entrenchment, confidence: Option<f64>, salience: f64, last_access: T, rows: Vec<Interval>, lineage: Lineage }`.
  - `struct Model { beliefs: Vec<ModelBelief>, episodes: Vec<String /*owner*/>, derivations: Vec<(ItemRef, usize, DerivationMethod)>, rests_on: Vec<(usize, ItemRef, T)>, anomalies: Vec<(Vec<usize>, T)> }`.
  - `enum Expected { InvalidInput, Entrenchment, NotCurrent, Superseded(usize), Window, ClockSkew, MissingVisibleItem }`; `enum Outcome { Ok(Effect), Refused(Expected), Skipped }`; `struct Effect { belief: Option<usize>, episode: Option<usize>, anomaly: Option<usize>, radius: BTreeSet<usize>, mode: Option<Mode> }`.
  - Reads: `visible(item: ItemRef, actor) -> bool`, `holds_at(b, vt)`, `held_as_of(b, vt, tt)`, `held_since(b, vt) -> Option<T>`, `held_since_as_of(b, vt, tt) -> Option<T>`, `believed_at(actor: Option<&str>, vt) -> BTreeSet<usize>` and `believed_as_of(actor: Option<&str>, vt, tt)` (`None` = ungated), `knowledge_diff(actor: Option<&str>, vt, tt) -> BTreeMap<usize, KnowledgeChange>`, `select_for_context(actor, now)`, `blast_radius(item) -> BTreeSet<ItemRef>` (raw closure), `derivation_chain(b) -> BTreeSet<ItemRef>`, `canonical(k, vt, tt: Option<T>) -> BTreeSet<usize>` (provable = exactly type-join, cardinality, functional-dependency; `k` included only with an edge), `latest_visible_successor(b, actor) -> Option<usize>`, `is_superseded(b)` (superseded or retracted), `contradicts(b1, b2)`, `contested_as_of(b, tt)`, `anomalies_visible_to(actor) -> BTreeSet<usize>` (at least two distinct visible claims).
  - Writes: `predict(&self, op: &ResolvedOp, t: T) -> Outcome` (pure); `commit(&mut self, op: &ResolvedOp, t: T, outcome: &Outcome)`.

- [ ] **Step 1: Write the failing unit tests** (pure, plain `#[test]`), each a hand-built model and exact expected values:
  - `half_open_windows`: a row `[10, 20)` holds at 10 and 19, not 20; recorded `[5, 15)` is held as of `(12, 5)` and `(12, 14)`, not `(12, 15)`.
  - `world_change_keeps_earlier_rows`: rows `[0,10)`, `[20,30)`. Effect at 20 keeps `[0,10)` and closes `[20,30)` (`WorldChange { eff: 20 }`); at 0 it is `Correction` and closes both; at 25 it closes `[20,30)` and adds `[20,25)`; at 15 → `Window`.
  - `list_validation`: contest of one claim, or a duplicate, → `InvalidInput`; rests_on with no assumptions, a duplicate, or itself → `InvalidInput`; assert with duplicate evidence → `InvalidInput`, even when that evidence is also invisible.
  - `assert_rules`: in order — `Agent` with `HumanAssertion` → `Entrenchment`; a tier above the ceiling → `Entrenchment`; `HumanAssertion` claiming `axiom` → ok; `Agent` at `tool-derived` ok, above it → `Entrenchment`; `LlmSynthesis` at 1.0 → `InvalidInput`; `valid_to <= valid_from` → `InvalidInput`; invisible evidence → `MissingVisibleItem`.
  - `supersede_rules`: `Agent` superseding a missing id → `Entrenchment`; unrestricted → `NotCurrent`; lower tier over a visible superseded belief → `Entrenchment`; same tier → `Superseded(successor)`; hidden successor → `NotCurrent`; an open row recorded after `t` → `ClockSkew`; `Agent` with no tier over a visible `tool-derived` belief → `Entrenchment` (draft tier is `llm`); a draft at 1.0 inheriting an `llm` tier → `InvalidInput`; a method's probabilistic flag alone does not refuse 1.0 on supersede. Under `Agent`, a draft with no tier at confidence 1.0 over a missing old belief → `InvalidInput` (the `llm` confidence check precedes the unreadable-tier refusal); under `Unrestricted`, the same draft over a visible `llm` belief → `InvalidInput`, and over a missing one → `NotCurrent` at the link.
  - `retract_rules`: `Agent` retracting a missing, hidden, or above-`tool-derived` belief → `Entrenchment`; a chain `a ←rests-on– b ←derivation– c` with `c` private to another actor: retracting `a` as owner returns `{b}`; a dependent that no longer holds at `t` is excluded.
  - `canonical_follows_provable_resolutions`: a provable resolution of `(k0,k1)` superseded by a world change at `eff` joins them before `eff`, not after; an `llm-synthesis`-only one never joins; a retracted one never joins.
  - `knowledge_diff_dropped_and_added`.
- [ ] **Step 2: Run.** Expected: FAIL (compile error).
- [ ] **Step 3: Implement `Model`** from the spec's "The model" section.
- [ ] **Step 4: Run.** Expected: all PASS.
- [ ] **Step 5: Commit** `test(mem): reference model for the memory oracle`.

### Task 3: Symbolic ops, applying them, and per-step checks

**Files:**
- Create: `core/mem-gecko/tests/memory_oracle/ops.rs`, `core/mem-gecko/tests/memory_oracle/check.rs`
- Modify: `core/mem-gecko/tests/memory_oracle/harness.rs`, `main.rs`

**Interfaces:**
- Consumes: `Db`, `Model`, `ResolvedOp`, `Outcome`, `Expected`, `Effect`.
- Produces:
  - `ops.rs`: `enum ActorSlot { Writer(u8), Fresh }` (ids `"oracle-w0".."oracle-w2"`, `"oracle-fresh"`); `enum Target { Live(usize), Missing }`; `enum ItemTarget { Belief(Target), Episode(usize) }`; `enum ClockStep { Advance(u32), SameStamp, StepBack(u32) }`; `enum Op` with the spec's fields (`Supersede` has `visibility`, `confidence`, `tier: Option<Entrenchment>`, `method: Option<DerivationMethod>`; seed `owner: u8`); `struct Step { clock: ClockStep, op: Op }`; `fn sequence(len: RangeInclusive<usize>) -> impl Strategy<Value = Vec<Step>>`; `fn resolve(step: &Step, model: &Model, prev: T) -> (ResolvedOp, T)`.
  - `harness.rs`: `async fn writer_at(&self, t: T, policy: WritePolicy) -> MemWriter` (fresh `graph_handle().with_clock(Arc::new(FixedClock(t)))`, `RouterGraphStore::from_handle`, `.with_clock(Arc::new(FixedClock(t)))`, provenance off); `struct IdMap` (model index ↔ `MemId` for beliefs and episodes, ↔ `AnomalyId` for anomalies); `async fn apply(&self, op: &ResolvedOp, t: T, ids: &IdMap) -> Result<Applied, EpistemicError>` where `Applied` carries the new ids, the retract radius and the supersede mode; `async fn snapshot(&self) -> Snapshot` (per belief: rows' four times, state, entrenchment, confidence, visibility, owner; relation counts by type; agent ids).
  - `check.rs`: `fn classify(e: &EpistemicError, ids: &IdMap) -> Classified` where `Classified = Kind(Expected) | Unclassified(String) | Infrastructure(String)`. Stems, tested in this order: `"its latest visible successor is "` → `Superseded` (parse the id; this message also contains the `NotCurrent` stem); `"not a current belief visible to the caller"` → `NotCurrent`; `"(clock skew)"` → `ClockSkew`; `"does not hold at the effective time"` → `Window`; `" visible to the caller matches one of ["` → `MissingVisibleItem` (contest says "belief", assert evidence and rests_on say "memory item"); `EntrenchmentViolation(_)` → `Entrenchment`; `InvalidInput(_)` → `InvalidInput`; `Unreachable(_)` → `Infrastructure`. `async fn per_step(..) -> Result<(), TestCaseError>`.
  - `main.rs`: `static FAULT: OnceLock<String>`; `#[test] fn memory_matches_the_reference_model()` runs `TestRunner::new(oracle_config(N)).run(&sequence(4..=16), |seq| db.rt.block_on(run_case(&db, &seq)))`; `run_case` returns `Ok(())` at once while `FAULT` is set, and the test panics with it after `run` returns.

- [ ] **Step 1: Write the failing tests:**
  - `degenerate_steps_resolve_deterministically` (pure): `Live(3)` over an empty model → missing; `SameStamp` first → base; `StepBack(10)` at base → base.
  - `an_infrastructure_fault_stops_the_run` (pure): `classify(&Unreachable("x"))` is `Infrastructure`; `classify(&Storage("boom"))` is `Unclassified("…boom…")`.
  - `memory_matches_the_reference_model` with the per-step checks: (1) the outcome kind, the `Superseded` successor, a retract's radius and a supersede's applied mode equal the model's; (2) on refusal the snapshot is unchanged; (3) OP-7, `valid_from < valid_to`, `recorded_from <= recorded_to`, rule 6a against the previous snapshot; (4) history immutability as the spec's per-step check 4 defines it (record probes after each step with `S` ≤ max stamp so far; compare only `S < t'`; re-baseline `t' <= S`, counting it as excused on a `StepBack`); (5) model rows and stored attributes equal the snapshot per belief.
- [ ] **Step 2: Run.** Expected: FAIL (compile error); once it compiles, watch red by seeding a model fault (world change closes every row); restore.
- [ ] **Step 3: Implement** ops and strategies (supersede `valid_from` weighted toward the earliest current row's start and a later row's start of a multi-interval belief; `Live` indices drawn from a small range so lists collide sometimes), `apply` (seeds: episode source, belief, all `insert_belief_ops` attributes, ownership, rows, derivations, then `seed_provenance` in the same transaction; a `Fresh` write the model predicts succeeds returns `Applied::Skipped`), `snapshot`, `classify`, `per_step`.
- [ ] **Step 4: Run.** Expected: PASS. A disagreement is a finding: apply the findings rule before going on.
- [ ] **Step 5: Commit** `test(mem): oracle ops, apply and per-step invariants`.

### Task 4: Holds-at, as-of, diff and visibility read checks

**Files:**
- Modify: `core/mem-gecko/tests/memory_oracle/check.rs`, `main.rs`

**Interfaces:**
- Consumes: `Model` reads, `IdMap`, `Db`.
- Produces: `async fn end_reads(db: &Db, model: &Model, ids: &IdMap, now: T) -> Result<ReadDigest, TestCaseError>`; `fn probe_times(model: &Model, cap: usize) -> Vec<T>` (boundaries always kept, the ±1 s neighbours sampled deterministically down to `cap`); `now` = max committed stamp + 1 s. `ReadDigest` is a `BTreeMap<String, Vec<usize>>` keyed by read name, actor and probe, values in model indices sorted ascending.

- [ ] **Step 1: Write the failing checks**, per actor (`w0..w2`, fresh) and probe, as the spec's "End-of-sequence read checks" maps each read: ungated reads (`holds-at`, raw `believed-at`, raw `believed-as-of`, `held-as-of`, `held-since-as-of`, `knowledge-diff`) against `actor = None`; gated reads (`gate`, reader `believed_at`/`believed_as_of`/`knowledge_diff`, `belief_list` with `as_of`, with both, and with `known_at` alone read as `(S, S)`; `belief_diff` with `DiffQuery { from: S, to: now, as_of: Some(vt) }`; `select-for-context` with the `last-access <= vt` restriction) against the actor; `visible-to` per item; then zero `agent` nodes for `oracle-fresh`. Every list read gets a limit above the item count. Per-belief and per-probe function checks go through one `read_rows` per function. Add `a_sequence_reads_the_same_twice`: one fixed generated sequence, run twice with a reset between, gives equal `ReadDigest`s.
- [ ] **Step 2: Run** and watch red by seeding a model fault (`visible` ignores `team`); restore. Time one 16-op case; if it exceeds 4 s, lower the probe cap or the Rust read-model sample before going on, and note the numbers.
- [ ] **Step 3: Implement.** Function calls use `GraphReader::read_rows` with `given` parameters; `reads::*` use `ReadScope::new(graph, &actor, now)`.
- [ ] **Step 4: Run.** Expected: PASS (or a finding, handled by the rule).
- [ ] **Step 5: Commit** `test(mem): oracle checks holds-at, as-of, diff and visibility paths`.

### Task 5: Lineage, edge and identity read checks

**Files:**
- Modify: `core/mem-gecko/tests/memory_oracle/check.rs`

**Interfaces:**
- Consumes: Task 4's `end_reads` (extends it; the fresh-actor agent-node check stays last).

- [ ] **Step 1: Write the failing checks**, each with the filter the spec states: `timeline` (both beliefs visible for a supersede, the belief visible for a retract; stored mode and `effective-at` equal the model's); `is_superseded` (superseded or retracted); `belief_card` (`None` when hidden, `superseded_by` `None` when the successor is hidden); `contradicts` per pair and `contested-as-of(b, S)` per stamp; `anomaly_list` equals `model.anomalies_visible_to(actor)` via `IdMap`; reader `blast_radius` equals the raw closure; `blast_radius_preview` (`None` for a hidden target, else closure minus self, beliefs only, visible, holding at `now`); `derivation_chain`; for each `oracle/k*`: `canonical_entity` (reading writer's clock at `now`), `canonical-entity-at(k, now)` and `canonical-entity-as-of(k, now, now)` equal `model.canonical(k, now, None)`, and `canonical-entity-as-of(k, vt, S)` equals `model.canonical(k, vt, Some(S))` per probe.
- [ ] **Step 2: Run** and watch red (seed: the model's `canonical` treats every non-`llm` method as provable); restore.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS (or a finding).
- [ ] **Step 5: Commit** `test(mem): oracle checks lineage, edges and identity`.

### Task 6: Recall checks

**Files:**
- Create: `core/mem-gecko/tests/memory_oracle/recall.rs` (with copies of `StubEmbedder` and `StubIndex` from `core/mem-gecko/tests/writer_reader_integration/support.rs:152-202`, a comment naming the source)

**Interfaces:**
- Produces: `struct CountingStore { inner: Arc<dyn GraphStore>, reads: AtomicUsize, writes: AtomicUsize }` implementing `GraphReader` (`read`, `read_rows`) and `GraphStore`; `async fn recall_checks(db, model, ids, now, rng_case: &RecallCase) -> Result<(), TestCaseError>`; `struct RecallCase { similarities: Vec<f32> /* per model belief, from {0.9, 0.5, 0.5, 0.1} */, max_chunks: Vec<usize> /* one ≥ gated count, one below */ }`, generated with the sequence. Runs after `end_reads`.

- [ ] **Step 1: Write the failing checks** (spec "Recall"): zero chunks → empty, `reads == writes == 0` (indexed, fallback, as-of); fallback ⊆ visible holding set, length `min(max_chunks, set)`; indexed over a `StubIndex` of every model belief: subset of the gated set (`model.select_for_context`), length `min(max_chunks, gated)`, lexicographic order checked without rank (salience and `last_access` both ≥ with one strict ⇒ strictly earlier; equal ⇒ similarity, then id), on adjacent returned pairs and each omitted gated candidate against the last returned; with provenance on (writers only), one `retrieval-event` per non-empty recall surfacing exactly the returned ids; the fresh actor with provenance off; as-of and known-at recall with `max_chunks` ≥ the set size equal the model's as-of sets.
- [ ] **Step 2: Run** and watch red (seed: delete the `max_chunks == 0` early return in `core/mem-gecko/src/writer/reader.rs` locally); restore.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `test(mem): oracle checks recall gating, truncation and order`.

### Task 7: Coverage counters and the CI profile

**Files:**
- Create: `core/mem-gecko/tests/memory_oracle/coverage.rs`
- Modify: `main.rs`, `ops.rs` (weights only)

**Interfaces:**
- Produces: `enum Trigger` with one variant per spec counter: `SameStampCorrectionOfBounded`, `FutureEffectiveWorldChange`, `WorldChangeAppliedAsCorrection`, `WorldChangeOverMultiInterval`, `FreshSupersededSuccessor`, `HiddenSuccessorNotCurrent`, `Window`, `ClockSkew`, `AgentEntrenchmentRefusal`, `AssertTierCeiling`, `LlmFullConfidence`, `FutureSupersededResolution`, `RetractedOrExpiredProvableResolution`, `FreshSawTeamOrShared`, `PrivateDiffForNonOwner`, `IndexedRecallGatedOut`, `IndexedRecallTruncatedWithProvenance`, `IndexedRecallRankTie`, `ZeroChunkRecall`, `StepBackExcusedProbe`, `FreshWriteSkipped`; `struct Coverage(Mutex<BTreeMap<Trigger, u32>>)`; `fn assert_reached(&self)` (only when `PROPTEST_CASES` is unset).

- [ ] **Step 1: Write the failing assertion:** after `run`, every trigger ≥ 1; print all counts.
- [ ] **Step 2: Run.** Expected: FAIL listing unreached triggers.
- [ ] **Step 3: Implement** counting at the decision points; tune `ops.rs` weights until all are reached at the default count. Measure serially (`-j 1`) and under `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber` (parallel); pick the default cases (start at 24) so the parallel run of this binary stays under 90 s.
- [ ] **Step 4: Run** both. Expected: PASS; record both times.
- [ ] **Step 5: Commit** `test(mem): oracle coverage counters and CI case count`.

### Task 8: Prove the N32 bugs are caught

**Files:**
- Modify: `docs/superpowers/specs/2026-12-08-n38a-mem-differential-oracle-design.md` (append `## Mutation results`)

- [ ] **Step 1:** On a local scratch branch `n38a-mutations` (never pushed), reintroduce each alone and run the binary at the CI profile:
  1. Bug 1: `precheck_assert` writes the method tier, ignoring `draft.entrenchment`.
  2. Bug 2: the timeline derives the effect from rows; separately, a downgraded correction stores `world-change`.
  3. Bug 3: `believed_chunks_read` (`core/mem-gecko/src/tql.rs`) checks visibility by binding `$ag isa agent`.
  4. Bug 4: `canonical_entity` walks a step gated on `has belief-state "asserted"` instead of `holds-at` (the deleted `canonical-step`; body in `tests/fixtures/closure_canonical_ref.tql`).
  5. Bug 5: remove the zero-chunk early return.
  6. Bug 6: record retrieval before truncation; separately, order ties by similarity only.
  Non-N32: `holds-at` treats `valid-to` as inclusive; `knowledge_diff_read` loses its visibility clause.
- [ ] **Step 2:** Record each edit, the failing check and the shrunk sequence length in the table. Every row must be red; a green row is a gap to close in Tasks 3–7 first.
- [ ] **Step 3:** Delete the scratch branch. Commit the table: `docs: N38a mutation results`.

### Task 9: Close the item

**Files:**
- Modify: `docs/refactor/OWED-WORK-LEDGER.md`, `docs/refactor/KNOWN-LIMITATIONS.md`, `CLAUDE.md` only if a statement there became wrong

- [ ] **Step 1:** Ledger: the N38 row becomes **N38b** (cyber parity only; it keeps `gecko-bin/tests/cyber_detect_test.rs`'s `coverage_matches_the_rule_for_random_sensor_files`, which exercises YAML sensor sync), first in Next up; an **N38a** row in Landed since the review names the design doc, the tests (`memory_matches_the_reference_model`, `a_sequence_reads_the_same_twice`, `the_reset_leaves_no_instances`, `the_guard_drops_the_database_after_a_panic`, `an_infrastructure_fault_stops_the_run`, `degenerate_steps_resolve_deterministically`, the model unit tests), the CI case count and times, and any rows the findings rule opened. Update the header's "Last reconciled" line.
- [ ] **Step 2:** `KNOWN-LIMITATIONS.md`: the clock step-back note says the oracle exercises it and counts excused probes; add each ruled finding as a caller sees it.
- [ ] **Step 3:** Run the gates and `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`. Expected: all pass.
- [ ] **Step 4: Commit** `docs: close N38a in the ledger`.
