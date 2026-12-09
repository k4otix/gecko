# N38b Cyber Parity Oracle Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Tier-2 proptest that inserts random whole cyber detection graphs and bitemporal claims into live TypeDB and checks `claim-platforms`, `undetected-techniques`, `claim_platform_statuses`, `coverage_gaps`, `blinded` and `recommend_sources` against an independent pure-Rust reference evaluator.

**Architecture:** One new test binary, `gecko-bin/tests/cyber_oracle/`, compiled only with `--features cyber`. `graph.rs` generates a `GenGraph` from index pools (no live ids); `model.rs` evaluates it with the stated rules; `plan_check.rs` checks a `recommend_sources` plan by properties; `harness.rs` (N38a's post-review harness, copied) owns one throwaway database, wipes it per case, inserts the structure, writes claims through the real cyber belief-edge writer on fixed-clock handles and retires techniques after; `check.rs` runs a case and compares; `coverage.rs` proves the trigger classes were reached. No production code changes, except fixes the findings rule admits.

**Tech Stack:** Rust 2024, `proptest` (`TestRunner::run`, shrinking), a `tokio` runtime owned by a plain `#[test]`, TypeDB 3.15 via `gecko_engine::db::router::{TypeDbRouter, GraphHandle}` and `gecko_engine::db::RouterGraphStore`, `gecko_engine::db::write_stamp::FixedClock`, `mem_gecko::{MemWriter, BeliefEdgeRegistry}`, `cyber_gecko::detect`.

**Spec:** `docs/superpowers/specs/2026-12-08-n38b-cyber-parity-oracle-design.md`

## Global Constraints

- TypeDB on `localhost:1729`, admin/password. Database `cyberoracle_<uuid::Uuid::new_v4().simple()>`. Never touch `gecko`; never stop a TypeDB this session did not start.
- Every file in the binary sits under `#![cfg(feature = "cyber")]` in `main.rs`.
- The evaluator never imports or copies `cyber_gecko` internals (`telemetry::evaluate`, `listed`, `check_requirements`, `group_by_tactic`, `blind_gap_sets`, `missing_log_sources`, `replacement_of`, `recommend::plan`) and calls no `gecko_extension_api` rule function. It may build `cyber_gecko::detect`'s public report structs (`CoverageGaps`, `Blinded`, `UnfixableClaim`, …) as data. Its rules are the spec's "The reference evaluator" section.
- All structure inserts are `GraphWrite::single` with `given` parameters; no value is interpolated.
- `NOW = 2026-01-01T00:00:00Z`; every read gets `NOW`.
- Tasks 3–4 read only `extensions/cyber-gecko/src/detect/report.rs` (the public report structs) and the spec; never `detect/{mod,telemetry,recommend}.rs`. Their unit tests assert literal expected values, never values computed by the code under test. Writers `oracle-w0`, `oracle-w1`; fresh actor `oracle-fresh` never writes.
- Claim beliefs: `DerivationMethod::HumanAssertion`, confidence `0.9`, no evidence, `WritePolicy::Unrestricted`, `RunContext::new(writer, ProvenanceSource::Manual, t)`.
- Proptest config: seed `0x6e33_3862_6379_6265`, `failure_persistence: None`, `cases` from `PROPTEST_CASES` else `DEFAULT_CASES` (defined in Task 1 as `16`, set in Task 7), `max_shrink_iters = 64`, `max_shrink_time = 120_000`.
- Checks return `TestCaseError`; no property failure panics. Every test is a plain `#[test]`.
- Findings rule (spec, "What a finding becomes"): small unambiguous violations fixed test-first in their own commit; contract, schema or wire changes become a named ruling in the spec plus a ledger row; anything unexpected or large stops for the user.
- Comments are greenfield (`CLAUDE.md`). Gates before each commit, each by its own exit code: `cargo fmt --all -- --check`; `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings` and the same with `--features cyber`; both also on `+1.100.1`.
- Run the binary: `cargo nextest run -p gecko-bin --no-default-features --features cyber --test cyber_oracle -j 1`.
- Stage named paths only.

## Review Focus

1. **Shrinking into a setup error.** A shrunk graph with a dangling index or a claim on an unclaimable technique fails in the insert (the edge matches 0 rows) and the shrinker minimises that instead of the real disagreement. `case()` ends in a total `normalise`, and `run_case` fails fast on `schema_violations` (Task 2).
2. **A read that silently uses the wall clock** passes on a graph whose claims all hold both at `NOW` and today. Counters require future and world-change-future claims every run (Task 7), and the clock mutation must be red (Task 8).
3. **A schema-invalid generated graph** fails inside the insert transaction as a TypeDB error, which looks like an oracle bug. Task 2's serviceless `generated_graphs_are_schema_valid` runs 512 graphs through `schema_violations`.
4. **TypeDB unreachable mid-case**, including inside a host read (`DetectError::Epistemic(Unreachable)`), stops the run without shrinking (Task 6, `a_detect_unreachable_is_an_infrastructure_fault`).
5. **A merged recommend step** (two analytics' keys in one step) passes ratio checks; `check_plan` rejects it (Task 4, `a_merged_step_is_rejected`).
6. **An id the evaluator does not know**  in a raw function row must fail, not vanish (Task 6, `unknown_and_repeated_ids_are_mismatches`).

---

### Task 1: Test binary, database and reset

**Files:**
- Create: `gecko-bin/tests/cyber_oracle/main.rs`, `gecko-bin/tests/cyber_oracle/harness.rs`

**Interfaces:**
- Produces:
  - `pub const DEFAULT_CASES: u32 = 16;` (main.rs; Task 7 sets the final value).
  - `pub fn oracle_config(default_cases: u32) -> proptest::test_runner::Config` (main.rs; copied from `core/mem-gecko/tests/memory_oracle/main.rs`, new seed; a comment names its source).
  - `pub fn now() -> DateTime<Utc>` (2026-01-01T00:00:00Z), the spec's `NOW`.
  - `pub struct Db { pub rt: Arc<Runtime>, pub router: Arc<Mutex<TypeDbRouter>>, pub name: String }`; `Db::create() -> Db` (guard built before the first `apply_schema`; applies `CORE_SCHEMA`, `MemGecko::new().schema()`, `CyberGecko::new().schema()`); `Drop` deletes with retries and never panics; `store(&self) -> RouterGraphStore`; `async reset(&self) -> Result<(), EpistemicError>`; `async counts(&self) -> Result<(usize, usize), EpistemicError>`. Copy these from N38a's `harness.rs`, adapting only the name and schemas.
  - `async fn claim_writer_at(&self, t: DateTime<Utc>) -> Result<(Arc<MemWriter>, Arc<dyn BeliefEdgeWriter>), EpistemicError>`: N38a's `writer_at` (fresh `graph_handle().with_clock(FixedClock(t))`, `MemWriter::with_clock`, `WritePolicy::Unrestricted`), plus `with_belief_edges(registry.clone())` and `edge_writer_for("cyber-gecko")`, where `Db.registry: BeliefEdgeRegistry` is built once in `create` from `BeliefEdgeRegistry::from_extensions(CORE_SCHEMA, &[mem_gecko::extension(), cyber_gecko::extension()])` (it returns `Result`; `expect` it there).

- [ ] **Step 1: Write the failing tests** in `main.rs`: `the_reset_leaves_no_instances` (write one belief through `claim_writer_at`, `reset()`, assert `counts() == (0, 0)`) and `the_guard_drops_the_database_after_a_panic` (as N38a's).
- [ ] **Step 2: Run** the binary. Expected: FAIL (compile error: `Db` undefined).
- [ ] **Step 3: Implement** `Db` and `claim_writer_at` by copying N38a's harness.
- [ ] **Step 4: Run.** Expected: both PASS.
- [ ] **Step 5: Commit** `test(cyber): cyber oracle binary with per-case reset`.

### Task 2: The generated graph

**Files:**
- Create: `gecko-bin/tests/cyber_oracle/graph.rs`

**Interfaces:**
- Produces (all `Clone + Debug`):
  - Pools: `PLATFORMS = ["windows", "linux", "macos"]`; `KEYS: [(&str key, [&str; 2] spellings); 4]` whose spellings trim-lowercase to the key (e.g. `("wineventlog:security", ["WinEventLog:Security", "WINEVENTLOG:SECURITY"])`); `CHANNELS: [&str; 3]`; `COMPONENTS = ["Process Creation", "Command Execution", "Network Connection Creation"]` (key = lowercase); `STALE = ["Registry Key Access", "Kernel Module Load"]`.
  - `enum Liveness { Live, RetiredAt, Revoked, Deprecated }`, `enum DeadFlag { Revoked, Deprecated }`.
  - `enum Lifecycle { Live { has_attack_id: bool }, RetiredAt { has_attack_id: bool }, DeadFromStart { flag: DeadFlag, has_retired_id: bool }, RetireAfterClaims { flag: DeadFlag } }` with `fn claimable(&self) -> bool`.
  - `struct GenTechnique { lifecycle, parent: Option<usize>, revoked_by: Option<usize>, tactics: Vec<usize> }`; `struct GenTactic { liveness, has_title: bool }`; `struct GenComponent { liveness, has_key: bool }`; `struct GenStrategy { liveness, detects: Vec<usize> }`; `struct GenRequirement { component: usize, key: usize, spelling: usize, channels: Vec<usize> }`; `struct GenAnalytic { liveness, has_attack_id: bool, strategies: Vec<usize>, platforms: Vec<usize>, requirements: Vec<GenRequirement> }`; `enum NameCase { Title, Lower, Upper }`; `enum Fallback { Component { component: usize, case: NameCase }, Stale(usize) }`; `struct GenSensor { liveness, platforms: Vec<usize>, keys: Vec<(usize, usize)>, fallbacks: Vec<Fallback> }`; `struct GenEnvironment { liveness, platforms: Vec<usize> }`.
  - `enum ClaimState { Holding { bounded: bool }, Future, Expired, Retracted, Corrected, WorldChangePast, WorldChangeFuture }`; `struct GenClaim { writer: usize /* 0 | 1 */, logic: usize, technique: usize, visibility: Visibility, state: ClaimState }`.
  - `struct GenGraph { techniques, tactics, components, strategies, analytics, sensors, environments: Vec<_>, logics: usize, claims: Vec<GenClaim>, motif: Motif }`.
  - Id minting: `fn concept_id(kind: &str, i: usize) -> String` = `oracle/{kind}/{i}`; attack-ids `T{i:04}` (technique), `TA{i:04}` (tactic), `AN{i:04}` (analytic); a technique or analytic without an attack-id has concept id `T{i:04}~c` / `AN{i:04}~c` (spec); tactic shortname `tactic-{i}`; sensor title `sensor-{i}`; writers `["oracle-w0", "oracle-w1"]`, `FRESH = "oracle-fresh"`.
  - `pub fn case() -> impl Strategy<Value = GenGraph>`: a random graph within the spec's pool table with one motif from `enum Motif { BlindBesideCovered, ReplacementChain, ReplacementDeadEnd, ReplacementCycle, StaleFallback, NoLiveEnvironment, OnlyDeadStrategies, RatioTie, FallbackOnly, SubTechniques }` spliced into every case, each self-sufficient (its own holding claim, live environment and, where relevant, retire-after-claims technique). The strategy ends in `.prop_map(normalise)`.
  - `pub fn normalise(g: GenGraph) -> GenGraph`, total on any input (empty pools included, no `%` by a zero length): drops requirements, strategy links, tactic links, sensor fallbacks and claims whose target index is out of range; drops a claim on an unclaimable technique; clears a `parent` at or above its own index or out of range; clears an out-of-range `revoked_by`; gives an empty sensor or environment platform list `[0]`.
  - `pub fn schema_violations(g: &GenGraph) -> Vec<String>`: dangling indices, a parent at or above its child, a claim on an unclaimable technique, empty sensor or environment platforms (`@card(1..)`).

- [ ] **Step 1: Write the failing tests:** `generated_graphs_are_schema_valid` (512 trees from `case()`; for each, the current value and the values after up to 8 `simplify()` steps all have `schema_violations(&g).is_empty()`), `normalise_is_total` (hand graphs with every pool empty and with every index out of range normalise without panicking to a graph with no violations), and `every_motif_is_generated` (in 512 graphs, each `Motif` appears).
- [ ] **Step 2: Run.** Expected: FAIL (compile error).
- [ ] **Step 3: Implement** the types and `case()`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `test(cyber): oracle graph generator`.

### Task 3: The reference evaluator

**Files:**
- Create: `gecko-bin/tests/cyber_oracle/model.rs`

**Interfaces:**
- Consumes: Task 2's types.
- Produces:
  - `struct ClaimModel` per `GenClaim`: its belief's rows (`Interval { valid_from, valid_to: Option, recorded_to: Option }`) after the state's writes, per the spec's claim table and N38a's `model.rs` interval rules (assert; retract and correction close every open row; a world change at `eff` truncates rows that span it). `fn holds_at_now(&self) -> bool`.
  - `pub fn claim_times(i: usize, state: &ClaimState) -> ClaimWrites`: stamps `NOW − 3h + 20s·i` (assert) and `+10s` (follow-up); assert windows: `Holding` open from `NOW − 2h` or bounded `[NOW − 2h, NOW + 1h)`; `Future` from `NOW + 1h`; `Expired` `[NOW − 2h, NOW − 1h)`; `Retracted`, `Corrected` and both world changes open from `NOW − 2h` (so they would hold at `NOW` had the follow-up done nothing). Follow-ups: `Retracted` → `retract`; `Corrected` → `supersede` `Correction` with a draft of no window; world changes → `supersede` `WorldChange` with the draft's `valid_from = Some(eff)` (`eff = NOW − 1h` past, `NOW + 1h` future), since a draft without it takes `eff` from the stamp, before the old row starts, and the link guard refuses it. Task 5 writes exactly these.
  - `pub struct Eval<'g>`; `Eval::new(&GenGraph)`; `type Row = (String, String, String, &'static str)` (logic, technique concept id, platform, status):
    - `fn claims(&self, actor: Option<&str>) -> BTreeMap<(String, String), ClaimFacts>`: holding claims keyed by (logic concept id, technique concept id); `None` ignores visibility.
    - `fn claim_platform_rows(&self) -> BTreeSet<Row>` (actor `None`, every status row the function yields).
    - `fn undetected(&self) -> BTreeSet<String>` (actor `None`).
    - `fn statuses(&self, actor: &str) -> BTreeSet<Row>` (one status per key).
    - `fn coverage_gaps(&self, actor: &str) -> CoverageGaps`.
    - `fn blinded(&self, actor: &str) -> Result<Blinded, &'static str>` (`Err` holds the `NotJudgeable` resource: `"sensor-file"` or `"attack-detection-strategies"`).
  - Sort rules exactly as the spec: gap rows attack-id first then concept id (`None` last); the listing key as one string order; missing log sources by spelling; stale components by (title, name).

- [ ] **Step 1: Write the failing serviceless tests** on hand-built `GenGraph`s, one per rule: `collected_beats_fallback`, `fallback_matches_component_key`, `zero_requirement_analytic_is_blind`, `blind_and_covered_rows_both_appear`, `dead_technique_is_unassessed_everywhere`, `each_dead_kind_drops_out` (strategy, analytic, component, sensor, environment, tactic), `claim_states_hold_as_tabled` (each `ClaimState` against `holds_at_now`), `private_claim_is_hidden_from_another_actor`, `team_claim_is_seen_by_the_fresh_actor`, `gap_rows_put_missing_attack_ids_last`, `sub_technique_counts_skip_dead_subs`, `a_fully_claimed_tactic_keeps_its_row`, `replacement_is_the_live_chain_end` (2-hop to live → `Some`, dead end → `None`, cycle → `None`), `retired_at_claim_keeps_its_attack_id`, `stale_compares_lowercase`, `listing_interleaves_keys_as_strings` (an analytic `AN0002` and an attack-id-less `AN0001~c` and `AN0003` list as `AN0001~c, AN0002, AN0003`), `judgeability_order` (no live environment → `sensor-file` even with no strategies; only dead strategies → judged).
- [ ] **Step 2: Run.** Expected: FAIL (compile error).
- [ ] **Step 3: Implement** `Eval` from the spec's rules.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `test(cyber): oracle reference evaluator`.

### Task 4: The recommend plan checker

**Files:**
- Create: `gecko-bin/tests/cyber_oracle/plan_check.rs`
- Modify: `gecko-bin/tests/cyber_oracle/model.rs` (`recommend_facts`)

**Interfaces:**
- Consumes: `Eval`.
- Produces:
  - `impl Eval { pub fn recommend_facts(&self, actor: &str) -> Result<RecommendFacts, &'static str> }` (in model.rs).
  - `pub struct BlindPair { pub claim: ClaimRef, pub platform: String, pub gap_sets: Vec<BTreeSet<String>> }` (one set per listed analytic with a live requirement).
  - `pub struct RecommendFacts { pub pairs: Vec<BlindPair> /* claim-key then platform order */, pub sources: BTreeMap<(String, String), (String, BTreeSet<String>)> /* smallest spelling, channel union, over blind pairs only */, pub unfixable: Vec<UnfixableClaim> }`.
  - `pub fn check_plan(f: &RecommendFacts, got: &SourceRecommendation) -> Result<(), String>`: replays `got.steps` against `f`, checking the spec's four properties in order: (1) `add` keys distinct, sorted, non-empty, equal to one candidate's remaining set on `step.platform`; (2) `unblinds` is exactly the newly runnable unfixed pairs on that platform, no duplicates, claim-key order; (3) no candidate has a strictly better `fixed / keys` ratio by cross-multiplication, nor an equal ratio with strictly more fixed; (4) `LogSourceToAdd` spelling and channels equal `f.sources`, `cumulative_unblinded` is the running total, every pair fixed exactly once and nothing after, `unfixable == f.unfixable`. The error names the step and the property.

- [ ] **Step 1: Write the failing tests:** `a_greedy_plan_is_accepted` (two blind pairs sharing key `a`, one also needing `b`: plan `[{a}], [{a,b} remaining {b}]` accepted), and one rejection each: `a_merged_step_is_rejected` (two disjoint 1-key analytics added as `{a, b}` in one step), `a_collected_key_is_rejected`, `a_missed_unblind_is_rejected`, `a_worse_ratio_step_is_rejected`, `a_wrong_spelling_is_rejected`, `a_wrong_channel_union_is_rejected`, `an_equal_ratio_fixing_fewer_is_rejected`, `a_wrong_cumulative_is_rejected`, `a_pair_unblinded_twice_is_rejected`, `a_plan_ending_early_is_rejected`, `a_wrong_unfixable_reason_is_rejected`. Plus `covered_pair_contributes_no_metadata` on `Eval::recommend_facts`: a covered pair whose other analytic is blind adds nothing to `sources`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** `recommend_facts` and `check_plan`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `test(cyber): recommend plan property checker`.

### Task 5: Insertion

**Files:**
- Modify: `gecko-bin/tests/cyber_oracle/harness.rs`, `gecko-bin/tests/cyber_oracle/main.rs`

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces:
  - `enum CaseError { Db(EpistemicError), Fail(String) }` (harness.rs) with `From<EpistemicError>`.
  - `impl Db { async fn insert_structure(&self, g: &GenGraph) -> Result<(), EpistemicError>; async fn write_claims(&self, g: &GenGraph) -> Result<(), CaseError>; async fn retire_after_claims(&self, g: &GenGraph) -> Result<(), EpistemicError> }`. Structure: one transaction, entities then relations, liveness flags in it, derived keys as ingest derives them (`log-source-key` = trim-lowercase name; `component-key` = lowercase title when `has_key`; `covered-component-key` = trim-lowercase name). Claims: `claim_times`, one `claim_writer_at` per write, edge `technique-detection` (`detecting-logic` = logic concept id, `detected-technique` = technique attack-id); a refused write is `CaseError::Fail` naming the claim. Retire: delete `attack-id`, insert the value as `retired-attack-id`, set the flag.

- [ ] **Step 1: Write the failing test** `an_inserted_graph_reads_back`: insert a hand `GenGraph` holding one claim per `ClaimState` and one `RetireAfterClaims` technique; read back with raw queries and assert literal values: the entity counts per type, each claim belief's `belief-validity` rows (valid-from, valid-to, recorded-to present) against `ClaimModel`, and the retired technique has no `attack-id` and the expected `retired-attack-id`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** the three writes.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `test(cyber): oracle inserts graphs and bitemporal claims`.

### Task 6: Case runner and comparisons

**Files:**
- Modify: `gecko-bin/tests/cyber_oracle/main.rs`
- Create: `gecko-bin/tests/cyber_oracle/check.rs`, `gecko-bin/tests/cyber_oracle/coverage.rs` (empty `Trigger` list; Task 7 fills it)

**Interfaces:**
- Consumes: Tasks 1–5.
- Produces:
  - `impl From<DetectError> for CaseError`: `Epistemic(Unreachable)` → `Db(Unreachable)`; any other `Epistemic(e)` → `Db(e)`; every other variant → `Fail` (an expected `NotJudgeable` is matched before conversion).
  - `pub struct IdMap` from `GenGraph`: `fn parse(&self, kind: &str, id: &str) -> Result<usize, String>`; unknown or wrong-kind ids are errors.
  - `pub async fn run_case(db, g, fault: &OnceLock<String>, cov: &Coverage) -> Result<(), TestCaseError>` and `run_case_digest(...) -> Result<BTreeMap<String, String>, TestCaseError>` (each read's debug form, keyed by read and actor), with N38a's fault behaviour. A graph with `schema_violations` fails at once naming them.
  - The case: `reset`, insert, claims, retire; raw `claim-platforms(NOW)` rows (parsed strictly, collapsed to a set, compared with `claim_platform_rows`) and `undetected-techniques(NOW)`; then for each of `oracle-w0`, `oracle-w1`, `oracle-fresh`: `claim_platform_statuses`, `coverage_gaps`, `blinded` (exact, or the matching `NotJudgeable` resource), `recommend_sources` (`check_plan`, or the matching error); then `oracle-fresh` has no `agent` node.
  - Main test `cyber_matches_the_reference_evaluator`: `TestRunner::new(oracle_config(DEFAULT_CASES)).run(&case(), …)`, panicking afterwards with a recorded fault.

- [ ] **Step 1: Write the failing tests:** `a_hand_graph_matches_the_evaluator` (Task 5's hand graph through `run_case`), `a_graph_reads_the_same_twice` (digests equal), `an_infrastructure_fault_stops_the_run`, `a_case_after_a_fault_returns_at_once`, `a_dead_server_stops_the_case_without_failing` (as N38a's; it faults in `reset`), `a_detect_unreachable_is_an_infrastructure_fault` (serviceless: `CaseError::from(DetectError::Epistemic(EpistemicError::Unreachable("x".into())))` is `Db(Unreachable)`; and `coverage_gaps` over a `RouterGraphStore` on a closed port returns `DetectError::Epistemic(Unreachable)`), `unknown_and_repeated_ids_are_mismatches` (`IdMap::parse` refuses an unknown id and a technique id parsed as an analytic). Repeated raw `claim-platforms` rows are legitimate (one per matching belief) and collapse into the set; a repeated `undetected-techniques` row or a repeated row in a host report is a mismatch.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** `IdMap`, the conversions and the case.
- [ ] **Step 4: Run** the binary, main test at `PROPTEST_CASES=16`. Expected: PASS, or a disagreement handled by the findings rule before going on.
- [ ] **Step 5: Commit** `test(cyber): cyber oracle compares every read with the evaluator`.

### Task 7: Coverage counters and the default profile

**Files:**
- Modify: `gecko-bin/tests/cyber_oracle/coverage.rs`, `check.rs`, `graph.rs` (weights), `main.rs`

**Interfaces:**
- Produces: `enum Trigger` with one variant per counter in the spec's "Coverage counters" (each status; `BlindAndCoveredRows`; `FallbackOnly`; `CollectedAndFallback`; `ZeroRequirementBlind`; `Dead{Technique,Strategy,Analytic,Component,Sensor,Environment,Tactic}Changed`; `LiveTacticNoGaps`; one per `ClaimState`; `PrivateHidden`; `FreshSawTeamOrShared`; `ClaimRetiredAfter`; `TwoBeliefsOneKey`; `ReplacementTwoHopLive`; `ReplacementNone`; `ReplacementCycle`; `ClaimOnRetiredAt`; `StaleComponent`; `MixedCaseFallbackNotStale`; `NoLiveEnvironment`; `NoStrategies`; `OnlyDeadStrategiesJudged`; `MultiStepPlan`; `RatioTie`; `UnfixableNoAnalytic`; `UnfixableNoRequirements`; `DeadSubBesideLive`; `ClaimedSub`; `GapInTwoTactics`), `Trigger::ALL`, and N38a's `Coverage` (hit, counts, unreached). Triggers are computed from the graph and the evaluator alone, so `fn count(g: &GenGraph, cov: &Coverage)` needs no database; a "dead kind changed" trigger is counted by re-evaluating the graph with that item live and seeing a different prediction.

- [ ] **Step 1: Write the failing tests** `serviceless_counters_reach_every_trigger` (`count` over `DEFAULT_CASES` graphs from `case()` under the oracle seed reaches every trigger `>= 3` times; this tunes weights without TypeDB) and `a_coverage_counter_names_its_own_rule` (a hand graph hitting exactly `FallbackOnly` and `Holding` reaches those and not `StaleComponent`), and make the main test assert every count `>= 3` when `PROPTEST_CASES` is unset.
- [ ] **Step 2: Run.** Expected: FAIL (unreached triggers listed).
- [ ] **Step 3: Implement** the counting; tune weights and motifs until every trigger is hit at least 3 times; set `DEFAULT_CASES` so the binary runs in at most 18 s serially (`time cargo nextest run … -j 1`, after a warm build).
- [ ] **Step 4: Run** twice. Expected: PASS, the same time ±20%.
- [ ] **Step 5: Commit** `test(cyber): oracle coverage counters and default profile`.

### Task 8: Prove the oracle can fail

**Files:**
- Modify: `docs/superpowers/specs/2026-12-08-n38b-cyber-parity-oracle-design.md` (Mutation results)

- [ ] **Step 1:** For each of the 16 rows in the spec's mutation table, on a scratch branch (never pushed), apply the edit alone, run the main test at the default profile, record the first failing check and the shrunk graph size, and revert. A green row is a gap: strengthen the generator or a counter, re-run, and note the fix.
- [ ] **Step 2:** Fill the spec's table with the results (all red).
- [ ] **Step 3: Commit** `docs: N38b mutation results`.

### Task 9: Close the item

**Files:**
- Modify: `docs/refactor/OWED-WORK-LEDGER.md`, `docs/refactor/KNOWN-LIMITATIONS.md`

- [ ] **Step 1:** Move N38b to Landed with the test names, default case count, local serial time and (after the PR run) CI time; record the listing ruling and any finding in `KNOWN-LIMITATIONS.md`.
- [ ] **Step 2:** Run every gate in Global Constraints plus `just test-it`'s cyber detect tests (`cargo nextest run -p gecko-bin --no-default-features --features cyber --test cyber_detect_test -j 1`). Expected: all PASS.
- [ ] **Step 3: Commit** `docs: N38b lands`.
