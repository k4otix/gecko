# N37 Proptest Suite Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Pin the pure belief-write rules, semantic index, sync/schema planners and server/MCP
boundary code with deterministic, serviceless property tests that run in Tier-1 CI.

**Architecture:** In-module `#[cfg(test)]` property tests next to each target (most targets are
private), each crate carrying one small `prop_config` helper (fixed seed, no regression files,
`PROPTEST_CASES` honoured). Stateful targets are checked against independent reference models;
small input spaces are enumerated exhaustively. Defects found follow the design's bug rule.

**Tech Stack:** Rust, `proptest` 1.12 (workspace dev-dependency, `default-features = false,
features = ["std"]`), tokio `current_thread` for the SSE route.

**Spec:** `docs/superpowers/specs/2026-12-08-n37-proptest-suite-design.md`

## Global Constraints

- Every new test is a lib test (`src/`), serviceless: no TypeDB, no model, no network.
- `just test` (`cargo test --lib --bins --no-default-features`) is unchanged. Tests of
  `#[cfg(feature = "cyber")]` code carry `#[cfg(feature = "cyber")]` themselves, as do the
  strategies/helpers only they use.
- Config: `rng_seed: RngSeed::Fixed(PROP_SEED)`, `failure_persistence: None`, and `cases` set
  to the per-test default only when `PROPTEST_CASES` is unset. No `proptest-regressions/` file
  is ever committed.
- Oracles are independent reference models or stated invariants, never a copy of the code
  under test. No property's verdict depends on wall-clock, OS randomness, or HNSW recall.
- Added `just test` wall-clock stays well under 10 s (debug build); measured in Task 19.
- Bug rule: a small, unambiguous violation of a stated rule is fixed in its own commit (the
  failing property is the red) and logged as a `Ruling:`; a contract/wire/schema/multi-crate
  question becomes a new ledger row, and the property pins today's behaviour.
- Comments are greenfield (CLAUDE.md); test names say what holds.
- Gates before every commit, each checked by its own exit code, all with `--locked` as CI runs
  them (`.github/workflows/ci.yml:166-199`):
  `cargo fmt --all -- --check`;
  `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets --locked -- -D warnings`;
  the same with `--features cyber`;
  `cargo clippy -p gecko-runtime --no-default-features --all-targets --locked -- -D warnings` and the
  same for `-p gecko-server`, when those crates change;
  `cargo clippy -p gecko-mcp --no-default-features --features stdio,cyber --all-targets --locked -- -D warnings`
  when gecko-mcp changes.
- A task that adds a `proptest` dev-dependency stages `Cargo.lock` with it (CI is `--locked`).
- Each property runs in ≤ 0.5 s at its default case count (read nextest's per-test durations);
  large payloads are built from a short generated unit and a repeat count, never char by char.
- Stage named paths only. Commit trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Commits: at least one per task; fixes found by a property get their own commit.

## Review Focus

1. **Database names that differ only in letter case** (`Ops` vs `ops`) on macOS's
   case-insensitive filesystem: `encode_database_name` keeps ASCII case, so two databases could
   share one index file. A plan addition beyond the design (it is this plan's Review Focus).
   Task 15 adds `a != b ⇒ !stem(a).eq_ignore_ascii_case(&stem(b))` over case-flipped pairs; it
   fails today, which is a contract question (new ledger row **N40**), so the property ships
   as `#[ignore = "tracked in N40"]`.
2. **A cut landing inside a multi-byte character** (`cap_logs`, `cut_head`, the playbook body
   and description cuts): the result must stay valid UTF-8 and within budget. Tasks 12–13.
3. **Strings dense in control characters** near the 1 MiB limit, where JSON escaping expands
   six-fold: `escaped_len` must agree with `serde_json`, and no routine may overshoot. Tasks 12–13.
4. **A `Host` header with a trailing dot, an IPv6 zone, a port with a sign or surrounding
   whitespace** (`localhost.:7429`, `[::1%lo0]:7429`, `127.0.0.1:+7429`, ` localhost:7429`):
   all refused. Task 18.
5. **A lagged SSE subscriber across a job's terminal frame:** the terminal frame is delivered
   exactly once and the stream then ends; a shutdown before the finish ends the stream with a
   prefix. Task 17.

---

## File map

| Crate | File | Change |
|---|---|---|
| cyber-gecko | `extensions/cyber-gecko/src/prop.rs` (new), `src/lib.rs`, `src/detect/recommend.rs` | config helper; move existing proptest onto it |
| gecko-extension-api | `src/prop.rs` (new), `src/lib.rs`, `src/write_policy.rs` | `WritePolicy::ALL`; lattice properties |
| mem-gecko | `src/prop.rs` (new), `src/lib.rs`, `src/writer/beliefs.rs`, `src/writer/tests.rs`, `src/reads/timeline.rs` | matrices, kept rows, round-trip; doc-comment fix |
| gecko-semantic-index | `Cargo.toml`, `src/prop.rs` (new), `src/lib.rs`, `src/index.rs` | stateful model, persistence, snapshot loading |
| gecko-engine | `Cargo.toml`, `src/prop.rs` (new), `src/lib.rs`, `src/syncer/bundle.rs`, `src/db/schema_apply.rs`, `src/okf/linker.rs` | planner properties; doc-comment fix |
| gecko-mcp | `Cargo.toml`, `src/prop.rs` (new), `src/lib.rs` (declares `result` at :9), `src/result.rs` | `cap_logs` fix; truncation properties |
| gecko-runtime | `Cargo.toml`, `src/prop.rs` (new), `src/lib.rs`, `src/ops/cursor.rs`, `src/config/paths.rs` | cursor and stem properties |
| gecko-server | `Cargo.toml`, `src/prop.rs` (new), `src/lib.rs`, `src/locks.rs`, `src/jobs/store.rs`, `src/routes/jobs.rs`, `src/security.rs`, `src/config.rs` | state-machine models; boundary grammars |
| workspace | `Cargo.lock` | the new dev-dependencies (Tasks 6, 8, 11, 14, 16) |
| docs | `docs/refactor/OWED-WORK-LEDGER.md`, `docs/refactor/KNOWN-LIMITATIONS.md` | close N37; add the `plan_queries` row (and any others) |

### The per-crate helper (identical in each crate; written once per crate)

```rust
//! The property-test config every proptest in this crate runs under.
use proptest::test_runner::{Config, RngSeed};

/// The fixed seed, so a failure reproduces byte-for-byte.
pub(crate) const PROP_SEED: u64 = 0x6e33_375f_6765_636b;

/// A fixed seed, no regression files, and `default_cases` unless `PROPTEST_CASES` is set.
pub(crate) fn prop_config(default_cases: u32) -> Config {
    let mut cfg = Config {
        rng_seed: RngSeed::Fixed(PROP_SEED),
        failure_persistence: None,
        ..Config::default()
    };
    if std::env::var_os("PROPTEST_CASES").is_none() {
        cfg.cases = default_cases;
    }
    cfg
}
```

Declared as `#[cfg(test)] pub(crate) mod prop;` in the crate root. Each test block opens with
`#![proptest_config(crate::prop::prop_config(N))]`.

**Per-test case defaults** (the builder may lower them if Task 19's measurement needs it):
pure functions 256; exhaustive matrices are plain `#[test]` loops; stateful sequences 64 cases of
≤ 40 ops; 1 MiB result routines 6 (near the limit) plus a few cheap far-below cases;
`cap_logs` 64; file-touching properties 16.

---

### Task 1: The shared config, through cyber-gecko's existing proptest

**Files:**
- Create: `extensions/cyber-gecko/src/prop.rs`
- Modify: `extensions/cyber-gecko/src/lib.rs`, `extensions/cyber-gecko/src/detect/recommend.rs:355`

**Interfaces:** Produces `crate::prop::{PROP_SEED, prop_config}` (the shape every later task copies).

- [ ] **Step 1: Write the failing test** in `prop.rs`'s own `#[cfg(test)] mod tests`:

```rust
#[test]
fn config_is_fixed_and_writes_no_regression_files() {
    let cfg = prop_config(17);
    assert_eq!(cfg.rng_seed, RngSeed::Fixed(PROP_SEED));
    assert!(cfg.failure_persistence.is_none());
    if std::env::var_os("PROPTEST_CASES").is_none() {
        assert_eq!(cfg.cases, 17);
    }
}
```

- [ ] **Step 2:** `cargo nextest run -p cyber-gecko --no-default-features config_is_fixed` → FAIL (module missing).
- [ ] **Step 3:** Add `prop.rs` with the helper above; add `#![proptest_config(crate::prop::prop_config(256))]` as the first line inside `recommend.rs`'s `proptest!` block.
- [ ] **Step 4:** `cargo nextest run -p cyber-gecko --no-default-features` → PASS; run it twice and confirm no `proptest-regressions/` appears (`git status --short extensions/`).
- [ ] **Step 5:** Gates, then commit `cyber-gecko: run the recommend proptest on a fixed seed`.

### Task 2: `WritePolicy::ALL` and the policy lattice

**Files:** Create `core/gecko-extension-api/src/prop.rs`; modify `src/lib.rs`, `src/write_policy.rs`.

**Interfaces:** Produces `WritePolicy::ALL: [WritePolicy; 2]` (`[Unrestricted, Agent]`), used by Tasks 3–4.

- [ ] **Step 1: Failing tests** in `write_policy.rs` tests:
  - `all_lists_every_policy`: a `match` with no wildcard over `WritePolicy::ALL[i]` (so a new variant breaks compilation), and `ALL.len() == 2`.
  - Exhaustive over `ALL × ALL` and `Option<Entrenchment>` (`None` plus `Entrenchment::ALL`) squared:
    `tighten` commutative, idempotent, `a.tighten(b).tier_cap()` is the `stricter_cap` of both caps;
    `stricter_cap` commutative, idempotent, `None` is its identity, and its result's `strength()` is `<=` each `Some` argument's.
  - `agent_methods_are_exactly_the_allowed_ones`: for every `DerivationMethod::ALL`, `Agent.allows_method(m) == AGENT_METHODS.contains(&m)` and `check_method` is `Err(EntrenchmentViolation(_))` iff not allowed.
- [ ] **Step 2:** `cargo nextest run -p gecko-extension-api --no-default-features write_policy` → FAIL (`ALL` missing).
- [ ] **Step 3:** Add `pub const ALL: [WritePolicy; 2]` with a one-sentence doc. Add `prop.rs` only if this crate uses `proptest!` (these are exhaustive loops; skip the helper here if unused, to avoid dead code).
- [ ] **Step 4:** Re-run → PASS.
- [ ] **Step 5:** Gates; commit `extension-api: list every write policy; pin the policy lattice`.

### Task 3: The assert matrix (84 × confidence)

**Files:** Modify `core/mem-gecko/src/writer/beliefs.rs:108-110` (doc comment), `src/writer/tests.rs`.

**Interfaces:** Consumes `WritePolicy::ALL`, `Entrenchment::ALL`, `DerivationMethod::ALL`, `Entrenchment::for_method`, `MemWriter::new(store, None, None).with_write_policy(p)`, `ctx()`, `belief()` (tests.rs:43-60), `precheck_assert(&ctx, &draft, &evidence, method)`.

- [ ] **Step 1: Failing test** `precheck_assert_matrix_matches_the_stated_rules` (plain `#[test]`): for each `policy × Option<Entrenchment> × method × confidence ∈ {Some(1.0), Some(0.5)}`, with one valid evidence id where the method needs it (mirror whatever `validate_evidence` requires; if it requires none, pass `&[]`), compute the expected outcome from an independent oracle written in the test:

```rust
fn expected(p: WritePolicy, e: Option<Entrenchment>, m: DerivationMethod, conf: f64)
    -> Result<Entrenchment, Kind>
// 1. p == Agent && m ∉ AGENT_METHODS                         → Err(Kind::Violation(Method))
// 2. tier = e.unwrap_or(for_method(m)); tier above m's ceiling → Err(Kind::Violation(Ceiling))
// 3. p == Agent && tier.strength() > ToolDerived.strength()    → Err(Kind::Violation(Cap))
// 4. confidence validated as LlmSynthesis when tier == Llm, else as m → Err(Kind::InvalidInput) when invalid
// 5. otherwise Ok(tier)
```

  The ceiling table and the confidence rule for each method are written out as literal tables in the test, from the doc comments of `check_ceiling` (`beliefs.rs:239`) and `validate_confidence`, not by calling them. The three `Violation` reasons are told apart by message substring: method `"cannot be derived by"` (`write_policy.rs:44-48`), ceiling `"may claim at most"` (`beliefs.rs:242`), cap `"an agent cannot write"` (`beliefs.rs:142`). In the assert matrix the cap is never the first failure (both agent methods have ceilings at or below `tool-derived`); the oracle keeps the cap row anyway, and the test asserts no case reports it. Assert the explicit cases `Agent + ExternalTool + Some(Axiom)` → ceiling, and `Unrestricted + HumanAssertion + Some(Llm) + 1.0` → `InvalidInput`.
- [ ] **Step 2:** `cargo nextest run -p mem-gecko --no-default-features precheck_assert_matrix` → it should pass against today's code (the code is believed correct). It cannot fail first: label it a regression test in its doc comment. Then flip one oracle row (e.g. swap steps 2 and 3) locally to watch it fail, and restore.
- [ ] **Step 3:** Correct the doc comment at `beliefs.rs:108-110` to the code's order: the policy's method, the method's tier ceiling, the policy's tier cap, then confidence, evidence and window.
- [ ] **Step 4:** Re-run → PASS.
- [ ] **Step 5:** Gates; commit `mem: pin the belief-assert matrix; order precheck_assert's comment as the code`.

### Task 4: The supersede matrix and the retract cap

**Files:** Modify `core/mem-gecko/src/writer/tests.rs`.

**Interfaces:** Consumes `RecordingGraphStore` (struct at tests.rs:62, `GraphStore` impl at :93; it answers every read with one `read_reply`, so only `SupersedeMode::Correction` is driven here — `WorldChange` would need `current_rows` replies), `EpistemicWriter::supersede_with(ctx, old, new, reason, mode, method)` (`core/gecko-extension-api/src/epistemic.rs:307`), `cap_verdict(&id, read, cap)` (`beliefs.rs:861`).

- [ ] **Step 1: Failing test** `supersede_prechecks_match_the_stated_rules` (`#[tokio::test]`, exhaustive): `policy × Option<DerivationMethod> × Option<Entrenchment> (new draft) × old tier (Entrenchment::ALL, plus unreadable = read_reply vec![]) × confidence {1.0, 0.5}`, mode `Correction`. Oracle, in the code's order (`beliefs.rs:386-454`):
  1. With a method: `check_method`, then the draft tier defaults to `for_method(m)`, then the ceiling.
  2. Agent: tier = explicit or `Llm` (never inherited, method or not); the tier cap; `InvalidInput` when `Llm` and confidence 1.0. All before the read (so these refusals issue no read).
  3. Read the old tier. Agent with an unreadable old tier → violation (`"is not readable as this actor"`).
  4. Unrestricted: resolved tier = explicit, else old, else `Inferred`; `InvalidInput` when that is `Llm` and confidence 1.0.
  5. Violation iff an explicit or capped tier ranks below the old tier; an inherited tier never blocks.
  Assert the error kind (and reason substring), and that every refused case issued **no write op**.
- [ ] **Step 2:** Run `-p mem-gecko supersede_prechecks` → expected PASS (regression label, watched failing by flipping one oracle row, then restored). A real mismatch → bug rule.
- [ ] **Step 3: Test** `retract_cap_verdict_matrix`: over stored tier (`Option<Entrenchment>`, read ok/err) × caller cap (`Option<Entrenchment>`) × policy. When `WritePolicy::stricter_cap(cap, policy.tier_cap())` is `None`, the oracle is "no check" (`retract_committed` skips `cap_verdict`, `beliefs.rs:71-74`) and `cap_verdict` is not called; otherwise `cap_verdict(id, read, cap)` refuses iff the stored strength exceeds the cap's or the tier is unreadable, and a failed read passes through as that error.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Gates; commit `mem: pin supersede and retract tier checks exhaustively`.

### Task 5: World-change kept rows and the stored mode round-trip

**Files:** Create `core/mem-gecko/src/prop.rs`; modify `src/lib.rs`, `src/writer/beliefs.rs` (new `#[cfg(test)] mod prop_tests` at the end), `src/reads/timeline.rs` tests.

**Interfaces:** Consumes `world_change_kept_rows(&[Window], eff) -> Vec<Window>`, `resolve_world_change(&[Window], eff) -> tql::SupersedeResolution`, `SupersedeResolution::applied_mode()`, `stored_effect(&Value) -> Result<SupersedeEffect>`.

- [ ] **Step 1: Strategy** `rows_and_eff()`: 0..6 non-overlapping windows built from sorted distinct minute offsets in `0..10_000` (each row `(vf, Some(vt))` with `vf < vt`, the last possibly open-ended), and `eff` in `-10..10_010` minutes, as `DateTime`s from a fixed epoch.
- [ ] **Step 2: Failing properties** (`proptest!`, 256 cases) in `beliefs.rs`'s `prop_tests`:
  - `kept_rows_end_at_or_before_eff`: each kept `(vf, Some(vt))` has `vf < eff`, `vf < vt`, `vt <= eff`.
  - `kept_rows_are_exactly_those_starting_before_eff`: kept count == `rows.filter(vf < eff).count()`, same `vf`s in order, and each kept `vt == min(source vt or eff, eff)`.
  - `kept_rows_stay_non_overlapping`.
  - `resolution_is_world_change_iff_anything_is_kept`.
- [ ] **Step 3:** Run `-p mem-gecko kept_rows` → regression label (watch fail by inverting the `vf < eff` oracle, then restore).
- [ ] **Step 4: Test** `stored_effects_round_trip` in `timeline.rs` (exhaustive plus `proptest!` over eff): the stored pairs are `WorldChange{eff}` → `{"mode":"world-change","eff":eff}` and `DowngradedCorrection`/plain correction → `{"mode":"correction"}` (eff absent or null). Read the exact field names `stored_effect` reads from `timeline.rs:28-52`. Each parses to the effect `applied_mode()` names. Also, in `tql.rs` tests, `supersession_ops_store_the_applied_mode`: for each resolution, the op at `SUPERSESSION_LINK_OP` contains `has supersession-mode "<applied_mode>"`, and `has effective-at` iff `WorldChange` (a `DowngradedCorrection` binds `$eff` but never stores it). `stored_effect_refuses_inconsistent_pairs`: `correction` with an eff, `world-change` without one, an unknown mode, a non-string mode, an unparsable eff → `Err(EpistemicError::Storage(_))`.
- [ ] **Step 5:** Run → PASS. Gates; commit `mem: properties of world-change kept rows and the stored supersession mode`.

### Task 6: Semantic index stateful model

**Files:** Modify `core/gecko-semantic-index/Cargo.toml` (`proptest.workspace = true` under `[dev-dependencies]`); create `src/prop.rs`; modify `src/lib.rs`, `src/index.rs` (new `#[cfg(test)] mod prop_tests`).

**Interfaces:** Consumes `HnswIndex::open_detached(path, model_id, dim)`, the `SemanticIndex` trait (`upsert`, `upsert_many`, `remove`, `remove_many`, `query`, `reset`, `len`, `ids`, `held`), `FilterMeta { owner, visibility, belief_state, valid_from }`. Produces strategies `vector(dim)`, `meta()`, `op()` reused in Task 7.

- [ ] **Step 1: Strategies** (dim = 4, ids from a pool of 8 so collisions are common): `vector` mixes uniform finite components, the zero vector, and invalid vectors (wrong length, `NaN`, `inf`, `1e38` whose square overflows `f32`, all-`1e-20` whose squared norm is below `MIN_SQUARED_NORM`); `meta` over 2 owners × `Visibility` × a couple of `BeliefState`s; `Op` enum `Upsert`, `UpsertMany(Vec<..>)` (0..5 items, duplicates allowed), `Remove`, `RemoveMany`, `Query{v,k: 0..6, pre}`, `Reset`.
- [ ] **Step 2: Failing property** `index_matches_a_map_model` (64 cases, ≤ 40 ops): the model is `HashMap<ConceptId, (Vec<f32>, FilterMeta)>`. Per op: an invalid vector anywhere makes the op `Err` and leaves the model unchanged; `UpsertMany` applies in order (last write wins); `Remove`/`RemoveMany` of an absent id is `Ok(())` with no change (`index.rs:434-449`); an empty `UpsertMany` is `Ok`. After every op, `len()`, `ids()` and `held()` equal the model's exactly. For `Query`: `≤ k` results, unique ids, each id in the model and passing the prefilter rule (not `Private` with another owner), each similarity finite.
- [ ] **Step 3:** Run `-p gecko-semantic-index --no-default-features index_matches` → regression label (watch it fail by having the model ignore last-write-wins, then restore). A real mismatch → bug rule.
- [ ] **Step 4:** Gates; commit `semantic-index: a map model of HnswIndex over generated op sequences`.

### Task 7: Index persistence and snapshot loading

**Files:** Modify `core/gecko-semantic-index/src/index.rs` (`prop_tests`).

**Interfaces:** Consumes Task 6 strategies; `HnswIndex::open`, `load_snapshot(path, model_id, dim, max_bytes) -> Result<Vec<SnapEntry>, NoWarmStart>`, `tempfile`.

- [ ] **Step 1: Failing property** `reopen_restores_the_model` (16 cases, ≤ 15 valid ops): apply through `HnswIndex::open` in a fresh temp dir, drop, reopen with the same model id/dim; `ids()`/`held()` equal the model.
- [ ] **Step 2: Property** `load_snapshot_accepts_only_sound_snapshots`: write generated snapshot JSON (valid; truncated bytes; wrong `dim`; wrong `model_id`; one entry with `1e38` or an under-norm vector — not `NaN`/`inf`, which serialize to `null` and hit the corrupt branch) and call `load_snapshot` with `max_bytes` both above and below the file length. The oracle checks in the code's order (`index.rs:70-93`): over the cap → `Unusable` naming the cap; corrupt → `Unusable`; wrong dim/model → `OtherEmbedder` (even with a bad entry); an invalid entry → `Unusable`, whole snapshot discarded; else `Ok` with the entries in order.
- [ ] **Step 2b:** `open_detached` on each bad snapshot opens empty (`len() == 0`).
- [ ] **Step 3:** Run → PASS (regression label). Gates; commit `semantic-index: persistence and snapshot-loading properties`.

### Task 8: The sync planners

**Files:** Modify `core/gecko-engine/Cargo.toml` (dev-dep); create `src/prop.rs`; modify `src/lib.rs`, `src/syncer/bundle.rs` tests.

**Interfaces:** Consumes `plan_sync(&[OkfConcept], &HashMap<String, Option<String>>) -> SyncPlan`, `split_gc(bundle, &[String], &HashMap<String, StoredConcept>) -> (Vec<String>, Vec<String>)`, `find_collisions(bundle, &[OkfConcept], &HashMap<String, StoredConcept>) -> Vec<(String, Option<String>)>`. A minimal `OkfConcept` builder already used by bundle.rs's tests (reuse it).

- [ ] **Step 1: Failing properties** (256 cases; ids from a pool of 10, hashes from 3, bundles from 3, manifest ids unique):
  - `plan_sync_partitions_the_manifest`: `to_insert ∪ to_update` indices plus `skipped` cover every manifest index once; an index is in `to_insert` iff absent from `existing`, skipped iff the stored hash equals its `file_hash`, else in `to_update` (incl. stored `None`); `to_delete` == sorted stored ids not in the manifest.
  - `split_gc_releases_only_shared_concepts`: outputs partition the input; an id is released iff some bundle other than this one contains it; both sorted.
  - `collisions_are_the_ids_held_elsewhere`: exactly the manifest ids stored and not contained by this bundle, paired with `bundles.first()`, sorted and deduplicated.
- [ ] **Step 2:** Run `-p gecko-engine --no-default-features plan_sync_partitions` etc. → regression label. Gates; commit `engine: properties of the sync planners`.

### Task 9: The schema planner

**Files:** Modify `core/gecko-engine/src/db/schema_apply.rs` (doc comment :215-222; tests).

**Interfaces:** Consumes `plan_queries(&str, &HashMap<String, FunctionDef>) -> Result<Vec<String>, String>` and the module's own parser for stored definitions (build `stored` by parsing a generated stored fragment with the same `split` the code uses, so the test never hand-builds `FunctionDef`).

- [ ] **Step 1: Generator** `fragment()`: 1..6 functions `f0..f5`, each with a random call set (incl. self-calls), an arity in 1..3 (the signature), a per-function `{Unchanged, ChangedSameSig, ChangedDiffSig, New}`, and decoy call text `fX(` inside a `#` comment and inside a string literal. Emit the new fragment (one `define` with types + functions) and the stored fragment (each non-`New` function at its stored version: identical for `Unchanged`, a different body for `ChangedSameSig`, a different arity for `ChangedDiffSig`). Write the TypeQL function syntax by copying the shape of the existing tests' fixtures in this module.
- [ ] **Step 2: Failing properties** (256 cases). The oracle first decides the fast path (an explicit `redefine`/`undefine` line, or no function stored → `Ok(vec![schema])`); ordering and refusal are asserted only on the planned path, where the first query is the types `define` when the fragment has type statements (`schema_apply.rs:249-254`; all-`Unchanged` yields only that). The oracle builds the **pending** graph itself (New + Changed only, self-calls and decoys ignored) and computes SCCs with its own simple algorithm (e.g. reachability-closure equivalence, fine for ≤ 6 nodes):
  - `plan_is_refused_iff_a_pending_cycle_changes_signature`.
  - `plan_writes_callees_first`: for accepted plans, map each query back to function names; each pending SCC appears in one group whose `New` members share one `define` emitted before the group's `redefine`s, and every pending callee's group precedes its caller's.
  - `fast_paths_return_the_fragment`: no stored overlap, or an explicit `redefine`/`undefine` line → `Ok(vec![schema])`.
- [ ] **Step 3:** Run → regression label (watch fail by building the oracle's graph over all functions, which disagrees — this also demonstrates the stored-caller gap). Then narrow the doc comment at :215-222 to "new or changed functions in this fragment that call each other".
- [ ] **Step 4:** Gates; commit `engine: plan_queries properties; scope its comment to pending functions`. Record `Ruling:` for the stored-caller question (ledger row N41 in Task 19).

### Task 10: `resolve_path` against a reference normalizer

**Files:** Modify `core/gecko-engine/src/okf/linker.rs` tests.

**Interfaces:** Consumes `resolve_path(&str, &str) -> Option<String>`, `has_uri_scheme` (only to *label* generated inputs; the oracle has its own scheme rule from the doc comment).

- [ ] **Step 1: Reference** `reference_resolve(value, source) -> Option<String>` written from `resolve_path`'s doc comment: scheme → `None`; strip `#…` then `?…`; split on `/`; percent-decode each segment (invalid escape, decoded `/`, NUL or bad UTF-8 → `None`); start from the source's directory unless the value starts with `/`; skip `.` and empty; `..` pops or → `None` at root; join with `/`.
- [ ] **Step 2: Failing properties** (256 cases; `source` from normalized ids `[a-z]{1,3}(/[a-z]{1,3}){0,3}`; `value` from segments over `{a, b, ., .., "", %2E, %2E%2E, %2F, %00, %ZZ, %C3%A9, %FF}` with optional leading `/`, `#frag`, `?q`, a scheme prefix, and colons inside fragment, query and later segments — `a#b:c` and `x/y:z` resolve, `a:b` and `a+b.c-d:x` are `None`). The oracle's scheme rule is `ALPHA *(ALPHA / DIGIT / "+" / "-" / ".")` before the first `:` (`linker.rs:318-325`), checked before stripping:
  - `resolve_path_agrees_with_the_reference`.
  - `resolved_paths_are_normal`: `Some(p)` → no `.`/`..`/empty segment unless `p == ""`, no leading `/`.
  - Fixed cases: `("%2E%2E/x", "a/b")` → `Some("x")`; `("", "a/b")` and `("#frag", "a/b")` → `Some("a")`; `("", "b")` → `Some("")`.
- [ ] **Step 3:** Run → regression label. Gates; commit `engine: resolve_path against a reference normalizer`.

### Task 11: gecko-mcp setup and the `cap_logs` fix

**Files:** Modify `gecko-mcp/Cargo.toml` (dev-dep); create `gecko-mcp/src/prop.rs`; declare it where `result` is declared; modify `gecko-mcp/src/result.rs:933` and tests.

**Interfaces:** Consumes `cap_logs(Vec<String>, bool) -> (Vec<String>, bool)`, `MAX_RESULT_LOG_LINES`, `MAX_RESULT_LOG_BYTES`.

- [ ] **Step 1: Failing test** `cap_logs_never_keeps_a_line_older_than_a_cut_one` (fixed cases; `MAX_RESULT_LOG_BYTES` is 32768): (a) newest line `"é".repeat(MAX_RESULT_LOG_BYTES/2 + 1) + "a"` (the cut lands mid-char, tail MAX−1 bytes), older line `"x"`; (b) any over-budget newest line, older line `""`. Assert each result is exactly one line (the tail) and the flag is true.
- [ ] **Step 2:** Run → FAIL (returns `["x", tail]` and `["", tail]`).
- [ ] **Step 3:** Change the `continue` at `result.rs:933` to `break`.
- [ ] **Step 4: Property** `cap_logs_keeps_a_contiguous_newest_suffix` (256 cases; lines mixing ASCII, 2-/4-byte chars and empty strings, sizes around both limits): output is a suffix of the input, except that its first line may be a char-boundary tail of the corresponding input line, which only happens when the output has exactly one line; `≤ MAX_RESULT_LOG_LINES` lines; total bytes `≤ MAX_RESULT_LOG_BYTES`; flag == `already || output != input`; maximality: a non-empty input yields a non-empty output, and when an older line was dropped, adding it would break a limit. Lines are built as a short unit × repeat count.
- [ ] **Step 5:** Run → PASS. Gates (incl. gecko-mcp stdio,cyber clippy); commit `mcp: cap_logs keeps only the newest lines when it cuts one`.

### Task 12: Escaping and the head cut

**Files:** Modify `gecko-mcp/src/result.rs` tests.

**Interfaces:** Consumes `escaped_len(&str) -> usize`, `cut_head(String, usize) -> String`.

- [ ] **Step 1: Properties** (256 cases; strings from a char set weighted to `\0..\x1f`, `"`, `\`, `\u{7f}`, `é`, `\u{2028}`, `😀`): `escaped_len_matches_serde_json`: `escaped_len(&s) + 2 == serde_json::to_string(&s).unwrap().len()`. `cut_head_fits_its_budget`: for any budget `0..=2*len`, the cut is a prefix of the input, its `escaped_len` (or byte length — read which `cut_head` budgets and assert that one) is `≤ budget`, it is a char-boundary prefix, it is the whole input when the input fits, and otherwise adding the next char would exceed the budget.
- [ ] **Step 2:** Run → regression label; a mismatch → bug rule. Gates; commit `mcp: escaping and head-cut properties`.

### Task 13: The 1 MiB result routines

**Files:** Modify `gecko-mcp/src/result.rs` tests.

**Interfaces:** Consumes `retract_result`, `playbooks_result`, `playbook_result`, `blast_radius_result`, `err_result`, `sync_result`, `run_result`, and (cyber) `listed_result`; `MAX_RESULT_BYTES`. A helper `fn result_json(r: &CallToolResult) -> serde_json::Value` (structured content, or the text content parsed) written once in the tests.

- [ ] **Step 1: Strategies**, one per outcome type, sized around the limit from a short generated unit (≤ 64 chars, from Task 12's escape-heavy set) and a repeat count, so the serialized outcome lands within ±64 KiB of `MAX_RESULT_BYTES` in most cases, a few far below, and one whose single uncuttable part alone exceeds the limit. Each keeps the outcome's own invariants (`PlaybookListOutcome.next_cursor` matches the last row iff `has_more`; `fit_lists` inputs carry no `notes` key; caller notes empty; `retract_result`'s `blast_radius: Some(..)` except one dedicated case).
- [ ] **Step 2: Failing properties** (6 near-limit cases each, plus cheap far-below cases), `<routine>_fits_the_limit`. Common to all: serialized result `≤ MAX_RESULT_BYTES`; valid JSON. A **fallback** is detected as a top-level `error.code` of `INTERNAL` or `INVALID_INPUT` with the outcome's fields absent (not by `is_error`: a failed run and every `err_result` are `is_error` too). Per routine, on non-fallback results:

| Routine | Oracle | Code |
|---|---|---|
| `retract_result`, `blast_radius_result` | `*_truncated`/`*_total` present iff cut; when present, total == input length and the kept ids are its leading ids; a cut note iff cut; `blast_radius: None` always carries its read-failure note | `result.rs:103-106`, `:126-129`, `:432-435` |
| `playbooks_result` | no `_total`/`_truncated`; kept rows are the leading rows; `has_more`/`next_cursor` name the last kept row when rows were dropped; a note iff rows were dropped or the first row's description was cut | `:284-360` |
| `playbook_result` | `body_truncated` iff the body was cut; the kept body is a char-boundary head of the input | `:388-419` |
| `sync_result` | no flags, no notes; warnings are the leading input warnings plus, iff any were dropped, one trailing `left_out` warning naming the dropped count | `:709-750` |
| `err_result` | notes are an optional leading "error.details … left out" note, then a prefix of the caller's notes, then a trailing `left_out` iff notes were dropped | `:639-660` |
| `run_result` | when over, `execution.output` is null and the failure message is a char-boundary head; a failed run is `is_error` without being a fallback | `:755-833` |
| `listed_result` (cyber) | each `<list>_total` == input length; `<list>_truncated` iff dropped; kept items are the leading items | `:515-583` |

  `listed_result_fits_the_limit` and its strategy are `#[cfg(feature = "cyber")]`.
- [ ] **Step 3:** Run `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber fits_the_limit` → regression label; mismatches → bug rule (each fix its own commit).
- [ ] **Step 4:** Check each property ≤ 0.5 s in nextest's durations; lower its case count if not.
- [ ] **Step 5:** Gates; commit `mcp: every 1 MiB result routine fits the limit and reports its cut`.

### Task 14: Cursor sealing

**Files:** Modify `gecko-runtime/Cargo.toml` (dev-dep); create `src/prop.rs`; modify `src/lib.rs`, `src/ops/cursor.rs` tests.

**Interfaces:** Consumes `CursorScope { domain, database, reader, filters }`, `CursorScope::aad()`, `CursorSeal::new()`, `seal(&scope, &[u8]) -> Result<String>`, `open(...)` (read its signature at :153), `CursorDomain::{max_position, within_bounds}`.

- [ ] **Step 1: Failing properties** (256 cases; two `CursorSeal`s built once per test outside the `proptest!` body via `std::sync::LazyLock` or a `thread_local!`):
  - `aad_is_injective`: two generated scopes (domains × short strings incl. empty × 0..3 `Option<&str>` filters) with equal `aad()` are field-for-field equal.
  - `seal_then_open_round_trips` for positions of length `1..=max_position`.
  - `a_changed_token_is_refused`: flipping any one hex char, truncating, or appending → `open` fails.
  - `a_token_is_bound_to_its_scope_and_key`: opening with a different scope or the other seal fails.
  - `seal_refuses_out_of_bounds_positions`: empty or `> max_position`.
  - Cyber-gated domain values only under `#[cfg(feature = "cyber")]`.
- [ ] **Step 2:** Run `-p gecko-runtime --no-default-features cursor` and again with `--features cyber` → regression label. Gates; commit `runtime: cursor sealing properties`.

### Task 15: Index-file stems

**Files:** Modify `gecko-runtime/src/config/paths.rs` tests.

**Interfaces:** Consumes `encode_database_name(&str) -> Result<String, RuntimeError>`, `MAX_INDEX_STEM` (200).

- [ ] **Step 1: Failing properties** (256 cases; names from three regimes: short `[A-Za-z0-9_~. /-]{1,40}` plus non-ASCII; long, 150–400 bytes over the same set so both sides of the 200-byte encoded threshold occur; and pairs sharing a long common prefix):
  - `stems_are_injective`: distinct names → distinct stems (incl. a short name containing `~` against a long name).
  - `stems_are_safe_file_names`: `len ≤ 200`, ASCII, no `/`, `\`, NUL, not `.`/`..`, non-empty.
  - `the_empty_name_is_refused`.
  - Review Focus 1: `stems_differ_ignoring_case`: over a name and a case-flipped variant (a generator that flips the case of ≥ 1 ASCII letter; random pairs will not find it), `a != b ⇒ !stem(a).eq_ignore_ascii_case(&stem(b))`. Expected to FAIL today (`Ops`/`ops`). Per the bug rule this is a contract question: record `Ruling:`, mark it `#[ignore = "tracked in N40"]` with a one-line reason, and add the row in Task 19.
- [ ] **Step 2:** Run → regression label for the first three. Gates; commit `runtime: index-file stem properties`.

### Task 16: The lock table model

**Files:** Modify `gecko-server/Cargo.toml` (dev-dep `proptest.workspace = true`); create `src/prop.rs`; modify `src/lib.rs`, `src/locks.rs` tests.

**Interfaces:** Consumes `DbLocks::{try_exclusive, try_shared, try_lifecycle, try_named, holders}`, `Holder::request(HoldKind)`/`Holder::job(kind, id)`, `LifecycleScope::{Up, Down}`, `Conflict { holders }`.

- [ ] **Step 1: Failing property** `locks_match_the_conflict_table` (64 cases, ≤ 40 ops over 2 dbs and 2 `&'static str` names; each acquire gets a unique `Holder::job(kind, n.to_string())` so holder equality discriminates): ops are acquire-of-each-kind or `Drop(i)` of any live guard (out of order). Model: a list of `(scope, holder)`. The model's conflict rule, written as a table:

| new \ held | Exclusive(d) | Shared(d) | Exclusive/Shared(other) | Up | Down | Named(n) |
|---|---|---|---|---|---|---|
| Exclusive(d) | ✗ | ✗ | ✓ | ✗ | ✗ | ✓ |
| Shared(d) | ✗ | ✓ | ✓ | ✗ | ✗ | ✓ |
| Up | ✓ | ✓ | ✓ | ✗ | ✗ | ✓ |
| Down | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ |
| Named(n) | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ (same n) |

  Each acquire's success matches the model; a refusal's `Conflict.holders` equals the model's conflicting holders in insertion order; after each op `holders(Some(d))` and `holders(None)` match the model.
- [ ] **Step 2:** Run → regression label. Gates; commit `server: a model of the lock table`.

### Task 17: The job store and the SSE event stream

**Files:** Modify `gecko-server/src/jobs/store.rs` tests, `gecko-server/src/routes/jobs.rs` tests.

**Interfaces:** Consumes `JobStore::{with_clock, new, create, get, list, subscribe, begin_draining, active_count}`, `JobHandle::{running, progress, finish}`, `RuntimeEventView::ModelFileProgress` and one non-coalescing variant, `BUFFER_CAPACITY` (1,000), `MAX_ACTIVE_JOBS`, `job_events` (routes/jobs.rs:362; read its signature).

- [ ] **Step 1: Failing property** `store_matches_a_job_model` (64 cases, ≤ 40 ops, `with_clock` over a test-controlled clock and `.with_finished_bytes(small)` (`store.rs:132`) so the byte budget binds): ops `Create(fresh or reused id)` (ids from `JobId::new()`, built once per case), `Running(i)`, `Progress(i, coalescing?)`, `FinishOk(i)` (generated only for running jobs), `FinishErr(i)`, `Advance(secs)`, `Drain`, `Subscribe(i, after)`. Model: per-job state, buffered seqs, `last_seq`, `latest_progress`, `finished_at`, `ordinal`. Assert:
  - create's outcome (`ShuttingDown` when draining; `TooManyJobs` at `MAX_ACTIVE_JOBS`; a duplicate id → internal error);
  - eviction ran on every non-draining create (incl. refused ones) and only there, oldest first by `(finished_at, ordinal)` (`store.rs:296`); the age and byte bounds hold right after each create;
  - `subscribe(id, after)` (`store.rs:223-247`): replays the model's buffered frames with seq > after, strictly increasing; an `after` beyond `last_seq` replays from 0; a finished job with `after == last_seq` is `Finished`; a finished job's backlog ends with its terminal frame;
  - snapshot plus live tail: after `Subscribe`, later frames arrive on `Subscription.live` via `try_recv`, with no duplicate of the snapshot and no gap beyond coalescing.
- [ ] **Step 2: Properties** `the_buffer_drops_its_oldest_frames` (16 cases): emit `BUFFER_CAPACITY + 1..=+50` non-coalescing frames; the buffer holds the newest `BUFFER_CAPACITY`, oldest first gone. `finished_jobs_are_capped` (4 cases): finish more than `MAX_FINISHED_JOBS` (128) jobs, then one create; at most 128 finished remain, the oldest evicted.
- [ ] **Step 3: Failing property** in `routes/jobs.rs` `event_stream_delivers_each_event_once` (32 cases; `JobStore::new(cap ∈ 1..=4)`, one `tokio::runtime::Builder::new_current_thread()` runtime per case, `job_events(store, id, after, shutdown)` with a `CancellationToken`): a generated script of progress (coalescing or not), an optional `Cancel` of the token, and a terminal finish, interleaved with subscriber polls that read every ready frame via `stream.next().now_or_never()` (`futures-util`) and never block (so lag happens). Model the deliverable frames. Assert: seqs strictly increasing, no duplicates; a missing frame is always a `ModelFileProgress` superseded by a later one; without `Cancel` before the finish, every non-coalesced event and the terminal frame appear exactly once and the stream then ends; with `Cancel` first, the output is a prefix of the deliverable frames and the stream ends.
- [ ] **Step 4:** Run `-p gecko-server --no-default-features store_matches event_stream the_buffer finished_jobs` → regression label; mismatches → bug rule. Gates; commit `server: models of the job store and its event stream`.

### Task 18: Host, bearer and origin grammars

**Files:** Modify `gecko-server/src/security.rs` tests, `gecko-server/src/config.rs` tests.

**Interfaces:** Consumes `HostAllow::new(port).allows(&str)`, `bearer_credential(&[u8]) -> Option<&[u8]>`, `is_origin(&str) -> bool`.

- [ ] **Step 1: Failing properties** (256 cases):
  - `host_allow_accepts_exactly_loopback_on_the_bound_port`: host from `{127.0.0.1, localhost, [::1]}` in random ASCII case, plus near-misses (`localhost.`, `[::1%lo0]`, `127.0.0.2`, `[::2]`, empty), port from the bound port, others, leading-zero forms, `+port`, empty, with optional surrounding whitespace. Oracle: case-insensitive name in the set, port all digits, no leading zero unless `"0"`, numeric value == bound, nothing else.
  - `bearer_credential_takes_the_rest_after_the_scheme`: arbitrary bytes, prefixed half the time by a random-case `bearer` and 1–2 spaces or a near miss. Oracle (`security.rs:197-203`): `Some(&v[7..])` iff the first 7 bytes equal `bearer ` ignoring ASCII case and the rest is non-empty (so `"Bearer  x"` is `Some(" x")`).
  - `is_origin_matches_its_grammar`: generated `scheme://host[:port]` over `{http, https, HTTP, ftp}` × `{localhost, 127.0.0.1, [::1], [0:0::1], [g::1], EXAMPLE.com, ""}` × `{none, 7429, 07429, 99999, x}` × optional trailing `/` or path. The port must also parse as `u16` (`config.rs:157-159`; not in the doc comment): `99999` is refused, `07429` accepted. Oracle written from `is_origin`'s doc comment (`config.rs:116-119`: a host of visible ASCII other than `/ ? # @ [ ]`, or a bracketed IPv6 host; so a trailing `/` or path is refused); uppercase and leading-zero ports are accepted.
- [ ] **Step 2:** Run → regression label. Gates; commit `server: host, bearer and origin grammar properties`.

### Task 19: Budget, ledger, limitations

**Files:** Modify `docs/refactor/OWED-WORK-LEDGER.md`, `docs/refactor/KNOWN-LIMITATIONS.md`.

- [ ] **Step 1:** Measure: `cargo build --tests --no-default-features` first, then `time just test` on `main` and on the branch (each twice, warm); record the added wall-clock. If ≥ 10 s, lower the largest case counts and re-measure.
- [ ] **Step 2:** Full suite: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1` and `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber` → all PASS (TypeDB on 127.0.0.1:1729 for Tier 2).
- [ ] **Step 3:** Ledger: move N37 to "Landed since the review" naming the design doc and the pinning tests by task group; add **N40** (case-folded index stems) and **N41** (the `plan_queries` stored-caller question ): refuse a signature change a stored unchanged caller depends on, and self-recursive signature changes, settled with N38's live harness; and a row for each other new-row ruling. Update the header's "Last reconciled" line.
- [ ] **Step 3b:** Draft the PR body's notes in the SDD ledger: the measured added time, each fix commit, each `Ruling:`.
- [ ] **Step 4:** KNOWN-LIMITATIONS (the ledger's close-out step): add the `plan_queries` stored-caller gap (and any other new-row ruling) to the section that covers schema apply / index files.
- [ ] **Step 5:** Gates; commit `docs: close N37; record the rulings it opened`.
