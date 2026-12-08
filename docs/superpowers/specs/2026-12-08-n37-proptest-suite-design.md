# N37: pure-Rust property-test suite (Tier 1, serviceless)

Owning row: **N37** in [`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md). Size: **M**
(the row says S; it spans 7 crates and about 20 targets).

## Intent

N31–N36 simplified and fixed the pure code that guards belief writes, the semantic index, the
OKF sync planners and the server/MCP boundaries. N37 pins that code with property tests so that
N38 (the live-TypeDB differential oracle) and N39 (concurrency and fuzzing) build on rules that
are already checked over generated input, not on a handful of hand-picked examples.

## Goals

- Property tests (or exhaustive enumeration, where the input space is small) for every target
  listed under [Targets](#targets).
- Deterministic: a fixed seed per run, so a CI failure reproduces locally byte-for-byte.
- Serviceless: no TypeDB, no model, no network. Every test is a lib test inside its module.
- Cheap: the suite adds well under 10 s to `just test` (wall-clock, debug build, on the dev
  machine), measured and recorded in the PR body.
- Real defects a property exposes are handled by the [bug rule](#bugs-a-property-exposes).

## Non-goals

- Live-TypeDB differential testing (N38), concurrency models and fuzzing (N39).
- Changing any wire shape, OpenAPI document, schema, or error contract.
- Refactoring production code for testability beyond `#[cfg(test)]`-visible accessors and the
  one `WritePolicy::ALL` constant.

## Anti-goals

- A property that restates the implementation (an oracle copied from the code under test). Each
  oracle is an independent reference model or a stated invariant.
- Flaky tests: no wall-clock, no OS randomness that can change a property's outcome, no
  dependence on HNSW's approximate recall. (`CursorSeal` draws its key and nonces from
  `SystemRandom`; that is acceptable because no property's verdict depends on their values,
  and a tag forgery is negligible.)
- `proptest-regressions/` files appearing in the repo.
- Weakening a property, or `#[ignore]`-ing it, to hide a defect that the bug rule says to fix.

## Constraints

- `just test` stays `cargo test --lib --bins --no-default-features` (cyber off). Tests of
  `#[cfg(feature = "cyber")]` code (`listed_result`/`fit_lists` in `gecko-mcp/src/result.rs`,
  `CursorDomain::Stix` in `gecko-runtime/src/ops/cursor.rs`) are cyber-gated themselves and run
  only in CI's `--features cyber` nextest pass, the precedent already set by `justfile:58-59`
  for the OpenAPI drift tests.
- Every clippy pass CI runs (`.github/workflows/ci.yml:166-199`: workspace no-default, workspace
  cyber, `-p gecko-runtime`/`-p gecko-server` no-default, `-p gecko-mcp --features stdio,cyber`)
  stays clean with `-D warnings`: strategies and helpers used only by cyber-gated tests carry the
  same `#[cfg(feature = "cyber")]`.
- CLAUDE.md conventions hold for test code too: greenfield comments, no plan tags.
- `proptest` is a `[dev-dependencies]` entry (`proptest.workspace = true`) in
  gecko-semantic-index, gecko-engine, gecko-runtime, gecko-server and gecko-mcp; mem-gecko,
  gecko-extension-api and cyber-gecko already declare it.

## Approaches

- **A. One PR, tests inside each module (chosen).** Each crate carries a small shared config
  helper; four task groups land as separate commits, plus one commit per bug fix and one moving
  `recommend.rs` onto the shared config. One item per branch and PR, as the ledger prefers; the
  groups are independent and additive, so the diff reviews commit by commit.
- **B. Two PRs** (groups 1–3, then group 4). Smaller reviews, but double the branch, design,
  Fable-review and ledger overhead for independent, additive tests. Only worth it if production
  refactors were mixed in, which the bug rule rules out.
- **C. A shared test-kit crate** for the config and common strategies. Dropped: the targets share
  almost no strategies, so it is a new workspace crate for about five lines.

## Shared config

Each crate that gains property tests has one test-only helper (a `#[cfg(test)]` module, e.g.
`src/proptest_config.rs` or a function in an existing test-support module):

```rust
/// The suite's proptest config: a fixed seed, no regression files, and `default_cases`
/// unless `PROPTEST_CASES` is set.
pub(crate) fn config(default_cases: u32) -> ProptestConfig {
    let mut cfg = ProptestConfig {
        rng_seed: RngSeed::Fixed(SEED),
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    if std::env::var_os("PROPTEST_CASES").is_none() {
        cfg.cases = default_cases;
    }
    cfg
}
```

- `ProptestConfig::default()` already reads `PROPTEST_CASES` (and reports a malformed value);
  overriding `cases` only when the variable is unset keeps deep local runs working
  (`PROPTEST_CASES=10000 just test`).
- `failure_persistence: None` because the workspace's `std` feature otherwise writes
  `proptest-regressions/` beside the source on any failure.
- Tests use the `proptest!` macro with `#![proptest_config(config(N))]`, which keeps shrinking.
  (Hand-driven `TestRunner::deterministic()` loops, as in the Tier-2
  `closure_functions_test.rs`, do not shrink and are not used here.)
- `SEED` is one constant per crate; its value is the builder's call.
- The existing `extensions/cyber-gecko/src/detect/recommend.rs:355` `proptest!` block moves onto
  this config (today it runs on a random seed).

## Bugs a property exposes

- **Fix in this PR** a small, local, unambiguous violation of a rule the code or its doc comment
  already states. The failing property is the TDD red; the fix lands in its own commit and the PR
  body names it.
- **Record a new ledger row** for anything that needs a contract decision, a wire/OpenAPI/schema
  change, or a multi-crate redesign. The property pins today's behaviour (or the stricter form is
  `#[ignore = "tracked in N37-x"]`), and the PR body names the ruling.
- **Known before starting:** `cap_logs` (`gecko-mcp/src/result.rs:916-935`). When the newest
  line alone exceeds `MAX_RESULT_LOG_BYTES`, the kept tail is the line's last bytes, possibly
  1–3 bytes short of the budget at a char boundary; the `continue` at line 933 then lets a short
  (or empty) older line still fit, giving `[older_line, tail_of_newer_line]` with the newer
  line's head missing between them. The doc comment says it keeps the *newest* lines; the fix is
  `break`. This is in the fix-here pile.

## Targets

Grouped as the ledger row groups them; each group is one task group and one commit.

### Group 1: belief-write rules (mem-gecko, gecko-extension-api)

- **Add `WritePolicy::ALL: [WritePolicy; 2]`** in `core/gecko-extension-api/src/write_policy.rs`,
  matching `Entrenchment::ALL` (`semantic.rs:29`) and `DerivationMethod::ALL`
  (`epistemic.rs:60`), so the matrices stay exhaustive if a policy is added.
- **Assert matrix** (exhaustive, a plain `#[test]`): `MemWriter::precheck_assert`
  (`writer/beliefs.rs:111-137`) over `Option<Entrenchment>` (6) × `DerivationMethod` (7) ×
  `WritePolicy` (2) = 84 cases, each crossed with confidence `Some(1.0)` and a mid value. The
  oracle states the rules independently: the agent method set; the default tier
  `Entrenchment::for_method`; the method's ceiling; the policy's tier cap; an `Llm`-tier belief
  validates confidence as `LlmSynthesis` (so `HumanAssertion` downgraded to `Llm` at 1.0 is
  `InvalidInput`). Error *kind* is asserted (`EntrenchmentViolation` vs `InvalidInput`), and
  which check fires first when several would, in the code's order: `check_method`, then the
  method's ceiling (`check_ceiling`), then the policy's tier cap (`check_tier`). So `Agent` +
  `ExternalTool` + explicit `Axiom` reports the ceiling message. The doc comment at
  `beliefs.rs:108-110` lists the tier cap before the ceiling; it is corrected to the code's
  order (a fix-here commit; no behaviour or message changes).
- **Supersede matrix** (exhaustive): the pre-graph checks of `supersede_with`
  (`writer/beliefs.rs:376-454`) over `Option<DerivationMethod>` × `Option<Entrenchment>` (new
  draft) × the old belief's stored tier × `WritePolicy` × confidence, driven through the writer
  with the in-crate fake store from `writer/tests.rs` (`MemWriter::new(store, None, None)`),
  which answers the old belief's tier read. Where a refusal is decided only after graph I/O, the
  test asserts that no write op was issued.
- **Retract cap**: `cap_verdict` (`writer/beliefs.rs:861-881`) over stored tier × caller cap ×
  `WritePolicy::stricter_cap`, plus `stricter_cap` and `tighten` as lattice properties
  (commutative, idempotent, never widens).
- **`world_change_kept_rows`** (`writer/beliefs.rs:643`), over generated non-overlapping row
  sets and `eff`: every kept row has `vf < eff`, `vf < vt`, `vt <= eff`; no kept row ends later
  than its source row; the kept set stays non-overlapping (OP-7); a row is kept iff its source
  starts before `eff`; and `resolve_world_change` is `WorldChange` iff anything is kept, else
  `DowngradedCorrection`.
- **Stored supersession mode round-trip**: the oracle models what `supersession_ops`
  (`tql.rs:526-541`) stores, not `requested_eff()`: a `WorldChange { eff }` stores
  `("world-change", Some(eff))`; a `DowngradedCorrection` and a plain correction store
  `("correction", None)`. Each stored pair, as a timeline read row, is parsed by
  `stored_effect` (`reads/timeline.rs:28-52`) back to the effect `applied_mode()`
  (`tql.rs:490`) names; every other `(mode, eff)` pair (unknown mode, `correction` with an
  `eff`, `world-change` without one) is `EpistemicError::Storage`.
- `resolve_world_change` (`writer/beliefs.rs:652`) is private to `beliefs.rs`; its properties
  live in a `#[cfg(test)]` module in that file (builder's call whether to widen it to
  `pub(super)` instead).

### Group 2: the semantic index (gecko-semantic-index)

A stateful reference model: a `HashMap<ConceptId, (Vec<f32>, FilterMeta)>`, driven by generated
op sequences on `HnswIndex::open_detached` (no file rewrite per op).

- Ops: `upsert`, `upsert_many` (with duplicate ids in a batch: last write wins,
  `index.rs:422-424`), `remove`, `remove_many`, `query`, `reset`.
- After every op: `len()`, `ids()` and `held()` equal the model's exactly.
- An invalid vector anywhere in an `upsert_many` batch (wrong dim, non-finite, squared norm in
  `(0, MIN_SQUARED_NORM)`, an `f32` whose square overflows) is an error and leaves the state
  unchanged.
- `query` soundness, not recall (HNSW is approximate and over-searches with `knbn = 2k`,
  `index.rs:512`): at most `k` results, unique ids, every id live in the model and passing the
  prefilter, every similarity finite. Vectors include the zero vector, which `validate_vector`
  accepts, to show cosine never yields NaN.
- Persistence, as a smaller separate property: build a state through `HnswIndex::open` in a
  temp dir, reopen, and the reopened `ids()`/`held()` equal the model.
- Snapshot loading through the private `load_snapshot(path, model_id, dim, max_bytes)`
  (`index.rs:56`) with a small `max_bytes`: over the cap, corrupt JSON, wrong dim, wrong model
  id, non-finite or under-norm vectors each fail (and `open_with` falls back as it documents);
  a valid snapshot round-trips.

### Group 3: pure planners (gecko-engine)

- **`plan_sync`, `split_gc`, `find_collisions`** (`syncer/bundle.rs:112-200`), over generated
  manifests and stored maps (ids drawn from a small pool so overlaps are common):
  - `plan_sync`: `to_insert`, `to_update` and the `skipped` count partition the manifest
    (absent → insert; stored hash equal → skipped; stored hash different or `None` → update);
    `to_delete` is exactly the stored ids not in the manifest, sorted.
  - `split_gc`: `(delete, release)` partitions its input; an id goes to `release` iff some
    other bundle also contains it; both sorted.
  - `find_collisions`: exactly the manifest ids stored but not contained by this bundle,
    each paired with the first holding bundle (`None` when none contains it), sorted and
    deduplicated.
- **`schema_apply::plan_queries`** (`db/schema_apply.rs:223`, `callee_first_groups` at :292),
  end-to-end over generated function call graphs: random `{Unchanged, ChangedSameSig,
  ChangedDiffSig, New}` per function, self-recursion, mutual-recursion SCCs (including SCCs that
  mix new and changed members, and signature-change refusals), and call-like text inside `#`
  comments and strings that must not count as calls.
  - The oracle's call graph is the **pending** graph the code uses (:238-245): New and Changed
    functions only, self-calls dropped (`calls()`, :110-116). Unchanged functions are never
    emitted and break any cycle through them.
  - Properties: every emitted query parses back to the expected set of functions; a pending
    callee is emitted before or in the same group as each pending caller; each pending SCC is
    one group, new members in one `define` before the group's `redefine`s; a plan is refused
    iff some pending SCC of two or more has a member whose stored signature differs; the
    explicit `redefine`/`undefine` and no-stored-overlap fast paths return the fragment as
    one query.
  - **Not settled here:** whether a signature change must also be refused when a *stored,
    unchanged* function calls the changed one (in a cycle through an unchanged function, or
    acyclically), and whether a self-recursive signature change is safe as one `redefine`.
    Both turn on how TypeDB 3.15 checks stored callers on `redefine`, which is live-engine
    behaviour. By the bug rule this is a new ledger row (to be settled with N38's live
    harness); N37 pins today's behaviour, and the doc comment at :215-222 is narrowed to say
    "new or changed functions in this fragment that call each other" (a fix-here comment commit).
- **`resolve_path`** (`okf/linker.rs:250-300`) against a reference normalizer written from the
  rules its doc comment states (OKF §6 as GECKO reads it; the spec text is not in the repo),
  not from `std::path`. Its `source_concept_id` input is drawn from normalized concept IDs
  (non-empty segments, no `.`/`..`), which is all the parser ever passes; a top-level source
  resolving `""` to `Some("")` is pinned as today's behaviour. Percent-decoding happens before `.`/`..` normalization (so
  `%2E%2E` climbs); `""` and `"#frag"` relative to `a/b` resolve to `Some("a")`; a URI scheme is
  detected before `#`/`?` are stripped; escaping above the bundle root is `None`; the output
  never contains `.`/`..` segments or a leading `/`.

### Group 4: boundary invariants (gecko-mcp, gecko-runtime, gecko-server)

- **`gecko-mcp/src/result.rs`, the 1 MiB routines:** `retract_result`, `playbooks_result`,
  `playbook_result`, `blast_radius_result`, `listed_result`/`fit_lists` (cyber-gated),
  `err_result`/`error_text`/`fit_notes`, `sync_result`, `run_result`. For each, over generated
  outcomes from small to just past the limit: the serialized result is
  `<= MAX_RESULT_BYTES`; it is valid UTF-8 and valid JSON. For a result that is not a
  fallback (an outcome whose uncuttable overhead alone exceeds the limit falls back to an
  `INTERNAL` or `INVALID_INPUT` error without the list fields): every `<list>_total` equals
  the input length, `<list>_truncated` is true iff items were dropped, and the kept items are
  the stated prefix. A cut note is present iff something was cut, given empty caller-supplied
  notes and, for `retract_result`, `blast_radius: Some(..)` (`None` always adds its own note,
  :127-129). Generators keep each outcome's own
  invariants (e.g. a `PlaybookListOutcome`'s `next_cursor` matches the last row's
  `concept_id` iff `has_more`, since `playbooks_result` rewrites it before measuring, :306), and
  `fit_lists` inputs carry no pre-existing `notes` key (it overwrites that key, :561).
  (`playbooks_result` sets a placeholder `next_cursor` at :306 for measuring and writes the
  real one at about :346-350.)
  Also: `escaped_len(s) + 2 == serde_json::to_string(s).len()` over strings rich in control
  chars, `"`, `\` and 4-byte chars; `cut_head` stays within budget at a char boundary; and
  `cap_logs` keeps a contiguous newest suffix within both line and byte limits.
  Payload sizes near 1 MiB make cases expensive: per-routine case counts are tuned (tens, not
  hundreds) and sizes are generated around the boundary rather than uniformly.
- **`gecko-runtime/src/ops/cursor.rs`:** `CursorScope::aad()` (:74-92) injectivity over
  generated scopes (pure, no RNG); `seal`/`open` round-trip; any byte flip, truncation or
  extension is refused; a cursor sealed for one scope or one key is refused by another. Two
  `CursorSeal` instances are built once per test, not per case. `CursorDomain::Stix` cases are
  cyber-gated.
- **`gecko-runtime/src/config/paths.rs` `encode_database_name`** (:315-340): injective over
  generated names in three regimes (short, over `MAX_INDEX_STEM`, and cross-regime pairs,
  e.g. a short name containing a literal `~`, which encodes as `%7E`, never equals a truncated
  long name); output is a safe file stem (`<= MAX_INDEX_STEM`, ASCII, no `/`, `\`, NUL, not
  `.` or `..`); the empty name is an error.
- **`gecko-server/src/locks.rs`:** a reference model of the hold table driven by generated
  `try_exclusive`/`try_shared`/`try_lifecycle(Up|Down)`/`try_named`/drop sequences, with
  guards dropped out of order. The model's conflict relation is the stated, asymmetric one
  (`:179-210`): `Up` is granted beside existing database holds, while a new database hold is
  refused while any lifecycle hold exists, and `Down` waits on every database hold. Each refusal's
  `Conflict.holders` equals exactly the model's conflicting holders; `holders(db)` matches.
- **`gecko-server/src/jobs/store.rs`:** a reference model of jobs driven by generated
  `create`/`running`/`progress`/`finish`/`subscribe`/`begin_draining` sequences under an
  injected clock (`JobStore::with_clock`). Transitions keep the store's own preconditions
  (`finish(Ok)` only on a running job; `debug_assert!` at :455). Properties: eviction runs on
  every non-draining `create`, including one refused for `MAX_ACTIVE_JOBS` or a duplicate id
  (:157-171), and never on `finish`, so the finished-count and byte bounds hold right after a
  `create`; replayed seqs are strictly increasing (with gaps, since `ModelFileProgress`
  coalescing removes the older frame, :418-428); a subscribe snapshot plus the live tail has no
  duplicate and no gap beyond coalescing. Generated runs stay under `BUFFER_CAPACITY`
  (1,000, :17); one dedicated property overflows it and checks that the oldest frames go
  first (`emit`, :332-343). This property uses `JobStore::with_clock` (broadcast capacity
  256).
- **`gecko-server/src/routes/jobs.rs` event cursor** (`admit` :261, `resubscribe` :273,
  `close_at_shutdown` :290, `job_events` :362): driven on a `current_thread` runtime through
  `JobStore::new(1..=4)` with the real clock (no constructor takes both), a small broadcast
  capacity so lag, resubscription and shutdown actually happen. The
  emitted SSE seqs are strictly increasing with no duplicates, every non-coalesced event and
  the terminal frame are delivered exactly once, and a stream ends after shutdown drains. A
  `ModelFileProgress` frame superseded while the subscriber is lagged is removed from the
  buffer before `resubscribe()` and is legitimately never delivered; the property allows that
  and nothing else.
- **`gecko-server/src/security.rs` and `config.rs`:** `HostAllow::allows` (:31-43) accepts
  exactly `127.0.0.1`, `localhost` and `[::1]` (host part ASCII case-insensitive) on the bound
  port, digits only and no leading zero; `bearer_credential` (:197) returns the non-empty
  credential after a case-insensitive `bearer ` and `None` for every other input; `is_origin`
  (`config.rs:120-163`) against its own stated grammar, which deliberately accepts uppercase
  (rejected separately by `has_uppercase_scheme_or_host`), leading-zero ports, and any
  `[0-9a-fA-F:.]+` bracketed host. The two are tested separately and not conflated.

## Decided

- Approach A; one PR; commits per task group, per bug fix, and for `recommend.rs`.
- `just test` is unchanged; cyber-gated tests run in CI.
- Fixed seed, no failure persistence, `PROPTEST_CASES` honoured.
- `WritePolicy::ALL` is added.
- The bug rule above; `cap_logs` is fixed here, and the two doc comments named above
  (`precheck_assert`, `plan_queries`) are corrected to the code.
- The stored-caller question in `plan_queries` becomes a new ledger row, added in this PR.

## Left to the builder

- Seeds, per-module case counts, and generator shapes, within the runtime budget.
- Where each crate's config helper lives.
- Whether a matrix is a `proptest!` or a plain exhaustive `#[test]` (exhaustive wherever the
  space is enumerable).
- Which `#[cfg(test)]` accessors or `#[doc(hidden)]` hooks a target needs, kept minimal.
- Whether further defects found go in the fix-here or the new-row pile, by the bug rule; each is
  a `Ruling:` in the SDD ledger and the PR body.
