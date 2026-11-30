# Full bitemporality on `belief` — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan task by task. Steps use
> checkbox (`- [ ]`) syntax for tracking.

**Goal:** give every belief two time axes in TypeDB:
- world time, `[valid-from, valid-to)`;
- system time, `[recorded-from, recorded-to)`.

Do this with an append-only `belief-validity` relation. Then rebuild every write, read,
guest binding, cyber reader and upgrade path on top of it.

**Architecture:**
- **Probes first.** Phase A runs seven live TypeDB 3.15 probes. Their verdicts can switch
  a later task to a fallback named in the spec.
- **Foundations.** Phase B lands a per-database write stamper (taken under the writer
  gate) and an after-define migration phase.
- **The interval swap, in two green steps:**
  - **expand:** writers dual-write `belief-validity` rows next to the legacy attributes;
  - **switch and contract:** every read moves to rows, legacy databases are backfilled,
    and belief's legacy ownership is removed.
- **Phase C** adds the new API surface: windows, supersede modes and `knownAt`. Then come
  the host and guest, cyber, the guard tests and the docs.
- **Phase D:** the deferred minors, the PR, and one round of review fixes.

**Tech stack:** Rust workspace; TypeDB 3.15 (TypeQL 3); `typedb-driver`; Boa guest compiled
to `wasm32-wasip1`; `cargo nextest`; `gh`.

**Spec:** `docs/superpowers/specs/2026-11-30-belief-bitemporal-design.md` (cited as "spec §N").
Read spec §2–§7 before any task from Phase B on.

**Branch:** `belief-bitemporal`, from `origin/main` (PR #110 is merged). Use an isolated
worktree (superpowers:using-git-worktrees). The first commit on the branch adds this plan
and the spec, as named paths.

## Global constraints

- **All TQL is parameterized.** Values go through `Params` or `given`, never string
  interpolation. Schema-specific query text lives in `core/mem-gecko/src/tql.rs`.
- **No `try` in a write stage.** Optional values use split ops or conditional fragments
  (the `conf_frag` pattern).
- **`update` uses `has A == $param`** (`[REP35]`).
- **Function signature changes are applied callee-first** (`[REP3]`). Rely on
  `schema_apply::callee_first_groups`.
- **`believed-at` keeps its parameter name `$t`**, so `schema_apply::signature()` sees no
  signature change. The spec's `$vt` is descriptive only.
- **A committed `valid-from`/`valid-to` on a `belief-validity` row is never rewritten**
  (spec rule 6a). A write to an existing row only sets `recorded-to`.
- **Recorded times come only from the write stamp** (`GraphValue::WriteStamp`, resolved
  under the writer gate). That covers `recorded-from`, `recorded-to`, and every
  `created-at` on `supersession`, `retraction`, `contradiction` and `rests-on`. The
  default world time is `ctx.occurred_at`.
- **Graph datetimes are UTC-normalized `datetime`** (D-BT4).
- **Every schema type, role and function carries a one-sentence, greenfield `@doc`.**
- **Comments are greenfield:** no plan tags in code, test names or `@doc`. Test names say
  what they check, never a probe or task id.
- **Never fabricate success over bad input** (D-BT12: a guest's `recorded_from`/
  `recorded_to` are refused).
- **Stream loops handle `Some(Err(e))`.** Lock poisoning on best-effort paths uses
  `.unwrap_or_else(|e| e.into_inner())`.
- **Integration tests** run against `localhost:1729` with `--test-threads=1` / `-j 1`, on
  throwaway databases. Never touch `gecko`. Never disrupt a TypeDB you didn't start.
- **Docs policy:** ratified docs (`SPEC-W2-W3.md`, `INVARIANTS.md`, `CONTRACT-W8.md`, the
  2026-11-25 design) are not edited. This branch's own spec is editable until merge;
  record every change to it in the commit message.
- **Stage named paths only.** `git commit` runs `cargo fmt --all -- --check`.
- **Builds use `--no-default-features`.** Cyber-gated tests need `--features cyber`
  (`tightened_schema_applies_to_a_populated_database` and `cyber_detect_test` are gated).
- Each commit passes
  `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`.

## Review focus

Each line's test is added to the task that owns the code.

1. **A world change on a belief with several current intervals** truncates only the
   containing row, closes the rows after `eff`, and leaves earlier rows alone:
   `a_world_change_on_a_multi_interval_belief_truncates_only_the_containing_row`
   (Task 10).
2. **A non-UTC RFC 3339 bound** is stored as the same instant:
   `a_valid_from_with_an_offset_is_stored_as_the_same_utc_instant` (Task 5).
3. **`knownAt` or `asOf` before any record** gives an empty list, not an error:
   `an_as_of_read_before_any_record_is_empty_not_an_error` (Task 10).
4. **`validTo` alone, at or before `occurred_at`,** is refused:
   `a_valid_to_at_or_before_the_default_start_is_refused` (Task 10).
5. **The skew wording never reveals an invisible belief:**
   `the_skew_refusal_does_not_reveal_an_invisible_belief` (Task 8).

---

## Phase A — live probes (gate)

All probes go in a new file, `gecko-bin/tests/schema_probe_bitemporal.rs`, as `#[ignore]`
tests in the style of `gecko-bin/tests/schema_probe_w3.rs` (`mod common; use
common::TestDb;`, `.expect` on every stream item, multi-thread runtime). They hand-author
raw TQL over `CORE_SCHEMA` + `MemGecko::new().schema()` plus a probe-local `define` of spec
§2.3.

```text
cargo test -p gecko-bin --test schema_probe_bitemporal --no-default-features -- --ignored --test-threads=1
```

- **A verdict, not a bug.** Each test asserts the **observed** behavior and is named for
  what it observed. The spec gives source-based predictions from TypeDB
  `3.15.0-4-g498c95537`; a probe that contradicts one is the important result.
- **Results** go in a new "Bitemporal probes (3.15)" section of
  `docs/refactor/probes/W2-W3-PROBE-LOG.md`: the exact TQL, the observed result, and the
  fallback taken.

### Task 1: Schema-shape probes

**Files:** create `gecko-bin/tests/schema_probe_bitemporal.rs`; modify the probe log.

**Interfaces:**
- Produces two verdicts:
  - whether `@card(1..)` on `plays` is checked only at commit (predicted yes:
    `concept/type_/constraint.rs:174`);
  - whether `define`, a data backfill and `undefine owns` can share one schema
    transaction (decides one transaction or two for Task 6's applier).

- [ ] **Step 1: Write `belief_validity_plays_card_is_checked_at_commit`.**
  - One schema transaction: `define` spec §2.3 with `@card(1..)`, insert a belief without
    a row, and commit. Assert the commit fails naming `belief-validity`.
  - A second transaction inserts a belief with a row. Assert the commit succeeds.
- [ ] **Step 2: Write `define_then_backfill_commits_in_one_schema_transaction`.**
  Seed a belief under today's schema, then in one schema transaction `define` §2.3 and
  `match … insert` its row. Assert the commit succeeds.
- [ ] **Step 3: Write `ownership_removal_after_define_commits_in_one_schema_transaction`.**
  - Seed beliefs with `valid-from` and `valid-to`.
  - In one schema transaction:
    1. `define` §2.3;
    2. backfill the rows;
    3. **`redefine` `believed-at`, `gate` and `canonical-step-at` to their spec §4 bodies.**
       Commit re-type-checks every stored function (`function/function_manager.rs:94-112`),
       so a stored body still reading belief's `valid-from` would wrongly fail the probe.
    4. delete belief's `valid-to` values, then `undefine owns valid-to from belief;`, then
       the same for `valid-from`;
    5. commit.
  - Assert that the export has no `belief` ownership of either attribute and that
    `belief-validity` owns both.
  - Repeat over the pre-tightening fixture (`gecko-bin/tests/fixtures/schemas_pre_tightening/`,
    which stores `@card(0..1)`).
  - Also assert that `undefine owns` **before** the deletes is refused (predicted:
    `type_manager.rs:2116-2134`).
- [ ] **Step 4: Run, and record the verdicts.**
- [ ] **Step 5: Commit** the probe file and the log:
  `"Probe the belief-validity schema shape and schema-transaction backfill on 3.15"`.

### Task 2: Write-pipeline probes

**Files:** modify the probe file and the log.

**Interfaces:**
- Produces three verdicts:
  - whether the truncate pipeline is one query (decides Task 7's op shape);
  - whether `held-since` returns a sortable value through `let $start = $vf;`;
  - how the backfill copies values (decides pure TQL or Task 6's `MigrationBody::Rows`).

- [ ] **Step 1: Write `truncate_pipeline_commits_as_one_countable_query`.**
  - Run spec §3.2 op 4 verbatim with `given $oid: string, $eff: datetime, $now:
    datetime`, through `query_with_rows`.
  - Assert:
    - one answer row;
    - the old row now has `recorded-to == $now`;
    - the new row's `valid-from` is the **same attribute instance**;
    - the new row has `valid-to == $eff` and no `recorded-to`.
  - Assert that the variables bound before `update` are still bound in `insert`.
- [ ] **Step 2: Write `held_since_returns_a_sortable_value`.** Define `held-since` as in spec
  §4.2 (with the `let`). Run `let $b in believed-at($t); let $vf in held-since($b, $t);
  sort $vf desc; fetch …` over two beliefs. Assert the order.
- [ ] **Step 3: Write `a_value_copies_across_attribute_types_in_a_backfill`.** Try, in this
  order, and record which commit:
  1. `has recorded-from == $vf` with `$vf` bound as `valid-from`;
  2. `let $x = $vf; … has recorded-from == $x`;
  3. a `supersession`'s `created-at` copied into `valid-to` by each of the above.
- [ ] **Step 4: Run, and record the verdicts.**
- [ ] **Step 5: Commit:** `"Probe the truncate pipeline, held-since and cross-attribute copy on 3.15"`.

### Task 3: Concurrency probes

**Files:** modify the probe file and the log.

**Interfaces:**
- Produces the verdicts for spec §3.6. The source predicts that overlapping writes to a
  checked-cardinality `has` or `plays` conflict at commit with
  `IsolationConflict::ExclusiveLock` (`thing_manager.rs:2144-2261`,
  `storage/isolation_manager.rs:353-366`). Task 9 uses the verdict.

- [ ] **Step 1: Write the overlapping-transaction tests.** Use **two separate**
  `router.begin_write()` transactions from two `TestDb::router()` handles. Don't go
  through a `GraphHandle`: its writer gate would serialize them. Both transactions do
  their work before either commits.
  - `overlapping_recorded_to_updates_on_one_row_…`
  - `overlapping_belief_state_updates_on_one_belief_…`
  - `overlapping_second_supersession_of_one_belief_…`, with `belief plays
    supersession:superseded @card(0..1)` defined.

  Name each test for its verdict (`…_conflict_at_commit` / `…_both_commit`). Assert which
  commit fails and record the error class.
- [ ] **Step 2: Run, and record the verdicts.** Compare them with KNOWN-LIMITATIONS
  :373-375 ("can still both commit") and note in the log whether that text was wrong.
- [ ] **Step 3: Commit:** `"Probe write-write conflicts on belief intervals and supersession on 3.15"`.

### Task 4: Read-cost probe and the gate

**Files:** modify the probe file, the log and `docs/refactor/TYPEDB-NOTES.md`; modify the
spec only if a fallback fired.

- [ ] **Step 1: Write `bitemporal_reads_over_10k_beliefs_stay_within_twice_the_baseline`.**
  - Seed 10,000 beliefs with 1–3 rows each (one current) and their ownership.
  - Time `believed-at`, `gate` (100 calls) and `select-for-context` (one call) under the
    spec §4 bodies, against today's bodies over the same data.
  - Print both. Assert each new time is ≤ 2× its baseline.
- [ ] **Step 2: Run it in release:**
  `cargo test --release -p gecko-bin --test schema_probe_bitemporal bitemporal_reads --no-default-features -- --ignored --test-threads=1`.
- [ ] **Step 3: Record every verdict** in `TYPEDB-NOTES.md`, one bullet each ("Observed on
  3.15.0, <date>").
- [ ] **Step 4: Gate.**
  - If a fallback fired, edit the spec section that names it.
  - **Stop and report the changes to the user before Phase B.**
  - If none fired, say so in the commit message and continue.
- [ ] **Step 5: Commit:** `"Record the 3.15 bitemporal probe verdicts"`.

---

## Phase B — foundations and the interval swap

### Task 5: Per-database write stamper and UTC conversion (D-BT9, D-BT4)

**Files:**
- Create: `core/gecko-engine/src/db/write_stamp.rs`
- Modify: `core/gecko-extension-api/src/graph.rs` (`GraphValue`, the `GraphStore` trait);
  `core/gecko-engine/src/db/graph_store.rs` (`entry` ~86, `write` ~209);
  `core/gecko-engine/src/db/router.rs` (`GraphHandle`); `core/gecko-engine/src/syncer/bundle.rs:466`
- Modify: every `GraphStore` impl and test double (`rg -n "impl GraphStore for"`)
- Test: unit tests in `write_stamp.rs` and `graph_store.rs`; `mem_host.rs` tests; a live
  test in `core/mem-gecko/tests/writer_reader_integration.rs`

**Interfaces:**
- Produces:
  - `pub trait WriteClock: Send + Sync { fn now(&self) -> DateTime; }`, plus
    `SystemClock`, `FixedClock(pub DateTime)` and `StepClock::new(Vec<DateTime>)` (which
    repeats the last instant).
  - `pub struct WriteStamper { clock: Arc<dyn WriteClock>, last: Mutex<Option<DateTime>> }`
    with `pub fn stamp(&self) -> DateTime`, which returns `max(clock.now(), last + 1µs)`
    and stores it.
  - `GraphValue::WriteStamp`: a placeholder resolved by the store.
  - `GraphStore::write(&self, ops: &[GraphWrite]) -> Result<Option<DateTime>, EpistemicError>`
    returns the stamp used, or `None` when the batch had no placeholder.
  - `GraphHandle` owns one `Arc<WriteStamper>`, and `GraphHandle::with_clock(clock)` is
    the test seam. `RouterGraphStore::write` stamps **after** `begin_write` returns, and
    substitutes every `WriteStamp` in the batch.
  - `pub fn graph_datetime(dt: DateTime<Utc>) -> NaiveDateTime`: the one conversion
    path.
  - A store that meets `WriteStamp` without a stamper returns
    `EpistemicError::Storage("write stamp placeholder with no stamper")`.

- [ ] **Step 1: Confirm the sharing.** Read how `gecko-runtime` builds a
  `RouterGraphStore` per run (`gecko-runtime/src/ops/mod.rs`, `resources.rs`), and whether
  runs on one database share a `GraphHandle`.
  - If they don't, put the `Arc<WriteStamper>` in `RuntimeInner.resources`, keyed by
    database like the index drift flag, and pass it into the store.
  - Record which in the commit message.
- [ ] **Step 2: Write the failing tests.**
  - `stamps_strictly_increase_under_a_backwards_clock`: `StepClock([t2, t1])` gives
    `t2, t2+1µs`.
  - `a_fixed_clock_stamps_strictly_increasing_instants`
  - `one_batch_gets_one_stamp`: every placeholder in a batch resolves equal.
  - `a_placeholder_without_a_stamper_is_refused`
  - `graph_datetime_is_the_utc_instant`: `2026-03-08T02:30:00-05:00` → naive
    `2026-03-08T07:30:00`.
  - `a_valid_from_with_an_offset_is_stored_as_the_same_utc_instant` (review focus 2,
    `mem_host.rs`).
  - `stamps_strictly_increase_per_database_in_commit_order` (live): two stores over one
    database, interleaved batches, stamps read back in commit order.
- [ ] **Step 3: Run, and see them fail.**
- [ ] **Step 4: Implement.** Route `graph_store.rs` and `bundle.rs:466` through
  `graph_datetime`. Update every `GraphStore::write` caller to ignore or use the returned
  stamp.
- [ ] **Step 5: Run the tests, `just test` and `just test-it`.** Expected: PASS.
- [ ] **Step 6: Commit:** `"Stamp graph writes under the writer gate from a per-database clock"`.

### Task 6: An `AfterDefine` migration phase (D-BT6)

**Files:**
- Modify: `core/gecko-extension-api/src/lib.rs:77-96`;
  `core/gecko-extension-api/src/migration.rs`; `core/gecko-engine/src/db/router.rs:812-850`
- Modify: every `SchemaMigration { … }` literal (about 50: `gecko-engine/src/db/mod.rs`,
  `cyber-gecko/src/migrations.rs`, `mem-gecko/src/tql.rs`, the registry, tests). Convert
  them to the constructors below.
- Test: `migration.rs` unit tests; `gecko-bin/tests/schema_init_test.rs`

**Interfaces:**
- Consumes: Task 1's one-transaction verdict; Task 2's copy verdict.
- Produces:
  - `pub enum MigrationPhase { BeforeDefine, AfterDefine }`
  - `SchemaMigration { id, applies_when, phase, body: MigrationBody }`
  - `pub enum MigrationBody { Tql(&'static str), Rows { read: &'static str, write: fn(&serde_json::Value) -> GraphWrite } }`.
    Only add `Rows` if Task 2 said pure TQL can't copy values.
  - `pub const fn before(id, applies_when, tql) -> SchemaMigration` and
    `pub const fn after(id, applies_when, tql) -> SchemaMigration` (plus `after_rows`
    when needed).
  - **Applier order:** pending `BeforeDefine` entries → planned queries → pending
    `AfterDefine` entries. All run in one schema transaction, or in two if Task 1 said so.
    "Pending" is decided against the export taken before the transaction.
  - **New checker forms,** each legal only `AfterDefine`:
    - backfill: `match …; not { R (role: $x); }; insert R (role: $x)…;` with `R` and its
      role declared in the shipped schema;
    - value deletion: `match $x isa T, has A $a; delete has $a of $x;`;
    - `undefine owns A from T;`.

    The last two require that the shipped schema has no `T owns A`.

- [ ] **Step 1: Write the failing checker tests.**
  - `a_backfill_guarded_by_not_is_accepted_after_define`
  - `a_backfill_without_a_not_guard_is_refused`
  - `a_backfill_before_define_is_refused`
  - `removing_an_ownership_the_shipped_schema_declares_is_refused`
  - `removing_an_undeclared_ownership_is_accepted`

  Each error names the migration id and the rule it broke.
- [ ] **Step 2: Write the failing live test**
  `after_define_migrations_run_after_the_define_in_one_schema_transaction`.
  - A test fragment defines a relation, and an `AfterDefine` backfill inserts one row of
    it.
  - Assert that the row exists, and that a second apply runs nothing and leaves the count
    unchanged.
- [ ] **Step 3: Run, and see them fail.**
  `cargo test -p gecko-extension-api migration` and
  `cargo test -p gecko-bin --test schema_init_test after_define --no-default-features -- --test-threads=1`.
- [ ] **Step 4: Implement.** Every existing entry becomes `before(…)` with unchanged
  behavior.
- [ ] **Step 5: Run again, plus `just test-it`.** Expected: PASS.
- [ ] **Step 6: Commit:** `"An after-define migration phase with backfill and ownership-removal forms"`.

### Task 7: Expand — writers dual-write `belief-validity` rows

Additive only. Belief keeps `valid-from`/`valid-to`, and every read stays as it is. The
suite stays green by construction.

**Files:**
- Modify: `core/mem-gecko/schema/mem_types.tql`, `mem_functions.tql`
- Modify: `core/mem-gecko/src/tql.rs`: `insert_belief_ops` ~286, `supersession_ops` ~393,
  `retraction_ops` ~452, `contest_ops` ~498, `rests_on_ops` ~590
- Modify: `core/mem-gecko/src/writer/beliefs.rs` (including `supersede`'s direct
  `insert_belief_ops` call ~251), `writer/edges.rs`
- Test: `core/mem-gecko/tests/writer_reader_integration.rs`, `schema_acceptance_test.rs`

**Interfaces:**
- Consumes: Task 5's `GraphValue::WriteStamp`; Task 2's pipeline verdict.
- Produces:
  - **Schema** (spec §2.3), with `belief plays belief-validity:subject` and **no
    cardinality yet**. Also `recorded-from`, `recorded-to`,
    `contradiction owns created-at @card(0..1)`, and `no_drag_test.rs:108-115` extended
    with the new attributes and role.
  - **New functions, exact text from spec §4.1, §4.2, §4.4, §4.6, §3.5:** `holds-at`,
    `held-as-of`, `held-since`, `held-since-as-of`, `believed-as-of`, `knowledge-diff`,
    `contested-as-of`, `canonical-step-as-of`, `canonical-entity-as-of`. Nothing calls
    them yet except tests.
  - **`tql.rs` ops** (all `now` values are `GraphValue::WriteStamp`):
    - `belief_validity_insert_op(id: &MemId, vf: DateTime, vt: Option<DateTime>) -> GraphWrite`
    - `truncate_validity_op(old: &MemId, eff: DateTime) -> GraphWrite`
    - `close_validity_from_op(old: &MemId, eff: DateTime) -> GraphWrite`
    - `close_open_validity_op(id: &MemId) -> GraphWrite`
  - **Writer:**
    - `assert` and cyber's `assert_belief_with_edges` add the row, from `vf = occurred_at`.
    - `supersede` (world-change, `eff = occurred_at`) adds B2's row, then truncate, then
      close-from. Per spec §3.2, with `eff == B1's start` this closes B1 with no
      truncated row.
    - `retract` adds close-open.
    - `contest`, `supersede`, `retract` and `rests_on` stamp `created-at` with the write
      stamp.
    - The legacy `valid-from` write and `close_valid_to_op` stay.

- [ ] **Step 1: Write the failing tests.**
  - `assert_writes_one_open_interval_from_occurred_at_recorded_at_the_stamp`: use a
    `FixedClock` handle and assert the exact row.
  - `a_late_world_change_keeps_the_as_of_record`: spec §1.2 and the §3.2 table, rows
    r1–r3 attribute by attribute, read through raw `believed-as-of` and `holds-at`
    queries (current reads still use legacy attributes). The supersede runs with
    `occurred_at` = Feb 15 and a stamp of Mar 15. Assert B1's `derivation` and
    `ownership` still link B1.
  - `a_world_change_never_rewrites_a_committed_valid_to`: snapshot every row's
    `(valid-from, valid-to)` before and after; pre-existing pairs are unchanged.
  - `a_same_instant_world_change_closes_the_old_interval_without_a_truncated_row`
  - `a_retract_closes_every_open_interval`
  - `edges_and_intervals_share_the_write_stamp`: supersession, retraction and
    contradiction `created-at` equal the closing `recorded-to`.
  - `contradiction_created_at_is_optional`
- [ ] **Step 2: Run, and see them fail.**
  `cargo test -p mem-gecko --test writer_reader_integration --test schema_acceptance_test -- --test-threads=1`.
- [ ] **Step 3: Implement** per Interfaces.
- [ ] **Step 4: Run again, plus `just test-it`.** Expected: PASS, with no existing test
  changed.
- [ ] **Step 5: Commit:** `"Record each belief's bitemporal intervals alongside its legacy window"`.

### Task 8: Switch reads to intervals, backfill, and contract

This is the step that switches the reads. Afterwards no production read or write touches
belief's legacy attributes, legacy databases are backfilled, and the ownership is gone.

**Files:**
- Modify: `core/mem-gecko/schema/mem_types.tql` (remove belief's `owns valid-from`/
  `valid-to`; `plays belief-validity:subject @card(1..)` per Task 1; the new `belief`
  `@doc`)
- Modify: `core/mem-gecko/schema/mem_functions.tql` (redefine `believed-at` with `$t`
  kept, `gate`, `canonical-step-at`)
- Modify: `core/mem-gecko/src/tql.rs`:
  - `MEM_MIGRATIONS`: delete `mem/belief-valid-from-required`; add the `belief` `@doc`
    migration and spec §7's `AfterDefine` entries (L3, L4, L5, L1/L2, then the four
    ownership-removal entries);
  - `believed_at_chunks_read` ~934; new `believed_as_of_chunks_read`;
  - `enumerate_beliefs_read` ~621, which becomes `fn(now: DateTime) -> Read`;
  - `visible_blast_radius_read` ~876, to `holds-at`;
  - the link ops of `supersession_ops`/`retraction_ops`, which gain the skew guard and
    (world-change) the window guard;
  - remove `close_valid_to_op` and the legacy `valid-from` write.
- Modify: `core/mem-gecko/src/writer/beliefs.rs`, `writer/index.rs`, `writer/reader.rs`;
  `core/mem-gecko/src/lib.rs` (schema-text assertions ~301-352)
- Modify: `extensions/cyber-gecko/src/detect/mod.rs` `precision` ~1155, to `holds-at` and
  `held-since`. It is done here, not deferred.
- Modify the test helpers and fixtures that seed belief `valid-from`:
  - `core/mem-gecko/tests/common/provenance.rs:61` and its twin in `gecko-bin/tests/common/`:
    `belief_default("valid-from", …)` becomes a helper that gives each raw belief one
    open row;
  - `gecko-bin/tests/common/belief.rs`;
  - `core/mem-gecko/tests/closure_functions_test.rs:150-154` (raw resolutions get rows);
  - `core/mem-gecko/tests/fixtures/closure_canonical_ref.tql:25-34` (spec §4.4 text);
  - `schema_acceptance_test.rs:130,341,383,410,747,789` (`a_belief_without_valid_from_is_refused`
    becomes `a_belief_without_an_interval_is_refused_at_commit`);
  - `gecko-bin/tests/schema_probe_w3.rs:133`.
- Modify the migration tests that name the deleted entry:
  - `core/mem-gecko/tests/schema_migration_test.rs:136, 584, 627, 646-721`;
  - `gecko-bin/tests/schema_init_test.rs:546-570, 710-711, 918, 1131-1553`.
- Test: `writer_reader_integration.rs`, `schema_migration_test.rs`, `schema_init_test.rs`,
  `writer/tests.rs`, `cyber_detect_test.rs`

**Interfaces:**
- Consumes: Task 6's `after(…)`; Task 7's ops and functions; the verdicts from Tasks 1
  and 2.
- Produces:
  - `pub(crate) const SUPERSESSION_LINK_OP: usize` and the existing `RETRACTION_LINK_OP`.
  - **A link-op mismatch** triggers a re-read of B1 through `visible-to`, and the error
    wording follows spec §5.2's order: visibility, then skew, then window.
  - **The trigger string** for every legacy entry: a `const LEGACY_BELIEF_WINDOW_TRIGGER`
    pinned by a test against four exports (spec §7.1).

- [ ] **Step 1: Pin the trigger.** Write
  `the_legacy_belief_window_trigger_matches_once_in_every_legacy_export_and_never_in_the_shipped_one`.
  It exports the `95ebac1` fixture, the pre-tightening fixture, a current-main database
  and a fresh shipped-schema database. Start from spec §7.1's candidate and fix it until
  the test passes.
- [ ] **Step 2: Write the failing behavior tests** (stamps from an injected clock):
  - `believed_at_reads_current_knowledge_from_intervals`
  - `a_retracted_belief_leaves_believed_at_and_stays_in_believed_as_of`
  - `a_world_change_outside_the_old_window_is_refused_and_commits_nothing`
  - `a_same_instant_world_change_is_applied_as_a_correction`: B1 is closed with no
    truncated row, and the belief-tier fingerprint shows exactly the expected writes.
  - `a_close_stamped_before_an_open_row_is_refused_and_commits_nothing`: two handles over
    one database, the second clock earlier. Retract and supersede are both refused with
    the skew wording.
  - `two_runs_in_one_process_never_trip_the_skew_guard`: two `MemWriter`s over one shared
    handle.
  - `the_skew_refusal_does_not_reveal_an_invisible_belief` (review focus 5)
  - `as_of_recall_sorts_by_the_answering_intervals_start`
  - `belief_state_tracks_intervals`: every row of spec §4.3's table.
  - `index_membership_follows_current_intervals_not_state`
  - `retract_blast_radius_counts_a_dependent_that_still_holds`: a dependent superseded
    with a future `eff` is still listed.
- [ ] **Step 3: Write the failing upgrade tests.**
  - Extend `previous_release_upgrades_to_the_shipped_schema` and
    `tightened_schema_applies_to_a_populated_database`. Seed L1–L5 (spec §7.2), plus a
    belief with both an earlier retraction and a later supersession, a raw `"contested"`
    belief, and a contradiction.
  - Record the legacy `believed-at` answers before the upgrade. After it, assert:
    - the rows equal §7.2;
    - `belief` owns neither attribute;
    - L1–L4 `believed_as_of(t, t)` equals the legacy answers;
    - L5 is absent;
    - the contradiction has no `created-at`.
  - `a_pre_tightening_belief_without_valid_from_fails_the_upgrade_naming_belief_validity`
  - `the_bitemporal_upgrade_is_idempotent`
  - `mem_migrations_pass_check_migrations`
- [ ] **Step 4: Run, and see them fail.**
  `cargo test -p mem-gecko -- --test-threads=1` and
  `cargo test -p gecko-bin --test schema_init_test --no-default-features --features cyber -- --test-threads=1`.
- [ ] **Step 5: Implement** per Files and Interfaces.
- [ ] **Step 6: Audit.** `rg -n "valid-from|valid-to" core extensions gecko-runtime gecko-bin --glob '!*.md'`.
  Every hit must be a `belief-validity` row, an `episode`, a legacy fixture, or a migration.
- [ ] **Step 7: Run the whole suite.**
  `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`.
  Expected: PASS.
- [ ] **Step 8: Commit:** `"Read beliefs' validity from their intervals and upgrade existing databases"`.

### Task 9: Supersede races (D-BT7)

**Files:** modify `core/mem-gecko/schema/mem_types.tql`. Test in
`writer_reader_integration.rs` and `schema_migration_test.rs`.

**Interfaces:**
- Consumes: Task 3's verdicts.
- Produces: `belief plays supersession:superseded @card(0..1)`.

- [ ] **Step 1: Write the failing tests.**
  - `two_racing_supersedes_commit_one`: exactly one `Ok`, and exactly one `supersession`
    exists. Don't assert the loser's message.
  - `a_racing_supersede_and_retract_commit_one`, or
    `…_can_both_commit` if Task 3 observed that.
  - `a_forked_supersession_lineage_fails_the_upgrade_naming_the_type`, seeded with rows
    so the backfill passes and the supersession cardinality is the first error.
- [ ] **Step 2: Run, and see them fail.**
- [ ] **Step 3: Add the cardinality.**
- [ ] **Step 4: Run again, plus `just test-it`.** Expected: PASS.
- [ ] **Step 5: Commit:** `"A belief is superseded at most once"`.

---

## Phase C — surface, host and guest, cyber, guard, docs

### Task 10: Windows, supersede modes and two-axis reads in the API (D-BT2, D-BT3, D-BT11)

**Files:**
- Modify: `core/gecko-extension-api/src/epistemic.rs`
- Modify: `core/mem-gecko/src/writer/{beliefs,reader,index,edges}.rs`; `core/mem-gecko/src/tql.rs`
  (`inherit_validity_ops`, `knowledge_diff_read`, `canonical_entity_as_of_read`)
- Modify every compile-affected site:
  - every `BeliefDraft { … }` literal (`rg -n "BeliefDraft \{"`; cyber's are at
    `detect/mod.rs:145,200`);
  - every `.supersede(` call (`rg -n "\.supersede\("`; 28 in `writer_reader_integration.rs`
    alone);
  - `mem_host.rs:376` (supersede) and `:446` (the `RecallQuery` literal);
  - the test doubles at `mem_host.rs:612,820` and `core/gecko-engine/tests/wasm_tests.rs:599`;
  - `gecko-runtime/src/ops/resources.rs`.
- Test: `writer_reader_integration.rs`, `writer/tests.rs`, `closure_functions_test.rs`

**Interfaces:**
- Consumes: the functions and ops from Tasks 7 and 8.
- Produces (spec §5.1):
  - `BeliefDraft.valid_from: Option<DateTime>` and `BeliefDraft.valid_to: Option<DateTime>`,
    both `#[serde(default)]`.
  - `pub enum SupersedeMode { WorldChange, Correction }`: `Default = WorldChange`, with
    `as_str()` and `from_str()`.
  - `pub struct Superseded { pub id: MemId, pub mode: SupersedeMode }`
  - `EpistemicWriter::supersede(&self, ctx, old: MemId, new: BeliefDraft, reason: &str, mode: SupersedeMode) -> Result<Superseded>`.
    `mode` in the result is the mode **applied** (spec §3.2, §5.2 pre-read).
  - `RecallQuery.known_at: Option<DateTime>`
  - `EpistemicReader::believed_as_of(&self, ctx, vt, tt) -> Result<Vec<MemId>>`
  - `pub enum KnowledgeChange { Dropped, Added }`, and
    `EpistemicReader::knowledge_diff(&self, ctx, vt, tt) -> Result<Vec<(MemId, KnowledgeChange)>>`,
    filtered by visibility and sorted by id.
  - `pub(crate) fn validate_window(vf: DateTime, vt: Option<DateTime>) -> Result<()>`
  - `MemWriter::canonical_entity_as_of(&self, rec: &ConceptId, vt: DateTime, tt: DateTime) -> Result<Vec<ConceptId>>`

- [ ] **Step 1: Write the failing tests.**
  - The payroll tests:
    - `payroll_q1_believed_at_reads_current_knowledge`
    - `payroll_q2_believed_as_of_reads_a_past_recording`
    - `payroll_q3_as_known_then_audit`
    - `payroll_q4_knowledge_diff_reports_dropped_and_added`
  - Corrections:
    - `a_correction_removes_the_old_belief_from_current_knowledge_only`
    - `a_correction_inherits_the_old_window_when_none_is_given` (multi-row, and a row
      with no `valid-to`)
    - `a_correction_with_only_valid_to_starts_at_occurred_at`
  - Windows and world changes:
    - `a_world_change_on_a_multi_interval_belief_truncates_only_the_containing_row`
      (focus 1)
    - `a_future_effective_belief_is_excluded_from_gate_until_it_holds`
    - `a_future_effective_world_change_keeps_the_old_belief_gated_in_until_eff`
    - `a_future_effective_world_change_refuses_retract_of_the_old_belief` (the error
      names B2, and B2 ends at `new.valid_to`)
    - `an_expiring_belief_leaves_gate_at_its_valid_to`
    - `an_inverted_or_empty_draft_window_is_refused`
    - `a_valid_to_at_or_before_the_default_start_is_refused` (focus 4)
    - `an_as_of_read_before_any_record_is_empty_not_an_error` (focus 3)
  - Supersede reply:
    - `supersede_reports_correction_for_a_same_instant_world_change`
  - Recall routing:
    - `recall_as_of_without_known_at_reads_current_knowledge`
    - `recall_known_at_alone_reads_as_known_then`
    - `known_at_occurred_at_does_not_see_the_runs_own_writes`
  - Diffs and contests:
    - `knowledge_diff_is_scoped_to_the_callers_visibility`
    - `contest_stamps_created_at_and_contested_as_of_reads_it`
  - Index (`writer/tests.rs`):
    - `a_future_effective_world_change_keeps_the_old_vector_until_reconcile`
    - `reconcile_drops_a_belief_whose_window_ended`
  - Identity:
    - `canonical_entity_as_of_reads_a_superseded_resolution_as_recorded`, a raw-TQL
      fixture with rows (spec §4.4).
- [ ] **Step 2: Run, and see them fail.**
- [ ] **Step 3: Implement** the types, trait changes, mode dispatch, correction
  inheritance, index hooks (using the stamp `write` returns) and recall routing (spec
  §5.1). Update every listed call site.
- [ ] **Step 4: Run `cargo test -p mem-gecko -- --test-threads=1`, then the whole suite.**
  Expected: PASS.
- [ ] **Step 5: Commit:** `"World-time windows, supersede modes and as-of reads on two axes"`.

### Task 11: Host bridge and guest bindings

**Files:**
- Modify: `core/gecko-engine/src/sandbox/mem_host.rs` (`allowed_keys` :160,
  `belief_draft_from_payload` :319, the `Supersede` arm :371, `dispatch_mem_recall` :431)
- Modify: `core/js-sandbox/src/main.rs` (:184, :225, :246);
  `core/gecko-engine/src/sandbox/quickjs.wasm` (rebuilt)
- Test: `mem_host.rs` unit tests; `gecko-bin/tests/mem_recall_e2e_test.rs`

**Interfaces:**
- Consumes: Task 10's types.
- Produces:
  - Wire keys: `valid_from`, `valid_to`, `mode`, `known_at`.
  - Guest options: `validFrom`, `validTo`, `mode`, `knownAt`.
  - The supersede reply is `{ id, mode }`.
  - `RESERVED_PROVENANCE_KEYS` **does not change** (D-BT12).

- [ ] **Step 1: Write the failing unit tests.**
  - `a_guest_recorded_from_or_recorded_to_is_refused_naming_the_field`, for `derive`,
    `supersede` and `recall`.
  - `supersede_mode_must_be_world_change_or_correction`
  - `supersede_replies_with_the_applied_mode`
  - `derive_accepts_valid_from_and_valid_to_as_rfc3339`
  - `derive_refuses_a_non_rfc3339_valid_to`
  - `recall_known_at_routes_to_believed_as_of`
- [ ] **Step 2: Write the failing end-to-end test.** A guest calls
  `mem.derive("x", [], {validFrom})`, `mem.supersede(id, "y", "r", {mode: "correction"})`
  and `mem.recall("x", {asOf, knownAt})`. Use far-past and far-future instants, because
  the runtime uses `SystemClock`. Assert the ids and the reply's `mode`.
- [ ] **Step 3: Run, and see them fail.**
- [ ] **Step 4: Implement the host, then the guest.** Then run `just build-guest` and
  `cargo clippy -p js-sandbox`.
- [ ] **Step 5: Run again, plus `just test-it`.** Expected: PASS.
- [ ] **Step 6: Commit** the four paths (including `quickjs.wasm`):
  `"mem.* takes world-time windows, supersede modes and knownAt"`.

### Task 12: Cyber functions gate through the substrate (spec §4.5)

**Files:** modify `extensions/cyber-gecko/schema/cyber_functions.tql`,
`extensions/cyber-gecko/src/detect/mod.rs` (`coverage_gaps` :238, `blinded` :494,
`claim_statuses` :592, `recommend_sources` :903, and the dispatcher) and
`extensions/README.md`. Test in `gecko-bin/tests/cyber_detect_test.rs`.

**Interfaces:**
- Produces:
  - `undetected-techniques($now: datetime)` and `claim-platforms($now: datetime)`.
  - The four functions above gain `now: DateTime` (the dispatcher passes
    `ctx.occurred_at`) and bind `given $now: datetime`.

- [ ] **Step 1: Write the failing tests.**
  - `a_future_effective_claim_is_not_coverage`
  - `an_expired_claim_reopens_the_gap`
  - `a_corrected_disposition_leaves_precision`
  - `claim_platforms_ignores_a_claim_that_does_not_hold_now`

  Seed through `assert_belief_with_edges` with draft windows.
- [ ] **Step 2: Run, and see them fail.**
  `cargo test -p gecko-bin --test cyber_detect_test --no-default-features --features cyber -- --test-threads=1`.
- [ ] **Step 3: Implement.** Add the domain-function rule and "every graph `datetime` is
  UTC" to `extensions/README.md`.
- [ ] **Step 4: Run the cyber suite.** If `GECKO_ATTACK_BUNDLE` is set, also run
  `stix_full_bundle_resync_is_stable` and record the `blinded` timing against S4 (≤ +10%).
- [ ] **Step 5: Commit:** `"Cyber coverage counts only claims that hold now"`.

### Task 13: The belief-tier guard covers `belief-validity`

**Files:** modify `gecko-bin/tests/belief_tier_surface_test.rs` (~67),
`belief_tier_monopoly_test.rs` (~529, ~581) and `belief_tier_reconciliation_test.rs`.

- [ ] **Step 1: Add the assertions.**
  - Surface: `belief-validity` is in `surface.relations`.
  - Monopoly: `belief-validity` is in the expected surface and is a positive control in
    mem's `tql.rs`.
  - Reconciliation: `a_sync_leaves_intervals_unchanged`.
- [ ] **Step 2: Run them.**
  `cargo nextest run -p gecko-bin --no-default-features --features cyber -E 'binary(belief_tier_surface_test) | binary(belief_tier_monopoly_test) | binary(belief_tier_reconciliation_test)' -j 1`.
  Expected: PASS. If one fails, fix the raw write, not the test.
- [ ] **Step 3: Commit:** `"The belief-tier guard covers belief intervals"`.

### Task 14: Docs and ledger

**Files:** modify `docs/refactor/OWED-WORK-LEDGER.md`, `docs/refactor/KNOWN-LIMITATIONS.md`,
`docs/refactor/TYPEDB-NOTES.md` and `CLAUDE.md`.

- [ ] **Step 1: Ledger.** Spec §10.1–§10.4:
  - D-BT1 to D-BT12, with D-BT2's revision noted;
  - D-A superseded;
  - track BT;
  - the stale ratified passages, including invariant 2/OP-1 and OP-4;
  - OP-7.
- [ ] **Step 2: KNOWN-LIMITATIONS.** Spec §10.5. Each item cites its pinning test, and
  each also:
  - corrects :373-375 per Task 3's verdict;
  - covers the stale index extra (spec §5.4);
  - covers the L4/Q1 and L5 upgrade behavior.
- [ ] **Step 3: `CLAUDE.md`.** One sentence in "Epistemic memory".
- [ ] **Step 4: Verify.** Every test name cited in the docs exists (`rg -n "fn <name>"`).
- [ ] **Step 5: Commit** the named paths:
  `"Document bitemporal beliefs: decisions, limitations and stale ratified passages"`.

---

## Phase D — minors, PR, one review round

### Task 15: Deferred minors sweep

**Files:** whatever each item touches.

- [ ] **Step 1: Collect.** Gather every minor issue the per-task reviewers flagged and
  deferred, and every `TODO`/`FIXME` this branch added (`git diff origin/main --stat` and
  `rg -n "TODO|FIXME"` over changed files). Write the list in the task's working notes.
- [ ] **Step 2: Fix each one** with a test where it has behavior. An item that would
  change a ratified decision instead goes to the user as a question.
- [ ] **Step 3: Whole-branch verification:**
  - `cargo fmt --all -- --check`
  - both clippy runs, and `cargo clippy -p js-sandbox`
  - `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`
  - `cargo tree -p gecko-bin --no-default-features --features cyber | grep -c candle` → `0`

  Report the results verbatim.
- [ ] **Step 4: Commit:** `"Address the deferred review minors"`.

### Task 16: Open the PR and handle one round of review

- [ ] **Step 1: Push and open the PR.**
  - `git push -u origin belief-bitemporal`.
  - Create it with `gh pr create --base main`. The body has:
    - a summary;
    - the decision list D-BT1 to D-BT12;
    - the probe verdicts;
    - the upgrade notes (L1–L5, D-BT3's `asOf` change);
    - the test plan.
  - The body ends with the attribution line:
    ```
    🤖 Generated with [Claude Code](https://claude.com/claude-code)
    ```
  - Merge on the required checks only; don't wait for CodeQL.
- [ ] **Step 2: Start the poll.** Use `CronCreate` with a 15-minute interval. Each tick:
  - reads review comments and threads
    (`gh pr view <n> --json reviews,comments` and
    `gh api repos/{owner}/{repo}/pulls/<n>/comments`);
  - does nothing until a reviewer has posted a review.
- [ ] **Step 3: When the first review round arrives:**
  - investigate each comment against the code, with superpowers:receiving-code-review;
  - fix the valid ones with tests;
  - push;
  - reply on each thread;
  - resolve the threads that are fixed (`gh api graphql` `resolveReviewThread`);
  - for a comment that is declined, leave the thread open with the reason.
- [ ] **Step 4: Stop the poll** (`CronDelete`) once the round is addressed, and report to
  the user. Later rounds are the user's; don't wait for more reviewer follow-up.
