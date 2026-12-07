# N32: Epistemic Memory Bug Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix N32's six `core/mem-gecko` correctness bugs, each behind a regression test watched failing first, and collapse the duplicated visibility and bitemporal dispatch code.

**Architecture:** Each bug is one task and one commit. The schema changes (`visible-to`/`gate`/`select-for-context` take an actor-id string; `supersession` owns `supersession-mode` and `effective-at`; the time-blind `canonical-entity` pair is deleted) land in the task that needs them. Under D-ALPHA there are no migrations. Rust-built queries use the inlined `visible_to_actor` clause everywhere; the schema `visible-to` exists only for `gate`, and a live parity test pins the two together.

**Tech Stack:** Rust (tokio, async-trait), TypeDB 3.15 / TypeQL, cargo nextest.

**Spec:** `docs/superpowers/specs/2026-12-07-n32-mem-bug-fixes-design.md`

## Global Constraints

- Branch `n32-mem-bug-fixes`; stage named paths only (never `git add -A <dir>`). Never commit `docs/superpowers/specs/2026-11-28-gecko-*.md`.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- All TQL is parameterized (`Params`), never interpolated values. Labels may be interpolated.
- Every new or changed schema type, attribute and function carries a one-sentence greenfield `@doc("…")`.
- Comments are greenfield: no "N32", "fix", "now", "no longer", "used to".
- No visibility check binds `$ag isa agent`; no write creates an `agent` node before a check.
- Never `upsert` in a loop on the index; never block the async runtime.
- `believed-at`/`believed-as-of` keep their inlined windows (`TYPEDB-NOTES.md`).
- Do not edit `core/mem-gecko/tests/fixtures/closure_canonical_ref.tql`.
- Live tests need TypeDB on `localhost:1729`; run them with `--test-threads=1`. Never touch the database named `gecko`.
- Live test command shape: `cargo test -p mem-gecko --test writer_reader_integration <name> --no-default-features -- --test-threads=1`.
- Unit test command shape: `cargo test -p mem-gecko --lib <name> --no-default-features`.

## Review Focus

1. **A multi-interval belief** (several open rows) superseded by a world change must succeed: every row guard is `not { not { … }; };`, never a bare match that multiplies rows. → Task 5, `world_change_over_two_open_rows_commits_once`.
2. **A fresh actor refused on someone else's private belief** must get `NotCurrent` (the belief really is invisible), not `ConcurrentChange` or `ClockSkew`. → Task 5, `concurrent_change_is_not_reported_for_an_invisible_belief`.
3. **ANN returning the same id twice** must not produce duplicate chunks or a `read_rows` error. → Task 6, `indexed_recall_dedups_repeated_candidates`.
4. **Equal ranks**: recall output order is stable across runs. → Task 6, `indexed_recall_orders_ties_by_similarity_then_id`.
5. **`list` with neither `as_of` nor `known_at`** still lists retracted and expired beliefs after the `BitemporalPoint` refactor. → Task 7, `list_without_a_time_includes_retracted_beliefs`.

---

### Task 1: Zero-chunk recall does no I/O

**Files:**
- Modify: `core/mem-gecko/src/writer/reader.rs` (`impl EpistemicReader for MemWriter::recall`)
- Test: `core/mem-gecko/src/writer/tests.rs`

**Interfaces:** Produces nothing new. `recall` with `budget.max_chunks == 0` returns `Ok(vec![])`.

- [ ] **Step 1: Write the failing test** `zero_chunk_recall_reads_and_writes_nothing` in `writer/tests.rs`, using `RecordingGraphStore` plus an `OkEmbedder` and `OkIndex`. Call `recall` three times with `ContextBudget { max_chunks: 0, .. }`: present state (indexed), `as_of: Some(t)`, and `known_at: Some(t)`. Also call it once with no index (fallback). Assert every result is empty, the store's read count is 0, and no writes were recorded.
- [ ] **Step 2: Run it and confirm it fails** (reads > 0). `cargo test -p mem-gecko --lib zero_chunk_recall --no-default-features`
- [ ] **Step 3: Implement.** The first statement of `recall` is `if budget.max_chunks == 0 { return Ok(Vec::new()); }`.
- [ ] **Step 4: Run it again and confirm it passes.**
- [ ] **Step 5: Commit:** `mem: a zero-chunk recall returns before any read`

### Task 2: `assert` honors the requested tier under a method ceiling

**Files:**
- Modify: `core/mem-gecko/src/writer/beliefs.rs` (`precheck_assert`, `belief_ops`, `assert_belief`, `supersede`'s tier comparison)
- Modify: `core/mem-gecko/src/writer/edges.rs` (the `belief_ops` caller) and `core/mem-gecko/src/writer/tests.rs` (direct `belief_ops` calls at ~497, ~504, ~1123)
- Modify: `core/mem-gecko/src/tql.rs` (`insert_belief_ops`; delete `entrenchment_for`)
- Modify: `core/gecko-extension-api/src/epistemic.rs` (doc comment on `BeliefDraft::entrenchment`)
- Test: `core/mem-gecko/src/writer/tests.rs` (precheck unit tests), `core/mem-gecko/tests/writer_reader_integration/supersede.rs` or a new `entrenchment.rs` module (live stored-tier test)

**Interfaces:**
- Produces: `pub(super) struct CheckedAssert { pub(super) entrenchment: Entrenchment, pub(super) valid_from: DateTime }`.
- Produces: `fn precheck_assert(&self, ctx, draft, evidence, method) -> Result<CheckedAssert>`.
- Produces: `fn belief_ops(&self, ctx, b, id, evidence, method, checked: &CheckedAssert) -> BeliefOps`.
- Produces: `tql::insert_belief_ops(ctx, b, id, entrenchment: Entrenchment, window)` (typed; `as_str()` inside).
- Produces: `fn assert_ceiling(method: DerivationMethod) -> Entrenchment`, which is `Axiom` for `HumanAssertion` and `Entrenchment::for_method(method)` otherwise.

- [ ] **Step 1: Write the failing tests.**
  - Live: `assert_writes_the_requested_lower_tier`. `HumanAssertion` with `entrenchment: Some(Inferred)` stores `inferred`; read it back through `entrenchment_of`.
  - Live: `human_assertion_may_assert_an_axiom`. Under the unrestricted policy it stores `axiom`.
  - Unit: `assert_refuses_a_tier_above_the_method_ceiling`. `LlmSynthesis` with `Some(ToolDerived)` → `EntrenchmentViolation`, on both the unrestricted and the agent policy. `LlmSynthesis` with `Some(Inferred)` → `EntrenchmentViolation` (`inferred` ranks above `llm`). `ExternalTool` with `Some(UserStated)` → `EntrenchmentViolation`.
  - Unit: `assert_refuses_full_confidence_at_the_llm_tier`. `HumanAssertion`, `Some(Llm)`, confidence `1.0` → `InvalidInput`.
  - The existing `agent_assert_refuses_an_explicit_tier_above_tool_derived` must stay green.
- [ ] **Step 2: Run them and confirm they fail.** The live tests fail because the stored tier is the method's.
- [ ] **Step 3: Implement.**
  - The effective tier is `draft.entrenchment.unwrap_or(Entrenchment::for_method(method))`.
  - Refuse when `effective.strength() > assert_ceiling(method).strength()`, with an `EntrenchmentViolation` worded `"a belief derived by '{method}' may claim at most '{ceiling}', not '{tier}'"`.
  - Then `check_tier(effective)`.
  - The confidence check passes `Some(LlmSynthesis)` when `effective == Llm`, and `Some(method)` otherwise.
  - `assert_belief` passes the `CheckedAssert` through, and stops calling `draft_valid_from` a second time.
  - `supersede`: `new_entrenchment` becomes an `Entrenchment`, resolved as `new_tier`, else the parsed old tier, else `Inferred`. Comparisons are typed, and `insert_belief_ops` gets the enum.
  - Doc on `BeliefDraft::entrenchment`: "The tier to write; on assert it may not rank above the derivation method's tier, except that a human assertion may claim `axiom`, and `None` takes the method's tier."
- [ ] **Step 4: Run Task 2's tests plus `cargo test -p mem-gecko --lib --no-default-features`, and confirm they pass.**
- [ ] **Step 5: Commit:** `mem: assert writes the requested tier, capped by its derivation method`

### Task 3: One visibility rule; fresh actors see shared beliefs

**Files:**
- Modify: `core/mem-gecko/schema/mem_functions.tql` (`visible-to`, `gate`, `select-for-context`)
- Modify: `core/mem-gecko/src/tql.rs`: delete `VISIBLE_TO_AID` and `visible_item_clause`. Two kinds of conversion:
  - **Inline `visible_to_actor(var, tag)`** wherever `visible-to(…, $ag)`, `VISIBLE_TO_AID` or `visible_item_clause` appears today: `read_entrenchment_read`, `believed_at_chunks_read`, `believed_as_of_chunks_read`, `visible_belief_state_read`, `current_rows_read`, `visible_successor_read`, `knowledge_diff_read`, the link ops of `supersession_ops` and `retraction_ops`, `contest_ops`, `rests_on_ops`, and `derivation_op`'s evidence match. Find any others with grep.
  - **Keep calling the schema function, passing `$aid`:** `gated_candidate_read`, `gate_read` and `select_for_context_read` drop their `$ag isa agent` bind and call `gate($b, $aid, $now)` / `select-for-context($aid, $now)`. These are the schema functions' only Rust callers.
  - `retrieval_event_ops` has no visibility check; no change.
  - Exit criterion: `grep -n 'isa agent' core/mem-gecko/src` leaves only `ensure_agent`, the role-player binds in writes (`observe_ops`, `insert_belief_ops`, `retraction_ops`, `contest_ops`, `rests_on_ops`, the retrieval-event and resolution-episode ops), and `reads/list.rs`'s owner filter. `grep -n 'visible-to(' core/mem-gecko/src` leaves only the doc comments.
- Modify: `CLAUDE.md`, an edit the user explicitly requested (the "Visibility reads" convention names `VISIBLE_TO_AID`; point it at `visible_to_actor` / `gate($b, $aid, $now)`)
- Modify: `core/mem-gecko/src/writer/reader.rs` (doc comments on fresh actors)
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (the fresh-actor note, ~line 403)
- Test: `core/mem-gecko/tests/writer_reader_integration/recall.rs`, `gate_visibility.rs`, `supersede.rs`, `retract.rs`; `core/mem-gecko/tests/bitemporal_api_test.rs`
- Test: `core/mem-gecko/tests/visibility_parity_test.rs` (new; one DB)

**Interfaces:**
- Produces, in the schema:
  - `fun visible-to($n: memory-item, $aid: string) -> boolean`
  - `fun gate($n: belief, $aid: string, $now: datetime) -> boolean`
  - `fun select-for-context($aid: string, $now: datetime) -> { belief, double }`
- The body of `visible-to` is the Rust rule's: (`team` or `shared` visibility) or (an ownership whose owner is an `agent` with `has agent-id $ai; $ai == $aid;`), with the agent matched inside the disjunct.
- The Rust signatures `MemWriter::gate` and `select_for_context` are unchanged (they already take `&ActorId`).
- A write that inserts a role played by `$ag` (`ownership`, `retraction`, `rests-on` declarer, `contradiction` ownership) still binds `$ag` after `ensure_agent` in the same batch. Only the visibility check moves to `visible_to_actor`.

- [ ] **Step 1: Write the failing tests.**
  - Flip `as_of_recall_for_an_actor_with_no_history_is_empty` into `as_of_recall_for_a_fresh_actor_sees_shared_beliefs`: asserts the shared belief's id is returned. Update its banner comment.
  - `present_recall_for_a_fresh_actor_sees_shared_beliefs`: fallback path, no index.
  - `gate_passes_a_team_belief_for_a_fresh_actor`. Remove the agent-seeding workaround in `gate_visibility.rs` (~lines 76-79); the test it served must still pass.
  - `knowledge_diff_for_a_fresh_actor_sees_shared_beliefs`, in `core/mem-gecko/tests/bitemporal_api_test.rs` next to the existing `knowledge_diff` tests (`--test bitemporal_api_test`).
  - `fresh_actor_supersede_of_a_superseded_shared_belief_names_its_successor`: actor A asserts shared `b`, then supersedes it with shared `c`. A fresh actor B supersedes `b`. The refusal names `c`; today it reads `NotCurrent`.
  - `fresh_actor_retract_of_a_superseded_shared_belief_names_its_successor`: same setup as above, but B retracts `b`. The refusal names `c` (today it is `NotCurrent`). Also assert, as a guard, that no `agent` node exists for B afterwards (`raw_fetch`).
  - `current_rows_read_returns_one_row_per_interval` (if it passes on main because TypeDB collapses the `or`, `TYPEDB-NOTES.md` ~line 154, label it a regression test and move on): add `#[doc(hidden)] pub async fn current_rows_for_test(&self, id: &MemId, actor: &ActorId) -> Result<Vec<(DateTime, Option<DateTime>)>>` on `MemWriter` (the CLAUDE.md accessor convention) wrapping `current_rows`. A shared single-interval belief owned by A, read as A, yields exactly 1 row. This is the duplicate-row bug.
  - `visibility_parity_test.rs::rust_clause_and_schema_function_agree`. Seed items: beliefs and an episode × {private, team, shared} × owner A. Actors: A, an existing agent B, and fresh actor C. For each (item, actor), `match $x … ; {visible_to_actor clause}` and `match $x …; true == visible-to($x, $aid);` return the same membership. Build the clause through `gecko_extension_api::visibility::visible_to_actor(var, tag, "aid")`.
- [ ] **Step 2: Run them and confirm the fresh-actor ones fail** (empty results, `NotCurrent`), and that the parity test fails to compile its query (old signature).
- [ ] **Step 3: Implement** the schema signatures and the `tql.rs` conversions. Doc comments that said a fresh actor matches nothing now say it reads team and shared items. Update `KNOWN-LIMITATIONS.md`.
- [ ] **Step 4: Run** the Task 3 tests, then the whole `writer_reader_integration` and `schema_acceptance_test` suites, and confirm they pass. `cargo test -p mem-gecko --tests --no-default-features -- --test-threads=1`
- [ ] **Step 5: Commit:** `mem: one actor-id visibility rule; fresh actors see shared memory`

### Task 4: Identity resolution follows `holds-at`

**Files:**
- Modify: `core/mem-gecko/schema/mem_functions.tql` (delete `canonical-entity` and `canonical-step`; update the as-of section's comment; add `sort $start asc;` to `held-since`/`held-since-as-of` if TypeDB 3.15 accepts it)
- Modify: `core/mem-gecko/src/tql.rs` (`canonical_entity_read(rec, now)` reads `canonical-entity-at($r, $t)`)
- Modify: `core/mem-gecko/src/writer/reader.rs` (`canonical_entity` passes `self.clock.now()`)
- Modify: `core/mem-gecko/src/lib.rs` (the schema-contains assertion now pins `fun canonical-entity-at(`)
- Modify tests: `core/mem-gecko/tests/closure_functions_test.rs:278` (check `canonical-entity-at`, which the frozen fixture already has), `core/mem-gecko/tests/schema_acceptance_test.rs:219-250`, `core/mem-gecko/tests/writer_reader_integration/fixture_functions.rs`, `gecko-bin/tests/schema_probe_w3.rs` (`SHIPPED_CANONICAL_STEP` must become another byte-identical shipped function, e.g. `canonical-step-at`, because the probe's step 2 depends on it)

**Interfaces:**
- Produces: `tql::canonical_entity_read(rec: &ConceptId, at: DateTime) -> Read`.
- `MemWriter::canonical_entity(&self, rec)` keeps its signature.

- [ ] **Step 1: Write the failing test** `canonical_entity_keeps_a_resolution_until_its_world_change_takes_effect` (in `fixture_functions.rs`). There is no writer API for a `resolution`: `raw_seed` it as the existing resolution tests do (`seed_provenance` makes it private to the seed agent with an open interval). Then supersede it as the seed agent, in `WorldChange` mode with `valid_from = Utc::now() + 1 day`, on a writer using the system clock. (`writer_stamping_at` changes only the store's stamper, not `MemWriter.clock`, which `canonical_entity` reads.) `canonical_entity` still returns the resolved peer.
- [ ] **Step 2: Run it and confirm it fails** (empty, because `belief-state` is "superseded").
- [ ] **Step 3: Implement.** Probe `sort` in a function body with a scratch `define` against a throwaway DB. If it is rejected, keep `return first $start;` with a comment: "OP-7 leaves at most one current row containing `$vt`."
- [ ] **Step 4: Run** the new test, `closure_functions_test`, `schema_acceptance_test`, and `cargo test -p gecko-bin --test schema_probe_w3 --no-default-features -- --test-threads=1`, and confirm they pass.
- [ ] **Step 5: Commit:** `mem: present-state identity resolution reads canonical-entity-at`

### Task 5: Supersede mode stored on `supersession`

**Files:**
- Modify: `core/mem-gecko/schema/mem_types.tql`:
  - `attribute supersession-mode @doc("How a supersede changed the old belief: world-change or correction."), value string @values("world-change", "correction");`
  - `attribute effective-at @doc("When a world-change supersede's change took effect in the world."), value datetime;`
  - `supersession owns supersession-mode @card(1), owns effective-at @card(0..1)`
- Modify: `core/mem-gecko/src/tql.rs`: replace `SupersessionWindow` with `SupersedeResolution`. `supersession_ops` takes it and writes the mode and `effective-at` plus the row guards.
- Modify: `core/mem-gecko/src/writer/beliefs.rs`: `supersede` resolves once; add `Refusal::ConcurrentChange`; `refusal_reason` re-resolves.
- Modify: `core/mem-gecko/src/reads/timeline.rs`: fetch the mode and `effective-at`; delete `supersede_effect` and `interval_rows`, and their unit tests at ~line 400. Drop the `supersede_effect` re-export in `core/mem-gecko/src/reads/mod.rs` (~line 53).
- Modify: `core/mem-gecko/src/writer/tests.rs` (~1450-1497 use `SupersessionWindow::WorldChange`)
- Modify: `gecko-server/openapi.json` (`just openapi`) and `gecko-server/src/openapi/contract_tests.rs` (~line 489: `b-2`'s `effective_at: None` case goes away)
- Modify: `gecko-bin/tests/no_drag_test.rs` `BELIEF_ATTRS` (+ `supersession-mode`, `effective-at`)
- Modify every raw `supersession (` seed in tests (`grep -rn 'supersession (' core/mem-gecko/tests gecko-bin/tests extensions/*/tests`) to add `has supersession-mode "correction"`, or `"world-change"` with `has effective-at`.
- Test: `core/mem-gecko/tests/writer_reader_integration/reads_timeline.rs` (delete `legacy_supersede_shapes_are_classified`), `supersede.rs`

**Interfaces:**
- Produces:

```rust
pub(crate) enum SupersedeResolution {
    /// Keeps old's rows that start before `eff`, truncated at `eff`.
    WorldChange { eff: DateTime },
    /// A world change at `eff` that found no row starting before it: closes every
    /// current row of old, stored as a correction.
    DowngradedCorrection { eff: DateTime },
    /// Closes every current row of old; copies them onto new when `inherit`.
    Correction { inherit: bool },
}
```

- Produces: `tql::supersession_ops(actor, old, new_id, reason, res: SupersedeResolution) -> Vec<GraphWrite>`. Its link op carries:
  - `holds-at($o, $eff)` for `WorldChange` and `DowngradedCorrection`.
  - For `WorldChange`: `not { not { $vk isa belief-validity, links (subject: $o), has valid-from $vkf; not { $vk has recorded-to $vkr; }; $vkf < $eff; }; };`.
  - For `DowngradedCorrection`: `not { $vk isa belief-validity, links (subject: $o), has valid-from $vkf; not { $vk has recorded-to $vkr; }; $vkf < $eff; };`.
  - It inserts `has supersession-mode "world-change", has effective-at == $eff` or `has supersession-mode "correction"`.
- `SupersedeEffect::WorldChange { effective_at: DateTime }` (no `Option`).
- `enum Refusal` gains `ConcurrentChange`, worded `"{id} changed while this supersede was written; retry"`.
- `refusal_reason(&self, id, actor, requested: Option<(DateTime, SupersedeResolution)>)`, or an equivalent that carries both the requested `eff` and the resolution written. The order of checks: not-visible/not-current/superseded, then `Window(eff)`, then re-read `current_rows`, re-resolve with `world_change_kept_rows`, and return `ConcurrentChange` if the result differs, then `ClockSkew`.

- [ ] **Step 1: Write the failing tests.**
  - `reads_timeline.rs::same_stamp_correction_of_a_bounded_belief_is_a_correction`. Create two `fx.writer_stamping_at(t)` handles on the same `t`. Handle 1 asserts a belief with `valid_to: Some(t + 30d)`. Handle 2 supersedes it in `Correction` mode. The timeline's effect is `SupersedeEffect::Correction`. **Run this on the unchanged code first and confirm it fails** (`WorldChange`).
  - `supersede.rs::world_change_over_two_open_rows_commits_once`. Seed a belief with two open rows starting before `eff` (a correction-inherit of a two-row belief, or a raw seed); a world change at `eff` commits; the timeline shows `WorldChange { effective_at: eff }`.
  - `supersede.rs::world_change_before_every_row_is_still_refused_by_window`. The refusal message contains `does not hold at the effective time`.
  - `supersede.rs::downgraded_world_change_is_stored_as_correction`. With `eff` equal to the only row's `valid-from`, the reply's mode is `Correction` and the timeline shows `Correction`.
  - Unit (`writer/tests.rs`): `stale_pre_read_is_refused_as_concurrent_change`. Add a `ScriptedReadsGraph` mock that answers reads by query text: the entrenchment read; the state read (`"asserted"`); the `holds-at` read (one row); and the `"vt"` rows read, with one row before `eff` on the first call and none on the second. Its `write` fails with the `RowCountMismatch` error shape at the index of the op whose text contains `insert supersession` (not the `link_op` helper, which finds the new belief's validity insert). The error contains `changed while this supersede was written`.
  - Unit: `concurrent_change_is_not_reported_for_an_invisible_belief`. The re-read finds no visible state, so the refusal is `not a current belief`.
  - Unit (`timeline.rs`): an impossible stored combination is `EpistemicError::Storage`. Cover `world-change` without `effective-at` and `correction` with one. Test the row parser directly.
- [ ] **Step 2: Run them and confirm they fail** (compile errors for the new types are expected after the first test is confirmed failing on main).
- [ ] **Step 3: Implement** the schema, `SupersedeResolution`, link guards, timeline read, `ConcurrentChange`, and test seeds. Then run `just openapi`.
- [ ] **Step 4: Run** the timeline, supersede and retract suites, `cargo test -p gecko-server --no-default-features --features cyber`, `cargo test -p gecko-bin --test no_drag_test --no-default-features`, and the schema acceptance tests, and confirm they pass.
- [ ] **Step 5: Commit:** `mem: supersession records its mode and effective time`

### Task 6: One-snapshot, deterministic indexed recall

**Files:**
- Modify: `core/mem-gecko/src/writer/reader.rs`:
  - `recall_indexed`: dedup candidates, make one `read_rows` call, sort, truncate, then record.
  - Delete `fetch_gated` and `RECALL_FETCH_CONCURRENCY`, and drop the `futures_util::stream` import if it becomes unused.
  - `recall_fallback`: ties broken by id.
  - `record_retrieval`: doc says "returned chunks".
- Modify: `core/mem-gecko/src/tql.rs`: `gated_candidate_read` becomes `gated_candidates_query` (signature under Interfaces). It fetches `"id": $bc, "title", "act", "la"`.
- Test: `core/mem-gecko/src/writer/tests.rs`:
  - `RecordingGraphStore` overrides `read_rows`. It records the call count and the `rows` it received, and returns `read_reply` once.
  - Add a new `CandidatesIndex(Vec<(ConceptId, f32)>)` mock whose `query` returns its list. `ScriptedIndex` and `OneCandidateIndex` cannot script candidates.
  - Every `read_reply` used on the indexed path gains `"id"`, including `a_retrieval_event_mismatch_names_the_event` (`"id": "mem/bel/vanishing"`).

**Interfaces:**
- Consumes: `GraphReader::read_rows(query, vars, rows)`.
- Produces: `tql::gated_candidates_query(actor: &ActorId, now: DateTime, ids: &[String]) -> (String, Vec<String>, Vec<Vec<GraphValue>>)`, the query, its vars and its rows for `read_rows`. Build it with the placeholder-slot pattern of `reads::per_id` (`reads/mod.rs:110-151`), not a new tuple shape.
- Order, everywhere a recall sorts:
  - indexed: `b.rank.total_cmp(&a.rank)`, then `b.score.total_cmp(&a.score)`, then `a.id.0.cmp(&b.id.0)`.
  - fallback: rank desc, then id asc.

- [ ] **Step 1: Write the failing tests.**
  - `indexed_recall_gates_in_one_read`. Use `CandidatesIndex` returning 5 candidates. Assert one `read_rows` call and zero `read` calls on the store.
  - `indexed_recall_dedups_repeated_candidates`. The index returns `[a, a, b]`; the result has `a` and `b` once each, and `read_rows` received 2 rows.
  - `indexed_recall_orders_ties_by_similarity_then_id`. The scripted reply gives three equal ranks with similarities 0.5, 0.9, 0.9 and ids `c`, `b`, `a`. The output order is `a`, `b`, `c`.
  - `indexed_recall_records_only_returned_chunks`. With provenance on, `max_chunks = 1` and 3 gated candidates, the recorded retrieval-event write has exactly one `surfaced` insert, and `ctx.matched_retrievals(&[a, b, c])` matches only the returned id. `record_retrieval`'s doc notes that `candidate-count` is the returned count.
  - `fallback_recall_breaks_rank_ties_by_id`.
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement.** Map each fetched doc back to its candidate similarity by `"id"` through a `HashMap<String, f32>` built from the deduplicated candidates.
- [ ] **Step 4: Run** the `writer/tests.rs` suite and the live `recall.rs` and `derivation_provenance.rs` suites, and confirm they pass.
- [ ] **Step 5: Commit:** `mem: indexed recall gates every candidate in one snapshot`

### Task 7: `BitemporalPoint` drives the as-of/known-at dispatch

**Files:**
- Modify: `core/mem-gecko/src/tql.rs`: add `believed_source(point: &BitemporalPoint, p: &mut Params) -> &'static str`. It returns `"let $b in believed-at($vt);"` for `Present`/`AsOf`, or `"let $b in believed-as-of($vt, $tt);"` for `AsRecorded`, binding `vt`/`tt`. `believed_at_chunks_read` and `believed_as_of_chunks_read` become one `believed_chunks_read(point, actor)`, which picks `held-since` or `held-since-as-of` by the point.
- Modify: `core/mem-gecko/src/writer/reader.rs` (`recall`: `BitemporalPoint::resolve` only when `as_of` or `known_at` is set)
- Modify: `core/mem-gecko/src/reads/list.rs` (`page_ids`: `(None, None)` keeps the unfiltered match; otherwise use `believed_source`. `contested_clause` references `$kt`: rename it to `$tt`, and rename the `p.dt("kt", …)` binding in both `page_ids` and `rows` (~line 280) in the same step.)
- Modify: `core/mem-gecko/src/reads/diff.rs` (`side` uses `believed_source` with `AsRecorded`)
- Test: `core/mem-gecko/tests/writer_reader_integration/reads_list.rs`

**Interfaces:**
- Consumes: `gecko_extension_api::BitemporalPoint::{resolve, valid_at, recorded_at}`.
- Produces: `tql::believed_source`, `tql::believed_chunks_read(point: BitemporalPoint, actor: &ActorId) -> Read`.

- [ ] **Step 1: Write the guard tests** (they should pass on the current code), and run them to confirm they are green before refactoring:
  - `list_without_a_time_includes_retracted_beliefs`
  - `list_known_at_with_contested_filters_by_the_recorded_time`: `known_at` + `contested: Some(true)`.
- [ ] **Step 2: Refactor** per the Files list. Behavior is unchanged.
- [ ] **Step 3: Run** `reads_list.rs`, `reads_diff.rs`, `believed_at.rs`, `interval_reads.rs`, `recall.rs`, and confirm they pass.
- [ ] **Step 4: Commit:** `mem: one bitemporal point dispatch for as-of reads`

### Task 8: Close N32

**Files:**
- Modify: `docs/refactor/OWED-WORK-LEDGER.md`: move the N32 row from "Next up" to "Landed since the review", naming the design doc and its pinning tests; update `KNOWN-LIMITATIONS.md`. Record its Open items as resolved (mode stored; `visible-to`/`gate` take `$aid: string`; `skew_guard` unchanged, with cross-process step-back moved to N38/N39), and the assert ceiling rule.
- Modify: `docs/refactor/TYPEDB-NOTES.md` only if Task 4's `sort`-in-function probe taught something new.

- [ ] **Step 1: Run the CI set and confirm it is green:**

```bash
cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1
cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber
cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings
cargo clippy -p gecko-mcp --no-default-features --features stdio,cyber --all-targets -- -D warnings
cargo fmt --all -- --check
just test-it
```

- [ ] **Step 2: Confirm the cleanup.** `grep -rn 'VISIBLE_TO_AID\|visible_item_clause\|supersede_effect\|entrenchment_for\|fetch_gated\|canonical-step(' core gecko-bin gecko-server` returns nothing outside the frozen fixture.
- [ ] **Step 3: Commit:** `docs: close N32`
