# T316b: Native TypeDB Vector Recall Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Serve present-state semantic recall from TypeDB 3.16's native vector search, with
each belief's embedding written in the belief's own transaction, and delete the in-process
HNSW sidecar whole.

**Architecture:** `belief` owns `belief-embedding` (`vector(1024)`, `@index(hnsw:cosine)`)
and `embedding-model`, always written and deleted as a pair inside `MemWriter`'s write
batches (invariant 2). Recall is a threshold ladder (or `topk`) of gated queries in one
read transaction. The embedding is derived data (invariant 8): a missing one is filled by an
explicit `gecko index rebuild`, which `MemWriter` owns. The runtime stops opening, locking,
caching and reconciling an index; the `SemanticIndex` seam, `HnswIndex` and their tests,
models and fuzz target are deleted.

**Tech Stack:** Rust, `typedb-driver =3.16.0-rc0`, TypeDB `3.16.0-rc1`, cargo-nextest, clap.

**Spec:** `docs/superpowers/specs/2026-12-17-t316b-native-vector-recall-design.md`
(spec review approved in round 2, `.superpowers/sdd/T316b/review-spec-r2.md`). Prior code to
port: `.worktrees/t316-followup` commit `c1431a2` (`core/mem-gecko/src/typedb_recall.rs`,
`Params::vector`, `GraphReader::read_until`, `tests/typedb_recall_integration.rs`).

## Global Constraints

- Vector width is `1024` for every embedder; `StubEmbedder`'s runtime width is `1024`.
- Schema: `belief owns belief-embedding @card(0..1)`, `belief owns embedding-model @card(0..1)`,
  each attribute with a one-sentence greenfield `@doc`.
- `belief-embedding` and `embedding-model` are written together and deleted together, only by
  `MemWriter`, with TQL in `core/mem-gecko/src/tql.rs`.
- **Live belief** (rebuild, status, guards): has a `belief-validity` row with no
  `recorded-to` and no `valid-to <= $now`, whatever its `belief-state` (the predicate of
  `tql::enumerate_beliefs_read`, `tql.rs:808`).
- Recall floor default: `0.55` for `embedder = "candle"`, `-1.0` for `"stub"`; override in
  `-1.0..=1.0`. Ladder rungs: `0.80` down in steps of `0.05` while above the floor, then the
  floor. `recall_mode` default `"ladder"`, alternative `"topk"`.
- Recall order: rank (`act` × recency decay, as `recall_indexed` computes it) desc, then
  similarity desc, then id asc; truncate to `k = budget.max_chunks`.
- No transaction and no single-writer gate is held while embedding. A belief write never
  downloads the model. An embedder failure never fails a write.
- No drift flag, watermark-for-the-index or reconciliation in any form. (The knowledge
  watermark, `Database::watermark`, stays.)
- `mem-gecko`'s only production workspace dependency stays `gecko-extension-api`.
- Every commit builds and passes `just pre-review` (clippy `-D warnings` over
  `--all-targets`): no `pub(crate)` item lands before its first caller.
- Any route/request/response type change: `just openapi`, commit `gecko-server/openapi.json`.
- All TQL parameterized (`given`); vectors only through `Params::vector`.
- Integration tests use throwaway databases; never touch `gecko`; `-j 1`.
- New live mem-gecko tests are modules of the `writer_reader_integration` test binary,
  which owns the fixtures (`Fixture`, `ctx_at`, `belief`, `rewrite_rows`).
  `core/mem-gecko/tests/common/mod.rs` only has `drop_db_with_retry` and `provenance`.
  Planting a vector in a test uses `store.write` with `GraphValue::Vector`; there is no
  vector literal for `Fixture::raw_write`.
- Comments are greenfield (CLAUDE.md). Stage named paths only, never `git add -A <dir>`.
- Each new regression test is mutation-checked: revert its fix, watch it fail, restore.

## Review Focus

1. **A database written before T316b, or after an embedder switch:** recall returns no
   wrong-model hits; before the schema is re-applied, `doctor` says to re-apply it and
   rebuild; after re-apply, it says to rebuild. Pinned in Task 5
   (`a_belief_from_another_model_is_not_recalled`) and Task 8
   (`doctor_guides_an_upgraded_database_to_a_rebuild`).
2. **An embedder that returns a vector `validate_vector` refuses** (zero, NaN or wrong
   width): the belief still commits, without an embedding. Pinned in Task 4
   (`an_unembeddable_belief_commits_without_an_embedding`).
3. **A world change whose old belief keeps only rows that have already ended**, with `eff`
   in the future: the pair is dropped now, not left until rebuild. Pinned in Task 4
   (`a_world_change_keeping_only_ended_rows_drops_the_pair`).
4. **An old belief a future world change has flipped to `superseded` but is still live:**
   rebuild re-embeds it, and a second rebuild is a no-op. Pinned in Task 7
   (`rebuild_reembeds_a_superseded_but_live_belief`).
5. **Rebuild racing a retract:** rebuild never re-attaches a pair to a belief that stopped
   being live after the rebuild read it. Pinned in Task 7
   (`rebuild_skips_a_belief_retracted_after_its_read`).

---

### Task 0: Dependabot PRs #166 and #168

**Files:**
- Modify: `Cargo.lock`, `gecko-server/Cargo.toml` (via merges)
- Modify: `gecko-server/src/openapi/contract_tests.rs:156`

- [ ] **Step 1: Merge both branches into `t316b`**

```bash
git fetch origin
git merge --no-edit origin/dependabot/cargo/cargo-minor-patch-8ff0a6203a
git merge --no-edit origin/dependabot/cargo/jsonschema-0.65.0
```
On a `Cargo.lock` conflict in the second merge, take the first merge's lock, then run
`cargo update -p jsonschema --precise 0.65.0`. Never hand-edit checksums.

- [ ] **Step 2: Fix the jsonschema 0.65 API change.** At `contract_tests.rs:156`, `e.instance_path` → `e.instance_path()`.

- [ ] **Step 3: Verify.** Run `scripts/ci-checks.sh clippy-workspace-cyber` and
`scripts/ci-checks.sh test-openapi-contract`. Expected: both OK.

- [ ] **Step 4: Commit** `fix(deps): jsonschema 0.65 instance_path() accessor`. GitHub marks
#166 and #168 merged when `t316b` lands on `main`.

---

### Task 1: Live 3.16 facts for vector attributes

**Files:**
- Modify: `gecko-runtime/tests/vector_value_test.rs`
- Modify: `docs/refactor/TYPEDB-NOTES.md` (Vector values note)

- [ ] **Step 1: Add four live tests.** Each uses its own throwaway database with a
`vector(4, "float32") @index(hnsw:cosine)` attribute `emb`, owned `@card(0..1)` by a test
entity.
  - `a_stored_vector_can_be_replaced`: write `v1`, then
    `match $x …; update $x has emb == $v2;`. Assert that the read-back is `v2` and that
    `cosine_similarity_search(emb, $v2, 0.99)` finds `$x`. If `update` is refused, the test
    asserts the refusal instead and proves that delete + insert in one transaction does the
    same. Its doc comment names the outcome.
  - `a_deleted_vector_leaves_the_search`: write, then delete `has $e of $x`. Assert that the
    bare search `match let $e, $s in cosine_similarity_search(emb, $q, -1.0);` (no owner
    join) returns no rows.
  - `defining_a_vector_attribute_on_a_populated_type_succeeds`: insert 3 entities, `define`
    the attribute and the `owns`, then write and search one vector.
  - `redefining_an_identical_vector_attribute_is_idempotent`: apply the same `define`
    twice. The second commit succeeds and the stored vector still searches.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --test vector_value_test --no-default-features -j 1`.
Expected: all PASS.
- [ ] **Step 3: Record** the four facts in `TYPEDB-NOTES.md`, each citing its test. Task 7
uses the replace path proved here.
- [ ] **Step 4: Commit** `test(t316b): live 3.16 vector replace/delete/define facts`.

---

### Task 2: Embedder contract and 1024-wide stub

**Files:**
- Modify: `core/gecko-extension-api/src/semantic.rs` (gains `validate_vector`, `Embedder::is_ready`), `Cargo.toml` (`proptest` dev-dep if missing)
- Modify: `core/gecko-semantic-index/src/index.rs` (drop its private `validate_vector`, call the moved one)
- Modify: `core/gecko-semantic-index/src/embedder.rs` (`default_dim` → 1024), `src/candle_embedder.rs` (`is_ready`)
- Modify: `gecko-runtime/src/ops/resources.rs:594` (`StubEmbedder::new(1024)`)

**Interfaces:**
- Produces: `gecko_extension_api::validate_vector(v: &[f32], dim: usize) -> Result<(), EpistemicError>`.
  Same rules and `EpistemicError::Index` messages as today's, zero norm included.
- Produces: `Embedder::is_ready(&self) -> bool { true }` (default), documented as "whether an
  embed can run without a download; call only from blocking code".

- [ ] **Step 1: Move `validate_vector`** with its unit tests and property strategies
(`valid_vector`, `invalid_vector`, the `valid` rule) into `gecko-extension-api`.
- [ ] **Step 2: Write the tests:**
  - `candle_is_ready_only_when_loaded_or_staged` (`candle_embedder.rs`, `real-embedder`): an
    empty temp model dir with `auto_fetch = true` → `false`; a dir holding the non-empty
    files that `fetch::is_cached` checks (`fetch.rs:178`) → `true`. No model is needed.
  - `stub_is_always_ready`.
  - `default_stub_is_1024_wide`: `dim() == 1024` and model id `stub-hash-v1@1024`.
- [ ] **Step 3: Run; expect FAIL.**
- [ ] **Step 4: Implement** `CandleEmbedder::is_ready`: `is_loaded()` first, then
`fetch::is_cached(&self.model_dir)`; an error from either gives `false`. Change
`default_dim` and `resources.rs:594` to 1024.
- [ ] **Step 5: Run** `cargo nextest run -p gecko-extension-api -p gecko-semantic-index --no-default-features`
and `cargo test -p gecko-semantic-index --features real-embedder candle_is_ready`.
Expected: PASS.
- [ ] **Step 6: Commit** `feat(t316b): validate_vector in the extension api; Embedder::is_ready; 1024-wide stub`.

---

### Task 3: Schema and distinct `read_until`

**Files:**
- Modify: `core/mem-gecko/schema/mem_types.tql`
- Modify: `core/gecko-extension-api/src/graph.rs` (`read_until`, provided method)
- Modify: `core/gecko-engine/src/db/graph_store.rs` (`RouterGraphStore::read_until`, one read tx)
- Modify: `gecko-bin/tests/no_drag_test.rs` (`BELIEF_ATTRS`)

**Interfaces:**
- Produces, on `GraphReader`:
  `async fn read_until(&self, queries: &[String], vars: &[String], row: &[GraphValue], min_distinct: usize, key: &str) -> Result<Vec<serde_json::Value>, EpistemicError>`.
  It runs `queries` in order over one `given` row and returns the documents of the first
  query whose count of distinct string values of field `key` is `>= min_distinct`, or of the
  last. The default reads each query separately; `RouterGraphStore` (the only production
  reader) answers all of them from one read transaction.

- [ ] **Step 1: Write the failing tests.**
  - `read_until_counts_distinct_keys` (graph.rs unit test, over the existing fake reader):
    query 1 yields ids `a,a,b`, query 2 yields `a,b,c`. With `min_distinct = 3, key = "id"`
    the result is query 2's docs; with `min_distinct = 2` it is query 1's.
  - `no_drag_test`: `BELIEF_ATTRS` gains `"belief-embedding"` and `"embedding-model"`.
- [ ] **Step 2: Run; expect FAIL.**
- [ ] **Step 3: Implement.** Schema:

```
attribute belief-embedding @doc("…one sentence…"), value vector(1024, "float32") @index(hnsw:cosine);
attribute embedding-model @doc("…one sentence…"), value string;
belief owns belief-embedding @card(0..1);
belief owns embedding-model @card(0..1);
```
Port `read_until` from `c1431a2`, changing the stop test to distinct `key` values.
- [ ] **Step 4: Run** `cargo nextest run -p gecko-extension-api -p mem-gecko -p gecko-engine --no-default-features`
and `cargo nextest run -p gecko-bin --test no_drag_test --no-default-features -j 1`. Expected: PASS.
- [ ] **Step 5: Mutation-check** `read_until_counts_distinct_keys` by counting rows instead.
This unit test is the only pin: `gate` and `retrieval-score` return one row per belief, so
no live query multiplies rows.
- [ ] **Step 6: Commit** `feat(t316b): belief-embedding schema and distinct read_until`.

---

### Task 4: Embeddings written in the belief transaction

**Files:**
- Create: `core/mem-gecko/src/writer/embed.rs`
- Modify: `core/mem-gecko/src/tql.rs` (`Params::vector`, embedding ops, `supersession_ops`, retract ops)
- Modify: `core/mem-gecko/src/writer/{beliefs.rs,edges.rs,mod.rs}`
- Modify: `core/mem-gecko/src/writer/tests.rs` (delete the abandon tests at `:2551`, `:2574`, `:2600`)
- Test: `core/mem-gecko/tests/writer_reader_integration/embedding_write.rs` (new module)

**Interfaces:**
- Produces in `tql.rs` (`pub(crate)`):
  - `Params::vector(&mut self, name: &str, v: Vec<f32>)`, with type `vector(N, "float32")`.
  - `embedding_ops(id: &MemId, v: Vec<f32>, model: &str) -> Vec<GraphWrite>`: inserts the
    pair on a belief that has neither. No `expecting`, so a mismatch is never read as
    another op's refusal.
  - `drop_embedding_op(id: &MemId) -> GraphWrite`: deletes the pair when present (0 or 1
    match, no `expecting`).
  - `drop_embedding_if_ended_op(id: &MemId) -> GraphWrite`: as above, guarded against the
    batch stamp `$now` (`Params::stamp`) by
    `not { $v isa belief-validity, links (subject: $o); not { $v has recorded-to $rt; }; not { $v has valid-to $vt; $vt <= $now; }; };`.
- Produces in `embed.rs`:
  `pub(super) async fn embed_for_write(&self, text: &str) -> Option<(Vec<f32>, String)>`.
  It returns `None` when the writer has no embedder. Otherwise one `spawn_blocking` task
  runs `is_ready` → `embed_document` → `validate_vector(v, 1024)` and returns the vector and
  `model_id()`. Not ready, an embed error, a refused vector or a `JoinError` each log one
  `warn!` naming the cause and return `None`.

Ordering in every write path: the existing pre-transaction validation (`precheck_assert`,
`plan_supersede`, `domain_edge_relations`, `BoundEdgeWriter` checks) runs first, then
`embed_for_write`, then `self.graph.write(&ops)` with the embedding ops appended. In
`commit_supersede`, the new belief's `embedding_ops` go **before** `first_supersession`
(`beliefs.rs:802-808`), and the old belief's drop op goes after the truncate/close ops.

Refusals decided inside the transaction still pay for one embed: the supersede link op's
visibility and currency check, and missing evidence. Task 9 records this in
KNOWN-LIMITATIONS.

- [ ] **Step 1: Write the failing live tests.** They use a `MemWriter` with a
`StubEmbedder::new(1024)` unless a double is named. Test doubles implement `Embedder` in
the test module.
  - `an_asserted_belief_carries_its_embedding_and_model`: after `assert_belief`, the belief
    holds a 1024-component `belief-embedding` and
    `embedding-model == "stub-hash-v1@1024"`.
  - `an_unembeddable_belief_commits_without_an_embedding`: three doubles, returning a zero
    vector, a NaN component and 512 components respectively, plus one whose
    `embed_document` errors. Each belief commits and holds neither attribute.
  - `a_not_ready_embedder_is_never_asked_to_embed`: `is_ready() == false`, and
    `embed_document` panics. The write succeeds without an embedding.
  - `a_refused_write_never_embeds`: a counting double. An assert refused by
    `precheck_assert` (over-ceiling tier) and a supersede refused by `plan_supersede` leave
    the count at 0.
  - `an_already_ended_belief_is_not_embedded`: `valid_to` in the past gives no attribute.
  - `retract_drops_the_pair`: retract does not cascade (N4). Only the retracted belief
    loses its pair; a belief resting on it, reported in `blast_radius`, stays asserted
    and keeps its pair.
  - `an_immediate_supersede_moves_the_embedding`: old has no pair and new has it, for
    `Correction` and `DowngradedCorrection`.
  - `a_future_world_change_keeps_the_old_embedding`: old holds `[t0, open)` and the world
    change has a future `eff`. Old keeps its pair.
  - `a_world_change_keeping_only_ended_rows_drops_the_pair`: built with `rewrite_rows` (as at
    `supersede.rs:731`). Old holds `[t0, t1)` with `t1` past and `[eff, open)` with `eff`
    **future**; the world change is at `eff`. Old ends with no pair.
- [ ] **Step 2: Run** `cargo nextest run -p mem-gecko --test writer_reader_integration embedding_write --no-default-features -j 1`.
Expected: FAIL.
- [ ] **Step 3: Implement** per the interfaces.
  - `assert_belief` skips the embed when `b.valid_to <= self.clock.now()`.
  - `commit_supersede` embeds the new draft's `text`, as `index_new_belief` embeds `b.text`
    today.
  - `supersession_ops` appends `drop_embedding_op(old)` for
    `Correction`/`DowngradedCorrection` and `drop_embedding_if_ended_op(old)` for
    `WorldChange`.
  - Retract appends `drop_embedding_op` for the one belief it retracts.
  - The post-commit index hooks still run in this task. Delete the three abandon tests
    (`writer/tests.rs:2551`, `:2574`, `:2600`): they assume the write commits before an embed
    that can be abandoned, which no longer holds.
- [ ] **Step 4: Run** step 2's command, then `cargo nextest run -p mem-gecko --no-default-features -j 1`.
Expected: PASS.
- [ ] **Step 5: Mutation-check.**
  - Swap the world-change guard for a bare `$eff <= $now`:
    `a_world_change_keeping_only_ended_rows_drops_the_pair` fails.
  - Drop the retract op: `retract_drops_the_pair` fails.
  - Restore both.
- [ ] **Step 6: Commit** `feat(t316b): embed beliefs inside their write transaction`.

---

### Task 5: Native recall

**Files:**
- Create: `core/mem-gecko/src/vector_recall.rs` (a port of `typedb_recall.rs`, renamed)
- Modify: `core/mem-gecko/src/writer/{reader.rs,mod.rs}`, `src/lib.rs` (exports)
- Test: `core/mem-gecko/tests/writer_reader_integration/vector_recall.rs` (new module)

**Interfaces:**
- Produces (exported from `mem_gecko`):
  - `pub enum RecallMode { Ladder, TopK }`, with `RecallMode::parse(&str) -> Option<Self>`
    (`"ladder"`, `"topk"`).
  - `pub struct VectorRecall { pub mode: RecallMode, pub floor: f64 }`, with
    `VectorRecall::new(mode, floor) -> Option<Self>` (`None` outside `-1.0..=1.0` or for NaN),
    `pub const CANDLE_FLOOR: f64 = 0.55` and `pub const STUB_FLOOR: f64 = -1.0`.
  - `MemWriter::with_vector_recall(self, r: VectorRecall) -> Self`. The default is `Ladder`
    at `STUB_FLOOR`.
- The query, one per rung:
  `given $q: vector(1024,"float32"), $model: string, $aid: string, $now: datetime;`
  `match let $e, $s in cosine_similarity_search(belief-embedding, $q, <rung>); $b isa belief, has belief-embedding $e, has embedding-model $m, has concept-id $bc; $m == $model; true == gate($b, $aid, $now); let $act in retrieval-score($b, $now);`
  - In `topk` mode only, it then has `sort $s desc; limit k;`.
  - It fetches `id`, `title`, `act`, `la` (last-access) and `sim`.
  - The rung is a literal (`{:.4}`), as in `c1431a2`.

- [ ] **Step 1: Write the failing tests.**
  - Unit (`vector_recall.rs`): port `c1431a2`'s five tests (the rungs, no sort in ladder,
    the topk shape, a negative literal, parse), adding that the query binds `$model`.
  - Live (`vector_recall.rs` module, stub 1024):
    - The ported brute-force cosine check, for both modes: the returned set is the winning
      rung's pool, ordered rank → sim → id and truncated to k.
    - `a_belief_from_another_model_is_not_recalled`: a belief written through a 1024-wide
      double whose `model_id()` is `"other@1"` never appears.
    - `recall_orders_by_rank_then_similarity_then_id`, ported from
      `indexed_recall_orders_ties_by_similarity_then_id`.
    - `recall_records_only_returned_chunks`, ported from
      `indexed_recall_records_only_returned_chunks`.
    - `a_recall_below_the_floor_returns_nothing`: `floor = 0.99` and off-topic text give `[]`.
- [ ] **Step 2: Run; expect FAIL.**
- [ ] **Step 3: Implement `recall_vector`** in `reader.rs`.
  - Embed the query on `spawn_blocking`. Recall honours `auto_fetch`, so there is no
    `is_ready` check here.
  - Run `read_until(queries, vars, row, k, "id")` and de-dup by id (best rank per id).
  - Order rank → sim → id, truncate to k, and record provenance for the returned chunks.
  - A non-finite or missing `sim` is `EpistemicError::Storage`.
  - **Dispatch in this task:** `(Some(emb), None)` goes to `recall_vector`;
    `(Some(emb), Some(idx))` keeps `recall_indexed`; otherwise `recall_fallback`. Writers
    that still pass an index (the runtime and the legacy 3/64/384-wide tests) stay green
    until Task 6 flips the dispatch to embedder-only.
- [ ] **Step 4: Run** `cargo nextest run -p mem-gecko --no-default-features -j 1`. Expected: PASS.
- [ ] **Step 5: Mutation-check** the model filter (remove `$m == $model`:
`a_belief_from_another_model_is_not_recalled` fails).
- [ ] **Step 6: Commit** `feat(t316b): native TypeDB vector recall (ladder, topk)`.

---

### Task 6: Delete the sidecar, and the index config

This is one task because the libraries, the runtime and the config each fail to compile
without the others.

**Files (delete):**
- `core/gecko-semantic-index/src/index.rs`, `src/lock.rs`, and `src/prop.rs` if it is
  index-only
- `core/mem-gecko/src/writer/index.rs`
- `core/mem-gecko/tests/semantic_index_integration.rs`, `writer_reader_integration/watermark.rs`
- `gecko-runtime/tests/index_lock_test.rs`
- `gecko-bin/tests/index_per_database_cli_test.rs`
- `fuzz/fuzz_targets/hnsw_snapshot.rs`, `fuzz/seeds/hnsw_snapshot/`
- `verification/quint/open_index.qnt`, `open_index_test.qnt`

**Files (modify):**
- Libraries:
  - `core/gecko-extension-api/src/{semantic,lib}.rs`: drop `SemanticIndex` and `FilterMeta`.
  - `core/gecko-semantic-index/{Cargo.toml,src/lib.rs}`: drop `hnsw_rs`, `anndists`, `fs2`
    if unused, and `test-hooks`.
  - `core/mem-gecko/src/{lib.rs,writer/mod.rs,writer/beliefs.rs,writer/reader.rs,writer/tests.rs}`.
  - `core/gecko-engine/src/extension.rs`.
- Runtime:
  - `gecko-runtime/Cargo.toml`.
  - `gecko-runtime/src/{lib.rs,observer.rs,policy.rs,orchestrator.rs,doctor.rs,config.rs,config/paths.rs}`.
  - `gecko-runtime/src/ops/{mod,resources,recall,run,lifecycle,memory}.rs`.
- MCP:
  - `gecko-mcp/src/{main,result,server,config}.rs` and `gecko-mcp/src/server/cyber.rs`.
- Server:
  - `gecko-server/src/main.rs:318` (`evict_all_indexes`).
  - `gecko-server/src/openapi/contract_tests.rs` (`:1956`, `:2985-2991`).
  - `gecko-server/tests/{server_test.rs,common/mod.rs}`.
- CLI:
  - `gecko-bin/src/render.rs`.
- Fuzz:
  - `fuzz/Cargo.toml`: drop the `hnsw_snapshot` `[[bin]]` and the then-unused
    `gecko-semantic-index` dependency, and refresh `fuzz/Cargo.lock`.
- CI and verification:
  - `.github/workflows/verification.yml`: drop `hnsw_snapshot`.
  - `.github/workflows/model-integration.yml:107`: drop `backend = "hnsw"`.
  - `verification/quint/{manifest.tsv,README.md}`.
- Config files:
  - `gecko.toml`, `README.md:246`.
- Tests:
  - every test file listed under Step 2.

**Interfaces:**
- `MemWriter::new(graph: Arc<dyn GraphStore>, embedder: Option<Arc<dyn Embedder>>) -> Self`.
  `MemWriter::without_index` is renamed `MemWriter::without_embedder(graph)`. Recall
  dispatches on `self.embedder.is_some()`.
- `build_epistemic_writer(store, inner, edges, policy) -> Result<Arc<MemWriter>, RuntimeError>`:
  no `database`, no `Reconcile` and no `RunIndex`. When enabled it attaches the shared
  embedder and `.with_vector_recall(sic.vector_recall()?)`.
- `DropOutcome { database: String }`.
- `RuntimeEvent` loses `IndexRemoved`, `IndexWarning` and `IndexNotSaved`, and their views.
- `GeckoRuntime` loses `evict_index`, `evict_all_indexes` and `index_reconciles`.
- `RunResources` keeps only `sandbox`, `state` and `embedder`.
- `gecko-mcp`: `NoteKind::Run` and the run/write `CollectingObserver` plumbing it fed go;
  `NoteKind::Sync` stays.
- Config:
  - `SemanticIndexConfig` drops `dir`, `backend` and `path` (no fields kept for refusal;
    external `..Default::default()` literals keep compiling).
  - It adds `recall_mode: Option<String>` and `recall_floor: Option<f64>`.
  - `SemanticIndexConfig::vector_recall(&self) -> Result<mem_gecko::VectorRecall, RuntimeError>`.
    The mode defaults to `Ladder`. The floor defaults to `CANDLE_FLOOR` for `"candle"` and
    `STUB_FLOOR` for `"stub"`. A bad mode, or a floor outside `-1.0..=1.0`, is a
    `config_message` error naming the key.
  - `fn refuse_removed_index_keys(raw: &toml::Table) -> Result<(), RuntimeError>` in
    `config.rs` reads the raw table, as `parse` already does for `identity.actor`
    (`config.rs:306-308`). For `semantic_index.dir`/`path`, its guidance is that embeddings
    live in TypeDB and the old `cache_dir/index/` may be deleted. For `backend`, it is that
    native recall is the only backend. `GeckoConfig::parse` and doctor's
    `load_config_lenient` both call it.
  - When the removed key is the only fault, `load_config_lenient` keeps the parsed config
    for the other checks and still fails `check_config`.
  - `documented_config_snippets_are_accepted` switches to `GeckoConfig::parse`.
  - `config/paths.rs` loses `index_dir`, `index_file`, `index_lock_path`,
    `encode_database_name` and N40's ignored `stems_differ_ignoring_case` property, plus
    the `config.rs:340-343` re-exports. `path_sources` asks `[semantic_index]` for a cache
    root only when `embedder = "candle"`.
  - doctor `check_index` in this task only reports whether the index is enabled (and with
    which embedder); Task 8 adds the count.

- [ ] **Step 1: Write the failing config tests:**
  - `removed_index_keys_are_refused_with_guidance`: each of `dir`, `backend` and `path`
    through `GeckoConfig::parse`, and through doctor's lenient load, where `check_config` is
    `Fail`.
  - `vector_recall_defaults_the_floor_by_embedder`.
  - `a_bad_recall_mode_or_floor_is_refused`.
  - `a_stub_index_needs_no_cache_root`.
- [ ] **Step 2: Delete, rewire and port.** Tests that pin surviving behaviour are ported,
not deleted:
  - `gecko-runtime/tests/watermark_test.rs` (the **knowledge** watermark): drop `dir` from
    its config (`:64-66`) and keep every assertion.
  - `gecko-bin/tests/mcp_cli_concurrent_test.rs`: drop the `.hnsw` lock assertions and keep
    the cross-process CLI→MCP recall visibility and concurrency-permit tests.
  - `gecko-bin/tests/belief_tier_reconciliation_test.rs`: drop the
    `dir`/`backend`/`HnswIndex`/`reconcile_index` use and move the stub to 1024 (`:34`,
    `:252-260`, `:693-707`).
  - Remove the `evict_index`/`index_reconciles`/`IndexNotSaved`/`dir:` assertions and
    literals, keeping each test's other claims, from:
    - `gecko-runtime/tests/{connection,memory,cyber,recall,cache_root_umask}_test.rs`
    - `gecko-mcp/tests/{stdio,writes}_test.rs` and `gecko-mcp/tests/common/mod.rs:144`
    - `gecko-server/tests/{server_test.rs:266-312,common/mod.rs}`
  - mem-gecko live tests (`memory_oracle/recall.rs`, `bitemporal_api_test.rs`,
    `belief_edge_integration.rs`, `writer_reader_integration/support.rs`) and
    `gecko-bin/tests/mem_recall_e2e_test.rs`: drop `StubIndex`/`HnswIndex`, and use a
    1024-wide embedder.
  - The oracle (`memory_oracle/recall.rs`):
    - Replace the fixed `SIMS` (`:25`) with an embedder double that returns designed
      1024-wide vectors with known cosines.
    - Give `CountingStore` (`:52-73`) a `read_until` that forwards to its inner store.
    - Restate "no omitted gated belief outranks the last returned one" over the winning
      rung's pool: the beliefs whose similarity is at or above the rung where the ladder
      stopped.
- [ ] **Step 3: Prove nothing remains:**
`git grep -n -i -E "hnsw|SemanticIndex|FilterMeta|IndexDrift|IndexWatermark|IndexChanged|reconcile_index|OpenIndex|IndexNotSaved|evict_index|evict_all_indexes|index_reconciles|index_dir" -- ':!docs' ':!openwiki' ':!*.md'`
must return only `@index(hnsw:cosine)` in the schema and in the Task 1 tests.
- [ ] **Step 4: Run** `just openapi` and commit `openapi.json` (the drop outcome, runtime
events and the recall-mode descriptions reworded for native search). Then run
`just pre-review` and `just pre-review-it`. Expected: both OK.
- [ ] **Step 5: Commit** `refactor(t316b): delete the HNSW sidecar and its config`.

---

### Task 7: Rebuild and the needs-rebuild count

**Files:**
- Create: `core/mem-gecko/src/writer/rebuild.rs`
- Modify: `core/mem-gecko/src/tql.rs` (`replace_embedding_ops`, and the status and candidate reads), `src/lib.rs` (exports)
- Create: `gecko-runtime/src/ops/embeddings.rs`; modify `ops/mod.rs` and `lib.rs`
- Modify: `gecko-bin/src/main.rs` (the `Index` subcommand) and `gecko-bin/src/render.rs`
- Test: `core/mem-gecko/tests/writer_reader_integration/rebuild.rs`, `gecko-bin/tests/index_rebuild_cli_test.rs`

**Interfaces:**
- `tql::replace_embedding_ops(id: &MemId, v: Vec<f32>, model: &str) -> Vec<GraphWrite>`. It
  uses the Task 1 replace path, guarded to match only a **live** belief (see Global
  Constraints). The new-pair attach for rebuild uses `embedding_ops` under the same guard.
- Produced by mem-gecko and exported:
  - `pub struct EmbeddingStatus { pub missing: u64, pub mismatched: u64, pub stale: u64 }`,
    with `needs_rebuild(&self) -> bool` true when any count is non-zero. `missing` and
    `mismatched` count live beliefs; `stale` counts non-live beliefs that still hold the
    pair.
  - `pub struct EmbeddingRebuild { pub reembedded: u64, pub pruned: u64, pub failures: u64 }`,
    counting attempts.
  - `MemWriter::embedding_status(&self, model: &str) -> Result<EmbeddingStatus>`.
  - `MemWriter::rebuild_embeddings(&self, force: bool) -> Result<EmbeddingRebuild>`. With
    no embedder it returns `EpistemicError::InvalidInput` naming `[semantic_index] enabled`.
- Produced by gecko-runtime, on the `Database` handle (`rt.database(name)`):
  - `pub struct RebuildOpts { pub force: bool, pub dry_run: bool }`.
  - `pub struct RebuildOutcome { pub database: String, pub status: EmbeddingStatus, pub rebuilt: Option<EmbeddingRebuild> }`,
    where `rebuilt` is `None` for a dry run.
  - `Database::rebuild_embeddings(&self, opts: RebuildOpts) -> Result<RebuildOutcome, RuntimeError>`.
    With the index disabled it returns
    `RuntimeError::config_message(Some("semantic_index.enabled"), …)`.
- CLI: `gecko index rebuild [--database <db>] [--force] [--dry-run]`, with the database from
  `resolve_db(&database, None)` (default `gecko`).

Rebuild works in batches; the size is left to the builder. Each batch reads its
candidates, embeds them in one `spawn_blocking` (honouring `auto_fetch`), and writes them
in one transaction. A prune batch then applies `drop_embedding_op` to stale beliefs. A
per-item embed failure counts in `failures` and is skipped.

- [ ] **Step 1: Write the failing tests.**
  - `rebuild_fills_missing_and_mismatched`: beliefs written by a writer with no embedder,
    plus one written by a 1024-wide `other@1` double. Status shows `missing = n` and
    `mismatched = 1`. After `rebuild_embeddings(false)` every count is zero and recall finds
    all of them.
  - `rebuild_reembeds_a_superseded_but_live_belief`: old has been flipped by a future world
    change, and its pair is from `other@1`. Rebuild re-embeds it, and `a_second_rebuild_is_a_no_op`
    holds afterwards.
  - `rebuild_prunes_stale_pairs`: a pair planted on a retracted belief (`store.write` with
    `GraphValue::Vector`) is counted `stale` and pruned.
  - `a_second_rebuild_is_a_no_op`: `reembedded == 0` and `pruned == 0`.
  - `force_reembeds_every_live_belief`.
  - `rebuild_skips_a_belief_retracted_after_its_read`: a `GraphStore` double runs a retract
    between the candidate read and the batch write. The retracted belief ends with no pair.
  - `rebuild_without_an_embedder_is_refused`.
  - CLI: `gecko index rebuild --dry-run --database <tmp>` prints the three counts and writes
    nothing. Without `--dry-run` it prints the rebuild counts.
- [ ] **Step 2: Run; expect FAIL.**
- [ ] **Step 3: Implement** per the interfaces.
- [ ] **Step 4: Run** the new tests (`-j 1`). Expected: PASS.
- [ ] **Step 5: Mutation-check** the live guard: replace it with a `belief-state "asserted"`
check, and `rebuild_reembeds_a_superseded_but_live_belief` fails; drop it, and
`rebuild_skips_a_belief_retracted_after_its_read` fails. Restore.
- [ ] **Step 6: Run** `just openapi` (expect no diff, since there is no route) and `just pre-review`.
- [ ] **Step 7: Commit** `feat(t316b): gecko index rebuild and the needs-rebuild count`.

---

### Task 8: Doctor's rebuild check

**Files:**
- Modify: `gecko-runtime/src/doctor.rs`
- Test: `gecko-runtime/tests/doctor_index_test.rs` (new, live), doctor unit tests

**Interfaces:**
- `check_index(cfg: &GeckoConfig, conn: &ConnectionOpts) -> CheckResult` (async).
  - It is `Ok` when the index is disabled.
  - When enabled and TypeDB is reachable, it lists the databases. For each one it builds a
    read-only `MemWriter::without_embedder` and calls `embedding_status(<model id>)`. The
    model id comes from the config without loading anything: `stub-hash-v1@1024` for stub,
    `sic.model_id` for candle.
  - A database whose schema lacks `belief` is skipped. A database whose schema has `belief`
    but lacks `belief-embedding` or `embedding-model` (a `SchemaMismatch` naming either
    label) is listed: `<db>: schema predates native recall — run gecko schema-init, then gecko index rebuild --database <db>`.
  - It reads `gecko` like any other database.
  - It returns `Warn` when any database needs a rebuild or a schema re-apply, with
    `<db>: missing N, other model M, stale S — run gecko index rebuild --database <db>`.
    Otherwise it returns `Ok`.
  - When TypeDB is unreachable it returns `Ok` with a "skipped" detail, since connectivity
    already fails. It never returns `Fail`.

- [ ] **Step 1: Write the failing tests.** Each asserts only on its own throwaway
database's line.
  - `doctor_guides_an_upgraded_database_to_a_rebuild`:
    - Apply the schema without the two attributes (the mem schema with those lines
      removed) and assert beliefs with a no-embedder writer. Doctor names the schema
      re-apply.
    - Re-apply the real schema. Doctor says `missing N`.
    - `rebuild_embeddings(false)`, after which the database's line is gone.
  - `doctor_index_skips_a_database_without_the_belief_schema`.
  - `doctor_index_is_ok_when_disabled` (unit).
- [ ] **Step 2: Run; expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo nextest run -p gecko-runtime --no-default-features` and the live
test (`-j 1`). Expected: PASS. Run `just openapi`; expect no diff in shape.
- [ ] **Step 5: Commit** `feat(t316b): doctor reports databases that need a rebuild`.

---

### Task 9: Docs, ledger, close

**Files:**
- `docs/refactor/KNOWN-LIMITATIONS.md`, `CLAUDE.md`, `gecko-server/CLAUDE.md:7`
- `docs/refactor/TYPEDB-NOTES.md` (`INVARIANTS.md` is ratified and is **not** edited: see Step 3)
- `docs/refactor/OWED-WORK-LEDGER.md`, `docs/INSTALL.md`
- `README.md`, `extensions/README.md` (if either names the index or `SemanticIndex`)
- `fuzz/README.md:21,36,79`, `verification/quint/README.md`

- [ ] **Step 1: KNOWN-LIMITATIONS.** Rewrite the semantic-index sections for native recall:
  - The floor per embedder.
  - The ladder's cost on stock rc1: an off-topic candle query walks down to the floor.
    `topk` waits on upstream banded top-k.
  - After an embedder or revision change, recall returns fewer or no results until
    `gecko index rebuild`; `doctor` warns.
  - A belief written while the model is unstaged has no embedding until a rebuild.
  - The first write pays the one-time disk load of the model.
  - `auto_fetch` applies only to recall, model fetch and rebuild.
  - Refusals decided inside the transaction (supersede visibility or currency, missing
    evidence) still pay for one embed.
  - The leftover `cache_dir/index/` can be deleted by hand.
  - Remove the N40 and N44 entries.
- [ ] **Step 2: CLAUDE.md and gecko-server/CLAUDE.md.**
  - Replace the Semantic index paragraph and the `upsert_many` / `<db>.hnsw.lock` /
    `IndexDrift` convention with the native model. The embedding is derived data that
    `MemWriter` writes in the belief's own transaction; rebuild is the recovery path; and
    `Embedder::is_ready` keeps downloads off the write path.
  - Remove the lock/index mentions from gecko-server's CLAUDE.md.
- [ ] **Step 3: Ledger.**
  - Move T316b to Landed, with its test names and the `just test-counts` output (quote the
    exact invocation, e.g. `just test-counts -p mem-gecko -p gecko-runtime -p gecko-bin -p gecko-server -p gecko-extension-api -p gecko-semantic-index -p gecko-engine`).
  - Retire Deferred N40 and N44.
  - Under "Superseded and stale passages in ratified text", add an entry, as BT did for
    invariant 6 and OP-4. It says that `INVARIANTS.md` §1 Invariant 8's index wording (the
    `(embedding, concept_id, coarse filter metadata)` store, index failure marking dirty,
    the `verify against` paths) is stale after T316b. The embedding is now a derived
    `belief-embedding`/`embedding-model` pair in the graph, which `MemWriter` writes in the
    belief's transaction and `gecko index rebuild` restores. The invariant's intent holds:
    the embedding is derived data, never a source of truth, and present-state only.
  - Update the header's "next" line to N55.
- [ ] **Step 4: Gates.** Run `just pre-review`, `just pre-review-it` and
`just pre-review-extra` (`cargo audit` and `cargo deny` after the dependency removals).
Expected: all OK.
- [ ] **Step 5: Commit** `docs(t316b): limitations, CLAUDE.md, ledger`.
