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
- Recall floor default: `0.55` for `embedder = "candle"`, `-1.0` for `"stub"`; override in
  `-1.0..=1.0`. Ladder rungs: `0.80` down in steps of `0.05` while above the floor, then the
  floor. `recall_mode` default `"ladder"`, alternative `"topk"`.
- Recall order: rank (`act` × recency decay, as `recall_indexed` computes it) desc, then
  similarity desc, then id asc; truncate to `k = budget.max_chunks`.
- No transaction and no single-writer gate is held while embedding. A belief write never
  downloads the model. An embedder failure never fails a write.
- No drift flag, watermark or reconciliation in any form.
- `mem-gecko`'s only production workspace dependency stays `gecko-extension-api`.
- Any route/request/response type change: `just openapi`, commit `gecko-server/openapi.json`.
- All TQL parameterized (`given`); vectors only through `Params::vector`.
- Integration tests use throwaway databases; never touch `gecko`; `--test-threads=1`
  (`-j 1` with nextest).
- Comments are greenfield (CLAUDE.md). Stage named paths only, never `git add -A <dir>`.
- Each new regression test is mutation-checked: revert its fix, watch it fail, restore.
- Gates before handoff: `just pre-review`, `just pre-review-it` (TypeDB 3.16.0-rc1 already on
  `localhost:1729`).

## Review Focus

1. **A recall racing a retract or supersede**: the retracted belief is never returned; its
   pair is gone in the same commit. Pinned in Task 4 (`a_retracted_belief_is_not_recalled`).
2. **A database written before T316b (no embeddings) or after an embedder switch**: recall
   returns nothing matched rather than wrong-model hits, and `doctor` warns. Pinned in Task 5
   (`a_belief_from_another_model_is_not_recalled`) and Task 8
   (`doctor_warns_when_beliefs_need_a_rebuild`).
3. **A belief whose text embeds to a vector `validate_vector` refuses** (empty text under
   the stub: zero norm): the belief still commits, without an embedding. Pinned in Task 4
   (`an_unembeddable_belief_commits_without_an_embedding`).
4. **Many rows per belief** (several `belief-validity` rows): the ladder counts distinct
   beliefs, so it never stops a rung early. Pinned in Task 3
   (`read_until_counts_distinct_keys`) and Task 5
   (`a_multi_interval_belief_counts_once_toward_k`).
5. **Rebuild racing a write or retract**: rebuild never re-attaches an embedding to a belief
   retracted after it read its batch. Pinned in Task 7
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
Expected: `Cargo.lock` conflicts are possible on the second merge. Resolve with
`cargo update -p jsonschema --precise 0.65.0` on top of the first merge's lock, never by
hand-editing checksums.

- [ ] **Step 2: Fix the jsonschema 0.65 API change.** `ValidationError::instance_path` is a
method now: `e.instance_path` → `e.instance_path()` at `contract_tests.rs:156`.

- [ ] **Step 3: Verify.** Run `scripts/ci-checks.sh clippy-workspace-cyber` and
`scripts/ci-checks.sh test-openapi-contract`. Expected: both OK.

- [ ] **Step 4: Commit** `fix(deps): jsonschema 0.65 instance_path() accessor`. GitHub marks
#166/#168 merged when `t316b` lands on `main` (their head commits are ancestors).

---

### Task 1: Live 3.16 facts for vector attributes

Settles the spec's three unverified constraints before any code depends on them.

**Files:**
- Modify: `gecko-runtime/tests/vector_value_test.rs`
- Modify: `docs/refactor/TYPEDB-NOTES.md` (Vector values note)

- [ ] **Step 1: Add three live tests** (each on its own throwaway database, a
`vector(4, "float32") @index(hnsw:cosine)` attribute owned `@card(0..1)` by a test entity):
  - `a_stored_vector_can_be_replaced`: write `v1`, then try
    `match $x …; update $x has emb == $v2;`. Assert the read-back equals `v2` and
    `cosine_similarity_search(emb, $v2, 0.99)` finds `$x`. If `update` is refused, the test
    instead asserts the refusal and proves delete + insert in one transaction works the same
    way. Name the outcome in the test's doc comment.
  - `a_deleted_vector_leaves_the_search`: write, delete `has $e of $x`, assert the search at
    `-1.0` returns no row for `$x`.
  - `defining_a_vector_attribute_on_a_populated_type_succeeds`: insert 3 entities, then
    `define` the attribute and the `owns`, then write a vector to one and search for it.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --test vector_value_test --no-default-features -j 1`.
Expected: all PASS (whichever replace path holds).
- [ ] **Step 3: Record** the three facts in `TYPEDB-NOTES.md`'s Vector values note, each
citing its test. Task 7's re-embed uses the replace path this proves.
- [ ] **Step 4: Commit** `test(t316b): live 3.16 vector replace/delete/define facts`.

---

### Task 2: Embedder contract and 1024-wide stub

**Files:**
- Modify: `core/gecko-extension-api/src/semantic.rs` (gains `validate_vector`, `Embedder::is_ready`)
- Modify: `core/gecko-semantic-index/src/index.rs` (drops its private `validate_vector`, calls the moved one), `src/lib.rs`
- Modify: `core/gecko-semantic-index/src/embedder.rs` (`default_dim` → 1024)
- Modify: `core/gecko-semantic-index/src/candle_embedder.rs` (`is_ready`)
- Modify: `gecko-runtime/src/ops/resources.rs:594` (`StubEmbedder::new(1024)`)

**Interfaces:**
- Produces: `gecko_extension_api::validate_vector(v: &[f32], dim: usize) -> Result<(), EpistemicError>`
  (same rules and `EpistemicError::Index` messages as today's, including zero norm).
- Produces: `Embedder::is_ready(&self) -> bool { true }` (default). Doc: whether an embed
  can run without a download. Called only from blocking code.

- [ ] **Step 1: Move `validate_vector`** and its unit tests and property strategies
(`valid_vector`, `invalid_vector`, the `valid` rule) into `gecko-extension-api`. Its
`proptest` dev-dependency is added if missing. `gecko-semantic-index` calls the moved one.
- [ ] **Step 2: Write `candle_is_ready_only_when_loaded_or_staged`** (in
`candle_embedder.rs` tests, `real-embedder` feature): a `CandleEmbedder` over an empty temp
dir with `auto_fetch = true` returns `false`, and over a dir `fetch::is_cached` accepts
(write the marker files that check reads) returns `true`. Also write
`stub_is_always_ready` and `default_stub_is_1024_wide` (`StubEmbedder::default_dim().dim() == 1024`,
model id `stub-hash-v1@1024`).
- [ ] **Step 3: Run them; expect FAIL.**
- [ ] **Step 4: Implement** `is_ready` for `CandleEmbedder`: `is_loaded()` is checked
first (cheap), then `fetch::is_cached(&self.model_dir)`; an error from either is `false`.
Change `default_dim` and `resources.rs:594` to 1024.
- [ ] **Step 5: Run** `cargo nextest run -p gecko-extension-api -p gecko-semantic-index --no-default-features`
and `cargo test -p gecko-semantic-index --features real-embedder candle_is_ready --no-run`
(compile check only, no model). Expected: PASS / compiles.
- [ ] **Step 6: Commit** `feat(t316b): validate_vector in the extension api; Embedder::is_ready; 1024-wide stub`.

---

### Task 3: Schema, TQL helpers and `read_until`

**Files:**
- Modify: `core/mem-gecko/schema/mem_types.tql`
- Modify: `core/mem-gecko/src/tql.rs`
- Modify: `core/gecko-extension-api/src/graph.rs` (`read_until` default)
- Modify: `core/gecko-engine/src/db/graph_store.rs` (`RouterGraphStore::read_until`, one read tx)
- Modify: `gecko-bin/tests/no_drag_test.rs` (`BELIEF_ATTRS`)

**Interfaces:**
- Produces (graph.rs, on `GraphReader`):
  `async fn read_until(&self, queries: &[String], vars: &[String], row: &[GraphValue], min_distinct: usize, key: &str) -> Result<Vec<serde_json::Value>, EpistemicError>`:
  runs `queries` in order over one `given` row and returns the documents of the first whose
  count of distinct string values of field `key` is `>= min_distinct`, or of the last. The
  default reads each query separately; `RouterGraphStore` answers all from one read
  transaction.
- Produces (tql.rs, `pub(crate)`):
  - `Params::vector(&mut self, name: &str, v: Vec<f32>)` (type `vector(N, "float32")`).
  - `embedding_ops(id: &MemId, v: Vec<f32>, model: &str) -> Vec<GraphWrite>`: attaches the
    pair to a belief that has neither (insert, `expecting(1)`).
  - `replace_embedding_ops(id: &MemId, v: Vec<f32>, model: &str) -> Vec<GraphWrite>`: the
    Task 1 replace path; for rebuild. Guarded so it matches only a current, asserted belief.
  - `drop_embedding_op(id: &MemId) -> GraphWrite`: deletes the pair when present
    (matches 0 or 1; no `expecting`).
  - `drop_embedding_if_ended_op(id: &MemId) -> GraphWrite`: as above, guarded by the spec's
    `not { $v isa belief-validity, links (subject: $o); not { $v has recorded-to $rt; }; not { $v has valid-to $vt; $vt <= $now; }; };`
    with `$now` the batch stamp (`Params::stamp`).

- [ ] **Step 1: Write the failing tests.**
  - `read_until_counts_distinct_keys` (graph.rs unit test over the existing fake reader): the
    first query yields 3 rows with ids `a,a,b` and the second yields `a,b,c`; with
    `min_distinct = 3, key = "id"` the result is the second query's docs. With `min_distinct = 2`
    it is the first's.
  - `embedding_ops_bind_a_vector_param` (tql.rs): the op's `given` declares
    `vector(4, "float32")`, its query has no vector literal, and it writes `embedding-model`.
  - `no_drag_test`: `BELIEF_ATTRS` gains `"belief-embedding"`, `"embedding-model"`.
- [ ] **Step 2: Run; expect FAIL** (`read_until` and the ops are undefined).
- [ ] **Step 3: Implement.** Schema:

```
attribute belief-embedding @doc("…one sentence…"), value vector(1024, "float32") @index(hnsw:cosine);
attribute embedding-model @doc("…one sentence…"), value string;
belief owns belief-embedding @card(0..1);
belief owns embedding-model @card(0..1);
```
Port `read_until` from `c1431a2`, changing the stop test to distinct `key` values. Every
other `GraphReader` impl in `graph_store.rs` (snapshots, test fakes) keeps the default.
- [ ] **Step 4: Run** `cargo nextest run -p gecko-extension-api -p mem-gecko -p gecko-engine --no-default-features`,
then `cargo nextest run -p gecko-bin --test no_drag_test --no-default-features -j 1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(t316b): belief-embedding schema, embedding TQL, distinct read_until`.

---

### Task 4: Embeddings written in the belief transaction

**Files:**
- Create: `core/mem-gecko/src/writer/embed.rs` (embedding on the blocking pool)
- Modify: `core/mem-gecko/src/writer/beliefs.rs` (`assert_belief`, `commit_supersede`, `retract_committed`)
- Modify: `core/mem-gecko/src/writer/edges.rs` (edge writes that assert/supersede beliefs)
- Modify: `core/mem-gecko/src/tql.rs` (`supersession_ops`, retract ops)
- Test: `core/mem-gecko/tests/embedding_write_integration.rs` (new, live)

**Interfaces:**
- Consumes: Task 2 `validate_vector`, `Embedder::is_ready`; Task 3 ops.
- Produces (`embed.rs`):
  `pub(super) async fn embed_for_write(&self, text: &str) -> Option<(Vec<f32>, String)>`:
  `None` when the writer has no embedder. Otherwise one `spawn_blocking` task runs
  `is_ready` → `embed_document` → `validate_vector(v, 1024)` and returns the vector and
  `model_id()`. Not ready, an embed error, a refused vector or a `JoinError` logs one
  `warn!` naming the cause and returns `None`.

Ordering in every write path: all existing validation (`precheck_assert`,
`plan_supersede`, `domain_edge_relations`, `BoundEdgeWriter` checks) runs first, then
`embed_for_write`, then `self.graph.write(&ops)` with the embedding ops appended.

- [ ] **Step 1: Write the failing live tests** (`embedding_write_integration.rs`, a
`MemWriter` over a throwaway database with a `StubEmbedder::new(1024)`; reuse the helpers in
`tests/common`):
  - `an_asserted_belief_carries_its_embedding_and_model`: after `assert_belief`, a read of
    the belief returns a 1024-component `belief-embedding` and
    `embedding-model == "stub-hash-v1@1024"`.
  - `an_unembeddable_belief_commits_without_an_embedding`: an embedder whose
    `embed_document` errors (a test double), and separately empty text (zero norm under the
    stub). The belief commits and has neither attribute.
  - `a_not_ready_embedder_is_never_asked_to_embed`: a double with `is_ready() == false` that
    panics in `embed_document`. The write succeeds without an embedding.
  - `a_refused_write_never_embeds`: a double that counts `embed_document` calls. An assert
    refused by `precheck_assert` (e.g. an over-ceiling tier) and a supersede refused by
    `plan_supersede` leave the count at 0.
  - `an_already_ended_belief_is_not_embedded`: `valid_to` in the past means no attribute.
  - `a_retracted_belief_is_not_recalled` and `retract_drops_the_pair`: after `retract`, every
    belief in the radius has neither attribute.
  - `an_immediate_supersede_moves_the_embedding`: old has none, new has the pair (Correction
    and DowngradedCorrection).
  - `a_future_world_change_keeps_the_old_embedding`: `WorldChange` with `eff` in the future
    leaves old's pair; with `eff` in the past (old keeps only ended rows) it is dropped.
  - `a_world_change_on_a_belief_with_an_ended_row_drops_the_pair`: old holds `[t0, t1)` with
    `t1` in the past plus `[eff, open)` with `eff` past; after the world change old has no pair.
- [ ] **Step 2: Run** `cargo nextest run -p mem-gecko --test embedding_write_integration --no-default-features -j 1`.
Expected: FAIL.
- [ ] **Step 3: Implement** `embed_for_write`. Append `embedding_ops` in `assert_belief`
(skip when `b.valid_to <= self.clock.now()`) and for the new belief in `commit_supersede`
(embedding the new draft's `text`, as `index_new_belief` embeds `b.text` today). In
`supersession_ops`, append after the truncate/close ops: `drop_embedding_op(old)` for
`Correction`/`DowngradedCorrection`, `drop_embedding_if_ended_op(old)` for `WorldChange`.
Retract appends `drop_embedding_op` for every belief its batch flips to retracted. The
existing post-commit index hooks stay in place in this task; Task 6 deletes them.
- [ ] **Step 4: Run step 2's command; expect PASS.** Then run
`cargo nextest run -p mem-gecko --no-default-features -j 1`. Expected: PASS.
- [ ] **Step 5: Mutation-check** the world-change guard (swap it for a bare `$eff <= $now`;
`a_world_change_on_a_belief_with_an_ended_row_drops_the_pair` must fail) and the retract
drop (remove it; `retract_drops_the_pair` fails). Restore.
- [ ] **Step 6: Commit** `feat(t316b): embed beliefs inside their write transaction`.

---

### Task 5: Native recall

**Files:**
- Create: `core/mem-gecko/src/vector_recall.rs` (port of `typedb_recall.rs`, renamed)
- Modify: `core/mem-gecko/src/writer/reader.rs` (`recall` dispatch; `recall_indexed` replaced)
- Modify: `core/mem-gecko/src/writer/mod.rs` (field + builder), `src/lib.rs` (exports)
- Test: `core/mem-gecko/tests/vector_recall_integration.rs` (port of `typedb_recall_integration.rs`)

**Interfaces:**
- Produces (exported from `mem_gecko`):
  - `pub enum RecallMode { Ladder, TopK }` with `RecallMode::parse(&str) -> Option<Self>`
    (`"ladder"`, `"topk"`).
  - `pub struct VectorRecall { pub mode: RecallMode, pub floor: f64 }` with
    `VectorRecall::new(mode, floor) -> Option<Self>` (`None` outside `-1.0..=1.0` or NaN),
    `pub const CANDLE_FLOOR: f64 = 0.55`, `pub const STUB_FLOOR: f64 = -1.0`.
  - `MemWriter::with_vector_recall(self, r: VectorRecall) -> Self`. The default is
    `Ladder` at `STUB_FLOOR`.
- The query (one per rung): `given $q: vector(1024,"float32"), $model: string, $aid: string, $now: datetime;`
  `match let $e, $s in cosine_similarity_search(belief-embedding, $q, <rung>); $b isa belief, has belief-embedding $e, has embedding-model $m, has concept-id $bc; $m == $model; true == gate($b, $aid, $now); let $act in retrieval-score($b, $now);`
  then `topk` only: `sort $s desc; limit k;`. Fetch `id`, `title`, `act`, `la`
  (last-access) and `sim`. The rung threshold is a literal (`{:.4}`), as in `c1431a2`.

- [ ] **Step 1: Write the failing tests.**
  - Unit (`vector_recall.rs`): port `c1431a2`'s five tests (rungs, no sort in ladder, topk
    shape, negative literal, parse), adding that the query binds `$model`.
  - Live (`vector_recall_integration.rs`, stub 1024): the ported brute-force cosine check
    for both modes, now over the rung pool and then rank → sim → id ordering, plus:
    - `a_belief_from_another_model_is_not_recalled`: a belief written by a second writer
      whose stub width is 1024 but whose double reports `model_id() == "other@1"` never
      appears.
    - `a_multi_interval_belief_counts_once_toward_k`: with `k = 2` and a belief holding two
      current rows, the result holds 2 distinct beliefs.
    - `recall_orders_by_rank_then_similarity_then_id` (ported from
      `indexed_recall_orders_ties_by_similarity_then_id`) and
      `recall_records_only_returned_chunks` (ported from
      `indexed_recall_records_only_returned_chunks`).
    - `a_recall_below_the_floor_returns_nothing`: `floor = 0.99` with off-topic text gives `[]`.
- [ ] **Step 2: Run; expect FAIL.**
- [ ] **Step 3: Implement** `recall_vector` in `reader.rs` (replacing `recall_indexed`):
embed the query on `spawn_blocking` (recall honours `auto_fetch`; no `is_ready` check),
run `read_until(queries, vars, row, k, "id")`, de-dup by id (best rank per id, as today),
order rank → sim → id, truncate to `k`, record provenance for the returned chunks only.
A non-finite or missing `sim` is `EpistemicError::Storage`. `recall` dispatches on
`self.embedder.is_some()` (vector) or not (`recall_fallback`). The index is no longer read.
- [ ] **Step 4: Run** `cargo nextest run -p mem-gecko --no-default-features -j 1`. Expected:
PASS, except the index-read tests that Task 6 deletes; mark none `#[ignore]`. Port or
delete each failing one in this task according to what it pins.
- [ ] **Step 5: Mutation-check** `read_until`'s distinct count (count rows instead;
`a_multi_interval_belief_counts_once_toward_k` fails) and the model filter.
- [ ] **Step 6: Commit** `feat(t316b): native TypeDB vector recall (ladder, topk)`.

---

### Task 6: Delete the sidecar from the libraries and the runtime

One task because each side fails to compile without the other.

**Files (delete):** `core/gecko-semantic-index/src/index.rs` (except anything Task 2 moved),
`src/lock.rs`, `src/prop.rs` if index-only; `core/mem-gecko/src/writer/index.rs`;
`core/mem-gecko/tests/semantic_index_integration.rs`,
`writer_reader_integration/watermark.rs`; `gecko-runtime/tests/{index_lock_test,watermark_test}.rs`;
`gecko-bin/tests/index_per_database_cli_test.rs`; `fuzz/fuzz_targets/hnsw_snapshot.rs`,
`fuzz/seeds/hnsw_snapshot/`; `verification/quint/open_index.qnt`, `open_index_test.qnt`.

**Files (modify):** `core/gecko-extension-api/src/{semantic,lib}.rs` (drop `SemanticIndex`,
`FilterMeta`); `core/gecko-semantic-index/{Cargo.toml,src/lib.rs}` (drop `hnsw_rs`,
`anndists`, `fs2` if unused, `test-hooks`); `core/mem-gecko/src/{lib.rs,writer/mod.rs,writer/beliefs.rs,writer/tests.rs}`;
`core/gecko-engine/src/extension.rs`; `gecko-runtime/{Cargo.toml,src/lib.rs,src/observer.rs,src/policy.rs,src/orchestrator.rs,src/ops/{mod,resources,recall,run,lifecycle,memory}.rs}`;
`gecko-mcp/src/{main,result}.rs`; `gecko-bin/src/render.rs`; `fuzz/Cargo.toml` (the
`hnsw_snapshot` `[[bin]]` and the then-unused `gecko-semantic-index` dependency; refresh
`fuzz/Cargo.lock`); `gecko-runtime/src/config/paths.rs` (`index_dir`, `index_file`,
`index_lock_path`, `encode_database_name` and N40's ignored `stems_differ_ignoring_case`
property);
`.github/workflows/verification.yml` (drop `hnsw_snapshot`); `verification/quint/{manifest.tsv,README.md}`;
every test listed under the spec's Deleted section.

**Interfaces:**
- `MemWriter::new(graph: Arc<dyn GraphStore>, embedder: Option<Arc<dyn Embedder>>) -> Self`;
  `MemWriter::without_index` is renamed `MemWriter::without_embedder(graph)`.
- `build_epistemic_writer(store, inner, edges, policy) -> Result<Arc<MemWriter>, RuntimeError>`
  (no `database`, no `Reconcile`, no `RunIndex`). When enabled, it attaches the shared
  embedder and `with_vector_recall(sic.vector_recall()?)` (Task 8 defines the config call;
  until then this task uses `VectorRecall` defaults per `embedder` kind via a private helper
  that Task 8 replaces).
- `DropOutcome { database: String }` only. `RuntimeEvent` loses `IndexRemoved`,
  `IndexWarning` and `IndexNotSaved` (and their views). `GeckoRuntime` loses `evict_index`
  and `index_reconciles`. `RunResources` keeps `sandbox`, `state` and `embedder` only.
- `gecko-mcp`: `NoteKind::Run` and the run/write `CollectingObserver` plumbing it fed are
  removed; `NoteKind::Sync` stays. `main.rs`'s per-database `evict_index` call is removed.

- [ ] **Step 1: Delete and rewire** per the lists above. Tests that pinned surviving behavior
are ported, not deleted:
  - `gecko-bin/tests/mcp_cli_concurrent_test.rs`: drop the `.hnsw` lock assertions, keep the
    cross-process CLI→MCP recall visibility and concurrency-permit tests.
  - `gecko-bin/tests/belief_tier_reconciliation_test.rs`: drop the
    `dir`/`backend`/`HnswIndex`/`reconcile_index` use; stub at 1024.
  - `gecko-runtime/tests/{connection,memory,cyber,recall}_test.rs`,
    `gecko-mcp/tests/{stdio,writes}_test.rs`, `gecko-server/tests/common/mod.rs`: remove
    `evict_index`/`index_reconciles`/`IndexNotSaved` assertions; keep each test's other claims.
  - `core/mem-gecko/tests/{memory_oracle/recall.rs,bitemporal_api_test.rs,belief_edge_integration.rs,writer_reader_integration/support.rs}`
    and `gecko-bin/tests/mem_recall_e2e_test.rs`: drop `StubIndex`/`HnswIndex`, use 1024-wide
    vectors. Restate the oracle's "no omitted gated belief outranks the last returned one"
    over the winning rung's pool, which is every belief under the stub's `-1.0` floor.
- [ ] **Step 2: Prove nothing remains:**
`git grep -n -i -E "hnsw|SemanticIndex|FilterMeta|IndexDrift|IndexWatermark|IndexChanged|reconcile_index|OpenIndex|IndexNotSaved|evict_index|index_reconciles" -- ':!docs' ':!openwiki' ':!*.md'`
returns only the schema's `@index(hnsw:cosine)` and the new tests' mentions of it.
- [ ] **Step 3: Run** `just openapi`, then `just pre-review`. Expected: OK. Commit
`openapi.json` (drop outcome, runtime events, recall-mode descriptions reworded for
native search).
- [ ] **Step 4: Run** `just pre-review-it`. Expected: OK.
- [ ] **Step 5: Commit** `refactor(t316b): delete the HNSW sidecar`.

---

### Task 7: Rebuild and the needs-rebuild count

**Files:**
- Create: `core/mem-gecko/src/writer/rebuild.rs`
- Modify: `core/mem-gecko/src/tql.rs` (status and candidate reads), `src/lib.rs` (exports)
- Create: `gecko-runtime/src/ops/embeddings.rs`; modify `ops/mod.rs`, `lib.rs`
- Modify: `gecko-bin/src/main.rs` (`Index` subcommand), `gecko-bin/src/render.rs`
- Test: `core/mem-gecko/tests/embedding_rebuild_integration.rs`, `gecko-bin/tests/index_rebuild_cli_test.rs`

**Interfaces:**
- Produces (mem-gecko, exported):
  - `pub struct EmbeddingStatus { pub missing: u64, pub mismatched: u64, pub stale: u64 }`
    plus `needs_rebuild(&self) -> bool` (any non-zero). `missing`/`mismatched` count
    current beliefs (the set today's `enumerate_current_beliefs` reads); `stale` counts
    non-current beliefs still holding the pair.
  - `pub struct EmbeddingRebuild { pub reembedded: u64, pub pruned: u64, pub failures: u64 }`
    (attempted counts).
  - `MemWriter::embedding_status(&self, model: &str) -> Result<EmbeddingStatus>`.
  - `MemWriter::rebuild_embeddings(&self, force: bool) -> Result<EmbeddingRebuild>`; with no
    embedder returns `EpistemicError::InvalidInput` naming `[semantic_index] enabled`.
- Produces (gecko-runtime): `pub struct RebuildOpts { pub database: String, pub force: bool, pub dry_run: bool }`,
  `pub struct RebuildOutcome { pub database: String, pub status: EmbeddingStatus, pub rebuilt: Option<EmbeddingRebuild> }`
  (`rebuilt` is `None` for a dry run), `GeckoRuntime::rebuild_embeddings(&self, opts: RebuildOpts) -> Result<RebuildOutcome, RuntimeError>`.
  Disabled index → `RuntimeError::config_message(Some("semantic_index.enabled"), …)`.
- CLI: `gecko index rebuild [--database <db>] [--force] [--dry-run]`. The database comes
  from `resolve_db(&database, None)` (default `gecko`).

Rebuild works in batches (size left to the builder): read candidates, embed the batch with
one `spawn_blocking` (recall-style; `auto_fetch` honoured), write the batch in one
transaction. Each attach/replace op is guarded to match only a current, asserted belief
(not `{ … }`), so a belief retracted after the read gets nothing. Then a prune batch
applies `drop_embedding_op` to stale beliefs. A per-item embed failure counts in `failures`
and is skipped.

- [ ] **Step 1: Write the failing tests.**
  - `rebuild_fills_missing_and_mismatched`: beliefs written by a writer without an embedder,
    plus one written under model `other@1`; `embedding_status` reports `missing = n`,
    `mismatched = 1`. After `rebuild_embeddings(false)`, status is all zero and recall finds
    them.
  - `rebuild_prunes_stale_pairs`: a belief whose pair survives its retract (planted through
    a raw write in the test) is counted `stale` and pruned.
  - `a_second_rebuild_is_a_no_op`: `reembedded == 0 && pruned == 0`.
  - `force_reembeds_every_current_belief`.
  - `rebuild_skips_a_belief_retracted_after_its_read`: a graph double that runs a retract
    between the candidate read and the batch write; the retracted belief ends with no pair.
  - `rebuild_without_an_embedder_is_refused`.
  - CLI: `gecko index rebuild --dry-run --database <tmp>` prints the three counts and writes
    nothing; without `--dry-run` it prints the rebuild counts.
- [ ] **Step 2: Run; expect FAIL.**
- [ ] **Step 3: Implement** per the interfaces.
- [ ] **Step 4: Run** the new tests (`-j 1`). Expected: PASS. Mutation-check the
current-belief guard with `rebuild_skips_a_belief_retracted_after_its_read`.
- [ ] **Step 5: Commit** `feat(t316b): gecko index rebuild and the needs-rebuild count`.

---

### Task 8: Configuration and doctor

**Files:**
- Modify: `gecko-runtime/src/config.rs`, `gecko-runtime/src/config/paths.rs`
- Modify: `gecko-runtime/src/doctor.rs`
- Modify: `gecko.toml`, `default_gecko_toml()`, README/doc snippets under
  `documented_config_snippets_are_accepted`
- Modify: `gecko-runtime/src/ops/mod.rs` (use `sic.vector_recall()`, drop Task 6's helper)

**Interfaces:**
- `SemanticIndexConfig` drops `dir`, `backend`; adds `recall_mode: Option<String>`,
  `recall_floor: Option<f64>`. `path`, `dir` and `backend` remain recognised only to be
  refused (deserialized into a private `Option<toml::Value>` each).
- `SemanticIndexConfig::vector_recall(&self) -> Result<mem_gecko::VectorRecall, RuntimeError>`:
  mode default `Ladder`; floor default `CANDLE_FLOOR` for `"candle"`, `STUB_FLOOR` for
  `"stub"`; a bad mode or a floor outside `-1.0..=1.0` is a config error naming the key.
- Removed-key refusal runs in `GeckoConfig::parse`'s validation **and** in doctor's
  `load_config_lenient` (one shared function `GeckoConfig::validate_removed_keys(&self) -> Result<(), RuntimeError>`),
  with guidance: `dir`/`path` say that embeddings live in TypeDB and the old
  `cache_dir/index/` may be deleted; `backend` says native recall is the only backend.
- `path_sources`: `[semantic_index]` contributes a cache-root need only for
  `embedder = "candle"`.
- doctor `check_index(cfg, conn) -> CheckResult` (async): `Ok` when disabled. When enabled
  and TypeDB is reachable, it lists databases and, for each, builds a read-only
  `MemWriter::without_embedder` and calls `embedding_status(<configured model id>)`. A
  `SchemaMismatch` / schema-missing error skips that database, and `gecko` is read like any
  other. `Warn` lists `<db>: missing N, other model M, stale S — run gecko index rebuild --database <db>`;
  `Ok` otherwise. If TypeDB is unreachable it reports skipped as `Ok` with a detail
  (connectivity already fails). It is never `Fail`. The configured model id comes from the
  embedder kind without loading a model (`stub-hash-v1@1024`, or `sic.model_id` for candle).

- [ ] **Step 1: Write the failing tests.**
  - config: `removed_index_keys_are_refused_with_guidance` (each of `dir`, `backend`, `path`
    through `GeckoConfig::parse` and through doctor's lenient load: `check_config` is
    `Fail`); `vector_recall_defaults_the_floor_by_embedder`;
    `a_bad_recall_mode_or_floor_is_refused`; `a_stub_index_needs_no_cache_root`.
  - doctor (live, `gecko-runtime/tests/doctor_index_test.rs`):
    `doctor_warns_when_beliefs_need_a_rebuild` asserts only on its throwaway database's line;
    `doctor_index_skips_a_database_without_the_belief_schema`;
    `doctor_index_is_ok_when_disabled` (unit).
- [ ] **Step 2: Run; expect FAIL.**
- [ ] **Step 3: Implement** per the interfaces; delete the old `check_index` dir tests.
Remove `backend = "hnsw"` from `gecko.toml` and `default_gecko_toml()`.
- [ ] **Step 4: Run** `cargo nextest run -p gecko-runtime --no-default-features` and the live
doctor test (`-j 1`). Expected: PASS. Run `just openapi`; commit any change to the doctor
schema text (expected none in shape).
- [ ] **Step 5: Commit** `feat(t316b): recall_mode/recall_floor config, removed index keys, doctor rebuild check`.

---

### Task 9: Docs, ledger, close

**Files:** `docs/refactor/KNOWN-LIMITATIONS.md`, `CLAUDE.md`, `docs/refactor/TYPEDB-NOTES.md`,
`docs/refactor/OWED-WORK-LEDGER.md`, `README.md` (if it describes the index),
`extensions/README.md` (if it names `SemanticIndex`), `verification/quint/README.md`.

- [ ] **Step 1: KNOWN-LIMITATIONS.** Rewrite the semantic-index sections for native recall:
the floor per embedder; the ladder's cost on stock rc1 (an off-topic candle query walks to
the floor) and `topk` awaiting upstream banded top-k; recall returns fewer or no results
until `gecko index rebuild` after an embedder or revision change (`doctor` warns); a belief
written while the model is unstaged has no embedding until rebuild; the first write pays
the one-time disk load; `auto_fetch` applies to recall, model fetch and rebuild only;
leftover `cache_dir/index/` can be deleted by hand. Remove the N40/N44 entries.
- [ ] **Step 2: CLAUDE.md.** Replace the Semantic index paragraph and the `upsert_many` /
`<db>.hnsw.lock` / `IndexDrift` convention with the native model: the embedding is derived
data written by `MemWriter` in the belief's transaction; rebuild is the recovery path;
`Embedder::is_ready` keeps downloads off the write path.
- [ ] **Step 3: Ledger.** Move T316b to Landed with its test names and
`just test-counts` output (quote the exact invocation); retire Deferred N40 and N44;
update the header's "next" line (N55).
- [ ] **Step 4: Gates.** `just pre-review`, `just pre-review-it`, `just pre-review-extra`
(cargo audit/deny after the dependency removals). Expected: all OK.
- [ ] **Step 5: Commit** `docs(t316b): limitations, CLAUDE.md, ledger`.
