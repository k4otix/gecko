# N20 — Watermark, lazy reconcile, and a direct `recall` tool — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A long-lived runtime's recall sees beliefs other processes wrote, by checking a cheap per-database watermark before each use of the index. Recall becomes a typed `Database` operation and an MCP tool.

**Architecture:**
- `mem-gecko` owns the watermark query: one `fetch` with query-local functions, in one read transaction.
- `gecko-runtime`'s `OpenIndex` caches the last reconciled watermark inside its reconciliation mutex. It reconciles when drift is raised or the watermark moved.
- `Database::recall` reuses `build_epistemic_writer` for present-state recall and a bare `MemWriter::without_index` for temporal recall.
- `gecko-mcp` adds a typed `recall` tool.

**Tech Stack:** Rust, TypeDB 3.15 (typedb-driver), tokio, rmcp, schemars, cargo-nextest.

**Spec:** `docs/superpowers/specs/2026-12-01-recall-watermark-design.md`. Read it first: the plan argues from it.

## Global Constraints

- The candle-free build is the dev path: `--no-default-features`. The CI suite is `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`.
- Gates before every commit, each checked by its own exit code:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`
  - the same clippy with `--features cyber`
- Live TypeDB runs on `127.0.0.1:1729` (admin/password). Never touch the database named `gecko`, and never stop a TypeDB this session did not start.
- Stage named paths only. Never run `git add -A <dir>`.
- All TQL values go through `Params`. Query text for the mem schema lives in `core/mem-gecko/src/tql.rs`.
- Comments are greenfield, with no plan or task tags. Every new pub item gets a one-sentence doc.
- Values pinned by the spec:
  - `MAX_RECALL_CHUNKS = 100`;
  - the default `max_chunks` is `8`;
  - the MCP source is `ProvenanceSource::Tool { name: "recall".into() }`;
  - the annotations are `read_only_hint = false, idempotent_hint = false, destructive_hint = false`;
  - result cap: `MAX_RESULT_BYTES`.
- Each test is watched failing before its code is written. A test that cannot fail first is labelled a regression test in its doc comment.

## Review Focus

1. **A write committed while a reconcile runs must not be cached as seen.** The watermark is read before the reconcile. Pinned in Task 3: `a_write_during_reconcile_is_caught_up_next_use`.
2. **A retrieval-event must not move the watermark.** Otherwise every recall reconciles. Pinned in Task 1: `a_recorded_recall_leaves_the_watermark`.
3. **A temporal recall must never open the index or load the model.** Pinned in Task 5: `a_temporal_recall_opens_no_index`, with an embedder that cannot build.
4. **A forged `actor` or `run_id` in MCP arguments is refused, not stripped.** Pinned in Task 6: `recall_refuses_a_forged_actor`.
5. **A watermark read failure must not lower drift or cache anything.** Pinned in Task 3: `a_watermark_read_error_fails_and_stays_due`.

---

### Task 1: The watermark query in mem-gecko

**Files:**
- Modify: `core/mem-gecko/src/tql.rs` (add `index_watermark_read`)
- Modify: `core/mem-gecko/src/writer/index.rs` (add `IndexWatermark`, `MemWriter::index_watermark`)
- Modify: `core/mem-gecko/src/writer/mod.rs`, `core/mem-gecko/src/lib.rs` (re-export `IndexWatermark`)
- Create: `core/mem-gecko/tests/writer_reader_integration/watermark.rs`; register it in `main.rs`
- Modify: `docs/refactor/TYPEDB-NOTES.md`

**Interfaces:**
- Produces:
  - `pub struct IndexWatermark { pub validity_rows: u64, pub closed_validity_rows: u64, pub episodes: u64, pub last_recorded_from: Option<DateTime>, pub last_recorded_to: Option<DateTime>, pub last_episode_ingest: Option<DateTime> }`, deriving `Debug, Clone, Copy, PartialEq, Eq`. Exported as `mem_gecko::IndexWatermark`.
  - `impl MemWriter { pub async fn index_watermark(&self) -> Result<IndexWatermark> }`.
  - `pub(crate) fn index_watermark_read() -> &'static str` in `tql.rs` (no params).

The live probe on 3.15.0 settled the query shape:
- A `with fun … return count($x);` / `return max($x);` per field.
- An outer `match let $one = 1;` with one `fetch` calling the six functions.
- It returns exactly one document on an empty database, with counts `0` and maxima `null`.
- A `[ match …; reduce … ]` fetch subquery is refused (`[FER20]`).

The query, as probed:

```
with fun wm-rows() -> integer: match $v isa belief-validity; return count($v);
with fun wm-closed() -> integer: match $v isa belief-validity, has recorded-to $rt; return count($v);
with fun wm-episodes() -> integer: match $e isa episode; not { $e isa retrieval-event; }; return count($e);
with fun wm-last-from() -> datetime: match $v isa belief-validity, has recorded-from $rf; return max($rf);
with fun wm-last-to() -> datetime: match $v isa belief-validity, has recorded-to $rt; return max($rt);
with fun wm-last-ingest() -> datetime: match $e isa episode, has ingest-time $it; not { $e isa retrieval-event; }; return max($it);
match let $one = 1;
fetch { "rows": wm-rows(), "closed": wm-closed(), "episodes": wm-episodes(), "last_from": wm-last-from(), "last_to": wm-last-to(), "last_ingest": wm-last-ingest() };
```

- [ ] **Step 1: Write the failing live tests** in `watermark.rs`, using `Fixture`, `ctx_at`, `belief`, `observe_as` from `support.rs`:
  - `an_empty_database_has_a_zero_watermark`: `fx.writer(None, None).index_watermark()` equals `IndexWatermark { validity_rows: 0, closed_validity_rows: 0, episodes: 0, last_recorded_from: None, last_recorded_to: None, last_episode_ingest: None }`.
  - `reading_twice_without_writes_is_stable`: two reads after one `assert_belief` are equal.
  - `each_indexed_write_moves_the_watermark`: take a watermark before and after each of `assert_belief`, `supersede` (`SupersedeMode` as the existing supersede tests use), `retract`, and `observe` (via `observe_as`). Assert `after != before` each time. Also assert `closed_validity_rows` grew after `supersede` and after `retract`.
  - `a_recorded_recall_leaves_the_watermark`:
    - set up a writer built as in `recall.rs`'s indexed tests, with `StubEmbedder`, `StubIndex::with(vec![(belief_id, 0.9)])` and `.with_retrieval_provenance(true)`;
    - recall once, and assert a retrieval-event exists (`fx.raw_fetch("match $r isa retrieval-event; fetch { \"id\": $r.concept-id };")` is non-empty);
    - the watermark is unchanged across the recall.
  - `a_recreated_database_with_equal_counts_differs`:
    - write one belief at `ctx_at("u", dt("2026-01-01T00:00:00Z"))` and take watermark A;
    - `fx.drop_db()`, then a new `Fixture` with the same name. If `Fixture` cannot reuse a name, add `Fixture::named(name)` to `support.rs`;
    - write one belief at a later `ctx_at` and take watermark B;
    - the counts are equal and `A != B`.
- [ ] **Step 2:** Run `cargo nextest run -p mem-gecko --no-default-features --test writer_reader_integration watermark -j 1`. Expected: compile failure (`index_watermark` not found).
- [ ] **Step 3: Implement** `index_watermark_read` and `MemWriter::index_watermark`.
  - Read through `self.graph.read(tql::index_watermark_read(), &[], &[])`.
  - Exactly one document is expected; any other count is `EpistemicError::Storage`, naming the count.
  - Write two strict private parsers in `index.rs`, because the existing helpers are lenient (`dt_field` returns `None` for a malformed value, and there is no integer helper):
    - `fn count_field(d: &Value, key: &str) -> Result<u64>`: a missing or non-`u64` value is `Storage`, naming the key.
    - `fn max_field(d: &Value, key: &str) -> Result<Option<DateTime>>`: `null` is `None`, a parsable datetime is `Some`, and anything else (missing, malformed) is `Storage`.
- [ ] **Step 4:** Rerun the step 2 command. Expected: PASS.
- [ ] **Step 5:** Add a `TYPEDB-NOTES.md` entry:
  - "A read can compute several aggregates in one transaction with query-local functions." Include the shape above.
  - "On zero matching rows, `count` returns 0 and `max` returns `null` inside `fetch`, and the outer `match let $one = 1;` still yields one document."
  - "A `[ match …; reduce …; ]` fetch subquery is refused with `[FER20]`. Observed on 3.15.0, 2026-12-01."
- [ ] **Step 6:** Gates, then commit:
  ```bash
  git add core/mem-gecko/src/tql.rs core/mem-gecko/src/writer/index.rs core/mem-gecko/src/writer/mod.rs core/mem-gecko/src/lib.rs core/mem-gecko/tests/writer_reader_integration/watermark.rs core/mem-gecko/tests/writer_reader_integration/main.rs core/mem-gecko/tests/writer_reader_integration/support.rs docs/refactor/TYPEDB-NOTES.md
  git commit -m "mem-gecko: a belief-tier watermark read in one transaction"
  ```

### Task 2: Fallback recall returns belief text

**Files:**
- Modify: `core/mem-gecko/src/tql.rs:1103` (`select_for_context_read` also fetches `"title": $b.title`)
- Modify: `core/mem-gecko/src/writer/reader.rs:68-84, 258-271`
- Test: `core/mem-gecko/tests/writer_reader_integration/recall.rs`

**Interfaces:**
- Keeps: `pub async fn select_for_context(&self, agent: &ActorId, now: DateTime) -> Result<Vec<(MemId, f64)>>`, unchanged.
- Adds (private): `async fn scored_for_context(&self, agent: &ActorId, now: DateTime) -> Result<Vec<(MemId, String, f64)>>`. Both `select_for_context` and `recall_fallback` call it.

- [ ] **Step 1: Write the failing test.** In `recall_falls_back_when_no_index`, also assert `chunks.iter().find(|c| c.id == b).unwrap().text == "recent salient belief"`.
- [ ] **Step 2:** Run `cargo nextest run -p mem-gecko --no-default-features --test writer_reader_integration recall_falls_back_when_no_index -j 1`. Expected: FAIL (`""` ≠ the title).
- [ ] **Step 3: Implement** the helper and the extra fetch key. A belief with no title gives `""`, using `str_field`'s existing behaviour.
- [ ] **Step 4:** Rerun, plus `fixture_functions`. Expected: PASS.
- [ ] **Step 5:** Gates, then commit: `mem-gecko: fallback recall returns each belief's text`.

### Task 3: Watermark-triggered reconcile in `OpenIndex`

**Files:**
- Modify: `gecko-runtime/src/ops/resources.rs:59-61, 112-154` (the field and the method, plus its doc comment, which drops the "does not see another process's write" paragraph)
- Modify: `gecko-runtime/src/ops/mod.rs:203` (`build_epistemic_writer`), the test call site at `mod.rs:785`, and the test helper at `resources.rs:997`
- Test: `gecko-runtime/src/ops/mod.rs` tests (`OneBeliefGraph`) and `resources.rs` tests

**Interfaces:**
- Consumes: `mem_gecko::IndexWatermark`, `MemWriter::index_watermark()` (Task 1).
- Produces: the replacement for `reconcile_if_drifted`:
  ```rust
  pub(crate) async fn reconcile_if_stale<W, WF, R, RF>(&self, watermark: W, reconcile: R) -> Result<(), RuntimeError>
  where W: FnOnce() -> WF, WF: Future<Output = Result<IndexWatermark, RuntimeError>>,
        R: FnOnce() -> RF, RF: Future<Output = Result<(), RuntimeError>>;
  ```
  The field becomes `reconciling: tokio::sync::Mutex<Option<IndexWatermark>>`, with `None` on construction.

Algorithm, under the lock, keeping today's drift and supersede logic verbatim:

```
current = watermark().await?         // error: return before touching drift or the cache
drifted = <today's superseded/take logic>
if !drifted && cached == Some(current) { return Ok(()) }
match reconcile().await {
  Ok(()) if !self.drift.is_raised() => { *cached = Some(current); Ok(()) }
  Ok(())                            => Ok(())                     // failures raised drift; cache untouched
  Err(e)                            => { self.drift.raise(); Err(e) }
}
```

Read the watermark before taking the drift flag. A read error then returns with the flag untouched, and nothing is lowered.

- [ ] **Step 1: Write the failing tests.**
  - `OneBeliefGraph` changes:
    - Add a `watermark: Mutex<serde_json::Value>` field, starting as the empty-database document.
    - Check for `wm-rows` **first** in `read`, before the `query.contains("isa belief")` branch, because the watermark query contains `isa belief-validity`. That branch returns `vec![watermark]`.
    - Count watermark reads in their own `watermark_reads` counter, so `reads` keeps meaning enumeration reads.
    - Add a `fail_watermark: AtomicBool` that fails only the watermark read.
    - Make `fail` fail every read, the watermark read included, as now.
  - Update `the_index_is_reconciled_only_while_it_may_be_out_of_step`:
    - With `fail = true`, `writer()` now fails at the watermark read, before any enumeration. Replace `assert!(failed_reads >= 1)` with an assertion on `watermark_reads >= 1`, and keep `failed_reads` as the enumeration baseline, which is `0`.
    - Where it asserts "a warm run reads no graph", it now asserts no enumeration reads were added and exactly one watermark read was.
  - Add in `ops/mod.rs` tests:
    - `a_moved_watermark_reconciles_once_then_caches`: warm the handle, set `"rows": 1`, then call `writer()` twice. Enumeration reads go up by 2 (one reconcile), then by 0.
    - `a_reconcile_with_failures_does_not_cache`. `build_epistemic_writer` takes its embedder from `inner.resources`, so build the call by hand as the `LateEmbedder` test does (`ops/mod.rs:771-790`), passing a watermark closure that returns a fixed `IndexWatermark` W:
      - with `ready=false`, reconcile; drift is raised;
      - call `open.drift.take()`, so only the cache can decide;
      - the next call still reconciles, because W was not cached. Count it with the test's own `ran` flag or the enumeration reads;
      - set `ready=true`, reconcile, then a further call with W does not reconcile.
    - `a_write_during_reconcile_is_caught_up_next_use`:
      - make the double's belief read set the watermark to `"rows": 2` as a side effect, simulating a commit mid-enumeration;
      - after that reconcile, the next `writer()` reconciles again;
      - the one after does not.
    - `a_watermark_read_error_fails_and_stays_due`:
      - set `fail_watermark`; `writer()` is `Err`, and `open.drift` is unchanged (raised stays raised, lowered stays lowered);
      - clear the failure and move the watermark; the next call reconciles.
  - Update `resources.rs`'s `reconciles` helper to call `reconcile_if_stale` with a watermark closure returning a fixed `IndexWatermark`. The superseded-handle tests keep their assertions.
- [ ] **Step 2:** Run `cargo nextest run -p gecko-runtime --no-default-features -j 1 reconcil watermark superseded`. Expected: compile failure, then FAIL on the new assertions. `reconcil` also matches "reconciliation".
- [ ] **Step 3: Implement** `reconcile_if_stale`. Delete `reconcile_if_drifted`.
  - In `build_epistemic_writer`, pass `|| async { writer.index_watermark().await.map_err(|e| inner.epistemic_error(e, Some("reading the index watermark"))) }`.
  - Inside `reconcile_if_stale`, when it decides to reconcile, emit `debug!(previous = ?cached, current = ?current, drifted, "reconciling the semantic index")`. The `info!` in `build_epistemic_writer` cannot see the cache.
  - Update the `build_epistemic_writer` doc: reconciled "before it serves a recall, whenever the database's watermark has moved since, and whenever an update to it has failed".
- [ ] **Step 4:** Rerun, then all `gecko-runtime` unit tests: `cargo nextest run -p gecko-runtime --no-default-features -j 1`. Expected: PASS.
- [ ] **Step 5:** Gates, then commit: `gecko-runtime: reconcile an open index when its database's watermark moves`.

### Task 4: Recall input constants and the `InvalidInput` error arm

**Files:**
- Modify: `core/gecko-engine/src/sandbox/mem_host.rs:465` (`DEFAULT_RECALL_MAX_CHUNKS` becomes `pub`)
- Modify: `gecko-runtime/src/lib.rs:119-133` (`epistemic_error`)
- Test: `gecko-runtime/src/lib.rs` tests

**Interfaces:**
- Produces:
  - `gecko_engine::sandbox::mem_host::DEFAULT_RECALL_MAX_CHUNKS: usize = 8`, now `pub`;
  - `epistemic_error` maps `EpistemicError::InvalidInput(m)` to `RuntimeError::InvalidInput { field: "input".into(), message: m }`.

- [ ] **Step 1: Write the failing test** `an_epistemic_invalid_input_is_invalid_input`: `rt.inner.epistemic_error(EpistemicError::InvalidInput("bad".into()), None)` has `code() == ErrorCode::InvalidInput`.
- [ ] **Step 2:** Run it. Expected: FAIL (`StorageError`).
- [ ] **Step 3: Implement** the arm, and make the constant `pub`. The arm also reclassifies the few other paths that can surface `EpistemicError::InvalidInput` (`ops/sync.rs:437,464`, and a non-`fetch` read inside a reconcile, `graph_store.rs:331`). That is intended: each is a refused input, not a storage fault. Run the `gecko-runtime` suite to confirm no existing test pinned `STORAGE_ERROR` there, and update any that did.
- [ ] **Step 4:** Rerun, plus `cargo nextest run -p gecko-engine --no-default-features -j 1 recall`. Expected: PASS.
- [ ] **Step 5:** Gates, then commit: `gecko-runtime: an epistemic InvalidInput is INVALID_INPUT`.

### Task 5: `Database::recall`

**Files:**
- Create: `gecko-runtime/src/ops/recall.rs`
- Modify: `gecko-runtime/src/ops/mod.rs` (`pub mod recall;`), `gecko-runtime/src/lib.rs` (re-exports, including `pub use gecko_extension_api::ProvenanceSource;` so `gecko-mcp` can name it)
- Modify: the `server_and_read_ops_never_assemble_extensions` test (`lib.rs:467`)
- Create: `gecko-runtime/tests/recall_test.rs` (live)

**Interfaces:**
- Consumes: `build_epistemic_writer(store, inner, BeliefEdgeRegistry::default(), &name)`, which now runs `reconcile_if_stale` (Task 3); `DEFAULT_RECALL_MAX_CHUNKS` (Task 4).
- Produces, re-exported from `gecko_runtime`:
  ```rust
  pub const MAX_RECALL_CHUNKS: usize = 100;
  pub struct RecallOpts { pub text: Option<String>, pub as_of: Option<chrono::DateTime<Utc>>,
                          pub known_at: Option<chrono::DateTime<Utc>>,
                          pub max_chunks: Option<NonZeroUsize>, pub source: ProvenanceSource }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct RecallChunk { pub id: String, pub text: String, pub score: f32 }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct RecallOutcome { pub database: String, pub actor: String, pub run_id: String,
                             pub temporal: bool, pub chunks: Vec<RecallChunk> }
  impl Database { pub async fn recall(&self, opts: RecallOpts) -> Result<RecallOutcome, RuntimeError>; }
  ```
  `RecallChunk.score` uses the type `Chunk.score` already has. `run_id` is the minted `RunContext`'s id. It is one field beyond the spec's DTO, so a client can find a recorded retrieval-event. Its doc says a `doc-run` with that id exists only when the recall recorded a retrieval: an index-seeded recall with recording on and at least one hit.

Order inside `recall`, so validation and the temporal bypass happen before any I/O:
1. Resolve `max_chunks` (default `DEFAULT_RECALL_MAX_CHUNKS`). If it is over `MAX_RECALL_CHUNKS`, return `InvalidInput { field: "max_chunks", message: "max_chunks must be at most 100, got {n}" }`.
2. `temporal = as_of.is_some() || known_at.is_some()`. If not temporal, `text` must be `Some` and non-empty after `trim()`. Otherwise return `InvalidInput { field: "text", message: "text is required for a present-state recall and must not be blank" }`. When temporal, ignore `text`, and pass `text.unwrap_or_default()` into `RecallQuery`.
3. `let mut db = self.inner.router(&self.name);` then `graph_handle()` and `RouterGraphStore::from_handle`, as `run_playbook` does. Map the error with `self.inner.db_error(e, Some("recalling"))`.
4. For a temporal recall, use `Arc::new(MemWriter::without_index(store))`. Otherwise use `build_epistemic_writer(store.clone(), &self.inner, BeliefEdgeRegistry::default(), &self.name).await?.0`. Do not call `extensions()`, `belief_edges()` or `require_multi_thread_runtime()`.
5. `RunContext::new(ActorId::new(self.actor.as_str()), opts.source, Utc::now())`, then `EpistemicReader::recall`. Map errors with `self.inner.epistemic_error(e, Some("recalling"))`. If the store recorded a lost server, prefer `self.inner.lost_server`'s shape. A `concept_id` is not applicable here, so add a small `take_unreachable` check mirroring it.

- [ ] **Step 1: Write the failing unit tests** in `recall.rs` (`#[cfg(test)]`), using `runtime_at("127.0.0.1:1", cfg)` so any I/O would fail with `TypeDbUnreachable`. Validation must therefore come first:
  - `blank_text_is_refused_by_name`: `text: Some("  ")`, not temporal, gives `InvalidInput` with `field == "text"`. So does `text: None`.
  - `max_chunks_over_the_ceiling_is_refused`: `NonZeroUsize::new(101)` gives `field == "max_chunks"`.
  - Extend `server_and_read_ops_never_assemble_extensions` with a `recall` (temporal, so it needs no index). Its error must not be an extension or config error.
- [ ] **Step 2: Write the failing live tests** in `gecko-runtime/tests/recall_test.rs`. Follow `index_lock_test.rs`: a `unique()` db name, schema init through the runtime, and the db deleted at the end.
  - Write beliefs with a playbook run, as `index_lock_test.rs` does: a bundle with a `mem.derive` playbook synced, then `run_playbook`.
  - If a test writes through `MemWriter` directly instead, the belief's owner must equal the handle's actor (default `system`). Otherwise the visibility gate hides it.
  - The tests:
  - `a_present_recall_finds_a_belief`: stub embedder and index enabled. Write one belief "the sky is blue", then `recall(text: "sky")` returns a chunk whose `text` is the belief's.
  - `a_temporal_recall_opens_no_index`:
    - config with `semantic_index.enabled = true` and `embedder = "no-such"`. That is `CONFIG_ERROR` in every build, whatever the `real-embedder` feature;
    - a recall with `as_of: Some(now)` and `text: Some("")` succeeds;
    - no `<db>.hnsw` and no `<db>.hnsw.lock` exist in the index dir afterwards.
  - `an_unusable_embedder_fails_a_present_recall`: the same config, with `text: Some("sky")`, is `Err` with `code() == ErrorCode::ConfigError`.
  - `an_unfetched_model_fails_a_present_recall`:
    - `#[cfg(feature = "real-embedder")]`, so it runs in default-feature and Tier-3 builds, not in candle-free CI;
    - `embedder = "candle"`, `auto_fetch = false`, and an empty model directory;
    - after writing one belief, `recall(text: "sky")` is `Err` with `code() == ErrorCode::StorageError` and a message containing `gecko model fetch`.
    - If the candle embedder fails at build rather than at `embed_query`, accept the code it gives, provided the message names `gecko model fetch`, and record which in the step's ruling.
  - `a_missing_database_fails_as_query_does`: `recall` on a never-created name returns the same `code()` as `query("match $x isa entity; fetch {};", default)` on that name.
  - `a_recall_sees_a_write_from_another_runtime`: the gap this item closes.
    - Runtime A, indexed, recalls once, which warms and locks the index.
    - Runtime B, with its own `GeckoRuntime` on the same config, writes a belief "the grass is green".
    - Runtime A's `recall(text: "grass")` returns it.
    - This must fail before Task 3. Verify by checking out Task 3's parent once, or keep the step note that it was watched failing with `reconcile_if_stale` stubbed to skip the watermark.
- [ ] **Step 3:** Run `cargo nextest run -p gecko-runtime --no-default-features -j 1 recall never_assemble`, then `cargo nextest run -p gecko-runtime --no-default-features --test recall_test -j 1`. Expected: compile failure, then FAIL.
- [ ] **Step 4: Implement** `ops/recall.rs` per the order above. Accepted, and noted in a comment on `recall`: with the index enabled, a present-state recall on a missing database opens and locks `<db>.hnsw` before the watermark read fails, as a `run` does today.
- [ ] **Step 5:** Rerun both commands, and the gated test once with `cargo nextest run -p gecko-runtime --test recall_test -j 1 unfetched` (default features). Expected: PASS.
- [ ] **Step 6:** Gates, then commit: `gecko-runtime: Database::recall, with temporal recall bypassing the index`.

### Task 6: The MCP `recall` tool

**Files:**
- Modify: `gecko-mcp/Cargo.toml` (add `chrono = { workspace = true }`)
- Modify: `gecko-mcp/src/server.rs` (`RecallInput`, the tool, `instructions()`, the doc on `GeckoMcp::new`)
- Modify: `gecko-mcp/src/result.rs` (`recall_result`)
- Test: `gecko-mcp/tests/server_test.rs`, `gecko-mcp/tests/stdio_test.rs`, and unit tests in `result.rs`

**Interfaces:**
- Consumes: `Database::recall`, `RecallOpts`, `RecallOutcome`, `MAX_RECALL_CHUNKS` (Task 5).
- Produces:
  - `pub(crate) struct RecallInput { text: Option<String>, as_of: Option<String>, known_at: Option<String>, max_chunks: Option<NonZeroUsize> }` with `#[serde(deny_unknown_fields)]` and `#[schemars(range(min = 1, max = MAX_RECALL_CHUNKS))]` on `max_chunks`. Doc comments as in the spec's `RecallInput` block.
  - `pub(crate) fn recall_result(outcome: &RecallOutcome) -> CallToolResult`. Over `MAX_RESULT_BYTES` it returns `InvalidInput { field: "max_chunks", message: "the recall result is {n} bytes, over the {MAX_RESULT_BYTES}-byte result limit; lower max_chunks" }`.

The tool:
- `#[tool(input_schema = schema_for_type::<RecallInput>(), annotations(read_only_hint = false, idempotent_hint = false, destructive_hint = false))]`. Its doc says: "Recalls beliefs relevant to `text`, or, with `as_of`/`known_at`, what was believed at that time (text does not rank a temporal recall). With retrieval recording on, it records the recall in the graph."
- Parse `as_of`/`known_at` with `chrono::DateTime::parse_from_rfc3339`. On failure, return `InvalidInput` naming that field.
- `source: ProvenanceSource::Tool { name: "recall".into() }`.
- No run permit. Always routed, with no `ToolPolicy` flag.
- `instructions()` gains: "`recall` retrieves beliefs by text, or as of a past time."

- [ ] **Step 1: Write the failing tests** in `server_test.rs` (offline: the server is pointed at an unreachable address as the existing tests do):
  - Add `"recall"` to every tool-name assertion:
    - `the_default_policy_lists_status_and_run`, which expects `{"recall", "run", "status"}`; rename it `the_default_policy_lists_recall_run_and_status`;
    - `allow_query_lists_query` and `sync_roots_list_sync` (`server_test.rs:110,122`);
    - both sets in `each_policy_lists_its_tools_over_stdio` (`stdio_test.rs:310-314`).
  - `recall_refuses_a_forged_actor`: `{"text": "x", "actor": "root"}` gives an `isError` body with code `INVALID_INPUT`.
  - `recall_refuses_zero_max_chunks`: `{"text": "x", "max_chunks": 0}` gives `INVALID_INPUT`.
  - `recall_refuses_a_malformed_as_of`: `{"as_of": "yesterday"}` gives `INVALID_INPUT` whose `field` is `as_of`.
  - `the_recall_schema_carries_its_range`: the listed schema's `max_chunks` has `maximum == 100`.
  - `recall_annotations_say_it_may_write`: `read_only_hint == Some(false)` and `destructive_hint == Some(false)`.
  - `recall_does_not_wait_for_a_run_permit`:
    - hold every permit from `run_permits()`;
    - a recall with `{"text": ""}` returns (with `INVALID_INPUT`) within 2 s;
    - this proves no permit is taken, since validation returns before any I/O.
  - In `result.rs` tests, `an_oversized_recall_is_invalid_input_on_max_chunks`: build a `RecallOutcome` whose chunks exceed `MAX_RESULT_BYTES`, then check the code and `field == "max_chunks"`.
- [ ] **Step 2:** Run `cargo nextest run -p gecko-mcp --no-default-features -j 1`, then `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber --test stdio_test -j 1`. The stdio test needs the `stdio` feature, so neither the first command nor the workspace suite runs it. Expected: FAIL.
- [ ] **Step 3: Implement** the tool, the input and the adapter.
- [ ] **Step 4:** Rerun both commands. Expected: PASS.
- [ ] **Step 5:** Gates, then commit: `gecko-mcp: a recall tool`.

### Task 7: End to end over MCP beside the CLI; docs; ledger

**Files:**
- Modify: `gecko-bin/tests/mcp_cli_concurrent_test.rs`
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (the passages around lines 345-378 that say "until the per-database watermark lands", and "A write another process makes … is not seen at all")
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (move N20 to "Landed since the review", naming the spec and the pinning tests)
- Modify: `README.md` (the MCP section)

**Interfaces:**
- Consumes: the `recall` tool (Task 6). Add two helpers beside `run`:
  - `recall(client, args: Value) -> CallToolResult`;
  - `recalled_texts(result: &CallToolResult) -> Vec<String>`. It asserts `is_error != Some(true)` and returns `structured_content["chunks"][*]["text"]`. The existing `success()` checks `execution.success`, which a recall body lacks.

- [ ] **Step 1: Write the failing tests:**
  - `an_mcp_recall_sees_a_cli_run_without_a_restart`:
    - `setup`, `serve`, and `run(&client, "playbooks/first")`;
    - a recall with `{"text": "second claim"}` does not contain "second claim" yet. This also warms the index;
    - the CLI `gecko run playbooks/second` succeeds;
    - a recall with `{"text": "second claim"}` returns a chunk whose `text == "second claim"`.
  - `an_mcp_recall_records_a_tool_retrieval`:
    - use `Rig::with("")`. `record_provenance()` defaults to `enabled`, which the rig sets, so recording is already on;
    - run `first`, then recall `"first claim"`;
    - a live fetch finds a `retrieval-event` whose `source-link (memory: $re, origin: $run)` has `origin-kind == "tool"`, where `$run isa doc-run, has run-id` equals the body's `run_id` (`retrieval_event_ops`, `tql.rs:942`).
- [ ] **Step 2:** Run `cargo nextest run -p gecko-bin --no-default-features --test mcp_cli_concurrent_test -j 1`. Expected: the first test passes only with Tasks 3-6 in place. If it was written after them, label it a regression test and rely on Task 5's `a_recall_sees_a_write_from_another_runtime` as the watched failure.
- [ ] **Step 3: Docs.**
  - `KNOWN-LIMITATIONS.md`: replace the watermark-pending sentences. The new text says:
    - the holder now sees other processes' writes at its next recall or run;
    - the accepted costs are a reconcile (no embeds) after the holder's own writes, and world time passing not moving the watermark;
    - a present-state recall with an unusable embedder fails with its typed error.
  - `README.md`, "Use GECKO from an MCP client" (around line 127): list `recall` with the other tools.
  - Ledger: move the N20 row. Name `2026-12-01-recall-watermark-design.md` and the pinning tests from Tasks 1, 3, 5, 6 and 7.
- [ ] **Step 4:** Full suite: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`. Expected: all pass.
- [ ] **Step 5:** Gates, then commit: `N20: MCP recall sees CLI writes; docs and ledger`.
