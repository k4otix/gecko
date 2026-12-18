# T316b: Native TypeDB vector recall and HNSW sidecar removal

Ledger row: **T316b** in [`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md). Prior
work: **T316a** (#165: TypeDB `3.16.0-rc1`, `GraphValue::Vector`, zero-norm refusal), the
2026-12-09 spike (`.worktrees/t316-spike`, `spikes/T316-REPORT.md`) and its follow-up
(`.worktrees/t316-followup`, commit `c1431a2`: `core/mem-gecko/src/typedb_recall.rs`,
`Params::vector`, `GraphReader::read_until`, `tests/typedb_recall_integration.rs`).

## Intent

Present-state semantic recall moves into TypeDB 3.16's native vector search, and the
in-process HNSW sidecar is deleted whole. A belief's embedding becomes a graph attribute
written in the belief's own transaction, so a healthy write is searchable the moment it
commits, in every process (CLI, MCP, `gecko-server`), with no lock file, snapshot,
watermark or drift flag. This lands before Stage 4 so Studio builds on the simpler
substrate, and it retires Deferred **N40** and **N44**, which exist only because of the
sidecar.

## Goals

- `belief` owns `belief-embedding` (`vector(1024, "float32") @index(hnsw:cosine)`) and
  `embedding-model` (string), each `@card(0..1)`, always written and deleted together.
- Present-state recall runs in one read transaction: search, `gate($b, $aid, $now)` and
  `retrieval-score($b, $now)` together, so every returned row has already been gated.
- Ordering is unchanged from main: rank (retrieval score × recency decay) descending,
  then similarity descending, then id ascending.
- Zero HNSW sidecar code and no `.hnsw`/`.hnsw.lock` files remain.
- An explicit rebuild pass re-embeds beliefs whose embedding is missing or from another
  model, and prunes embeddings from beliefs no longer live (invariant 8: the embedding is
  derived, rebuildable data, never a source of truth).
- `just pre-review` and `just pre-review-it` are green; `gecko-server/openapi.json` is
  regenerated and committed.

## Non-goals

- As-of / known-at recall: it stays on the non-vector temporal path (`recall_as_of`,
  `believed_at`, `believed_as_of`), which never touches embeddings.
- A `gecko-server` or MCP route for rebuild. The surface is the CLI and the runtime.
- In-place migration of existing databases (**D-ALPHA**): a database gains the new
  attributes when its schema is re-applied, and `gecko index rebuild` fills them.
- Upstream TypeDB patches (A1/A2/A10/A19, banded top-k). `topk` mode is shipped ready for
  them, but stays non-default.
- Renaming the `gecko-semantic-index` crate. It keeps the embedders and `fetch`.
  `validate_vector` moves to `gecko-extension-api::semantic`, next to `Embedder`, with its
  unit and property tests. `mem-gecko` calls it on the write path, and its only
  production dependency is `gecko-extension-api`. `gecko-semantic-index` must not become
  one, since it would pull `ureq`/`sha2`/`fs2` into the substrate.

## Anti-goals

- A refused write (precheck, entrenchment, visibility, edge/schema checks) must not pay
  for an embedding or trigger a lazy model load.
- An embedder failure must never fail or roll back a belief write.
- No drift tracking, reconciliation or watermark comes back in another form. A stateless
  count of beliefs that need re-embedding, computed on demand (`doctor`,
  `gecko index rebuild --dry-run`), is not drift tracking.
- A belief write never triggers a model download.
- Recall never falls back to recency/salience because embeddings are missing: semantic
  recall only returns results matched to the query text.
- Recall must never return a belief whose vector came from a model other than the
  configured one.

## Constraints (TypeDB 3.16.0-rc1, verified in T316a or the spike)

- A vector attribute must declare `@index(hnsw:cosine)` (`[SVL63]`) and has a fixed width.
- There is no vector literal (`TQL03`). Vectors arrive only through a `given` stage.
- A zero-norm query vector is refused (`COR33`), but a zero-norm stored vector is
  accepted and never retrievable. `validate_vector` keeps refusing zero-norm and
  non-finite vectors at write time.
- `cosine_similarity_search(attr, $q, threshold)` is threshold-only. Stock rc1 has no
  similarity-ordered, limit-driven search, and its planner costs a plain
  `has belief-embedding $e` join as an O(N) scan. The query must start from the search.
- Unverified, so the plan's first task measures them live and records the result in
  `TYPEDB-NOTES.md`: whether `update $b has belief-embedding == $v` works on an indexed
  vector attribute or needs delete + insert; that deleting a vector attribute removes it
  from search; and that re-applying the schema adds the two attributes to a database
  that already holds beliefs.

## Approaches

The ledger fixed the destination (native recall, sidecar deleted). The design choices
were made one at a time:

1. **When the embedding is written.**
   - *Inside the belief's write transaction (chosen).* The vector is computed before the
     transaction opens and committed with the belief. With no drift window, all drift
     machinery is deleted.
   - *Post-commit, as today.* A belief can sit unsearchable until something notices, so
     drift tracking has to survive. Rejected.
2. **How many gated rows the ladder collects before ranking.**
   - *k (chosen).* Stop at the first rung yielding ≥ k gated rows, rank that rung's whole
     pool, return the first k.
   - *4×k (today's over-fetch).* This was a buffer against post-search gating, which no
     longer exists. On bge-large it drives most queries down to the floor rung,
     multiplying gate work, and lets weak, high-salience matches evict strong ones.
     Rejected.
3. **Telling one model's vectors from another's at the same width.**
   - *`embedding-model` on `belief`, filtered at recall (chosen).* Recall skips
     mismatched vectors, and rebuild re-embeds only what is missing or mismatched.
   - *Rebuild-only (`--force` after a model change).* This is simpler, but recall would
     silently mix vector spaces until someone remembers. Rejected.
4. **Recall query shape.** `ladder` (default, stock 3.16) and `topk` (one
   `sort $s desc; limit k;` query, exact on rc1 but gating every match above the floor
   until upstream banded top-k lands) both ship. `topk` stays behind config.
5. **Recall when few beliefs carry the current model's embedding.**
   - *A stateless count in `doctor` and `rebuild --dry-run`, no recall change (chosen).*
   - *Fall back to recency/salience.* This breaks the rule that semantic recall matches
     the query text, and it stops triggering once a single belief has the new model.
     Rejected.
   - *Silent, documented only.* Rejected: `doctor` loses its index check, and this would
     be its natural replacement.
6. **A cold model on the write path.**
   - *Never download on a write: `Embedder::is_ready`, skip with a warning (chosen).*
   - *A time budget on the embed.* This brings back abandonable blocking tasks and
     timing-sensitive tests. Rejected.
   - *Accept and document.* A 1.3 GB download inside a write would time out the caller
     and lose the belief. Rejected.

## Decisions

### Schema (`core/mem-gecko/schema/mem_types.tql`)

```
attribute belief-embedding @doc("…"), value vector(1024, "float32") @index(hnsw:cosine);
attribute embedding-model @doc("…"), value string;
belief owns belief-embedding @card(0..1), owns embedding-model @card(0..1);
```

Both carry a one-sentence greenfield `@doc`. The width is 1024 for every embedder:
`StubEmbedder`'s runtime and default width moves from 384 to 1024
(`embedder.rs` `default_dim`, `resources.rs` stub construction), so one schema serves stub
and candle, and a database switches embedder through a rebuild without being dropped.
Live-TypeDB tests that write 3-, 4- or 64-dim vectors (`memory_oracle/recall.rs`,
`bitemporal_api_test.rs`, `semantic_index_integration.rs`, `belief_edge_integration.rs`,
`mem_recall_e2e_test.rs`, `resources.rs` tests and others) move to 1024. Pure in-memory
unit tests of the embedder may keep small widths.

### Write path

- `embedding-model` is written only together with `belief-embedding`, and deleted only
  together with it.
- Order for every embedding write: validation first (`precheck_assert`, `plan_supersede`,
  `domain_edge_relations`, `BoundEdgeWriter` edge/schema checks), then
  `embed_document` on `tokio::task::spawn_blocking`, then `validate_vector`, then the
  write transaction. No transaction or single-writer gate is held during embedding or a
  lazy model load. A dropped caller or timed-out playbook mid-embed commits nothing.
- **No download on the write path.** `Embedder` gains `is_ready(&self) -> bool` (default
  `true`). `CandleEmbedder` returns `true` when the model is already loaded or staged
  locally (`fetch::is_cached(&self.model_dir)`, checked after the cheap loaded check).
  `is_cached` touches the filesystem, so the write path calls `is_ready` inside the same
  `spawn_blocking` task, immediately before `embed_document`, and never from async
  code. When it is `false`, the task skips embedding and returns no vector, with a
  warning. A
  staged model is still loaded from disk (an mmap) on the first write in a process, and
  that one-time cost is accepted. `auto_fetch = true` applies only to recall,
  `gecko model fetch` and rebuild, never to a belief write.
- If the embedder is disabled or not ready, errors, panics (`JoinError`) or returns a vector
  `validate_vector` refuses, a warning is logged and the belief commits without either
  attribute. There is no other consequence, and rebuild fills it in later.
- `assert_belief` skips embedding when `valid_to <= clock.now()`, since an already-ended
  belief is never present-state. This is only an optimization. The write stamp can land
  up to 1µs past `clock.now()`, so a belief ending in that gap still gets an embedding,
  which is harmless: `gate` filters it and rebuild prunes it.
- `supersede`: the new belief gets an embedding as above. A `Correction` with
  `inherit: true` attaches the embedding to the new belief without pre-reading the old
  one's rows: `gate` filters an expired belief, and rebuild prunes it.
- Retract and immediate supersede delete the old belief's `belief-embedding` and
  `embedding-model` in the same transaction, which keeps search O(live). In
  `tql::supersession_ops`, the pair's delete op is placed after the truncate and close
  ops. `Correction` and `DowngradedCorrection` delete unconditionally (when the pair is
  present). `WorldChange` deletes only when, after those ops, the old belief has no
  open-recorded `belief-validity` row still running at the batch's own write stamp
  `$now`:
  `not { $v isa belief-validity, links (subject: $o); not { $v has recorded-to $rt; }; not { $v has valid-to $vt; $vt <= $now; }; };`.
  The guard is TypeQL against the stamp, not Rust against `clock.now()` before the write
  (they can disagree by the stamper's monotonic tick) and not a bare `$eff <= $now`
  (which misreads a belief holding an ended `[t0, t1)` plus the future `[eff, open)` the
  world change closes). A future-effective world change therefore keeps the old belief's
  embedding until it takes effect (OP-4); `gate` excludes the old belief once it does,
  and rebuild prunes it. The post-commit `keep_old`/`index_from` logic in
  `writer/beliefs.rs` is deleted.

### Recall (`core/mem-gecko`)

- Port `typedb_recall.rs`, `Params::vector` and `GraphReader::read_until` from `c1431a2`,
  with one change to `read_until`: in `c1431a2` it stops when `docs.len() >= min_rows`
  (raw rows), but one belief can yield several rows. The ported version stops on the
  count of distinct `"id"` values instead, so a rung stops only with ≥ k distinct beliefs.
  The query starts with `cosine_similarity_search`, binds `$b` by `has belief-embedding $e`,
  then adds `has embedding-model == $model` (a `given` string param), `gate`,
  `retrieval-score`, and fetches id, title, act, last-access and similarity.
- **ladder** (default): rungs 0.80 down to the floor in steps of 0.05, then the floor
  itself, all in one read transaction (one snapshot), stopping at the first rung with
  ≥ k distinct gated beliefs. The rung's whole pool is ranked by rank (act × decay,
  as `recall_indexed` computes it today) desc, then similarity desc, then id asc, and
  truncated to k. A belief matching several rows keeps its best rank, as today.
- **topk**: one query with `sort $s desc; limit k;` over the floor, then the same
  rank → similarity → id ordering of those k.
- A non-finite or missing similarity on a returned row is a `Storage` error (it cannot
  come from a well-formed answer); `finite_similarity` still clamps to `[-1, 1]`.
- Retrieval provenance records only the returned chunks, as today.
- With `[semantic_index] enabled = false`, present-state recall uses the non-vector
  fallback (`recall_fallback`), unchanged.

### Configuration (`gecko-runtime/src/config.rs`)

- `[semantic_index]` adds `recall_mode` (`"ladder"` default | `"topk"`) and
  `recall_floor` (optional, in `-1.0..=1.0`). The floor defaults by embedder: `0.55` for
  `candle` and `-1.0` for `stub`. The stub's `QUERY_PREFIX` puts even a matching short
  query at ~0.28–0.40, while bge-large needs a floor so that off-topic queries stop
  walking the ladder.
- `dir`, `backend` and the legacy `path` are refused with guidance at config
  validation. `index_dir()` goes away, so the `path` refusal moves there. `doctor`'s
  `load_config_lenient` (`doctor.rs`) deserializes with `toml::from_str` and skips
  `GeckoConfig::parse`. It must run the same validation, so that `check_config` reports
  an obsolete `gecko.toml` instead of passing it.
- `backend = "hnsw"` leaves the repo's `gecko.toml`, `default_gecko_toml()` and every doc
  snippet `documented_config_snippets_are_accepted` checks.
- `path_sources` (`config/paths.rs`): `[semantic_index]` needs a cache root only for
  `embedder = "candle"` (the model). `stub` no longer does.

### Rebuild (invariant 8)

- `MemWriter` owns the rebuild and the needs-rebuild count, and `mem-gecko/src/tql.rs`
  owns their TQL. This is invariant 2: only the writer writes the belief tier, and
  `belief_tier_reconciliation_test.rs` holds it. `Database::rebuild_embeddings` in
  `gecko-runtime`, the CLI `gecko index rebuild [--database <db>] [--force] [--dry-run]`
  and `doctor` only delegate to it. None of them issues belief-tier TQL.
- Without `--database`, the CLI resolves one database through `resolve_db` (default
  `gecko`), as other single-database commands do. Rebuild and `--dry-run` never
  iterate over every database. Only `doctor`'s read-only count does.
- It re-embeds every live, present-state belief whose embedding is missing or whose
  `embedding-model` differs from the configured model (with `--force`, every live
  belief), and deletes the pair from beliefs that are no longer live. "Live" means having a
  currently believed `belief-validity` row (no `recorded-to`) not ended at now, the
  predicate the current-beliefs read uses, whatever the `belief-state`. An old belief that a
  future-effective world change already flipped to `superseded` is still live until `eff`.
- It works in batches: read candidates, embed the batch on a blocking task, write the
  batch in one transaction whose `not { … }` guards keep it idempotent against a
  concurrent write or retract. The outcome reports attempted counts (re-embedded, pruned,
  embed failures), not created ones.
- Re-embedding uses `update` or delete + insert, per the live check in Constraints.
- With the index disabled, rebuild refuses with guidance.
- `--dry-run` writes nothing. It reports, per database, the count of live beliefs missing
  an embedding, the count carrying another model's, and the count of non-live beliefs
  still holding one.
- A model change includes a pinned-revision bump: candle's `model_id()` carries the
  revision, so every stored embedding then mismatches and is skipped by recall until a
  rebuild runs. Recall's behavior here (silently fewer or no results) is documented in
  `KNOWN-LIMITATIONS.md`, which points to `doctor` and `--dry-run`.

### Doctor

`check_index` no longer checks the index directory. When TypeDB is reachable, it runs the
same read-only count as `--dry-run` over every database that carries the belief schema.
It skips databases without the schema and never writes. It reads the reserved `gecko`
database too (read-only), because that is the default database real users write to.
Integration tests never assert on what a live server's pre-existing databases report,
`gecko` included. They assert only on their own throwaway database's line. It returns `Warn`, never `Fail`, when live beliefs need a rebuild,
naming the database and `gecko index rebuild`. It returns `Ok` when nothing needs a
rebuild or the index is disabled. When TypeDB is unreachable, the check reports
"skipped" (the connectivity check already fails). `DoctorOpts` and `GET /api/v0/doctor`
take no new parameters. The check's text changes, but its shape does not.

### Deleted

`hnsw_rs`/`anndists` dependencies; `HnswIndex`, snapshot persistence and replay,
`lock.rs` and `<db>.hnsw.lock` (N18); the `SemanticIndex` trait and `NoopIndex`,
`FilterMeta`; `OpenIndex` promotion/eviction in `gecko-runtime/src/ops/resources.rs`;
`IndexWatermark` (N20), `IndexDrift`, `IndexChanged`, `IndexReconciliation`,
`reconcile_index`, `AbandonGuard`/`RaiseOnDrop` and the post-commit hooks in
`core/mem-gecko/src/writer/index.rs`; `RuntimeEvent::IndexRemoved`, `IndexWarning`,
`IndexNotSaved` and their views; `DropOutcome.index_removed` and its index-file cleanup;
`verification/quint/open_index.qnt` and `open_index_test.qnt` (their manifest rows,
witnesses and README text; `stamps.qnt` and `sync_vs_beliefs.qnt` stay); the
`hnsw_snapshot` fuzz target, everywhere it appears: `fuzz/fuzz_targets/hnsw_snapshot.rs`,
its `[[bin]]` entry in `fuzz/Cargo.toml` and the then-unused `gecko-semantic-index`
dependency there, `fuzz/seeds/hnsw_snapshot/`, and its entry in
`.github/workflows/verification.yml`. The other seven targets stay (`okf_parse_concept`,
`okf_resolve_path`, `stix_to_okf`, `mem_guest_args`, `cyber_guest_args`, `sensor_file`,
`guest_output`). `GeckoRuntime::evict_index` and the `#[doc(hidden)]`
`GeckoRuntime::index_reconciles`, `GeckoRuntime::evict_all_indexes` (called by
`gecko-server/src/main.rs` at shutdown), and their callers (`gecko-mcp/src/main.rs`,
`gecko-mcp/tests/stdio_test.rs`, `gecko-runtime/tests/{connection,memory,cyber}_test.rs`).
`gecko-semantic-index`'s `test-hooks` feature, and its activation in
`gecko-runtime/Cargo.toml`. `DropOutcome.warnings` together with `index_removed`
(D-ALPHA), because it only ever carried index-file cleanup warnings. `DropOutcome`
keeps `database`. `gecko-mcp`'s `NoteKind::Run`, which only collected `IndexNotSaved`,
and the run/write observer plumbing that existed only for it. `index_lock_test.rs`, mem-gecko's
`writer_reader_integration/watermark.rs` (the index watermark; `gecko-runtime/tests/watermark_test.rs`
tests the surviving knowledge watermark and is ported, not deleted),
`index_per_database_cli_test.rs` and the reconciliation/drift tests,
except where a test still pins behavior that survives, which is ported, not deleted. In
particular, `gecko-bin/tests/mcp_cli_concurrent_test.rs` loses its `.hnsw` lock
assertions but keeps (ported) its cross-process CLI→MCP recall visibility and
concurrency-permit tests. `belief_tier_reconciliation_test.rs` drops its
`dir`/`backend`/`HnswIndex`/`reconcile_index` use and moves its stub to 1024.
`index_dir()`, the legacy index-path helpers in `config/paths.rs`,
`encode_database_name` (no other callers) and N40's ignored `stems_differ_ignoring_case`
property. Existing `.hnsw`/`.hnsw.lock` files are not swept (D-ALPHA rebuilds every
database, and a stray file is inert). `KNOWN-LIMITATIONS.md` says the old
`cache_dir/index/` directory can be deleted by hand.

### Kept

`Embedder`, `StubEmbedder`, `CandleEmbedder`, `fetch` (including the pinned model and
checksums), `validate_vector` (moved to `gecko-extension-api`), `record_retrieval_provenance`, `[semantic_index] enabled`,
`embedder`, `model_*`, `auto_fetch`, and `gecko-server`'s health fields
`semantic_index_enabled`/`embedder`.

### Tests

- `no_drag_test.rs`'s `BELIEF_ATTRS` gains `belief-embedding` and `embedding-model`, so
  its lint that no record-tier type owns a belief-tier attribute covers them.
- `memory_oracle/recall.rs`: the "no omitted gated belief outranks the last returned
  one" check (today over every belief, because `StubIndex` returned all of them) is
  restated over the winning rung's candidate pool, which is every belief when all of them
  land in that rung (the stub floor of `-1.0` on small corpora).
- Parity tests on main that keep their meaning are ported to the native path:
  `indexed_recall_orders_ties_by_similarity_then_id`,
  `indexed_recall_records_only_returned_chunks`, and the `mem_recall_e2e_test`
  recall→derive auto-link.
- New live tests: the ladder and topk modes return the gated, model-matched top pool
  (brute-force cosine over stored vectors confirms it, as in the follow-up's
  `typedb_recall_integration.rs`); an embedder failure still commits the belief without
  an embedding; a refused write never calls the embedder; retract and immediate
  supersede remove the pair, and a future-effective world change keeps it; a
  mismatched-model belief is not recalled and is re-embedded by rebuild; rebuild prunes
  non-live beliefs, and a second rebuild is a no-op.
- Each new regression test is mutation-checked (it fails when its fix is reverted).

### Docs

`KNOWN-LIMITATIONS.md` (semantic-index sections rewritten for native recall: floor per
embedder, ladder cost, rebuild after an embedder change), `CLAUDE.md` (semantic index
paragraph, `upsert_many` and lock conventions replaced), `TYPEDB-NOTES.md` (the live
checks above), `doctor` (the index-dir check is removed and the model check stays),
`gecko-server/openapi.json` (regenerated: drop outcome, runtime events, recall
descriptions), and the ledger (T316b to Landed, N40 and N44 retired).

## Done when

Present-state recall runs natively in TypeDB with zero HNSW sidecar code and no
`.hnsw`/`.hnsw.lock` files; `just pre-review` and `just pre-review-it` are green;
`openapi.json` matches; N40 and N44 are retired in the ledger.

## Left to the builder

- Module layout inside `mem-gecko` for the recall and embedding-write code.
- Rebuild batch size and the exact candidate query.
- Exact log/warning wording, and the `gecko index rebuild` output format.
- The order of deletion versus porting within the plan, provided every commit builds.
