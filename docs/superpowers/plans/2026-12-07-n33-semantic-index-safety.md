# N33 — Semantic index safety, atomicity & recall-slot cleanup

Ledger row: `docs/refactor/OWED-WORK-LEDGER.md` **N33** (size S). Branch `n33-semantic-index-safety`.
Surgical: no snapshot versioning/checksums, no `.hnsw.lock`/`OpenIndex` redesign (T316 pending).

## Decisions

- **D1 — one validator.** `fn validate_vector(v: &[f32], dim: usize) -> Result<()>` in
  `core/gecko-semantic-index/src/index.rs`: `EpistemicError::Index` on a length mismatch or any
  component `x` with `x * x` non-finite in f32. (`anndists` 0.1.5's `DistCosine::eval` multiplies
  in f32 before widening to f64, so a finite `1e38` squares to `inf`, the distance is `NaN`, and
  its `assert!(dist >= -0.00002)` panics; bounding `|x| <= sqrt(f32::MAX)` keeps every product
  finite, and a zero vector is already handled — distance 0.) Used by `upsert`, `upsert_many` (every item validated **before** the
  first mutation), `query`, and `open_with`.
- **D2 — a snapshot is all-or-nothing.** `open_with` warm-starts only when the file is at most
  `MAX_SNAPSHOT_BYTES` (4 GiB, checked via `metadata().len()` before reading), parses, matches
  `{model_id, dim}`, **and every entry passes `validate_vector`**. Otherwise it cold-starts empty
  (as a corrupt file does today) and reconciliation refills it. No partial replay.
- **D3 — `query` validates.** A wrong-dim or non-finite query vector is a clean `Index` error,
  never an `anndists` panic. The recall path already propagates `Index` errors.
- **D4 — episodes leave HNSW.** Drop the index hooks from `observe` and `resolve_prediction`;
  delete `tql::enumerate_episodes_read` and its loop in `enumerate_current_state_embeddables`
  (rename → `enumerate_current_beliefs`). Existing episode vectors in an old snapshot are no
  longer in the graph's embeddable set, so the next reconciliation removes them as stale.
  `IndexWatermark` drops `episodes`/`last_episode_ingest` and its read drops `wm-episodes`/
  `wm-last-ingest` (the knowledge watermark keeps them): an `observe` no longer moves the
  index watermark, so it no longer triggers a reconcile.
- **D5 — owner is the actor.** `belief_meta(&self, owner: &ActorId, b, valid_from)` takes
  `ctx.actor` (what `tql` writes as owner); every caller passes `&ctx.actor`.
  Reconciliation repairs a stale pre-filter: the `SemanticIndex` trait's `ids()` becomes a
  provided method over a new `held() -> Option<HashMap<ConceptId, FilterMeta>>` (default `None`).
  In the held path, an id held with an `(owner, visibility)` different from the graph's row is
  treated as **missing** and re-embedded (upsert replaces it). `valid_from`/`belief_state` are not
  compared (the pre-filter reads only owner and visibility; `valid_from` legitimately differs).
  The two test impls overriding `ids()` switch to `held()`.
- **D6 — inherited rows decide indexing.** For `Correction { inherit: true }` the new belief's
  rows are copied from old's in the commit, so after commit read `current_rows(&new_id,
  &ctx.actor)`: index the new belief only if a row has not ended at the write stamp, with
  `valid_from` = the earliest unended row's start (what enumeration records). A failed read warns
  and raises `IndexDrift`; the write still succeeds. The old belief's removal is unchanged.
- **D7 — non-finite similarity drops the candidate.** `clamp_similarity` →
  `finite_similarity(f32) -> Option<f32>` (`None` for NaN/±inf, else clamped). `recall_indexed`
  drops a `None` candidate with a `warn!` before the gated fetch, so it never reaches
  `retrieval_event_ops`.
- **D8 — `just test-it`.** First line becomes
  `cargo test --workspace --exclude js-sandbox --exclude gecko-mcp --test '*' --no-default-features --features cyber -- --test-threads=1`;
  the second line runs every gecko-mcp target (see the fold-ins below).
- **Open item resolved:** leave `knbn = 2k` as-is pending T316 (episodes leaving frees the
  slots that motivated it). Recorded in the ledger close-out.

## Tasks

1. **Index validation (D1–D3)** — `index.rs`: `validate_vector`, `MAX_SNAPSHOT_BYTES`, validated
   `open_with`, upfront `upsert_many` validation, `query` validation; doc updates.
   Unit tests: wrong-dim entry snapshot / `1e38` (JSON) entry / NaN-free oversize → empty;
   `upsert_many` with one bad item leaves `ids()`/`len()` unchanged and writes no file;
   `query` wrong-dim and NaN → `Err(Index)`; `upsert` NaN → `Err`.
2. **Trait `held()` (D5 part)** — `gecko-extension-api/src/semantic.rs`: add `held`, make `ids` a
   provided method over it; `HnswIndex` implements `held`; update test impls.
3. **Episodes out (D4)** — `beliefs.rs` observe/resolve_prediction, `writer/index.rs`
   enumeration + watermark, `tql.rs` reads. Update tests: watermark test (observe leaves the
   index watermark), `semantic_index_integration` episode tests (an observed episode is never
   indexed; a snapshot holding an episode id loses it on reconcile), writer unit tests.
4. **Owner + repair (D5)** — `belief_meta` signature, callers in `beliefs.rs`/`edges.rs`; reconcile
   compares `(owner, visibility)`. Tests: a belief whose draft owner ≠ actor is indexed under the
   actor; a held entry with a wrong owner is re-upserted by reconcile (`added`/`removed` counts
   unchanged since ids match; the report counts it as `IndexReconciliation::repaired`).
5. **Inherit correction (D6)** — `beliefs.rs` supersede hook. Test: a correction without explicit
   bounds of a belief whose rows all ended is not indexed; with an open row it is.
6. **Similarity (D7)** — `reader.rs`. Unit test with a `CandidatesIndex`-style stub returning NaN:
   recall succeeds and the candidate is absent; finite neighbours still recorded.
7. **justfile (D8)**; ledger: mark N33 landed + open item decision.

Verification: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber`,
clippy (both CI lines), `cargo fmt --check`, `just test-it` exits 0.

## Fable plan review — folded in

- **D1 (blocker):** finite squares are not enough. In the subnormal range the f32 products
  lose up to all their precision, so `[4.57e-23; 4]` passes the square check yet puts the
  computed cosine past 1 and trips `anndists`' assert. `validate_vector` also requires a squared
  norm (summed in f64) of `0` or at least `MIN_SQUARED_NORM = 1e-30`. Zero vectors stay
  accepted: the stub embedder produces one for empty text, and `eval` returns 0 for it.
- **D2:** `open_with` goes through `load_snapshot`, which returns a typed `NoWarmStart`. A missing
  file or another embedder's snapshot is silent; an oversized, corrupt or invalid one is a
  `tracing::warn!` naming why (gecko-semantic-index gains the `tracing` dependency).
- **D4:** the watermark macro is split into `validity_measures!` and `episode_measures!`, and the
  knowledge watermark composes both. gecko-runtime's Tier-1 reconcile tests count one
  enumeration read per reconcile, not two.
- **D5:** a held entry with a wrong pre-filter is re-embedded, not rewritten in place. This is
  accepted: production drafts already carry `ctx.actor`, so it is a one-off repair of old
  snapshots and adds no trait surface before T316. Enumeration also sorts by owner, so a belief
  with several owners keeps the same row between reconciles. `HnswIndex` keeps its own cheap
  `ids()` override.
- **D8:** line 2 runs every gecko-mcp test target (`--test '*'`), so `server_test` and
  `writes_test` keep running in Tier 2.
- **`BeliefDraft.owner` removed:** nothing read it once the pre-filter took the writing actor, and
  a field that looks authoritative but is ignored is how bug 4 arose. It is an internal struct
  (no HTTP, OpenAPI or MCP schema carries it), so the removal is compiler-checked and mechanical.
- **Post-commit cancellation:** `inherited_index_start` holds a `RaiseOnDrop` guard across its
  rows read, so a caller dropped after the correction commits still raises `IndexDrift`.
