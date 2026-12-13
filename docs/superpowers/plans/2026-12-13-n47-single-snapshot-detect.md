# N47 single-snapshot cyber detect reads — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A playbook's `coverage_gaps`, `blinded`, `recommend_sources` and `precision` calls each read one TypeDB snapshot, as the runtime, server and MCP already do.

**Architecture:** A `GraphSnapshots: GraphReader` trait in `gecko-extension-api`, implemented only by `RouterGraphStore` through a `StoreSnapshot` reader that holds one read transaction and reports a lost server through the store. `cyber_extension_callback` takes `Arc<dyn GraphSnapshots>`, and `dispatch` opens one snapshot in each of the four read arms; `claim` / `disposition` keep the live store.

**Tech Stack:** Rust, `async-trait`, `typedb-driver` 3.x, tokio multi-thread runtime, cargo-nextest.

**Spec:** `docs/superpowers/specs/2026-12-13-n47-single-snapshot-detect-design.md` (spec review: `.superpowers/sdd/N47/`, approved r2).

## Global Constraints

- `cyber-gecko` depends on `gecko-extension-api` only — never `gecko-engine` or `typedb-driver`, including dev-dependencies (`scripts/check-extension-deps.sh`).
- No live-TypeDB test in `src/`; live tests go under a crate's `tests/`. TypeDB 3.15 on `127.0.0.1:1729`; never touch the database `gecko`; never stop a TypeDB this session did not start.
- The suite runs one test at a time: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`.
- `--no-default-features` builds stay warning-free: any `GraphSnapshots` use in `gecko-runtime/src/ops/mod.rs` sits inside the existing `#[cfg(feature = "cyber")]` code.
- Comments are greenfield (what the code does now; no plan tags, no "now"/"no longer").
- Lock poisoning uses `.unwrap_or_else(|e| e.into_inner())`.
- Stage named paths only; never `git add -A <dir>`. Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- `just lint` passes before every commit; check the exit code directly, never through a pipe.

## Review Focus

1. **A lost server inside a snapshot read** — the run must still be reported `TYPEDB_UNREACHABLE` and stop. Pinned by Task 1's two Relay tests (`read`, `read_rows`).
2. **A batched read on a snapshot** — `blinded`/`recommend_sources` use `read_rows`; an empty or mis-shaped batch must not open I/O and a real batch must be one query. Pinned by Task 1 (`read_rows` overridden; empty-rows early return kept before `handle()`).
3. **A detect write during a playbook** — `claim` must never hold a read transaction across its write. Pinned by Task 2's count test (`claim`/`disposition` open 0 snapshots).
4. **A refused argument** — must open nothing. Pinned by Task 2's count test.
5. **A playbook that claims then reads** — the read after its own claim must see the claim (a fresh snapshot per call, not one per run). Pinned by Task 2's isolation test (second call sees the post-write report).

---

### Task 1: `GraphSnapshots` and the store's snapshot reader

**Files:**
- Modify: `core/gecko-extension-api/src/graph.rs` (add the trait after `GraphReader`)
- Modify: `core/gecko-extension-api/src/lib.rs:60-63` (re-export)
- Modify: `core/gecko-engine/src/db/graph_store.rs` (helpers, `StoreSnapshot`, impl, test)
- Test: `core/gecko-engine/src/db/graph_store.rs` `mod tests` (serviceless)
- Test: `gecko-runtime/tests/connection_test.rs` (live Relay)

**Interfaces:**
- Produces:
  ```rust
  // gecko_extension_api (re-exported at the crate root)
  #[async_trait]
  pub trait GraphSnapshots: GraphReader {
      async fn snapshot(&self) -> Result<Box<dyn GraphReader + '_>, EpistemicError>;
  }
  // gecko_engine::db::graph_store
  impl GraphSnapshots for RouterGraphStore { … }
  ```
  Doc comments, verbatim from the design: trait — "A graph store that can answer a run of reads from one snapshot."; method — "Opens a read transaction that answers every read on the returned reader, open until the reader drops; each call opens a new one."

- [ ] **Step 1: Fold the four readers' query bodies onto shared helpers (behaviour-preserving).**
  In `graph_store.rs` add private
  `async fn read_tx(tx: &Transaction, query: &str, vars: &[String], row: &[GraphValue]) -> Result<Vec<serde_json::Value>, GraphOpError>` (bare `query` when `vars` is empty, else one `given` row) and
  `async fn read_rows_tx(tx: &Transaction, query: &str, vars: &[String], rows: &[Vec<GraphValue>]) -> Result<Vec<serde_json::Value>, GraphOpError>` (one `query_with_rows` over all rows, then `collect_documents`).
  `RouterGraphStore`, `TransactionReader` and `TxReader` call them and keep their own error mapping. `validate_read_rows` and the empty-`rows` return stay at the top of each `read_rows`, before `self.handle()` / `begin_read()`.

- [ ] **Step 2: Run the existing store tests.**
  Run: `cargo nextest run -p gecko-engine --no-default-features --lib graph_store`
  Expected: PASS (unchanged count).

- [ ] **Step 3: Write the failing serviceless test** in `graph_store.rs` `mod tests`:
  ```rust
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_snapshot_on_a_store_that_cannot_connect_is_unreachable_and_recorded() {
      let store = unconnected_store();
      let err = store.snapshot().await.err().expect("nothing listens");
      assert!(matches!(err, EpistemicError::Unreachable(_)), "{err:?}");
      assert!(flag_raised(&store));
      assert!(matches!(store.take_unreachable(), Some(DbError::Unreachable(_))));
  }
  ```

- [ ] **Step 4: Run it to see it fail.**
  Run: `cargo nextest run -p gecko-engine --no-default-features --lib a_snapshot_on_a_store`
  Expected: compile error, no method `snapshot` / no trait `GraphSnapshots`.

- [ ] **Step 5: Add the trait and re-export** (`graph.rs`, `lib.rs`), with the doc strings above.

- [ ] **Step 6: Implement `StoreSnapshot<'a> { store: &'a RouterGraphStore, handle: &'a GraphHandle, tx: Transaction }` and `impl GraphSnapshots for RouterGraphStore`.**
  `snapshot()`: `self.handle().await?`, then `handle.begin_read().await.map_err(|e| self.epistemic_error(e))?`, boxed. `StoreSnapshot` implements `GraphReader::read` and `read_rows` (both — never rely on the per-row default) through `read_tx` / `read_rows_tx`, mapping errors with `self.store.op_error(self.handle, e)`; `read_rows` runs `validate_read_rows` and the empty-rows return first. One-line doc on `StoreSnapshot`: a reader answering every read from one transaction of its store, reporting a lost server to the store.

- [ ] **Step 7: Run it to see it pass.** Same command as Step 4. Expected: PASS.

- [ ] **Step 8: Write two live Relay tests** in `gecko-runtime/tests/connection_test.rs`, after `a_cut_connection_mid_store_is_unreachable_and_flagged`, each with that test's setup (its own Relay, `SharedConnection`, unique db, `Cleanup`, `CORE_SCHEMA`, `RouterGraphStore::from_handle`). Each makes exactly one call after the cut: after a first failure the driver's transaction may answer later requests with `TransactionIsClosed`, which `is_unreachable` (`core/gecko-engine/src/db/router.rs:240-254`) does not count, so a second post-cut call is not what this pins.
  ```rust
  /// A snapshot whose server goes away mid-read reports the loss to its store.
  #[tokio::test(flavor = "multi_thread")]
  async fn a_cut_connection_mid_snapshot_read_is_unreachable_and_flagged() {
      // … setup, db "gecko_conn_snapshot_read_cut" …
      let snap = store.snapshot().await.expect("a snapshot opens");
      snap.read(read, &[], &[]).await.expect("reads while the server is there");
      relay.cut().await;
      let err = timeout(60s, snap.read(read, &[], &[])).await.expect("in time").expect_err("gone");
      assert!(matches!(err, EpistemicError::Unreachable(_)), "{err:?}");
      assert!(!conn.is_connected(), "the lost driver is discarded");
      assert!(store.stop_flag().load(Ordering::SeqCst));
      assert!(matches!(store.take_unreachable(), Some(DbError::Unreachable(_))));
  }

  /// The same for a batched read.
  #[tokio::test(flavor = "multi_thread")]
  async fn a_cut_connection_mid_snapshot_read_rows_is_unreachable_and_flagged() {
      // … setup, db "gecko_conn_snapshot_rows_cut"; first read and cut as above …
      let rows_q = "given $l: string; match $c isa concept, has concept-id $cid; $cid == $l; \
                    fetch { \"c\": $cid };";
      let err = timeout(60s, snap.read_rows(rows_q, &["l".into()], &[vec![GraphValue::from("x")]]))
          .await.expect("in time").expect_err("gone");
      // same four assertions as the read test
  }
  ```
  Import `GraphSnapshots`. These are regression tests of the mapping Step 6 wrote; watch them fail once by temporarily mapping `StoreSnapshot` errors without recording (as `TransactionReader::op_error` does): the `stop_flag`/`take_unreachable` asserts fail. Restore.

- [ ] **Step 9: Run it.**
  Run: `cargo nextest run -p gecko-runtime --no-default-features --test connection_test -j 1 a_cut_connection_mid_snapshot` (runs both)
  Expected: PASS (needs TypeDB on `127.0.0.1:1729`).

- [ ] **Step 10: Lint and commit.**
  Run `just lint` (exit 0), then:
  ```bash
  git add core/gecko-extension-api/src/graph.rs core/gecko-extension-api/src/lib.rs core/gecko-engine/src/db/graph_store.rs gecko-runtime/tests/connection_test.rs
  git commit -m "feat(n47): GraphSnapshots, a store snapshot that reports a lost server"
  ```

### Task 2: The detect bridge reads one snapshot per read call

**Files:**
- Modify: `extensions/cyber-gecko/src/detect/mod.rs:1-56` (module doc), `:120-144` (callback), `:226-243` (`dispatch`), `mod tests` (count test)
- Modify: `gecko-runtime/src/ops/mod.rs:459-467`
- Modify: `gecko-bin/tests/cyber_detect_test.rs:90-104` (`detect_handles`), `:326`, `:2292`, `:2354`, `:2540` (helpers taking the graph), plus the new test
- Modify: `gecko-bin/tests/cyber_stix_sync_test.rs:1471`
- Modify: `gecko-bin/Cargo.toml` `[dev-dependencies]` — add `async-trait = "0.1"` (the test decorator implements two `#[async_trait]` traits; no gecko-bin test uses it yet)

**Interfaces:**
- Consumes: `gecko_extension_api::GraphSnapshots` (Task 1); `RouterGraphStore: GraphSnapshots`.
- Produces: `pub fn cyber_extension_callback(graph: Arc<dyn GraphSnapshots>, edges: Arc<dyn BeliefEdgeWriter>, ctx: RunContext, base: ExtensionCallback) -> ExtensionCallback`; private `async fn dispatch(graph: &dyn GraphSnapshots, edges: &dyn BeliefEdgeWriter, ctx: &RunContext, func: &str, args: Value) -> Result<Value, String>`.

- [ ] **Step 1: Switch the signatures only** (no behaviour change yet): `cyber_extension_callback` and `dispatch` take `GraphSnapshots`; every `dispatch` arm still passes `graph` (upcast to `&dyn GraphReader`) directly. `build_host_bridge` passes `store as Arc<dyn gecko_extension_api::GraphSnapshots>` inside its `cfg(feature = "cyber")` block. `detect_handles` returns `(Arc<dyn GraphSnapshots>, Arc<dyn BeliefEdgeWriter>)`; `belief_count` (`:326`), `visibility_of` (`:2292`), `function_statuses` (`:2354`) and `agent_nodes` (`:2540`) take `&dyn GraphReader` and their callers pass `graph.as_ref()` (`&Arc<dyn GraphSnapshots>` does not coerce to `&Arc<dyn GraphReader>`; `:2397` already upcasts this way); `cyber_stix_sync_test.rs:1471` casts to `GraphSnapshots`.
  Run: `cargo nextest run -p gecko-bin --no-default-features --features cyber --test cyber_detect_test -j 1`
  Expected: PASS (behaviour unchanged).

- [ ] **Step 2: Write the failing serviceless count test** in `detect/mod.rs` `mod tests`. Test-local fakes:
  - `CountingStore { snapshots: AtomicUsize, direct_reads: AtomicUsize }`: `GraphReader::read` increments `direct_reads` and returns `Err(EpistemicError::Storage("direct".into()))`; `snapshot()` increments `snapshots` and returns a boxed `FailingReader` whose `read` returns `Err(EpistemicError::Storage("snapshot".into()))`.
  - `NoEdges`: `BeliefEdgeWriter` whose `assert_belief_with_edges` panics ("no write expected").
  ```rust
  #[tokio::test]
  async fn each_detect_read_opens_one_snapshot_and_writes_open_none() {
      let ctx = RunContext::new(ActorId::new("a"), ProvenanceSource::Manual, chrono::Utc::now());
      for (func, args) in [
          ("coverage_gaps", json!({})), ("blinded", json!({})),
          ("recommend_sources", json!({})),
          ("precision", json!({ "logic_id": "d", "window": 60 })),
      ] {
          let store = CountingStore::default();
          dispatch(&store, &NoEdges, &ctx, func, args.clone()).await.expect_err("fails at the read");
          dispatch(&store, &NoEdges, &ctx, func, args).await.expect_err("fails at the read");
          assert_eq!((store.snapshots(), store.direct_reads()), (2, 0), "{func}");
      }
      for (func, args) in [
          ("claim", json!({ "logic_id": "d", "technique_id": "T1", "method": "external-tool", "confidence": 0.9 })),
          ("disposition", json!({ "logic_id": "d", "verdict": "true-positive" })),
      ] {
          let store = CountingStore::default();
          dispatch(&store, &NoEdges, &ctx, func, args).await.expect_err("fails at the read");
          assert_eq!(store.snapshots(), 0, "{func}");
          assert!(store.direct_reads() >= 1, "{func}");
      }
      let store = CountingStore::default();
      dispatch(&store, &NoEdges, &ctx, "blinded", json!({ "x": 1 })).await.expect_err("refused");
      assert_eq!((store.snapshots(), store.direct_reads()), (0, 0));
  }
  ```

- [ ] **Step 3: Run it to see it fail.**
  Run: `cargo nextest run -p cyber-gecko --no-default-features --lib each_detect_read_opens_one_snapshot`
  Expected: FAIL — `coverage_gaps` reports `(0, 2)`.

- [ ] **Step 4: Write the failing live isolation test** in `gecko-bin/tests/cyber_detect_test.rs`. Test-local decorator:
  - `WriteMidCall { store: Arc<RouterGraphStore>, edges: Arc<dyn BeliefEdgeWriter>, fired: AtomicBool }` implementing `GraphReader` (forwarding to `store`, then firing) and `GraphSnapshots` (`snapshot()` wraps `store.snapshot()`'s reader in a `FireAfterRead<'_>` that forwards then fires). Both wrappers forward `read` **and** `read_rows`, so neither falls back to the per-row default.
  - `WriteMidCall` holds the **same** `RunContext` the callback gets (`ctx.clone()`): a claim with no `valid_from` starts at `ctx.occurred_at` (`core/mem-gecko/src/writer/beliefs.rs:297-298`) and the detect reads hold at the callback's `ctx.occurred_at`, so a claim under a later fresh `run_ctx` would never hold for this callback (`a_future_effective_claim_is_not_coverage` pins that).
  - "Fire" runs once (`fired.swap(true)`): `cyber_gecko::detect::claim(store.as_ref(), edges.as_ref(), &self.ctx, ClaimRequest::new(LOGIC_ID.into(), attack::TECHNIQUE_ATTACK_ID.into(), DerivationMethod::ExternalTool, 0.9, vec![], Visibility::Private).unwrap()).await.unwrap()` — a committed claim on T1059 landing after `coverage_gaps`' first sub-read (its `attack-pattern` read) and before its claims read.
  ```rust
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_detect_read_answers_from_one_snapshot() {
      let test_db = TestDb::new("gecko_test_detect_snapshot");
      seed_detection_graph(&test_db).await;
      let (store, edges) = /* RouterGraphStore + cyber edge writer, as detect_handles builds them */;
      let ctx = run_ctx(LOGIC_ID);
      let graph = Arc::new(WriteMidCall::new(store, edges.clone(), ctx.clone()));
      let cb = cyber_extension_callback(graph, edges, ctx, base());

      let in_flight = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
      assert_eq!(gap_ids(&in_flight), BTreeSet::from([attack::TECHNIQUE_ATTACK_ID.to_string()]),
          "the claim committed mid-call is not seen: {in_flight}");
      let after = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
      assert!(gap_ids(&after).is_empty(), "the next call sees the claim: {after}");
  }
  ```
  Factor `detect_handles` so the test can get the concrete `Arc<RouterGraphStore>` (e.g. a `detect_store` helper returning `(Arc<RouterGraphStore>, Arc<dyn BeliefEdgeWriter>)` that `detect_handles` wraps). If `gap_ids` keys on concept ids rather than attack ids, compare with what it returns for T1059 in `detect_bridge_claims_disposes_and_reports`' "before" state.

- [ ] **Step 5: Run it to see it fail.**
  Run: `cargo nextest run -p gecko-bin --no-default-features --features cyber --test cyber_detect_test -j 1 a_detect_read_answers_from_one_snapshot`
  Expected: FAIL — the in-flight report is empty (the mixed state: techniques from before the claim, claims from after).

- [ ] **Step 6: Open the snapshot in the four read arms.** In `dispatch`, for `CoverageGaps`, `Blinded`, `RecommendSources` and `Precision`: `let snap = graph.snapshot().await.map_err(|e| DetectError::from(e).to_string())?;` (use whatever conversion the existing `?` on `graph.read` uses, so the playbook sees the same message shape as a read failure), pass `snap.as_ref()` to the detect function, and let `snap` drop at the end of the arm. `Claim` and `Disposition` keep `graph` (upcast). Decode stays first.

- [ ] **Step 7: Run both tests to see them pass.** Commands from Steps 3 and 5. Expected: PASS.

- [ ] **Step 8: Update the docs this task owns.**
  - `detect/mod.rs` module doc, the paragraph at `:7-10`: the bridge captures a `GraphSnapshots` (not a `GraphReader`), and each of `coverage_gaps`, `blinded`, `recommend_sources` and `precision` reads one snapshot per call; `claim` and `disposition` read the store.
  - `cyber_extension_callback` doc: "the read-only `graph`" → its snapshots.
  - `extensions/README.md:202-203`: "routes the detect imports to a `GraphSnapshots` (one snapshot per detect read call) and a `BeliefEdgeWriter`."

- [ ] **Step 9: Run the cyber suites.**
  Run: `cargo nextest run -p cyber-gecko -p gecko-bin -p gecko-runtime --no-default-features --features cyber -j 1`
  Expected: PASS.

- [ ] **Step 10: Lint and commit.**
  Run `just lint` (exit 0), then:
  ```bash
  git add extensions/cyber-gecko/src/detect/mod.rs extensions/README.md gecko-runtime/src/ops/mod.rs gecko-bin/Cargo.toml Cargo.lock gecko-bin/tests/cyber_detect_test.rs gecko-bin/tests/cyber_stix_sync_test.rs
  git commit -m "fix(n47): a playbook's detect read answers from one snapshot"
  ```

### Task 3: Close N47

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md:819-822`
- Modify: `CLAUDE.md:55`
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (header line 6, the N45–N54 paragraph at `:138-142`, the N47 row at `:146`, Landed table)
- Add: the design doc and this plan (if not already committed with the design)

- [ ] **Step 1: Drop the "A playbook's detect read can mix snapshots" bullet** from §Cyber claim and verdict visibility. Grep the file for any other playbook-snapshot caveat and fix it in the same edit. In `CLAUDE.md` §Host-import seams (`:55`), say cyber's bridge captures a `GraphSnapshots` (one snapshot per detect read call); the general sentence about bridges capturing a `GraphReader` stays.

- [ ] **Step 2: Get the test counts.**
  Run: `just test-counts -p gecko-engine`, `just test-counts -p cyber-gecko`, `just test-counts -p gecko-bin`, `just test-counts -p gecko-runtime`.
  Record the outputs for the handoff; any count quoted in the ledger comes from them.

- [ ] **Step 3: Move N47 to Landed since the review.** Row: what landed (playbook detect reads answer from one snapshot per call through `GraphSnapshots`; `claim`/`disposition` stay on the store; a lost server in a snapshot is reported to the run), the design doc link, pinned by `a_detect_read_answers_from_one_snapshot`, `each_detect_read_opens_one_snapshot_and_writes_open_none`, `a_snapshot_on_a_store_that_cannot_connect_is_unreachable_and_recorded`, `a_cut_connection_mid_snapshot_read_is_unreachable_and_flagged`, `a_cut_connection_mid_snapshot_read_rows_is_unreachable_and_flagged`. Delete the Next up row; update the header's "Last reconciled" line and the N45–N54 paragraph ("**N47**, landed").

- [ ] **Step 4: Full gates.**
  Run: `just pre-review` (exit 0) and, with TypeDB up, `just pre-review-it` (exit 0).

- [ ] **Step 5: Commit.**
  ```bash
  git add docs/refactor/KNOWN-LIMITATIONS.md docs/refactor/OWED-WORK-LEDGER.md CLAUDE.md
  git commit -m "docs: close N47, single-snapshot detect reads"
  ```
