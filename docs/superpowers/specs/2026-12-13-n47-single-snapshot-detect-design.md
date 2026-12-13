# N47: single-snapshot cyber detect reads in playbooks

- Ledger row: **N47** in [`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md)
- Spec review: `.superpowers/sdd/N47/` (r1 kickoff proposal, r2 revision; approved at r2)
- Limitation it closes: [`KNOWN-LIMITATIONS.md`](../../refactor/KNOWN-LIMITATIONS.md)
  §Cyber claim and verdict visibility, "A playbook's detect read can mix snapshots"

## Intent

A playbook's `cyber-gecko.coverage_gaps`, `blinded`, `recommend_sources` and `precision`
calls read through the run's `RouterGraphStore`, which opens a read transaction per query.
A sync committing between two queries of one call can mix claims, analytics and sensors from
before and after it. The runtime, server and MCP already answer each of these calls from one
read transaction. A playbook should get the same answer they do.

**Done when** each playbook detect read runs over a single snapshot per call, pinned by a
live regression test that commits a write mid-call.

## How it works today

- `run_playbook` builds one `RouterGraphStore::from_handle` per run
  (`gecko-runtime/src/ops/run.rs:551-555`). `build_host_bridge`
  (`gecko-runtime/src/ops/mod.rs:456-467`) passes it as `Arc<dyn GraphReader>` to
  `cyber_extension_callback` (`extensions/cyber-gecko/src/detect/mod.rs:125-144`), whose
  `dispatch` (`:228-243`) hands it to every detect function.
- `RouterGraphStore::read` / `read_rows` (`core/gecko-engine/src/db/graph_store.rs:275-325`)
  each `begin_read` a new transaction. `blinded`, `recommend_sources` and `coverage_gaps`
  make several reads per call; `precision` makes one.
- `Database::coverage_gaps`, `blinded`, `recommend_sources`, `precision`
  (`gecko-runtime/src/ops/cyber.rs:432-495`) read through `Database::snapshot`
  (`gecko-runtime/src/ops/beliefs.rs:118-128`), a `TransactionReader`
  (`graph_store.rs:327-393`). They pass the live store to `claim` / `disposition`
  (`ops/cyber.rs:103`, `:136`).
- The run's store also reports a lost server: `RouterGraphStore::epistemic_error`
  (`graph_store.rs:96-112`) records the first `Unreachable` and raises the stop flag the
  sandbox watches (`run.rs:577`); `GeckoRuntime::lost_server` (`gecko-runtime/src/lib.rs:340-348`)
  reports it for the run. `TransactionReader` records nothing, so it cannot replace the store
  inside a run.

## Goals

- The four detect reads, called from a playbook, each read one snapshot per call.
- A lost server during a snapshot read still records `Unreachable` on the run's store,
  discards the driver and raises the stop flag.
- Batched reads (`read_rows`) stay one query per call.

## Non-goals

- `claim` and `disposition`. Their pre-write check and their write are separate
  transactions on every surface; a snapshot would not make check-then-write atomic.
- `BridgeContext.graph` (`gecko-runtime/src/builder.rs:46`), the public field builder
  layers receive. It stays `Arc<dyn GraphReader>`.
- mem's `recall` bridge and the detect functions' signatures and reports.

## Anti-goals

- Holding a read transaction open across a belief write (writer-gate wait, commit,
  post-commit index work).
- A reader that classifies a lost server without recording it on the run's store.
- A snapshot source that can silently fall back to a transaction per read.

## Approaches

1. **A `GraphSnapshots` capability on the extension API, implemented by the run's store
   (chosen).** The snapshot guarantee is named in the type, the lost-server path stays in
   `graph_store.rs`, and cyber-gecko keeps depending only on `gecko-extension-api`
   (`scripts/check-extension-deps.sh`).
2. **A factory closure built in `build_host_bridge`.** Rejected: it would have to copy the
   store's lost-server recording or lose it, and an anonymous `Fn` states no guarantee.
3. **A defaulted `GraphReader::snapshot` method.** Rejected: the only safe default is an
   error; a default returning `self` fails open into per-read snapshots, and every reader
   impl and test fake would have to choose.

## Decisions

### The trait

In `core/gecko-extension-api/src/graph.rs`, re-exported from `src/lib.rs` beside
`GraphReader`:

```rust
/// A graph store that can answer a run of reads from one snapshot.
#[async_trait]
pub trait GraphSnapshots: GraphReader {
    /// Opens a read transaction that answers every read on the returned reader, open
    /// until the reader drops; each call opens a new one.
    async fn snapshot(&self) -> Result<Box<dyn GraphReader + '_>, EpistemicError>;
}
```

The reader borrows the store, so a snapshot cannot outlive the call that opened it.

### Only `RouterGraphStore` implements it

`snapshot()` takes the store's `handle()` (a failed connect already goes through
`epistemic_error`), `begin_read`s once (a failure goes through `op_error`), and returns:

```rust
struct StoreSnapshot<'a> {
    store: &'a RouterGraphStore,
    handle: &'a GraphHandle,
    tx: Transaction,
}
```

`StoreSnapshot` implements both `read` and `read_rows`, each one query on `tx`, every
failure mapped through `store.op_error(handle, e)`. `read_rows` runs `validate_read_rows`
and returns early on empty `rows` before querying, as the store does.

`TransactionReader` does not implement `GraphSnapshots`: it holds one already-open
transaction, so two calls through it would share it, and it records no lost server.

### Shared query helpers

`graph_store.rs` gains two private helpers on a `&Transaction`:

- `read_tx(tx, query, vars, row) -> Result<Vec<Value>, GraphOpError>`: one query, with a
  single `given` row when `vars` is non-empty;
- `read_rows_tx(tx, query, vars, rows) -> Result<Vec<Value>, GraphOpError>`: one query over
  several `given` rows.

`RouterGraphStore`, `TransactionReader`, `TxReader` and `StoreSnapshot` call them and keep
their own error mapping. `RouterGraphStore::read_rows` keeps `validate_read_rows` and the
empty-`rows` return before `handle()` / `begin_read()`, so an empty or invalid call does no
I/O.

### The bridge

- `cyber_extension_callback` takes `graph: Arc<dyn GraphSnapshots>`.
- `dispatch` opens `graph.snapshot()` in the `CoverageGaps`, `Blinded`, `RecommendSources`
  and `Precision` arms only, passes it to the detect function, and drops it when the arm
  returns. A snapshot that fails to open returns its error to the playbook as any read error
  does.
- `Claim` and `Disposition` get the store itself as `&dyn GraphReader`, as today.
- Arguments are decoded first, as today, so a refused call opens nothing.
- `build_host_bridge` passes the store as `Arc<dyn GraphSnapshots>` inside its existing
  `#[cfg(feature = "cyber")]` block, so the `--no-default-features` build gains no unused
  import.

## Tests

- **Snapshot isolation, live TypeDB** (`gecko-bin/tests/cyber_detect_test.rs`; regression,
  watched failing first). A test-local `GraphSnapshots` decorator around the real
  `RouterGraphStore` wraps the reader `snapshot()` returns and, after a chosen sub-read,
  commits through a second router handle a write that changes the report: a new visible
  claim during `coverage_gaps`, or a sensor file covering a blind platform during `blinded`.
  The in-flight call returns the exact pre-write report; a second call on the same callback
  returns the post-write report. Watched failing first by pointing the decorator's reader at
  the store's per-read path, which yields the mixed report.
- **Snapshot count, serviceless** (`detect/mod.rs` tests). A fake `GraphSnapshots` counts
  `snapshot()` calls: each of the four reads opens exactly one per call, two calls open two,
  and `claim`, `disposition` and an argument refusal open none.
- **Lost server before the snapshot opens, serviceless** (`graph_store.rs` tests).
  `snapshot()` on an unconnected lazy store returns `Unreachable`, `take_unreachable()` is
  `Some` and `stop_flag()` is raised.
- **Lost server mid-snapshot, live `Relay`** (`gecko-runtime/tests/connection_test.rs`,
  beside `a_cut_connection_mid_view_is_unreachable_and_drops_it`). Open `store.snapshot()`,
  read once, cut the relay; the next `read` and `read_rows` each return `Unreachable`, the
  driver is discarded, `take_unreachable()` is `Some` and `stop_flag()` is raised.
- Existing callers move to the new signature: `detect_handles` in
  `gecko-bin/tests/cyber_detect_test.rs` returns `Arc<dyn GraphSnapshots>`, and
  `gecko-bin/tests/cyber_stix_sync_test.rs:1471` casts to it.

## Docs

- `KNOWN-LIMITATIONS.md`: drop the "can mix snapshots" bullet (§Cyber claim and verdict
  visibility).
- `extensions/README.md` (`:202-203`): the cyber bridge routes the detect reads to a
  `GraphSnapshots`, one snapshot per read call.
- `detect/mod.rs` module doc: the bridge captures a `GraphSnapshots` and reads each detect
  read call from one snapshot.
- `OWED-WORK-LEDGER.md`: move N47 to Landed with its pinning tests and counts from
  `just test-counts`.

## Left to the builder

- Which sub-read the isolation decorator writes after, and which write it commits, so long
  as the pre-write and post-write reports differ in a way the test asserts exactly.
- Whether the serviceless count test's fake also records which snapshot each sub-read
  used, beyond counting opens.
