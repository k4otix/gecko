# N39: concurrency models and untrusted-parser fuzzing

Ledger row: **N39** in `docs/refactor/OWED-WORK-LEDGER.md`. Size S. Spec review:
`.superpowers/sdd/N39/` (r1 kickoff, r1 review, r2 on this doc).

## Intent

Cover the two verification gaps that unit tests, N37's proptests and N38's differential
oracles do not reach: interleavings of the index-handle protocol and of cross-process
writers, and panics or OOMs in the parsers that read untrusted bytes. N39 is
**verification-only**. It changes production code only to give a fuzzer a byte entry point,
and to fix a defect that a model or fuzzer finds; each such fix ships with a Rust test
watched failing first.

## Rulings

- **R1, sequencing (user, 2026-12-11).** Model `OpenIndex` as it is today. T316 is gated on
  TypeDB 3.16 and `typedb-driver` 3.16 reaching GA (ledger row **T316**). A standalone model
  touches no production line and is deleted with `HnswIndex` if T316 retires it.
- **R2, stamp step-back (user, 2026-12-11).** Model and document only. `stamps.qnt` produces
  the counterexample for `assert_belief`, `contest` and `rests_on`; KNOWN-LIMITATIONS states
  it exactly. A write-path fix is a new ledger row, not N39 (seeding a stamper would cross
  the `gecko-engine`/`mem-gecko` boundary and must take `max` over `recorded-from`,
  `recorded-to` and every edge's `created-at`; see r1-F3).
- **R3, tool (user, 2026-12-11).** Quint, not `loom` or `shuttle`. Neither models
  `tokio::sync::{Mutex, OnceCell}`, `spawn_blocking` or the cross-process `IndexLock`
  without `cfg` shims through `resources.rs`, and neither reaches restarts, clock steps or
  TypeDB commit conflicts.
- Model checking and fuzzing are opt-in: `just` recipes and a `workflow_dispatch`-only
  workflow. Per-push CI gains no Node, JVM or nightly toolchain.

## Part 1: Quint models

Layout: `verification/quint/{open_index,stamps,sync_vs_beliefs}.qnt`, each with a
`*_test.qnt` of witnesses, and a README mapping each action to the Rust it models
(function and file; line numbers go stale, so names are the anchor).

Every model:
- has fixed bounds (constants at the top of the file) and the recipe passes a fixed seed,
  so a run is reproducible;
- carries **reachability witnesses** run by `quint test`: one per scenario listed below,
  each proving that the scenario's final state is reachable, so an invariant cannot pass
  because an action's guard is unsatisfiable;
- is run by `just verify-models`: `quint test` on every witness file, `quint run` with the
  fixed seed and step bound on every invariant, and `quint verify` (Apalache) where the
  bounds keep it under a few minutes.

**Conformance.** A model proves the protocol, not the Rust. Each counterexample becomes a
failing Rust test, built from the existing deterministic hooks (`hold_as_persist`, tokio
barriers in `resources.rs`'s tests), before any fix. ITF trace replay is not used: it would
need the same scheduling instrumentation that ruled out `loom`.

### `open_index.qnt`

Actions, named for the Rust:
- `index` (`RunResources::index`): slot taken or added under the cache lock,
  `get_or_try_init` with `opened_here`, then `settle`, then `promote_if_free` when the
  handle is detached and was not opened by this call. **Cancellation** at each await is an
  action.
- `open_index` success (locked or detached on contention) and failure, then
  `forget_unopened`'s `strong_count == 2` rule.
- `promote_if_free` and `swap_in`: `probe` lock, cache recheck, lock probe, install with
  `mark_superseded` then `drift.raise`, or detach `fresh` and recurse on the cached handle.
- `evict_index` / `evict_index_off_thread` as two steps: `take_index` (cache remove) and
  `detach`.
- `reconcile_if_stale`: the `reconciling` lock, watermark read, take or recheck superseded,
  reconcile success or failure, the drop guard on cancellation, and the cached watermark.
- A run's writer: `spawn_hook` with `AbandonGuard` / `RaiseOnDrop` (caller cancelled
  before the task finishes raises drift, and the task raises it again once its write lands),
  index update success or failure, the run's `changed` mark, and `RunIndex::drop` raising
  drift when it changed a superseded handle.
- Another process taking or releasing the file's `IndexLock`; the database's watermark
  moving.

Invariants:
- **I1** At most one handle, across processes, holds a file's lock and saves to it.
- **I2a** A handle never saves once `detach` has completed.
- **I2b** Once `evict_index`, `settle`, or a lost `swap_in` finishes, the handle it
  removed or did not install is detached and has released its lock.
- **I3** No lost drift: after any index update failure, any abandoned writer, or any
  succeeding write on a superseded handle, the next `reconcile_if_stale` on the cached
  handle reconciles.
- **I4** A slot left empty in the cache by a failed or cancelled open is reused by the next
  `index` call for that database and never yields a second handle for it. The model decides
  whether the empty slot is only harmless or also a leak worth a drop guard; the stronger
  form ("no empty slot without a waiter") is checked as a separate property expected to fail
  under cancellation, and that result is recorded either way.
- **I5** The cached watermark only advances to a watermark read before a reconcile that
  succeeded with drift lowered at its check. A raise between that check and the store is
  covered by I3.
- **I6** No deadlock in `swap_in`'s recursive `promote_if_free`: `probe` locks are taken in
  strictly increasing handle-generation order, since an evicted or superseded handle is
  never cached again.
- **I7** Unlock before recurse: `fresh` is detached and its lock released before `swap_in`
  recurses, so the recursion never contends with its own lock.

Witnesses: contention then promotion; eviction during open; a lost promotion that recurses;
a successful write on a superseded handle reconciled through `RunIndex::drop`; a reconcile
cancelled mid-way; a cancelled open leaving an empty slot.

### `stamps.qnt`

N processes, each with a per-database stamper whose `last` lives in memory, a clock that may
step back, restarts that drop `last`, and the writes `assert_belief`, `contest`, `rests_on`,
`supersede` and `retract`, each with the guard it has today (`skew_guard` on supersede and
retract, equal stamps passing; none on the other three).

Invariants: **S1** no system window is inverted (expected to hold). **S2** no write is
recorded before an instant already stored in the database (expected to **fail** for
assert, contest and rests_on: across a restart and across two processes). S2's
counterexamples are the record for KNOWN-LIMITATIONS; per R2 they are not fixed here.

Witnesses: a step-back across a restart refused by `skew_guard`; a step-back across a
restart accepted by `assert_belief`; two live processes with skewed clocks.

### `sync_vs_beliefs.qnt`

One process syncs a bundle that drops concept C (retire when its snapshot shows a belief
edge on C, `delete_concepts_gc` otherwise); another commits a belief edge on C. Snapshot
isolation with the commit-conflict rule measured below. Invariant: **Y1** no belief edge
is left on a deleted concept.

**Measurement first.** On TypeDB 3.15, two connections: transaction A runs the
`delete_concepts_gc` deletes for C, transaction B inserts a belief edge with C as a player
(neither `technique-detection:detecting-logic` nor `source-link:origin` puts `@card` on the
concept's `plays`), both before either commits. One live test pins the outcome beside
`two_racing_supersedes_commit_one` in
`core/mem-gecko/tests/writer_reader_integration/concurrency.rs`, and a TYPEDB-NOTES entry
records it. The model encodes what the test observes. If 3.15 does not conflict, Y1 fails,
KNOWN-LIMITATIONS records the gap, and a new ledger row owns the fix.

## Part 2: fuzzing

A `fuzz/` crate (cargo-fuzz, nightly), listed in the workspace's `exclude`. Recipes
`just fuzz <target> [secs]` and `just fuzz-all [secs]`; the dispatch-only workflow runs each
target for 10 minutes with `-rss_limit_mb=2048` from its committed seed corpus.

Entry points; no crate-private type appears in a `pub` signature:
- **`okf_parse_concept`.** `parse_concept` becomes a file read plus a `pub(crate)`
  `parse_concept_bytes(bytes, file_path, bundle_root)`. A `#[doc(hidden)] pub fn
  parse_concept_source(bytes: &[u8], file_path: &Path, bundle_root: &Path) ->
  Result<Option<OkfConcept>, ParseError>` wraps it, returning the concept or `None` for a
  non-concept. The target then runs `extract_links(&concept.body, &concept.concept_id)` and
  `footnote_labels(&concept.body)`, which `parse_bundle` runs and `parse_concept` does not
  (both are already `pub` in `okf::linker`). Seeds:
  `sample-bundle/` and the parser's test fixtures.
- **`okf_resolve_path`.** `resolve_path` on a fuzzed `value` against fixed, valid
  `source_concept_id`s (`"b"`, `"a/b"`, `"a/b/c"`): it copies the source's directory
  segments unchecked, trusting `file_to_concept_id`, so a fuzzed source would only report
  false positives. Asserts what `resolved_paths_are_normal` states: no result starts with
  `/`, and a non-empty result has no `""`, `.` or `..` segment (`Some("")`, the bundle
  root, is valid).
- **`stix_to_okf`.** `cyber_gecko::stix::to_okf` directly. Seeds: the detection and
  strategy test bundles.
- **`hnsw_snapshot`.** `load_snapshot` splits into a private
  `parse_snapshot_bytes(bytes, model_id, dim, max_bytes)` that it calls after reading the
  file. A `#[doc(hidden)] pub fn HnswIndex::replay_snapshot_bytes(bytes, model_id, dim,
  max_bytes) -> usize` parses first, and only on success builds `Inner::empty(dim)`,
  replays every entry through `insert_entry`, runs one probe query only when at least one
  entry was replayed (the same `entries.is_empty()` guard `HnswIndex::query` applies before
  calling `hnsw_rs`), and returns the count. So a rejected snapshot never allocates a
  100,000-element HNSW in the fuzzer. `open_with` is unchanged: it returns a cold-started
  index on a rejected snapshot, which needs the allocation. The fuzz target passes a fixed
  `dim` matching the seeds and a small `max_bytes` (1 MiB). Seeds: snapshots written by the
  crate's tests.

Done when each target compiles and survives a seeded 10-minute run with zero panics and
OOMs. A crash is fixed in N39 with a regression unit test, and its input joins the corpus.

## Out of scope

- A write-path fix for stamp step-back (R2): new ledger row if wanted.
- A fix for a sync-vs-belief-edge race, should the measurement show one: new ledger row.
- Fuzzing the sandbox guest-JSON request decoders (`sandbox/mem_host.rs`,
  `cyber-gecko/src/detect/request.rs`) and `cyber_gecko::sensors::parse`: both read
  untrusted input and are worth a row of their own; `gecko.toml` and server request bodies
  are not.

## Files

New: `verification/quint/` (three models, three witness files, README), `fuzz/` (crate, four
targets, seed corpus), `.github/workflows/verification.yml` (dispatch only), recipes in
`justfile`. Changed: `Cargo.toml` (`exclude`), `core/gecko-engine/src/okf/parser.rs`,
`core/gecko-semantic-index/src/index.rs`, one live test in
`core/mem-gecko/tests/writer_reader_integration/concurrency.rs` (or the engine's sync tests,
whichever already sets up two connections). Docs: KNOWN-LIMITATIONS (stamp section, sync
race), TYPEDB-NOTES (the measurement), the ledger (N39 closed, new rows for anything out of
scope that a model or measurement confirms).

## Tests

- Unit: `parse_concept_source` agrees with `parse_concept` on the parser fixtures;
  `replay_snapshot_bytes` agrees with `open_detached` on the crate's snapshot fixtures and
  rejects a truncated one without building an index.
- Integration (Tier 2): the two-connection delete-vs-edge commit race.
- Each counterexample a model finds and each fuzz crash: one failing-first regression test.
