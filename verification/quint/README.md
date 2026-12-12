# Quint models

Executable models of protocols the Rust tests cannot interleave exhaustively. Each
model proves a protocol, not the Rust: an action names the function it stands for,
and a counterexample becomes a failing Rust test before any fix.

```bash
just verify-models     # needs Node 18+; Java 17+ for rows marked verify=yes
```

`scripts/verify-models.sh` runs every `*_test.qnt` witness file with `quint test`
(witness names end in `Test`, and the script fails if fewer run than the file
defines), then each row of `manifest.tsv` with
`quint run --seed=0x4e3339 --n-threads=1 --max-samples=20000 --max-steps=<row>`,
and bounded `quint verify` for rows marked `verify=yes`. A `hold` row must report no
violation, a `fail` row must report one; any other quint output is an error. A failing
row's trace is written to `traces/` (git-ignored). Quint is pinned to 0.35.0 through
`npx`.

A full `just verify-models` took 90 s locally (2026-12-12): 13 witnesses, 12 seeded
runs, no `verify` rows.

`verify=yes` is set on no row yet: Apalache could not be run where the models were
written (no Java). The dispatch workflow installs Java 17 and sets
`VERIFY_REQUIRED=1`, so a row switched to `yes` is checked there.

## `open_index.qnt`

The semantic-index handle protocol of one runtime over one database
(`gecko-runtime/src/ops/resources.rs`, `gecko-runtime/src/ops/mod.rs`,
`core/mem-gecko/src/writer/index.rs`). Three tasks; at most 5 handles and 2 graph
commits; `max_steps` 30 (the longest witness is 24 steps).

| `pc` / action | Rust |
|---|---|
| `idle` (`run`) | `RunResources::slot` |
| `idle` (`evict`), `evictTake`, `evictDetach` | `RunResources::evict_index`: `take_index`, then `HnswIndex::detach` |
| `idxInit` | `OnceCell::get_or_try_init` in `RunResources::index` (serve, open, wait, cancel) |
| `opening` | `RunResources::open_index` (locked, detached on contention, failed, cancelled) |
| `forgetUnopened` | `RunResources::forget_unopened` (`strong_count == 2`) |
| `settle` | `RunResources::settle`, then the promote decision in `index` |
| `promote`, `promoteCheck` | `RunResources::promote_if_free` (probe lock, cache recheck, lock probe) |
| `swapIn`, `swapLost` | `RunResources::swap_in` (install and supersede, or detach fresh and recurse) |
| `recLock` … `recFinish` | `OpenIndex::reconcile_if_stale` (lock, watermark read, superseded check, take, recheck, enumerate, finish; `DueUnlessDone` on cancel) |
| `write` | a run's graph commit |
| `hook`, `hookBg` | `MemWriter::spawn_hook` (`AbandonGuard`, `RaiseOnDrop`) |
| `dropRun` | `RunIndex::drop` |
| `otherLock`, `otherUnlock`, `otherCommit` | another process holding the file lock, or writing the graph |

Abstractions: the graph only grows (item k is the k-th commit; the watermark is the
commit count). Every index hook in `mem-gecko` (`best_effort_index`, `_remove`,
`_replace`) follows an `assert`, `retract` or `supersede`, each of which writes
`belief-validity` rows, so every index-changing commit moves `IndexWatermark`; removals
are symmetric to additions and omitted. A persist is atomic with the index update it
follows, as the Rust holds the index's write lock across both. A handle is never
dropped, so a lock an `Arc` drop would release stays held in the model.

| Invariant | Expect | Meaning |
|---|---|---|
| `I1_oneSaver` | hold | at most one handle saves, and it holds the file lock; the lock's holder saves |
| `I2a_noSaveAfterDetach` | hold | no save by a detached handle |
| `I2b_removedEndsDetached` | hold | a handle an eviction, settle or lost swap removed is detached and unlocked |
| `I3_noLostDrift` | hold | the cached handle, flag lowered, not superseded, watermark current and no reconcile in flight, holds every committed item but those whose hook on it is running |
| `I4_emptySlotReused` | hold | an empty cached slot nobody opens leaves no saver but one a call still holds |
| `I4strong_noEmptySlotWithoutWaiter` | **fail** | a cancelled sole opener leaves an empty slot with no waiter |
| `I5_watermarkOnlyAfterCleanReconcile` | hold | a cached watermark w (flag lowered, not superseded) means the handle holds items 1..w |
| `I6_probeOrder` | hold | probe locks are taken in increasing handle order (no deadlock in the recursion) |
| `I7_unlockBeforeRecurse` | hold | `swap_in` detaches its fresh handle before recursing |

Witnesses (`open_index_test.qnt`): `contentionThenPromotionTest`,
`evictionDuringOpenTest`, `lostPromotionRecursesTest`,
`supersededWriteReconciledViaDropTest`, `reconcileCancelledMidwayTest`,
`cancelledOpenLeavesEmptySlotTest`.

**`I4strong` is accepted.** Its counterexample is an opener cancelled inside
`get_or_try_init` with no other waiter: `forget_unopened` never runs, so the empty
slot stays cached (and in `open_index_names`). `cancelledOpenLeavesEmptySlotTest`
shows the next `index` call for the database reuses that slot, and `I4` holds, so the
leak is one empty slot per database name until it is used or evicted. No drop guard is
added to `index()`.

**What the invariants catch.** Mutating the model, one change at a time, with the same
seed and 50,000 samples:

| Mutation | Caught by |
|---|---|
| a lost swap keeps its fresh handle attached | `I2b` (and `I7` on the `lostPromotionRecursesTest` path) |
| eviction does not detach | `I2b` |
| `detach` keeps the file lock | `I1`, `I2b` |
| `RunIndex::drop` raises nothing | not caught |
| `reconcile_if_stale` drops its superseded recheck | not caught |
| `reconcile_if_stale` caches the watermark with the flag raised | not caught |

The last three are second lines of defence in this model: every index-changing commit
moves the watermark, and a promoted handle starts with no cached watermark, so the
next reconciliation catches up without them. They would matter for an index write
that leaves the watermark unchanged, which `mem-gecko` does not make today.

Random simulation reaches the deep scenarios (the recursive promotion) rarely: the
`I7` mutation was caught on the witness path, not by `quint run`. Bounded `quint verify`
is what covers them exhaustively.

## `stamps.qnt`

Recorded-time stamps across processes and restarts. Two processes, two beliefs, clocks
up to 8 ticks, steps back of 1–3; `max_steps` 20.

| Action | Rust |
|---|---|
| `begin` | `WriteStamper::stamp` (`core/gecko-engine/src/db/write_stamp.rs`): `max(clock, last + 1)`, or the clock with no `last`; one per process at a time under its write gate (`SharedConnection::write_lane`) |
| `commit` | the write transaction's commit; `supersede` and `retract` carry `skew_guard` (`core/mem-gecko/src/tql.rs`), checked against what is stored then |
| `restart` | a new process: no `last`, no write in flight |
| `tick`, `stepBack` | the wall clocks: both advance together; one may step back |

| Invariant | Expect | Meaning |
|---|---|---|
| `S1_noInvertedWindow` | hold | every closed `belief-validity` row closes at or after it opened |
| `S2_noStampBeforeStoredInstant` | **fail** | no write is recorded before an instant already stored |

S2 fails for `assert_belief`, `contest` and `rests_on`, which carry no guard, in three
shapes, one witness each:

- a restart whose clock stepped back (`stepBackAcrossRestartAcceptedByAssertTest`);
- two processes with skewed clocks (`twoProcessesWithSkewedClocksTest`);
- two processes with **one** clock: process A stamps, process B stamps later and
  commits, then A commits its earlier stamp (`interleavedStampAndCommitWithSyncedClocksTest`).
  Stamping and committing are separate steps and no gate spans processes, so this
  needs no clock fault at all.

`supersede` and `retract` refuse the stepped-back close instead
(`stepBackAcrossRestartRefusedBySkewGuardTest`), which is why S1 holds; removing the
guard makes S1 fail. Per the N39 ruling R2 this is documented, not fixed.

## `sync_vs_beliefs.qnt`

A bundle sync dropping concept C races a belief write, in another process, that links
a memory item to C. `max_steps` 12.

| Action | Rust |
|---|---|
| `syncBegin`, `syncCommit` | `sync_in_one_transaction` (`core/gecko-engine/src/syncer/bundle.rs`): retire C when its snapshot shows a belief edge on it (`retire_concepts`), else delete it (`delete_concepts_gc`) |
| `beliefBegin`, `beliefCommit` | a belief write matching C and inserting a `source-link` to it |

`conflictDeleteFirst` and `conflictEdgeFirst` are TypeDB 3.15's answer for the
overlapping pair, both `true`, measured by
`a_concept_delete_committed_before_a_racing_source_link` and
`a_source_link_committed_before_a_racing_concept_delete`
(`core/mem-gecko/tests/writer_reader_integration/concurrency.rs`; TYPEDB-NOTES).

| Invariant | Expect | Meaning |
|---|---|---|
| `Y1_noEdgeOnDeletedConcept` | hold | no belief edge is left on a deleted concept |

Y1 holds only because both orders conflict: setting either constant to `false` makes
it fail. A TypeDB upgrade that changes either outcome fails those two tests first.

Witnesses: `syncSeesEdgeAndRetiresTest`, `deleteCommitsFirstTest`,
`edgeCommitsFirstTest`.
