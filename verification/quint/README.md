# Quint models

Executable models of protocols the Rust tests cannot interleave exhaustively. Each
model checks a protocol, not the Rust: an action names the function it stands for,
and a counterexample becomes a failing Rust test before any fix.

```bash
just verify-models     # needs Node 18+; Java 17+ for rows marked verify=yes
```

`scripts/verify-models.sh` runs every `*_test.qnt` witness file with `quint test`
(each file states its witness count in a `// witnesses: N` line, and the script fails
if a different number pass), then each row of `manifest.tsv` with
`quint run --seed=0x4e3339 --n-threads=1 --max-samples=20000 --max-steps=<row>`, and
bounded `quint verify` for rows marked `verify=yes`. A `hold` row must report no
violation, a `fail` row must report one; any other quint output is an error. Every row
runs, and the script fails if any mismatched or the manifest is empty. A failing row's
trace is written to `traces/` (git-ignored). Quint is pinned to 0.35.0 through `npx`.

**Simulated, not verified.** Every `hold` row is the result of 20,000 seeded random
walks, not an exhaustive check: no row is marked `verify=yes`, because Apalache could
not be run where the models were written (no Java), and whether it accepts these
models within a useful bound is untested. The dispatch workflow installs Java 17 and
sets `VERIFY_REQUIRED=1`, so a row switched to `yes` is checked there.

**Coverage rows.** Rows named `R_…` are expected to fail: each states that some state
is never reached, so its failure proves the seeded walks reach it. They keep a `hold`
row from passing only because the walks never get near the behaviour it is about.

## `open_index.qnt`

The semantic-index handle protocol of one runtime over one database
(`gecko-runtime/src/ops/resources.rs`, `gecko-runtime/src/ops/mod.rs`,
`core/mem-gecko/src/writer/index.rs`). Three tasks; at most 5 handles; 3 commits by
the runtime's runs and 1 by another process; `max_steps` 60 (two coverage rows are first
reached between 40 and 60; the longest witness, `supersedeRacingTakeTest`, is about 55
steps).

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
| `recLock` … `recFinish` | `OpenIndex::reconcile_if_stale` around `MemWriter::reconcile_index`: lock, watermark read, superseded check, take, recheck, read held ids then the graph, finish clean, partially (`Ok` with failures, flag raised) or with an error; `DueUnlessDone` on cancel |
| `write` (`go`, `del`) | a run's commit adding an item (`assert`) or removing one (`retract`) |
| `hook`, `hookBg` | `MemWriter::spawn_hook` (`AbandonGuard`; the abandoned update landing late and raising again) |
| `dropRun` | `RunIndex::drop` |
| `otherLock`, `otherUnlock`, `otherCommit` | another process holding the file lock, or adding an item |

Abstractions:

- The graph is a set of items and the watermark is the commit count. Every index hook
  in `mem-gecko` (`best_effort_index`, `_remove`, `_replace`) follows an `assert`,
  `retract` or `supersede`, each of which writes `belief-validity` rows, so every
  index-changing commit moves `IndexWatermark`.
- A persist is atomic with the index update it follows, as the Rust holds the index's
  write lock across both, so "a handle never saves after `detach`" (detach waiting out
  a persist in flight) is not modelled; `HnswIndex`'s own tests cover it.
- Cancellation is modelled where it changes state: inside `get_or_try_init`, in
  `reconcile_if_stale`, and the hook's caller. `settle`, `promote_if_free` and
  `swap_in` run their detach to completion on the blocking pool, so cancelling them is
  omitted, as are direct memory writes (`Reconcile::Skip`).
- A handle is never dropped, so a lock an `Arc` drop would release stays held.

| Invariant | Expect | Meaning |
|---|---|---|
| `I1_oneSaver` | hold | at most one handle saves, and it holds the file lock; the lock's holder saves |
| `I2b_removedEndsDetached` | hold | a handle an eviction, settle or lost swap removed is detached and unlocked |
| `I3_noLostDrift` | hold | the cached handle, when it would skip its next reconciliation (none in flight, flag lowered, not superseded, watermark current), agrees with the graph on every item but those whose hook on it is still running |
| `I4_emptySlotReused` | hold | an empty cached slot nobody opens leaves no saver but one a call still holds |
| `I4strong_noEmptySlotWithoutWaiter` | **fail** | a cancelled sole opener leaves an empty slot with no waiter |
| `I5_everySkippingHandleInStep` | hold | as I3, for every handle, cached or not |
| `I6_probeOrder` | hold | probe locks are taken in increasing handle order (no deadlock in the recursion) |
| `I7_unlockBeforeRecurse` | hold | `swap_in` detaches its fresh handle before recursing; the ghost is set in the step that recurses, so it guards the model against reordering the two |
| `R_noHook`, `R_noRemoval`, `R_noPartialReconcile`, `R_noLateLanding`, `R_noPromotion`, `R_noChangedRunOnSupersededHandle`, `R_noTwoProbes` | **fail** | coverage |

**I3 and I5 have a known counterexample the walks do not reach.** `reconcile_if_stale`
checks that its handle is not superseded, then takes the shared flag. A promotion can
land between the two, and an abandoned update can then land on the promoted handle
once its watermark is current, raising the flag. The take lowers that flag again, and
until the recheck that follows puts it back, the promoted handle would skip its
reconciliation while out of step with the graph. `supersedeRacingTakeTest` drives this
path: it asserts that I3 fails in that window and holds after the recheck. The Rust has
the same window between `self.drift.take()` and the second `is_superseded()`. A run
that reads the promoted handle inside the window uses the stale index for that run, and
the next run reconciles it. The manifest's `hold` for I3 and I5 is what 20,000 seeded
walks show, not a claim that no path breaks them.

The I4 the plan named ("one handle per slot, a unique cached slot") holds by the
model's construction (a `OnceCell` slot is set once; the cache has one entry), so I4
checks instead that an empty cached slot strands no saver.

Witnesses (`open_index_test.qnt`, 12): `contentionThenPromotionTest`,
`evictionDuringOpenTest`, `lostPromotionRecursesTest`,
`contendedRecursionServesItsTargetTest`,
`supersededWriteReconciledViaDropTest` (through the promoted handle's reconcile),
`reconcileCancelledMidwayTest`, `cancelledOpenLeavesEmptySlotTest`,
`partialReconcileTest`, `lateAbandonedUpsertTest`, `cancelAfterLateLandingTest`,
`failAfterLateLandingTest`, `supersedeRacingTakeTest`.

**`I4strong` is accepted.** Its counterexample is an opener cancelled inside
`get_or_try_init` with no other waiter: `forget_unopened` never runs, so the empty
slot stays cached (and in `open_index_names`). `cancelledOpenLeavesEmptySlotTest`
shows the next `index` call for the database reuses that slot, and `I4` holds, so the
leak is one empty slot per database name until it is used or evicted. No drop guard is
added to `index()`.

**What the invariants catch.** Mutating the model one change at a time, with the same
seed, 50,000 samples and 60 steps:

| Mutation | Caught by |
|---|---|
| every flag raise is a no-op | `I3` |
| a partial reconciliation raises no flag | `I3`, `I5` |
| an abandoned update that lands late raises no flag | `I3` on the `lateAbandonedUpsertTest` path (a stale removed item stays), not by the walks |
| a cancelled reconciliation raises no flag (`DueUnlessDone`) | `I3` on `cancelAfterLateLandingTest`, and `reconcileCancelledMidwayTest`'s flag check; not by the walks |
| a failed reconciliation raises no flag | `I3` on `failAfterLateLandingTest`, not by the walks |
| `reconcile_if_stale` drops its superseded recheck | `I3` on `supersedeRacingTakeTest`, not by the walks |
| a contended recursive promotion serves the outer call's handle, not its target | `contendedRecursionServesItsTargetTest` |
| a lost swap keeps its fresh handle attached | `I2b`, `I7` |
| eviction does not detach | `I2b` |
| `detach` keeps the file lock | `I1` |
| a failed hook, an abandoned caller's immediate raise, or `RunIndex::drop` raises no flag | not caught |
| `reconcile_if_stale` caches the watermark after a clean finish with the flag raised | not caught |

The flag is load-bearing for what no commit announces: a reconciliation that leaves
items unembedded, and an abandoned update that lands after a later commit was
reconciled. A late landing can leave a handle whose watermark is current and whose
only sign of staleness is the flag, so every raise that restores the flag after a
reconciliation has taken it is load-bearing too: the cancel raise, the failure raise and
the superseded recheck. Each has a witness that fails when the raise is deleted. The
four raises still uncaught follow a commit that already moved the watermark (a failed
hook, an abandoned caller's immediate raise, a write on a superseded handle), or the
watermark keep on a clean finish, which a raised flag already overrides, so in this
model the next reconciliation catches up without them. They are second lines of
defence for an index write that leaves the watermark unchanged, which `mem-gecko` does
not make today: every caller of `best_effort_index`, `best_effort_remove`,
`best_effort_replace` and `index_new_belief` writes or closes a `belief-validity` row.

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
| `R_noRefusal` | **fail** | coverage: a close is refused by `skew_guard` |

S2 fails for all five writes. `skew_guard` checks only the closed belief's own open
rows, so it protects S1 (no inverted window) and nothing more. The shapes, one witness
each:

- a restart whose clock stepped back (`stepBackAcrossRestartAcceptedByAssertTest`);
- two processes with skewed clocks (`twoProcessesWithSkewedClocksTest`);
- two processes with **one** clock: process A stamps, process B stamps later and
  commits, then A commits its earlier stamp (`interleavedStampAndCommitWithSyncedClocksTest`).
  Stamping and committing are separate steps and no gate spans processes, so this
  needs no clock fault at all;
- a `supersede` that passes `skew_guard` (its belief was recorded at its stamp) and
  is recorded before an instant stored on another belief
  (`guardedCloseBeforeStoredInstantTest`).

A `supersede` or `retract` whose stamp precedes an open row of its own belief is
refused (`stepBackAcrossRestartRefusedBySkewGuardTest`), which is why S1 holds;
removing the guard makes S1 fail. Per the N39 ruling R2 this is documented, not fixed
(ledger row N42).

## `sync_vs_beliefs.qnt`

A bundle sync dropping concept C races a belief write, in another process, that links
a memory item to C. `max_steps` 12.

| Action | Rust |
|---|---|
| `syncBegin`, `syncCommit` | `sync_in_one_transaction` (`core/gecko-engine/src/syncer/bundle.rs`): retire C when its snapshot shows a belief edge on it (`retire_concepts`), else delete it (`delete_concepts_gc`) |
| `beliefBegin`, `beliefCommit` | a belief write matching C and inserting a `source-link` to it |

`conflictDeleteFirst` and `conflictEdgeFirst` are TypeDB's answer (3.15, re-checked on 3.16.0-rc1) for the
overlapping pair, both `true`, measured by
`a_concept_delete_committed_before_a_racing_source_link` and
`a_source_link_committed_before_a_racing_concept_delete`
(`core/mem-gecko/tests/writer_reader_integration/concurrency.rs`; TYPEDB-NOTES).

| Invariant | Expect | Meaning |
|---|---|---|
| `Y1_noEdgeOnDeletedConcept` | hold | no belief edge is left on a deleted concept |
| `R_noAbortedCommit` | **fail** | coverage: a commit is refused for conflict |

Y1 holds only because both orders conflict: setting either constant to `false` makes
it fail. A TypeDB upgrade that changes either outcome fails those two tests first.

Witnesses (3): `syncSeesEdgeAndRetiresTest`, `deleteCommitsFirstTest`,
`edgeCommitsFirstTest`.
