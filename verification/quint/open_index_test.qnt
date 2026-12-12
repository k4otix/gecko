// Reachability witnesses for open_index.qnt: each run drives one scenario to its
// end state, so an invariant cannot pass only because the scenario is unreachable.
// witnesses: 12
module open_index_test {
  import open_index.* from "./open_index"

  // A first run opens detached while another process holds the file's lock; once the
  // lock frees, a second run promotes the handle: the cache holds a locked handle
  // and the old one is superseded.
  run contentionThenPromotionTest =
    init
      .then(otherLock)
      .then(act(0, "run"))        // Idle -> IdxInit
      .then(act(0, "go"))         // IdxInit -> Opening
      .then(act(0, "ok"))         // Opening: contended, opens detached
      .then(act(0, "go"))         // Settle -> RecLock (opened here: no promote)
      .then(otherUnlock)
      .then(act(1, "run"))
      .then(act(1, "go"))         // IdxInit: slot filled -> Settle
      .then(act(1, "go"))         // Settle -> Promote
      .then(act(1, "go"))         // Promote: take probe
      .then(act(1, "go"))         // PromoteCheck: lock free -> fresh, SwapIn
      .then(act(1, "go"))         // SwapIn wins
      .expect(and {
        s.fileLock == H(1),
        cachedHandle == 1,
        s.handles.get(0).superseded,
        s.drifts.get(s.handles.get(1).drift),
      })

  // The database is evicted while its first open is in flight: the open completes on
  // the forgotten slot and settle detaches the handle, releasing the lock.
  run evictionDuringOpenTest =
    init
      .then(act(0, "run"))
      .then(act(0, "go"))         // -> Opening
      .then(act(1, "evict"))      // -> EvictTake
      .then(act(1, "go"))         // cache emptied (no handle yet) -> Idle
      .then(act(0, "ok"))         // open completes, takes the lock
      .then(act(0, "go"))         // Settle: evicted -> detach
      .expect(and {
        s.handles.get(0).detached,
        s.fileLock == Free,
        s.removed.contains(0),
        s.cached == -1,
      })

  // A promotion of handle 0 builds its fresh handle 1 (taking the lock); meanwhile
  // handle 0 is evicted and a new run opens handle 2 detached against handle 1's
  // lock. The promotion loses the swap, detaches handle 1 (freeing the lock) and
  // recurses on the cached handle 2, which it promotes to handle 3.
  run lostPromotionRecursesTest =
    init
      .then(otherLock)
      .then(act(0, "run")).then(act(0, "go")).then(act(0, "ok")).then(act(0, "go"))
      .then(otherUnlock)
      .then(act(1, "run")).then(act(1, "go")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go"))         // PromoteCheck: fresh 1 takes the lock -> SwapIn
      .then(act(2, "evict")).then(act(2, "go")).then(act(2, "go"))  // evict handle 0
      .then(act(2, "run")).then(act(2, "go")).then(act(2, "ok"))    // handle 2, detached
      .then(act(2, "go"))         // Settle -> RecLock
      .then(act(1, "go"))         // SwapIn lost: detach fresh 1 -> SwapLost
      .then(act(1, "go"))         // SwapLost: recurse on handle 2 -> Promote
      .then(act(1, "go"))         // Promote: probe of handle 2 (holds 0 and 2)
      .then(act(1, "go"))         // PromoteCheck: lock free -> fresh 3, SwapIn
      .then(act(1, "go"))         // SwapIn wins
      .expect(and {
        s.handles.get(1).detached,
        s.removed.contains(1),
        s.handles.get(2).superseded,
        cachedHandle == 3,
        s.fileLock == H(3),
      })

  // A run holding a superseded handle commits and indexes an item there; its drop
  // raises the shared drift, so the promoted handle reconciles it in.
  run supersededWriteReconciledViaDropTest =
    init
      .then(otherLock)
      .then(act(0, "run")).then(act(0, "go")).then(act(0, "ok")).then(act(0, "go"))
      .then(act(0, "go"))         // RecLock
      .then(act(0, "go"))         // RecRead
      .then(act(0, "go"))         // RecTake: not superseded
      .then(act(0, "go"))         // RecTakeFlag (raised at open)
      .then(act(0, "go"))         // RecRecheck -> RecEnum
      .then(act(0, "go"))         // RecEnum
      .then(act(0, "ok"))         // RecFinish -> Write
      .then(otherUnlock)
      .then(act(1, "run")).then(act(1, "go")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go"))  // run 1 promotes: handle 0 superseded
      .then(act(0, "go"))         // Write: commit item 1 -> Hook
      .then(act(0, "ok"))         // Hook indexes item 1 into handle 0 only
      .then(act(0, "go"))         // Drop: changed and superseded -> raise
      .then(all { assert(not(s.index.get(1).contains(1))), act(1, "go") })  // RecLock
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "go"))  // RecRead, RecTake, RecTakeFlag
      .then(act(1, "go")).then(act(1, "go"))  // RecRecheck -> RecEnum, RecEnum
      .then(act(1, "ok"))         // the promoted handle reconciles item 1 in
      .expect(and {
        s.handles.get(0).superseded,
        s.index.get(1).contains(1),
        s.handles.get(1).cachedWm == s.commits,
        I3_noLostDrift,
      })

  // A reconciliation cancelled midway raises the drift again.
  run reconcileCancelledMidwayTest =
    init
      .then(act(0, "run")).then(act(0, "go")).then(act(0, "ok")).then(act(0, "go"))
      .then(act(0, "go")).then(act(0, "go")).then(act(0, "go")).then(act(0, "go"))
      .then(act(0, "go"))         // RecLock, RecRead, RecTake, RecTakeFlag, RecRecheck
      .then(act(0, "cancel"))     // RecEnum cancelled
      .expect(and {
        s.drifts.get(s.handles.get(0).drift),
        s.reconHolder.get(0) == -1,
        s.handles.get(0).cachedWm == -1,
      })

  // The only opener of a slot is cancelled mid-open: the empty slot stays cached
  // with no waiter (I4strong's counterexample), and the next run reuses it.
  run cancelledOpenLeavesEmptySlotTest =
    init
      .then(act(0, "run")).then(act(0, "go"))
      .then(act(0, "cancel"))     // Opening cancelled
      .then(all { assert(not(I4strong_noEmptySlotWithoutWaiter)), act(1, "run") })
      .then(act(1, "go")).then(act(1, "ok"))
      .expect(and {
        s.cached == 0,
        s.slots.get(0) == 0,
      })

  // A reconciliation that finishes with items unembedded returns `Ok`, raises the
  // flag and caches no watermark, so the next run reconciles again.
  run partialReconcileTest =
    init
      .then(act(0, "run")).then(act(0, "go")).then(act(0, "ok")).then(act(0, "go"))
      .then(otherCommit)
      .then(act(0, "go")).then(act(0, "go")).then(act(0, "go")).then(act(0, "go"))
      .then(act(0, "go")).then(act(0, "go"))  // RecLock .. RecEnum
      .then(act(0, "partial"))
      .expect(and {
        tk(0).pc == "Write",
        s.drifts.get(0),
        s.handles.get(0).cachedWm == -1,
        not(s.index.get(0).contains(1)),
      })

  // Run 0's upsert of item 1 is abandoned; run 1 removes item 1 and a clean
  // reconciliation leaves the index empty; then the abandoned upsert lands, putting
  // a stale item 1 back, and raises the flag so the next run removes it.
  run lateAbandonedUpsertTest =
    init
      .then(act(0, "run")).then(act(0, "go")).then(act(0, "ok")).then(act(0, "go"))
      .then(act(0, "go")).then(act(0, "go")).then(act(0, "go")).then(act(0, "go"))
      .then(act(0, "go")).then(act(0, "go")).then(act(0, "ok"))  // reconciled, empty
      .then(act(0, "go"))         // Write: item 1 -> Hook
      .then(act(0, "cancel"))     // caller dropped: HookBg
      .then(act(1, "run")).then(act(1, "go")).then(act(1, "go"))  // IdxInit, Settle
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "ok"))  // reconciles item 1 in
      .then(act(1, "del"))        // Write: removes item 1 -> Hook
      .then(act(1, "ok")).then(act(1, "go"))  // the removal lands; Drop
      .then(act(1, "run")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "ok"))  // clean at the watermark
      .then(all { assert(s.index.get(0) == Set() and not(s.drifts.get(0))), act(0, "ok") })
      .expect(and {
        s.index.get(0).contains(1),
        not(s.present.contains(1)),
        s.drifts.get(0),
        I3_noLostDrift,
      })

  // As in lostPromotionRecursesTest, the lost swap recurses on the cached handle 2;
  // another process takes the lock first, so the recursion serves handle 2, the
  // handle it was asked to promote, not the outer call's evicted handle 0.
  run contendedRecursionServesItsTargetTest =
    init
      .then(otherLock)
      .then(act(0, "run")).then(act(0, "go")).then(act(0, "ok")).then(act(0, "go"))
      .then(otherUnlock)
      .then(act(1, "run")).then(act(1, "go")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go"))         // PromoteCheck: fresh 1 takes the lock -> SwapIn
      .then(act(2, "evict")).then(act(2, "go")).then(act(2, "go"))  // evict handle 0
      .then(act(2, "run")).then(act(2, "go")).then(act(2, "ok"))    // handle 2, detached
      .then(act(2, "go"))         // Settle -> RecLock
      .then(act(1, "go"))         // SwapIn lost: detach fresh 1 -> SwapLost
      .then(act(1, "go"))         // SwapLost: recurse on handle 2 -> Promote
      .then(act(1, "go"))         // Promote: probe of handle 2
      .then(otherLock)
      .then(act(1, "go"))         // PromoteCheck: contended -> RecLock
      .expect(and {
        tk(1).pc == "RecLock",
        tk(1).h == 2,
      })

  // After lateAbandonedUpsertTest's late landing, the handle's watermark is current
  // and only the flag says it is stale. A reconciliation that takes the flag and is
  // then cancelled must raise it again (`DueUnlessDone`).
  run cancelAfterLateLandingTest =
    init
      .then(act(0, "run")).then(act(0, "go")).then(act(0, "ok")).then(act(0, "go"))
      .then(act(0, "go")).then(act(0, "go")).then(act(0, "go")).then(act(0, "go"))
      .then(act(0, "go")).then(act(0, "go")).then(act(0, "ok"))
      .then(act(0, "go")).then(act(0, "cancel"))
      .then(act(1, "run")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "ok"))
      .then(act(1, "del")).then(act(1, "ok")).then(act(1, "go"))
      .then(act(1, "run")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "ok"))
      .then(act(0, "ok"))         // the late landing: handle 0 in step by watermark only
      .then(act(2, "run")).then(act(2, "go")).then(act(2, "go"))  // IdxInit, Settle
      .then(act(2, "go")).then(act(2, "go")).then(act(2, "go")).then(act(2, "go"))
      .then(act(2, "go"))         // RecLock .. RecRecheck: the flag is taken -> RecEnum
      .then(act(2, "cancel"))     // RecEnum cancelled
      .expect(and {
        s.index.get(0).contains(1),
        s.drifts.get(0),
        I3_noLostDrift,
      })

  // The same state, with the reconciliation failing: its error raises the flag.
  run failAfterLateLandingTest =
    init
      .then(act(0, "run")).then(act(0, "go")).then(act(0, "ok")).then(act(0, "go"))
      .then(act(0, "go")).then(act(0, "go")).then(act(0, "go")).then(act(0, "go"))
      .then(act(0, "go")).then(act(0, "go")).then(act(0, "ok"))
      .then(act(0, "go")).then(act(0, "cancel"))
      .then(act(1, "run")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "ok"))
      .then(act(1, "del")).then(act(1, "ok")).then(act(1, "go"))
      .then(act(1, "run")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "ok"))
      .then(act(0, "ok"))         // the late landing: handle 0 in step by watermark only
      .then(act(2, "run")).then(act(2, "go")).then(act(2, "go"))  // IdxInit, Settle
      .then(act(2, "go")).then(act(2, "go")).then(act(2, "go")).then(act(2, "go"))
      .then(act(2, "go"))         // RecLock .. RecRecheck: the flag is taken -> RecEnum
      .then(act(2, "go"))         // RecEnum
      .then(act(2, "fail"))
      .expect(and {
        s.index.get(0).contains(1),
        s.drifts.get(0),
        I3_noLostDrift,
      })

  // Run 0 checks that detached handle 0 is not superseded and pauses before taking
  // the shared flag. Run 1 promotes handle 0 to handle 1 and reconciles it; its
  // upsert of item 1 is abandoned; run 2 reconciles item 1 in, removes it and
  // reconciles at the watermark; the abandoned upsert then lands on handle 1 and
  // raises the flag. Run 0's take lowers that flag: until its recheck sees the
  // supersede and raises it again, handle 1 would skip its reconciliation with a
  // stale item (I3 fails in that window), and after the recheck it would not.
  run supersedeRacingTakeTest =
    init
      .then(otherLock)
      .then(act(0, "run")).then(act(0, "go")).then(act(0, "ok")).then(act(0, "go"))
      .then(act(0, "go")).then(act(0, "go")).then(act(0, "go"))  // RecLock, RecRead, RecTake
      .then(otherUnlock)
      .then(act(1, "run")).then(act(1, "go")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go"))  // promotes: handle 1 cached, 0 superseded
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "go")).then(act(1, "go"))
      .then(act(1, "go")).then(act(1, "go")).then(act(1, "ok"))  // handle 1 clean
      .then(act(1, "go")).then(act(1, "cancel"))  // Write item 1; Hook abandoned
      .then(act(2, "run")).then(act(2, "go")).then(act(2, "go"))
      .then(act(2, "go")).then(act(2, "go")).then(act(2, "go")).then(act(2, "go"))
      .then(act(2, "go")).then(act(2, "go")).then(act(2, "ok"))  // item 1 reconciled in
      .then(act(2, "del")).then(act(2, "ok")).then(act(2, "go"))  // item 1 removed
      .then(act(2, "run")).then(act(2, "go")).then(act(2, "go"))
      .then(act(2, "go")).then(act(2, "go")).then(act(2, "go")).then(act(2, "go"))
      .then(act(2, "go")).then(act(2, "go")).then(act(2, "ok"))  // clean at the watermark
      .then(act(1, "ok"))         // the late landing on handle 1 raises the flag
      .then(all { assert(s.index.get(1).contains(1) and s.drifts.get(0)), act(0, "go") })  // RecTakeFlag
      .then(all { assert(not(I3_noLostDrift)), act(0, "go") })  // RecRecheck
      .expect(and {
        s.handles.get(0).superseded,
        s.index.get(1).contains(1),
        s.drifts.get(0),
        I3_noLostDrift,
      })
}
