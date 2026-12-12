// The semantic-index handle protocol of one runtime over one database:
// `RunResources::index` and its slot cache, promotion of a detached handle once the
// file's lock frees, eviction, `OpenIndex::reconcile_if_stale`, a run's post-commit
// index hook, and `RunIndex::drop` (gecko-runtime/src/ops/resources.rs,
// gecko-runtime/src/ops/mod.rs, core/mem-gecko/src/writer/index.rs). Another process
// appears only as a holder of the file's lock and as a writer to the graph.
//
// One action per await point of the Rust. README.md maps each `pc` to its function.
//
// Abstractions: the graph only grows (item k is the k-th commit and the watermark is
// the commit count); removals are symmetric and omitted. A persist is atomic with
// the index update it follows, as the Rust holds the index's write lock across both.
module open_index {
  // ---- bounds ----
  pure val TASKS = 3
  pure val TASK_IDS = 0.to(TASKS - 1)
  pure val MAX_ITEMS = 2
  pure val MAX_HANDLES = 5

  // ---- types ----
  type Holder = H(int) | OtherProc | Free

  type Handle = {
    // Opened holding the file's lock (`OpenMode::Locked`).
    locked: bool,
    detached: bool,
    superseded: bool,
    // The shared `IndexDrift`, named by the id of the handle that created it.
    drift: int,
    // The watermark cached by the last clean reconciliation; -1 for none.
    cachedWm: int,
  }

  type Task = {
    pc: str,
    // The slot this call holds an `Arc` of, inside `index()`; -1 otherwise.
    slot: int,
    // The handle the call serves.
    h: int,
    openedHere: bool,
    // `probe` mutexes held, in acquisition order.
    probes: List[int],
    // The handle `promote_if_free` is promoting.
    target: int,
    // The fresh locked handle a promotion built.
    fresh: int,
    // The watermark read before reconciling.
    wm: int,
    // The graph commit count the reconciliation enumerated.
    snap: int,
    took: bool,
    // The item this run committed, its hook pending.
    item: int,
    changed: bool,
  }

  type State = {
    tasks: int -> Task,
    handles: int -> Handle,
    nextH: int,
    drifts: int -> bool,
    // OnceCell slots: slot -> handle, -1 while empty.
    slots: int -> int,
    nextSlot: int,
    // The database's slot in the cache, -1 when it has none.
    cached: int,
    // The task inside the slot's `get_or_try_init` closure, -1 for none.
    opener: int -> int,
    fileLock: Holder,
    // The items the snapshot file holds.
    file: Set[int],
    // Graph commits so far (the watermark).
    graph: int,
    // The items each handle's in-memory index holds.
    index: int -> Set[int],
    probeHolder: int -> int,
    reconHolder: int -> int,
    // Ghost: handles an eviction, a settle or a lost swap removed and detached.
    removed: Set[int],
    // Ghost: a save was made by a detached handle.
    savedDetached: bool,
    // Ghost: a promotion recursed while its fresh handle still held the lock.
    recursedHoldingLock: bool,
  }

  var s: State

  pure val IDLE: Task = {
    pc: "Idle", slot: -1, h: -1, openedHere: false, probes: List(), target: -1,
    fresh: -1, wm: -1, snap: -1, took: false, item: -1, changed: false,
  }

  // ---- helpers ----
  def tk(t: int): Task = s.tasks.get(t)
  def hd(h: int): Handle = s.handles.get(h)
  def items(n: int): Set[int] = 1.to(n)
  def saves(h: int): bool = hd(h).locked and not(hd(h).detached)

  val cachedHandle: int =
    if (s.cached >= 0) s.slots.get(s.cached) else -1

  // Arc strong count of a slot: the cache's reference plus each call inside `index()`.
  pure val INDEX_PCS = Set("IdxInit", "Opening", "ForgetUnopened", "Settle")
  def slotRefs(sl: int): int =
    (if (s.cached == sl) 1 else 0)
      + TASK_IDS.filter(u => tk(u).slot == sl and INDEX_PCS.contains(tk(u).pc)).size()

  def raise(st: State, d: int): State = { ...st, drifts: st.drifts.set(d, true) }

  // `HnswIndex::detach`: stops saving and releases a held lock.
  def detach(st: State, h: int): State = {
    ...st,
    handles: st.handles.set(h, { ...st.handles.get(h), detached: true }),
    fileLock: if (st.fileLock == H(h)) Free else st.fileLock,
  }

  // A handle opened from the file; it takes the lock when it is free.
  def newHandle(st: State, drift: int, takeLock: bool): State =
    val h = st.nextH
    {
      ...st,
      handles: st.handles.put(h, { locked: takeLock, detached: false, superseded: false,
                                   drift: drift, cachedWm: -1 }),
      nextH: h + 1,
      drifts: if (drift == h) st.drifts.put(h, true) else st.drifts,
      index: st.index.put(h, st.file),
      probeHolder: st.probeHolder.put(h, -1),
      reconHolder: st.reconHolder.put(h, -1),
      fileLock: if (takeLock) H(h) else st.fileLock,
    }

  // An index update on `h`, saved when `h` saves.
  def addItems(st: State, h: int, xs: Set[int]): State =
    val idx = st.index.get(h).union(xs)
    val doesSave = st.handles.get(h).locked and not(st.handles.get(h).detached)
    {
      ...st,
      index: st.index.set(h, idx),
      file: if (doesSave) idx else st.file,
      savedDetached: st.savedDetached or (doesSave and st.handles.get(h).detached),
    }

  def releaseProbes(st: State, t: int): State = {
    ...st,
    probeHolder: st.tasks.get(t).probes.foldl(st.probeHolder, (m, p) => m.set(p, -1)),
  }

  def setTask(st: State, t: int, r: Task): State = { ...st, tasks: st.tasks.set(t, r) }

  // ---- init ----
  action init = s' = {
    tasks: TASK_IDS.mapBy(_ => IDLE),
    handles: Map(), nextH: 0, drifts: Map(),
    slots: Map(), nextSlot: 0, cached: -1, opener: Map(),
    fileLock: Free, file: Set(), graph: 0, index: Map(),
    probeHolder: Map(), reconHolder: Map(),
    removed: Set(), savedDetached: false, recursedHoldingLock: false,
  }

  // ---- RunResources::index ----

  // `slot()`: the cached slot, or a new empty one added to the cache.
  action idle(t: int, c: str): bool = all {
    tk(t).pc == "Idle",
    any {
      all {
        c == "run",
        if (s.cached >= 0)
          s' = setTask(s, t, { ...IDLE, pc: "IdxInit", slot: s.cached })
        else
          val sl = s.nextSlot
          s' = setTask({ ...s, slots: s.slots.put(sl, -1), opener: s.opener.put(sl, -1),
                         nextSlot: sl + 1, cached: sl },
                       t, { ...IDLE, pc: "IdxInit", slot: sl }),
      },
      all { c == "evict", s' = setTask(s, t, { ...IDLE, pc: "EvictTake" }) },
    },
  }

  // `get_or_try_init`: serve the slot's handle, run the open, or wait on the one
  // running. A waiter may be cancelled.
  action idxInit(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "IdxInit",
      any {
        all { c == "go", s.slots.get(k.slot) >= 0,
              s' = setTask(s, t, { ...k, pc: "Settle", h: s.slots.get(k.slot) }) },
        all { c == "go", s.slots.get(k.slot) < 0, s.opener.get(k.slot) == -1,
              s' = setTask({ ...s, opener: s.opener.set(k.slot, t) }, t,
                           { ...k, pc: "Opening", openedHere: true }) },
        all { c == "cancel", s' = setTask(s, t, IDLE) },
      },
    }

  // `open_index`: takes the lock or opens detached; fails; or the caller is
  // cancelled, which drops the open and leaves the slot empty.
  action opening(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "Opening",
      any {
        all { c == "ok", s.nextH < MAX_HANDLES,
              val h = s.nextH
              val st = newHandle(s, h, s.fileLock == Free)
              s' = setTask({ ...st, slots: st.slots.set(k.slot, h),
                                     opener: st.opener.set(k.slot, -1) },
                           t, { ...k, pc: "Settle", h: h }) },
        all { c == "fail",
              s' = setTask({ ...s, opener: s.opener.set(k.slot, -1) }, t,
                           { ...k, pc: "ForgetUnopened" }) },
        all { c == "cancel",
              s' = setTask({ ...s, opener: s.opener.set(k.slot, -1) }, t, IDLE) },
      },
    }

  // `forget_unopened`.
  action forgetUnopened(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "ForgetUnopened", c == "go",
      val unused = s.slots.get(k.slot) < 0 and slotRefs(k.slot) == 2
      val st = if (unused and s.cached == k.slot) { ...s, cached: -1 } else s
      s' = setTask(st, t, IDLE),
    }

  // `settle`, then `promote_if_free` for a detached handle this call did not open.
  action settle(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "Settle", c == "go",
      val evicted = s.cached != k.slot
      val st = if (evicted) { ...detach(s, k.h), removed: s.removed.union(Set(k.h)) } else s
      val promote = not(hd(k.h).locked) and not(k.openedHere)
      s' = setTask(st, t, { ...k, slot: -1,
                            pc: if (promote) "Promote" else "RecLock",
                            target: if (promote) k.h else -1 }),
    }

  // `promote_if_free`: one run at a time probes a handle.
  action promote(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "Promote", c == "go", s.probeHolder.get(k.target) == -1,
      s' = setTask({ ...s, probeHolder: s.probeHolder.set(k.target, t) }, t,
                   { ...k, pc: "PromoteCheck", probes: k.probes.append(k.target) }),
    }

  // `promote_if_free` after the probe lock: serve what the cache holds when it moved
  // on; else take the free lock with a fresh handle sharing the drift.
  action promoteCheck(t: int, c: str): bool =
    val k = tk(t)
    val cur = cachedHandle
    all {
      k.pc == "PromoteCheck", c == "go",
      if (cur != k.target)
        s' = setTask(releaseProbes(s, t), t,
                     { ...k, pc: "RecLock", probes: List(),
                       h: if (cur >= 0) cur else k.target })
      else if (s.fileLock == Free and s.nextH < MAX_HANDLES)
        val f = s.nextH
        s' = setTask(newHandle(s, hd(k.target).drift, true), t,
                     { ...k, pc: "SwapIn", fresh: f })
      else
        s' = setTask(releaseProbes(s, t), t, { ...k, pc: "RecLock", probes: List() }),
    }

  // `swap_in`: install the fresh handle in a new slot, mark the old superseded,
  // raise the drift; or, when the cache moved on, detach the fresh handle.
  action swapIn(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "SwapIn", c == "go",
      if (cachedHandle == k.target)
        val ns = s.nextSlot
        val old = hd(k.target)
        val st = raise({ ...s,
                         slots: s.slots.put(ns, k.fresh),
                         opener: s.opener.put(ns, -1),
                         nextSlot: ns + 1, cached: ns,
                         handles: s.handles.set(k.target, { ...old, superseded: true }) },
                       old.drift)
        s' = setTask(releaseProbes(st, t), t,
                     { ...k, pc: "RecLock", probes: List(), h: k.fresh })
      else
        s' = setTask({ ...detach(s, k.fresh), removed: s.removed.union(Set(k.fresh)) }, t,
                     { ...k, pc: "SwapLost" }),
    }

  // `swap_in`'s fallback: promote a detached cached handle in turn, else serve the
  // cache's handle, or the old one.
  action swapLost(t: int, c: str): bool =
    val k = tk(t)
    val cur = cachedHandle
    all {
      k.pc == "SwapLost", c == "go",
      if (cur >= 0 and cur != k.target and not(hd(cur).locked))
        val holding = not(hd(k.fresh).detached) or s.fileLock == H(k.fresh)
        s' = setTask({ ...s, recursedHoldingLock: s.recursedHoldingLock or holding }, t,
                     { ...k, pc: "Promote", target: cur })
      else
        s' = setTask(releaseProbes(s, t), t,
                     { ...k, pc: "RecLock", probes: List(),
                       h: if (cur >= 0) cur else k.target }),
    }

  // ---- OpenIndex::reconcile_if_stale ----

  action recLock(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "RecLock",
      any {
        all { c == "go", s.reconHolder.get(k.h) == -1,
              s' = setTask({ ...s, reconHolder: s.reconHolder.set(k.h, t) }, t,
                           { ...k, pc: "RecRead" }) },
        all { c == "cancel", s' = setTask(s, t, IDLE) },
      },
    }

  action recRead(t: int, c: str): bool =
    val k = tk(t)
    all { k.pc == "RecRead", c == "go", s' = setTask(s, t, { ...k, pc: "RecTake", wm: s.graph }) }

  // A superseded handle always reconciles and never lowers the shared flag. The
  // check and the take are separate atomics in the Rust, so a supersede can land
  // between them.
  action recTake(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "RecTake", c == "go",
      if (hd(k.h).superseded)
        s' = setTask(s, t, { ...k, pc: "RecEnum", took: true })
      else
        s' = setTask(s, t, { ...k, pc: "RecTakeFlag" }),
    }

  action recTakeFlag(t: int, c: str): bool =
    val k = tk(t)
    val d = hd(k.h).drift
    all {
      k.pc == "RecTakeFlag", c == "go",
      s' = setTask({ ...s, drifts: s.drifts.set(d, false) }, t,
                   { ...k, pc: "RecRecheck", took: s.drifts.get(d) }),
    }

  // A supersede that raced the take puts the flag back.
  action recRecheck(t: int, c: str): bool =
    val k = tk(t)
    val d = hd(k.h).drift
    all {
      k.pc == "RecRecheck", c == "go",
      val st = if (hd(k.h).superseded) raise(s, d) else s
      if (not(k.took) and hd(k.h).cachedWm == k.wm)
        s' = setTask({ ...st, reconHolder: st.reconHolder.set(k.h, -1) }, t,
                     { ...k, pc: "Write" })
      else
        s' = setTask(st, t, { ...k, pc: "RecEnum" }),
    }

  // `DueUnlessDone`: a cancelled reconciliation raises the flag.
  def cancelReconcile(t: int): State =
    val k = tk(t)
    setTask({ ...raise(s, hd(k.h).drift), reconHolder: s.reconHolder.set(k.h, -1) }, t, IDLE)

  action recEnum(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "RecEnum",
      any {
        all { c == "go", s' = setTask(s, t, { ...k, pc: "RecFinish", snap: s.graph }) },
        all { c == "cancel", s' = cancelReconcile(t) },
      },
    }

  // Success embeds every item the enumeration saw and caches the watermark when the
  // flag stayed lowered; failure raises the flag and ends the run.
  action recFinish(t: int, c: str): bool =
    val k = tk(t)
    val d = hd(k.h).drift
    all {
      k.pc == "RecFinish",
      any {
        all { c == "ok",
              val st = addItems(s, k.h, items(k.snap))
              val keep = not(st.drifts.get(d))
              val st2 = if (keep)
                          { ...st, handles: st.handles.set(k.h, { ...st.handles.get(k.h), cachedWm: k.wm }) }
                        else st
              s' = setTask({ ...st2, reconHolder: st2.reconHolder.set(k.h, -1) }, t,
                           { ...k, pc: "Write" }) },
        all { c == "fail",
              s' = setTask({ ...raise(s, d), reconHolder: s.reconHolder.set(k.h, -1) }, t, IDLE) },
        all { c == "cancel", s' = cancelReconcile(t) },
      },
    }

  // ---- a run's write and its post-commit hook (`MemWriter::spawn_hook`) ----

  action write(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "Write",
      any {
        all { c == "go", s.graph < MAX_ITEMS,
              s' = setTask({ ...s, graph: s.graph + 1 }, t,
                           { ...k, pc: "Hook", item: s.graph + 1, changed: true }) },
        all { c == "skip", s' = setTask(s, t, { ...k, pc: "Drop" }) },
      },
    }

  // `spawn_hook`: the update lands or fails (raising the flag); a caller dropped
  // first raises the flag at once (`AbandonGuard`), drops its `RunIndex`, and leaves
  // the update running.
  action hook(t: int, c: str): bool =
    val k = tk(t)
    val d = hd(k.h).drift
    all {
      k.pc == "Hook",
      any {
        all { c == "ok", s' = setTask(addItems(s, k.h, Set(k.item)), t, { ...k, pc: "Drop" }) },
        all { c == "fail", s' = setTask(raise(s, d), t, { ...k, pc: "Drop" }) },
        all { c == "cancel",
              val st = raise(s, d)
              val st2 = if (k.changed and hd(k.h).superseded) raise(st, d) else st
              s' = setTask(st2, t, { ...k, pc: "HookBg" }) },
      },
    }

  // The abandoned update finishes and raises the flag again (`RaiseOnDrop` path).
  action hookBg(t: int, c: str): bool =
    val k = tk(t)
    val d = hd(k.h).drift
    all {
      k.pc == "HookBg",
      any {
        all { c == "ok", s' = setTask(raise(addItems(s, k.h, Set(k.item)), d), t, IDLE) },
        all { c == "fail", s' = setTask(raise(s, d), t, IDLE) },
      },
    }

  // `RunIndex::drop`.
  action dropRun(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "Drop", c == "go",
      val st = if (k.changed and hd(k.h).superseded) raise(s, hd(k.h).drift) else s
      s' = setTask(st, t, IDLE),
    }

  // ---- RunResources::evict_index: `take_index`, then `detach` ----

  action evictTake(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "EvictTake", c == "go",
      val h = cachedHandle
      s' = setTask({ ...s, cached: -1 }, t,
                   if (h >= 0) { ...k, pc: "EvictDetach", h: h } else IDLE),
    }

  action evictDetach(t: int, c: str): bool =
    val k = tk(t)
    all {
      k.pc == "EvictDetach", c == "go",
      s' = setTask({ ...detach(s, k.h), removed: s.removed.union(Set(k.h)) }, t, IDLE),
    }

  // ---- another process ----
  action otherLock = all { s.fileLock == Free, s' = { ...s, fileLock: OtherProc } }
  action otherUnlock = all { s.fileLock == OtherProc, s' = { ...s, fileLock: Free } }
  action otherCommit = all { s.graph < MAX_ITEMS, s' = { ...s, graph: s.graph + 1 } }

  // ---- step ----
  pure val CHOICES = Set("run", "evict", "go", "ok", "fail", "cancel", "skip")

  action act(t: int, c: str): bool = any {
    idle(t, c), idxInit(t, c), opening(t, c), forgetUnopened(t, c), settle(t, c),
    promote(t, c), promoteCheck(t, c), swapIn(t, c), swapLost(t, c),
    recLock(t, c), recRead(t, c), recTake(t, c), recTakeFlag(t, c), recRecheck(t, c),
    recEnum(t, c),
    recFinish(t, c), write(t, c), hook(t, c), hookBg(t, c), dropRun(t, c),
    evictTake(t, c), evictDetach(t, c),
  }

  action step = any {
    nondet t = TASK_IDS.oneOf()
    nondet c = CHOICES.oneOf()
    act(t, c),
    otherLock, otherUnlock, otherCommit,
  }

  // ---- invariants ----

  // The items of `h`'s runs whose hook has not landed.
  def pending(h: int): Set[int] =
    TASK_IDS.filter(u => tk(u).h == h and Set("Hook", "HookBg").contains(tk(u).pc))
      .map(u => tk(u).item)

  // At most one handle saves, and it is the lock's holder; the lock's holder saves.
  val I1_oneSaver: bool = and {
    s.handles.keys().filter(h => saves(h)).size() <= 1,
    s.handles.keys().forall(h => saves(h) implies s.fileLock == H(h)),
    s.handles.keys().forall(h => s.fileLock == H(h) implies saves(h)),
  }

  // No handle saves once it is detached.
  val I2a_noSaveAfterDetach: bool = not(s.savedDetached)

  // A handle an eviction, a settle or a lost swap removed is detached and unlocked.
  val I2b_removedEndsDetached: bool =
    s.removed.forall(h => hd(h).detached and s.fileLock != H(h))

  // The cached handle, with no reconciliation of it in flight, flag lowered, not
  // superseded and its cached watermark current, holds every committed item but
  // those whose hook on it is still running.
  val I3_noLostDrift: bool =
    val c = cachedHandle
    if (c >= 0 and s.reconHolder.get(c) == -1 and not(s.drifts.get(hd(c).drift))
        and not(hd(c).superseded) and hd(c).cachedWm == s.graph)
      items(s.graph).subseteq(s.index.get(c).union(pending(c)))
    else true

  // An empty cached slot nobody opens or waits on leaves no handle saving but one a
  // call still holds.
  val I4_emptySlotReused: bool =
    val sl = s.cached
    val held = TASK_IDS.map(u => tk(u).h).union(TASK_IDS.map(u => tk(u).fresh))
    if (sl >= 0 and s.slots.get(sl) < 0 and s.opener.get(sl) == -1)
      s.handles.keys().forall(h => saves(h) implies held.contains(h))
    else true

  // Expected to fail: a cancelled open leaves an empty slot with no waiter.
  val I4strong_noEmptySlotWithoutWaiter: bool =
    val sl = s.cached
    if (sl >= 0 and s.slots.get(sl) < 0)
      s.opener.get(sl) >= 0
        or TASK_IDS.exists(u => tk(u).pc == "IdxInit" and tk(u).slot == sl)
    else true

  // A cached watermark w on a handle whose flag is lowered and that is not
  // superseded means the handle holds every item committed up to w.
  val I5_watermarkOnlyAfterCleanReconcile: bool =
    s.handles.keys().forall(h =>
      if (hd(h).cachedWm >= 0 and not(s.drifts.get(hd(h).drift)) and not(hd(h).superseded))
        items(hd(h).cachedWm).subseteq(s.index.get(h))
      else true)

  // Probe locks are taken in increasing handle order, so the recursion cannot deadlock.
  val I6_probeOrder: bool =
    TASK_IDS.forall(u =>
      val p = tk(u).probes
      p.indices().forall(i => p.indices().forall(j => i < j implies p[i] < p[j])))

  // `swap_in` detaches its fresh handle, releasing the lock, before it recurses.
  val I7_unlockBeforeRecurse: bool = not(s.recursedHoldingLock)
}
