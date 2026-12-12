// Recorded-time stamps across processes and restarts: each process's per-database
// `WriteStamper` (`core/gecko-engine/src/db/write_stamp.rs`, kept per
// `SharedConnection::write_lane` in `router.rs`) hands out `max(clock, last + 1)`
// under that process's write gate; nothing orders two processes. A write stamps when
// it begins and lands when it commits, and `supersede`/`retract` carry `skew_guard`
// (`core/mem-gecko/src/tql.rs`), evaluated at commit against what is stored.
//
// Time is in whole ticks; the Rust's 1 µs step is one tick.
module stamps {
  pure val PROCESSES = 2
  pure val PIDS = 0.to(PROCESSES - 1)
  pure val BELIEFS = 2
  pure val BIDS = 0.to(BELIEFS - 1)
  pure val CLOCK_MAX = 8
  pure val MAX_STEP = 3
  pure val KINDS = Set("assert", "contest", "restsOn", "supersede", "retract")

  // A write between its stamp and its commit; kind "" for none.
  type Pending = { kind: str, belief: int, stamp: int }
  // A `belief-validity` row; rt -1 while open.
  type Row = { belief: int, rf: int, rt: int }
  // An edge's `created-at`.
  type Edge = { kind: str, belief: int, at: int }

  type State = {
    clock: int -> int,
    // The stamper's last stamp; -1 when the process has none (fresh or restarted).
    last: int -> int,
    pending: int -> Pending,
    rows: Set[Row],
    edges: Set[Edge],
    refused: int,
    // Ghost: a write was committed with a stamp before an instant already stored.
    stampedBeforeStored: bool,
  }

  var s: State

  pure val NONE: Pending = { kind: "", belief: -1, stamp: -1 }

  def maxStored(st: State): int =
    val instants = st.rows.map(r => r.rf)
      .union(st.rows.filter(r => r.rt >= 0).map(r => r.rt))
      .union(st.edges.map(e => e.at))
    instants.fold(-1, (a, b) => if (a > b) a else b)

  def stored(st: State, b: int): bool = st.rows.exists(r => r.belief == b)
  def asserted(st: State, b: int): bool = st.rows.exists(r => r.belief == b and r.rt == -1)

  action init = s' = {
    clock: PIDS.mapBy(_ => 0),
    last: PIDS.mapBy(_ => -1),
    pending: PIDS.mapBy(_ => NONE),
    rows: Set(), edges: Set(), refused: 0, stampedBeforeStored: false,
  }

  // Both clocks advance together.
  action tick = all {
    PIDS.forall(p => s.clock.get(p) < CLOCK_MAX),
    s' = { ...s, clock: PIDS.mapBy(p => s.clock.get(p) + 1) },
  }

  // One process's wall clock steps back.
  action stepBack(p: int, d: int): bool = all {
    d >= 1, d <= MAX_STEP, s.clock.get(p) >= d,
    s' = { ...s, clock: s.clock.set(p, s.clock.get(p) - d) },
  }

  // A restart drops the stamper's last stamp and any write in flight.
  action restart(p: int): bool = s' = {
    ...s, last: s.last.set(p, -1), pending: s.pending.set(p, NONE),
  }

  // `WriteStamper::stamp`, under the process's write gate (one write at a time).
  action begin(p: int, kind: str, b: int): bool = all {
    s.pending.get(p).kind == "",
    val now = s.clock.get(p)
    val prev = s.last.get(p)
    val stamp = if (prev >= 0 and prev + 1 > now) prev + 1 else now
    s' = { ...s, last: s.last.set(p, stamp),
                 pending: s.pending.set(p, { kind: kind, belief: b, stamp: stamp }) },
  }

  // The commit. An assert opens a row for a belief not yet stored; contest and
  // rests-on add an edge to a stored belief; supersede and retract close an asserted
  // belief's open rows, refused by `skew_guard` when an open row of it was recorded
  // after the stamp (equal stamps pass).
  action commit(p: int): bool = all {
    s.pending.get(p).kind != "",
    val w = s.pending.get(p)
    val b = w.belief
    val before = maxStored(s)
    val cleared = { ...s, pending: s.pending.set(p, NONE) }
    val applies =
      if (w.kind == "assert") not(stored(s, b))
      else if (w.kind == "contest" or w.kind == "restsOn") stored(s, b)
      else asserted(s, b)
    val skewRefused =
      (w.kind == "supersede" or w.kind == "retract")
        and s.rows.exists(r => r.belief == b and r.rt == -1 and r.rf > w.stamp)
    if (not(applies) or skewRefused)
      s' = { ...cleared, refused: s.refused + (if (skewRefused) 1 else 0) }
    else
      val rows =
        if (w.kind == "assert") s.rows.union(Set({ belief: b, rf: w.stamp, rt: -1 }))
        else if (w.kind == "supersede" or w.kind == "retract")
          s.rows.map(r => if (r.belief == b and r.rt == -1) { ...r, rt: w.stamp } else r)
        else s.rows
      val edges =
        if (w.kind == "assert") s.edges
        else s.edges.union(Set({ kind: w.kind, belief: b, at: w.stamp }))
      s' = { ...cleared, rows: rows, edges: edges,
             stampedBeforeStored: s.stampedBeforeStored or w.stamp < before },
  }

  action step = any {
    tick,
    nondet p = PIDS.oneOf()
    nondet d = 1.to(MAX_STEP).oneOf()
    nondet k = KINDS.oneOf()
    nondet b = BIDS.oneOf()
    any { stepBack(p, d), restart(p), begin(p, k, b), commit(p) },
  }

  // No system window is inverted: a closed row closes at or after it opened.
  val S1_noInvertedWindow: bool = s.rows.forall(r => r.rt == -1 or r.rt >= r.rf)

  // Expected to fail: a write recorded before an instant already stored.
  val S2_noStampBeforeStoredInstant: bool = not(s.stampedBeforeStored)

  // Coverage, expected to fail: `quint run` reaches a refused close.
  val R_noRefusal: bool = s.refused == 0
}
