// Reachability witnesses for stamps.qnt.
// witnesses: 5
module stamps_test {
  import stamps.* from "./stamps"

  // Process 0 asserts at 3, restarts with its clock stepped back to 1, and retracts:
  // the skew guard refuses the close and nothing is written.
  run stepBackAcrossRestartRefusedBySkewGuardTest =
    init
      .then(tick).then(tick).then(tick)
      .then(begin(0, "assert", 0)).then(commit(0))
      .then(restart(0)).then(stepBack(0, 2))
      .then(begin(0, "retract", 0)).then(commit(0))
      .expect(and {
        s.refused == 1,
        s.rows.forall(r => r.rt == -1),
        not(s.stampedBeforeStored),
      })

  // The same restart, but an assert: it commits at 1, before the stored 3.
  run stepBackAcrossRestartAcceptedByAssertTest =
    init
      .then(tick).then(tick).then(tick)
      .then(begin(0, "assert", 0)).then(commit(0))
      .then(restart(0)).then(stepBack(0, 2))
      .then(begin(0, "assert", 1)).then(commit(0))
      .expect(and { s.refused == 0, s.stampedBeforeStored })

  // Process 1's clock runs 2 behind process 0's: its contest of process 0's belief
  // is recorded before the belief.
  run twoProcessesWithSkewedClocksTest =
    init
      .then(tick).then(tick).then(tick)
      .then(stepBack(1, 2))
      .then(begin(0, "assert", 0)).then(commit(0))
      .then(begin(1, "contest", 0)).then(commit(1))
      .expect(s.stampedBeforeStored)

  // One clock for both: process 0 stamps 1, process 1 stamps 2 and commits first,
  // then process 0 commits its earlier stamp.
  run interleavedStampAndCommitWithSyncedClocksTest =
    init
      .then(tick)
      .then(begin(0, "assert", 0))
      .then(tick)
      .then(begin(1, "assert", 1)).then(commit(1))
      .then(commit(0))
      .expect(and { s.clock.get(0) == s.clock.get(1), s.stampedBeforeStored })

  // `skew_guard` checks only the closed belief's own rows: a supersede stamped 1
  // passes it (the belief was recorded at 1) and is recorded before instant 2,
  // already stored on another belief.
  run guardedCloseBeforeStoredInstantTest =
    init
      .then(tick)
      .then(begin(0, "assert", 0)).then(commit(0))
      .then(tick)
      .then(begin(0, "assert", 1)).then(commit(0))
      .then(stepBack(1, 1))
      .then(begin(1, "supersede", 0)).then(commit(1))
      .expect(and {
        s.refused == 0,
        s.rows.exists(r => r.belief == 0 and r.rt == 1),
        s.stampedBeforeStored,
        S1_noInvertedWindow,
      })
}
