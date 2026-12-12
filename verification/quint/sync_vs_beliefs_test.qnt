// Reachability witnesses for sync_vs_beliefs.qnt.
// witnesses: 3
module sync_vs_beliefs_test {
  import sync_vs_beliefs.* from "./sync_vs_beliefs"

  // The belief edge commits before the sync begins: the sync sees it and retires the
  // concept, which keeps it.
  run syncSeesEdgeAndRetiresTest =
    init
      .then(beliefBegin).then(beliefCommit)
      .then(syncBegin).then(syncCommit)
      .expect(and { s.retired, s.conceptExists, s.edges == 1 })

  // Both open; the delete commits first; the edge's commit is refused.
  run deleteCommitsFirstTest =
    init
      .then(syncBegin).then(beliefBegin)
      .then(syncCommit).then(beliefCommit)
      .expect(and { not(s.conceptExists), s.edges == 0, s.belief.status == "aborted" })

  // Both open; the edge commits first; the sync's delete is refused.
  run edgeCommitsFirstTest =
    init
      .then(syncBegin).then(beliefBegin)
      .then(beliefCommit).then(syncCommit)
      .expect(and { s.conceptExists, s.edges == 1, s.sync.status == "aborted" })
}
