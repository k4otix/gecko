// A bundle sync dropping concept C races a belief write, in another process, that
// links a memory item to C. The sync decides from its snapshot: retire C when a belief
// edge on it is visible (`retire_concepts`), else delete it (`delete_concepts_gc`),
// both in `sync_in_one_transaction` (core/gecko-engine/src/syncer/bundle.rs). The
// belief write matches C and inserts the edge. TypeDB's commit rule (3.15 and 3.16.0-rc1) for the
// overlapping pair is the two constants, measured by
// `a_concept_delete_committed_before_a_racing_link_refuses_the_link` and
// `a_link_committed_before_a_racing_concept_delete_refuses_the_delete`.
module sync_vs_beliefs {
  // The second of an overlapping delete and edge is refused at commit, per order.
  pure val conflictDeleteFirst = true
  pure val conflictEdgeFirst = true
  pure val MAX_EDGES = 2

  type Tx = {
    // "idle", "open", "committed" or "aborted".
    status: str,
    // The commit count when the transaction began.
    beganAt: int,
    // Sync: whether its snapshot showed an edge on C. Belief: whether it saw C.
    saw: bool,
  }

  type State = {
    conceptExists: bool,
    retired: bool,
    edges: int,
    commits: int,
    // The commit count at which each side last committed; -1 for never.
    syncCommittedAt: int,
    edgeCommittedAt: int,
    sync: Tx,
    belief: Tx,
  }

  var s: State

  pure val IDLE: Tx = { status: "idle", beganAt: -1, saw: false }

  action init = s' = {
    conceptExists: true, retired: false, edges: 0, commits: 0,
    syncCommittedAt: -1, edgeCommittedAt: -1, sync: IDLE, belief: IDLE,
  }

  // The sync runs once.
  action syncBegin = all {
    s.sync.status == "idle",
    s' = { ...s, sync: { status: "open", beganAt: s.commits, saw: s.edges > 0 } },
  }

  // A retire keeps C and its belief-tier relations, so it overlaps no edge write; a
  // delete conflicts with an edge committed since the sync began when
  // `conflictEdgeFirst`.
  action syncCommit = all {
    s.sync.status == "open",
    val deletes = not(s.sync.saw)
    val edgeSince = s.edgeCommittedAt >= s.sync.beganAt
    if (deletes and edgeSince and conflictEdgeFirst)
      s' = { ...s, sync: { ...s.sync, status: "aborted" } }
    else
      s' = { ...s,
             conceptExists: s.conceptExists and not(deletes),
             retired: s.retired or not(deletes),
             commits: s.commits + 1, syncCommittedAt: s.commits,
             sync: { ...s.sync, status: "committed" } },
  }

  // A belief write may repeat, one at a time.
  action beliefBegin = all {
    s.belief.status != "open", s.edges < MAX_EDGES,
    s' = { ...s, belief: { status: "open", beganAt: s.commits, saw: s.conceptExists } },
  }

  // An edge whose match saw C conflicts with a delete of C committed since it began
  // when `conflictDeleteFirst`; a match that saw no C inserts nothing.
  action beliefCommit = all {
    s.belief.status == "open",
    val deletedSince = s.syncCommittedAt >= s.belief.beganAt and not(s.sync.saw)
    if (not(s.belief.saw))
      s' = { ...s, belief: { ...s.belief, status: "committed" } }
    else if (deletedSince and conflictDeleteFirst)
      s' = { ...s, belief: { ...s.belief, status: "aborted" } }
    else
      s' = { ...s, edges: s.edges + 1, commits: s.commits + 1,
             edgeCommittedAt: s.commits, belief: { ...s.belief, status: "committed" } },
  }

  action step = any { syncBegin, syncCommit, beliefBegin, beliefCommit }

  // No belief edge is left on a deleted concept.
  val Y1_noEdgeOnDeletedConcept: bool = s.edges == 0 or s.conceptExists

  // Coverage, expected to fail: `quint run` reaches a commit refused for conflict.
  val R_noAbortedCommit: bool = s.sync.status != "aborted" and s.belief.status != "aborted"
}
