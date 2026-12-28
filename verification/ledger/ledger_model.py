#!/usr/bin/env python3
"""An executable model of the run-ledger memory semantics, checked over bounded traces.

A belief is written once and never changed. It stops through an `ending`; an ending, a
rests-on or a contradiction stops counting through a `withdrawal`. Every read is a
function of those records.

  python3 ledger_model.py --witnesses   # the hand-built traces only
  python3 ledger_model.py --depth 3     # the traces, then every operation sequence to depth 3
  python3 ledger_model.py --mutations   # break each guarded rule; its check must fail

The search applies every operation `operations` offers in every state it reaches, so an
`ok` line covers those operations to that depth and nothing beyond them. It is not a proof.

Time has two axes that are never compared with each other. World time is what windows,
effective times and a run's own `time` are on. Recorded time is what write stamps and the
head are on. A run's `time` can therefore be before or after the stamp its writes get.
"""
from __future__ import annotations

import argparse
import collections
import itertools
import multiprocessing
import os
import sys
import time
import types
from typing import NamedTuple, Optional

# ── Authority ────────────────────────────────────────────────────────────────
HUMAN, AGENT, HOST = "human", "agent", "host"  # actor classes
STATED, TOOL, LLM = "human-assertion", "external-tool", "llm-synthesis"  # methods
TIER = {STATED: 2, TOOL: 1, LLM: 0}  # user-stated > tool-derived > llm
AGENT_CAP = TIER[TOOL]
PRIVATE, TEAM = "private", "team"
OK, ERROR = "ok", "error"


class Run(NamedTuple):
    """Who writes, the run's own world time, and the wall clock its stamps start from."""
    actor: str
    actor_class: str
    time: int = 0
    clock: int = 0


# ── State ────────────────────────────────────────────────────────────────────
class Belief(NamedTuple):
    owner: str
    visibility: str
    method: str
    confidence: Optional[int]  # percent
    valid_from: int
    valid_to: Optional[int]  # None = open-ended
    created: int
    writer_class: str
    sources: tuple  # belief ids it was concluded from
    receipts: tuple  # observation ids it cites directly
    extension_edge: bool


class Ending(NamedTuple):
    edge: int
    ended: int
    successor: Optional[int]
    effective: Optional[int]
    same_claim: bool
    actor_class: str
    created: int
    held_before: tuple  # history variable for N9: holds(ended, t) at each probe before it


class RestsOn(NamedTuple):
    edge: int
    resting: int
    assumption: int
    declarer: str
    actor_class: str
    created: int


class Contradiction(NamedTuple):
    edge: int
    claims: tuple
    filer: str
    actor_class: str
    created: int


class Withdrawal(NamedTuple):
    edge: int
    created: int


class Observation(NamedTuple):
    owner: str  # the actor of the run whose host call it records
    outcome: Optional[str]  # None for an episode a caller reports
    visibility: str = PRIVATE


class State(NamedTuple):
    head: int = 0  # the last committed write stamp
    beliefs: tuple = ()  # index = belief id
    endings: tuple = ()
    rests_on: tuple = ()
    contradictions: tuple = ()
    withdrawals: tuple = ()
    observations: tuple = ()  # index = observation id


class New(NamedTuple):
    """What a caller supplies for a belief it writes."""
    method: Optional[str] = None  # a human names one, an agent may not
    visibility: Optional[str] = None
    window: Optional[tuple] = None
    sources: tuple = ()
    receipts: tuple = ()
    confidence: Optional[int] = None
    extension_edge: bool = False


class Refused(Exception):
    """An operation the rules refuse; `rule` names the one that did."""

    def __init__(self, rule):
        super().__init__(rule)
        self.rule = rule


PROBES = (0, 1, 2)  # world times at which the checks evaluate reads


# ── Reads ────────────────────────────────────────────────────────────────────
NOW = float("inf")  # a recorded time after every stamp


def in_force(s, edge, recorded=NOW):
    """An edge counts from its creation until a withdrawal of it is recorded."""
    return edge.created <= recorded and not any(
        w.edge == edge.edge and w.created <= recorded for w in s.withdrawals)


def endings_in_force(s, b, recorded=NOW):
    return [e for e in s.endings if e.ended == b and in_force(s, e, recorded)]


def ending_of(s, b, recorded=NOW):
    return next(iter(endings_in_force(s, b, recorded)), None)


def in_window(belief, t):
    return belief.valid_from <= t and (belief.valid_to is None or t < belief.valid_to)


def holds(s, b, t):
    """Whether `b` holds at world time `t` in the present recorded state. It never tests
    `created`, so a run whose time is behind its write stamp still sees its own writes."""
    return in_window(s.beliefs[b], t) and all(
        e.effective is not None and t < e.effective for e in endings_in_force(s, b))


def held(s, b, t, recorded):
    """Whether `b` held at world time `t`, as recorded at `recorded`."""
    belief = s.beliefs[b]
    return belief.created <= recorded and in_window(belief, t) and all(
        e.effective is not None and t < e.effective for e in endings_in_force(s, b, recorded))


def visible(item, actor):
    return item.visibility == TEAM or item.owner == actor


def assumptions(s, b):
    return {r.assumption for r in s.rests_on if r.resting == b and in_force(s, r)}


def supported(s, b):
    return any(s.observations[o].outcome == OK for o in s.beliefs[b].receipts)


def last_version(s, b):
    """The end of the chain of same-claim endings in force that starts at `b`."""
    while (e := ending_of(s, b)) is not None and e.same_claim:
        b = e.successor
    return b


def undermined(s, b, reader, now):
    """`refuted`, `expired` or None, from the direct support of `b` that `reader` can see."""
    result = None
    for support in assumptions(s, b).union(s.beliefs[b].sources):
        if not visible(s.beliefs[support], reader):
            continue
        last = last_version(s, support)
        ending = ending_of(s, last)
        # Before its window starts, a support is judged by whether it will hold at the start.
        if holds(s, last, max(now, s.beliefs[last].valid_from)):
            continue
        if ending is not None and ending.effective is None:
            return "refuted"
        result = "expired"
    return result


def visible_claims(s, contradiction, reader):
    return [c for c in contradiction.claims if visible(s.beliefs[c], reader)]


def contested(s, b, reader):
    """Whether a contradiction in force sets `b` against another claim `reader` can see,
    whether or not either holds."""
    return any(b in c.claims and in_force(s, c) and set(visible_claims(s, c, reader)) - {b}
               for c in s.contradictions)


def anomaly_status(s, index, reader, now):
    """None for a reader who sees fewer than two of its claims, and so not the anomaly."""
    contradiction = s.contradictions[index]
    claims = visible_claims(s, contradiction, reader)
    if len(claims) < 2:
        return None
    if not in_force(s, contradiction):
        return "dismissed"
    holding = [c for c in claims if holds(s, c, now)]
    return "active" if len(holding) >= 2 else "resolved"


def _versions(s, b, later):
    """The other versions of the claim `b` states, after it or before it."""
    found, frontier = set(), {b}
    links = [(e.ended, e.successor) if later else (e.successor, e.ended)
             for e in s.endings if e.same_claim and in_force(s, e)]
    while frontier:
        frontier = {to for (start, to) in links if start in frontier} - found
        found |= frontier
    return found


def blast_radius(s, b):
    """What would be undermined, at any distance, if `b` stopped: the least fixed point over
    derivations and rests-on edges in force, crossing same-claim endings in force."""
    found, frontier = set(), {b}
    while frontier:
        reached = set()
        for x in frontier:
            for version in {x} | _versions(s, x, later=False):
                dependents = {i for i in range(len(s.beliefs))
                              if version in s.beliefs[i].sources or version in assumptions(s, i)}
                for d in dependents:
                    reached |= {d} | _versions(s, d, later=True)
        frontier = reached - found
        found |= frontier
    return found


def changed_since(s, recorded, now):
    """The beliefs that hold now but did not as recorded then, or the reverse, with the
    cause. Only beliefs a later record touches are candidates."""
    withdrawn = {w.edge for w in s.withdrawals if w.created > recorded}
    touched = {b for b, belief in enumerate(s.beliefs) if belief.created > recorded} | {
        e.ended for e in s.endings if e.created > recorded or e.edge in withdrawn}
    causes = {}
    for b in touched:
        if holds(s, b, now) == held(s, b, now, recorded):
            continue
        if holds(s, b, now):
            causes[b] = "learned" if s.beliefs[b].created > recorded else "restored"
        else:
            causes[b] = "retracted" if ending_of(s, b).successor is None else "superseded"
    return causes


# ── Operations ───────────────────────────────────────────────────────────────
# Each takes a state and a run and returns the next state, or raises Refused and changes
# nothing. One call is one write batch: everything it writes carries one stamp.
def require(condition, rule):
    if not condition:
        raise Refused(rule)


def require_writer(run):
    require(run.actor_class in (HUMAN, AGENT), "the host writes observations only")


def next_stamp(s, run):
    """Strictly above the head, whatever the wall clock says."""
    return max(run.clock, s.head + 1)


def next_edge(s):
    return len(s.endings) + len(s.rests_on) + len(s.contradictions)


def visible_belief(s, run, b):
    """A hidden belief and a missing one are refused alike."""
    require(0 <= b < len(s.beliefs) and visible(s.beliefs[b], run.actor), "not found")
    return s.beliefs[b]


def require_authority(run, belief):
    require(run.actor_class == HUMAN or TIER[belief.method] <= AGENT_CAP, "above the agent cap")


def check_draft(run, new, default_start):
    """The checks of a new belief that need nothing stored. Returns its window, or None when
    the caller gives neither bound; a missing start is `default_start`."""
    if run.actor_class == HUMAN:
        require(new.method in TIER, "a human names a method")
    else:
        require(new.method is None, "an agent names no method")
    require(len(set(new.sources)) == len(new.sources)
            and len(set(new.receipts)) == len(new.receipts), "distinct evidence")
    require(new.confidence is None or 0 <= new.confidence <= 100, "confidence between zero and one")
    if new.window is None:
        return None
    valid_from, valid_to = new.window
    valid_from = default_start if valid_from is None else valid_from
    require(valid_to is None or valid_from < valid_to, "empty window")
    return valid_from, valid_to


def new_belief(s, run, new, visibility, window, stamp):
    for source in new.sources:
        visible_belief(s, run, source)
    for o in new.receipts:
        require(0 <= o < len(s.observations) and visible(s.observations[o], run.actor), "not found")
    method = new.method
    if run.actor_class == AGENT:
        promoted = any(s.observations[o].outcome == OK for o in new.receipts)
        method = TOOL if promoted else LLM
    require(method != LLM or new.confidence is None or new.confidence < 100,
            "llm confidence below one")
    return Belief(run.actor, visibility, method, new.confidence, *window, stamp,
                  run.actor_class, new.sources, new.receipts, new.extension_edge)


def host_observe(s, run, owner, outcome):
    """The host records a call it executed for `owner`'s run. No read cuts on its stamp, so
    it leaves the head alone."""
    require(run.actor_class == HOST, "host only")
    return s._replace(observations=s.observations + (Observation(owner, outcome),))


def observe(s, run):
    """Records an episode the caller reports: an observation with no outcome."""
    require_writer(run)
    return s._replace(observations=s.observations + (Observation(run.actor, None),))


def ingest(s, run, visibility=None, episodes=1, confidence=None):
    """One candidate of an ingest: the new episodes it cites and the belief, in one batch. The
    candidates of one call are so many of these."""
    require_writer(run)
    visibility = visibility or PRIVATE
    cited = tuple(range(len(s.observations), len(s.observations) + episodes))
    s = s._replace(observations=s.observations + (Observation(run.actor, None, visibility),) * episodes)
    new = New(LLM if run.actor_class == HUMAN else None, visibility, receipts=cited, confidence=confidence)
    stamp = next_stamp(s, run)
    belief = new_belief(s, run, new, visibility, (run.time, None), stamp)
    return s._replace(head=stamp, beliefs=s.beliefs + (belief,))


def assert_belief(s, run, new, proceed=False, replaces=None):
    """`proceed` skips a comparison of texts that is not modelled; `replaces` makes this a
    correction of that belief."""
    require_writer(run)
    require(not proceed or replaces is None, "proceed or replace")
    if replaces is not None:
        return end(s, run, replaces, new)
    window = check_draft(run, new, run.time) or (run.time, None)
    stamp = next_stamp(s, run)
    belief = new_belief(s, run, new, new.visibility or PRIVATE, window, stamp)
    return s._replace(head=stamp, beliefs=s.beliefs + (belief,))


def end(s, run, b, new=None, effective_at=None, same_claim=False, max_tier=None,
        with_edges=False, keep_assumptions=False):
    """Ends `b`, replacing it by `new` when given. `with_edges` is the owning extension's
    form, which rewrites the extension edge the replacement would otherwise drop and may
    keep the assumptions of a belief whose successor states another claim."""
    require_writer(run)
    require(not same_claim or (new is not None and effective_at is None), "same claim")
    require(not keep_assumptions or (new is not None and with_edges), "keeping assumptions")
    if new is not None:
        start = None if new.window is None else new.window[0]
        require(effective_at is None or start in (None, effective_at),
                "the successor starts at the effective time")
        given = check_draft(run, new, run.time if effective_at is None else effective_at)
    old = visible_belief(s, run, b)
    require_authority(run, old)
    require(max_tier is None or TIER[old.method] <= TIER[max_tier], "above the caller's cap")
    require(ending_of(s, b) is None, "one ending in force")
    require(effective_at is None or in_window(old, effective_at), "effective time inside the window")
    stamp, edge = next_stamp(s, run), next_edge(s)
    beliefs, copied, successor = s.beliefs, (), None
    if new is not None:
        visibility = new.visibility or old.visibility
        inherited = (old.valid_from, old.valid_to) if effective_at is None else (effective_at, None)
        belief = new_belief(s, run, new, visibility, given or inherited, stamp)
        require(TIER[belief.method] >= TIER[old.method], "tier never falls")
        require(old.visibility == PRIVATE or visibility != PRIVATE, "visibility never narrows")
        require(with_edges or not old.extension_edge, "extension edge")
        successor = len(beliefs)
        beliefs += (belief,)
        if same_claim or keep_assumptions:
            kept = [x for x in sorted(assumptions(s, b)) if visible(s.beliefs[x], run.actor)]
            copied = tuple(RestsOn(edge + 1 + i, successor, x, run.actor, run.actor_class, stamp)
                           for i, x in enumerate(kept))
    # An effective time equal to the start leaves nothing of the old window: a correction.
    effective = None if effective_at == old.valid_from else effective_at
    before = tuple(holds(s, b, t) for t in PROBES)
    ending = Ending(edge, b, successor, effective, same_claim, run.actor_class, stamp, before)
    return s._replace(head=stamp, beliefs=beliefs, endings=s.endings + (ending,),
                      rests_on=s.rests_on + copied)


def withdraw(s, run, edge, end_successor=False):
    """Withdraws an ending, a rests-on or a contradiction. `end_successor` ends, in the same
    batch and with no effective time, the successor the withdrawn ending introduced. The
    caller must see every belief an ending or a rests-on touches, and two of the claims of a
    contradiction."""
    require_writer(run)
    target = next((e for e in s.endings + s.rests_on + s.contradictions if e.edge == edge), None)
    require(target is not None, "not found")
    successor = None
    # The beliefs the caller must see, and those whose holding or assumptions change.
    if isinstance(target, Ending):
        successor = target.successor
        touched = changed = [target.ended] + ([] if successor is None else [successor])
    elif isinstance(target, RestsOn):
        touched, changed = [target.resting, target.assumption], [target.resting]
    else:
        touched, changed = [], []
        require(len(visible_claims(s, target, run.actor)) >= 2, "not found")
    for b in touched:
        visible_belief(s, run, b)
    require(run.actor_class == HUMAN or target.actor_class != HUMAN, "a human's edge")
    # An agent's own writes never change a belief above its cap, but an imported edge may.
    for b in changed:
        require_authority(run, s.beliefs[b])
    if isinstance(target, RestsOn):
        require(run.actor_class == HUMAN or run.actor == target.declarer, "declarer or a human")
    if isinstance(target, Contradiction):
        require(run.actor_class == HUMAN or run.actor == target.filer, "filer or a human")
    require(in_force(s, target), "already withdrawn")
    require(end_successor == (successor is not None), "the successor must be ended")
    stamp, endings = next_stamp(s, run), s.endings
    if successor is not None:
        require(ending_of(s, successor) is None, "the successor has an ending in force")
        require(not s.beliefs[successor].extension_edge, "extension edge")
        before = tuple(holds(s, successor, t) for t in PROBES)
        endings += (Ending(next_edge(s), successor, None, None, False, run.actor_class, stamp,
                           before),)
    return s._replace(head=stamp, endings=endings,
                      withdrawals=s.withdrawals + (Withdrawal(edge, stamp),))


def contest(s, run, claims):
    require_writer(run)
    require(len(claims) >= 2 and len(set(claims)) == len(claims), "two distinct claims")
    for claim in claims:
        visible_belief(s, run, claim)
    stamp = next_stamp(s, run)
    filed = Contradiction(next_edge(s), tuple(claims), run.actor, run.actor_class, stamp)
    return s._replace(head=stamp, contradictions=s.contradictions + (filed,))


def rests_on(s, run, resting, named):
    """Declares that `resting` assumes each belief in `named`. A pair already in force is
    left alone, and a call that names only such pairs writes nothing, not even a stamp. The
    caller is answered with `declared_edges` of the state this returns."""
    require_writer(run)
    require(named and len(set(named)) == len(named), "distinct assumptions")
    require(resting not in named, "a belief does not rest on itself")
    for b in (resting, *named):
        visible_belief(s, run, b)
    require_authority(run, s.beliefs[resting])
    missing = [x for x in named if x not in assumptions(s, resting)]
    if not missing:
        return s
    stamp = next_stamp(s, run)
    edges = tuple(RestsOn(next_edge(s) + i, resting, x, run.actor, run.actor_class, stamp)
                  for i, x in enumerate(missing))
    return s._replace(head=stamp, rests_on=s.rests_on + edges)


def declared_edges(s, resting, named):
    """The id of the rests-on in force for each pair, in the order named."""
    edges = {r.assumption: r.edge for r in s.rests_on if r.resting == resting and in_force(s, r)}
    return tuple(edges[x] for x in named)


def commit(current, read, operation, run, *args, **kwargs):
    """Commits onto `current` an operation whose preconditions were read in `read`. Its batch
    matches the very head it read, so any write committed in between refuses it."""
    require(operation(read, run, *args, **kwargs).head == read.head or current.head == read.head,
            "retry")
    return operation(current, run, *args, **kwargs)


# ── Witness traces ───────────────────────────────────────────────────────────
H, A, SYS = Run("h", HUMAN), Run("a", AGENT), Run("host", HOST)
PLAYBOOK = Run("h", AGENT)  # the human's own playbook, which runs as an agent
HUMAN_TEAM = New(STATED, TEAM)
AGENT_TEAM = New(visibility=TEAM)


class WitnessFailed(Exception):
    pass


def expect(condition, message):
    if not condition:
        raise WitnessFailed(message)


def expect_refused(rule, operation, *args, **kwargs):
    try:
        operation(*args, **kwargs)
    except Refused as refusal:
        expect(refusal.rule == rule, f"refused by '{refusal.rule}', expected '{rule}'")
        return
    raise WitnessFailed(f"committed, expected a refusal by '{rule}'")


def witness_amend_scheduled_end():
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = end(s, H, 0, effective_at=5)
    expect_refused("one ending in force", end, s, H, 0, effective_at=7)
    s = withdraw(s, H, s.endings[0].edge)
    s = end(s, H, 0, effective_at=7)
    expect(ending_of(s, 0) == s.endings[1], "the second ending is the one in force")
    expect(len(s.endings) == 2 and len(s.withdrawals) == 1, "both endings stay recorded")
    expect(holds(s, 0, 6) and not holds(s, 0, 7), "the belief stops at the amended time")
    expect(not held(s, 0, 6, 2) and held(s, 0, 6, 3), "each recorded time keeps its own answer")


def witness_withdraw_with_successor_requires_ending_it():
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = end(s, H, 0, New(STATED))
    first = s.endings[0].edge
    expect_refused("the successor must be ended", withdraw, s, H, first)
    s = withdraw(s, H, first, end_successor=True)
    expect([holds(s, b, 0) for b in (0, 1)] == [True, False], "only the first belief holds")
    expect(s.withdrawals[0].created == s.endings[1].created, "one batch, one stamp")


def witness_future_successor_not_resurrected_beside_old():
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = end(s, H, 0, New(STATED), effective_at=9)
    expect(holds(s, 0, 5) and not holds(s, 1, 5), "the successor has not started")
    first = s.endings[0].edge
    expect_refused("the successor must be ended", withdraw, s, H, first)
    s = withdraw(s, H, first, end_successor=True)
    expect(holds(s, 0, 9) and not holds(s, 1, 9), "only the old belief holds afterwards")


def witness_withdraw_refused_along_a_chain():
    """A successor that was itself replaced does not hold, yet blocks the withdrawal."""
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = end(s, H, 0, New(STATED))
    s = end(s, H, 1, New(STATED))
    expect_refused("the successor has an ending in force",
                   withdraw, s, H, s.endings[0].edge, end_successor=True)


def witness_agent_cannot_withdraw_human_ending():
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = end(s, H, 0)
    expect_refused("a human's edge", withdraw, s, A, s.endings[0].edge)


def witness_agent_cannot_withdraw_human_ending_within_its_cap():
    """Who ended a belief counts as well as its tier: a human's ending stands."""
    s = assert_belief(State(), A, AGENT_TEAM)
    s = end(s, H, 0)
    expect_refused("a human's edge", withdraw, s, A, s.endings[0].edge)
    expect(holds(withdraw(s, H, s.endings[0].edge), 0, 0), "a human may withdraw it")


def witness_agent_withdraws_an_agents_ending_within_its_cap():
    s = assert_belief(State(), H, New(TOOL, TEAM))
    s = end(s, A._replace(actor="another agent"), 0)
    expect(holds(withdraw(s, A, s.endings[0].edge), 0, 0), "the belief is back")


def witness_withdrawing_both_endings_leaves_old_and_successor_holding():
    """Bringing the old belief back ends its successor. Withdrawing that second ending is a
    separate, permitted decision, after which both hold."""
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = end(s, H, 0, New(STATED))
    s = withdraw(s, H, s.endings[0].edge, end_successor=True)
    s = withdraw(s, H, s.endings[1].edge)
    expect(holds(s, 0, 0) and holds(s, 1, 0), "both hold")


def witness_agent_dismisses_own_contradiction_on_human_belief():
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = assert_belief(s, A, AGENT_TEAM)
    before = [holds(s, 0, t) for t in PROBES]
    s = contest(s, A, (0, 1))
    expect(contested(s, 0, "h"), "contested while the contradiction is in force")
    s = withdraw(s, A, s.contradictions[0].edge)
    expect(not contested(s, 0, "h"), "no longer contested")
    expect([holds(s, 0, t) for t in PROBES] == before, "the human belief holds as before")


def witness_own_writes_visible_when_run_time_is_behind_stamp():
    run = Run("a", AGENT, time=5, clock=9)
    s = assert_belief(State(), run, AGENT_TEAM)
    expect(run.time < s.beliefs[0].created, "the run's time is behind the stamp")
    expect(holds(s, 0, run.time), "the run sees its own write")
    expect(not held(s, 0, run.time, run.time), "it was not recorded yet at that time")


def witness_a_batch_prepared_on_an_older_head_is_refused():
    """A stamp above the head is not enough: the late batch's clock is ahead of everything,
    and committing it would give the belief a second ending in force."""
    read = assert_belief(State(), H, HUMAN_TEAM)
    first = commit(read, read, end, H, 0)
    late = H._replace(clock=50)
    expect(end(read, late, 0).head > first.head, "its stamp is above the head")
    expect_refused("retry", commit, first, read, end, late, 0)
    expect_refused("one ending in force", commit, first, first, end, late, 0)
    seen = host_observe(first, SYS, "h", OK)
    expect(commit(seen, first, assert_belief, H, HUMAN_TEAM).head == first.head + 1,
           "an observation leaves the head alone, so it refuses nobody")


def witness_error_observation_does_not_promote():
    s = host_observe(State(), SYS, "a", ERROR)
    s = host_observe(s, SYS, "a", OK)
    s = assert_belief(s, A, AGENT_TEAM._replace(receipts=(0,)))
    s = assert_belief(s, A, AGENT_TEAM._replace(receipts=(0, 1)))
    expect(s.beliefs[0].method == LLM and not supported(s, 0), "an error does not promote")
    expect(s.beliefs[1].method == TOOL and supported(s, 1), "an ok observation does")


def witness_citation_through_a_belief_does_not_promote():
    s = host_observe(State(), SYS, "a", OK)
    s = assert_belief(s, A, AGENT_TEAM._replace(receipts=(0,)))
    s = assert_belief(s, A, AGENT_TEAM._replace(sources=(0,)))
    expect([b.method for b in s.beliefs] == [TOOL, LLM], "only the direct citation promotes")


def witness_a_reported_episode_does_not_promote():
    s = assert_belief(observe(State(), A), A, AGENT_TEAM._replace(receipts=(0,)))
    expect(s.beliefs[0].method == LLM, "only the host's observations promote")


def witness_a_team_episode_can_be_cited_and_does_not_promote():
    s = ingest(State(), H, TEAM)
    s = assert_belief(s, A, AGENT_TEAM._replace(receipts=(0,)))
    expect([b.method for b in s.beliefs] == [LLM, LLM], "a message promotes nobody's belief")


def witness_a_private_episode_is_refused_like_a_missing_one():
    s = ingest(State(), H)
    expect(s.beliefs[0].visibility == s.observations[0].visibility == PRIVATE, "private by default")
    for o in (0, 1):
        expect_refused("not found", assert_belief, s, A, AGENT_TEAM._replace(receipts=(o,)))


def witness_an_ingest_refuses_certainty():
    for run in (H, A):
        expect_refused("llm confidence below one", ingest, State(), run, TEAM, confidence=100)


def witness_assert_may_replace_a_belief():
    s = assert_belief(State(), H, HUMAN_TEAM)
    expect_refused("proceed or replace", assert_belief, s, H, HUMAN_TEAM, proceed=True, replaces=0)
    expect(assert_belief(s, H, HUMAN_TEAM, replaces=0) == end(s, H, 0, HUMAN_TEAM), "a correction")


def witness_same_claim_copies_assumptions():
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = assert_belief(s, H, HUMAN_TEAM)
    s = assert_belief(s, A, New(visibility=PRIVATE))
    s = assert_belief(s, A, AGENT_TEAM)
    for assumption in (0, 1, 2):
        s = rests_on(s, A, 3, (assumption,))
    s = withdraw(s, A, s.rests_on[1].edge)
    s = end(s, H, 3, New(STATED), same_claim=True)
    expect(assumptions(s, 4) == {0}, "in-force assumptions the caller can see, and no others")
    expect(assumptions(s, 3) == {0, 2}, "the old belief keeps its own")


def witness_effective_at_equal_start_is_stored_without_effective_time():
    s = assert_belief(State(), H._replace(time=3), HUMAN_TEAM)
    s = end(s, H, 0, New(STATED), effective_at=3)
    expect(s.endings[0].effective is None, "stored as a correction")
    expect(not holds(s, 0, 3) and holds(s, 1, 3), "the successor replaces the whole window")


def witness_successor_window_starts_at_the_effective_time():
    s = assert_belief(State(), H, HUMAN_TEAM)
    for start in (0, 2):
        expect_refused("the successor starts at the effective time",
                       end, s, H, 0, New(STATED, window=(start, 5)), effective_at=1)
    expect_refused("empty window", end, s, H, 0, New(STATED, window=(1, 1)), effective_at=1)
    s = end(s, H, 0, New(STATED, window=(1, 5)), effective_at=1)
    expect([[holds(s, b, t) for t in (0, 1, 5)] for b in (0, 1)]
           == [[True, False, False], [False, True, False]], "one gives way to the other")


def witness_declaring_a_pair_again_writes_nothing():
    s = assert_belief(assert_belief(State(), H, HUMAN_TEAM), H, HUMAN_TEAM)
    s = assert_belief(s, A, AGENT_TEAM)
    s = rests_on(s, A, 2, (0,))
    expect(rests_on(s, H, 2, (0,)) == s, "no edge, no stamp, no head movement")
    first = declared_edges(s, 2, (0,))
    both = rests_on(s, A, 2, (0, 1))
    expect(len(both.rests_on) == 2 and both.head == s.head + 1, "only the missing pair is written")
    expect(declared_edges(both, 2, (0, 1)) == (*first, both.rests_on[1].edge), "the reply names both")
    s = rests_on(withdraw(s, A, *first), A, 2, (0,))
    expect(declared_edges(s, 2, (0,)) != first, "after a withdrawal the pair is a new edge")


def witness_a_window_may_give_one_bound():
    run = H._replace(time=3)
    s = assert_belief(State(), run, HUMAN_TEAM._replace(window=(None, 5)))
    s = end(s, H, 0, New(STATED, window=(None, 9)), effective_at=4)
    windows = [(b.valid_from, b.valid_to) for b in s.beliefs]
    expect(windows == [(3, 5), (4, 9)], "the start defaults to the run's or the effective time")
    s = end(s, run, 1, New(STATED, window=(None, 9)))
    expect((s.beliefs[2].valid_from, s.beliefs[2].valid_to) == (3, 9), "one bound does not inherit")


def witness_a_caller_may_cap_the_tier_it_ends():
    s = assert_belief(State(), H, HUMAN_TEAM)
    expect_refused("above the caller's cap", end, s, H, 0, max_tier=TOOL)
    expect(not holds(end(s, H, 0, max_tier=STATED), 0, 0), "at the cap it is allowed")


def witness_an_extension_may_keep_assumptions_of_a_new_claim():
    s = assert_belief(assert_belief(State(), H, HUMAN_TEAM), H, HUMAN_TEAM)
    s = rests_on(s, H, 0, (1,))
    expect_refused("keeping assumptions", end, s, H, 0, New(STATED), keep_assumptions=True)
    s = end(s, H, 0, New(STATED), with_edges=True, keep_assumptions=True)
    expect(assumptions(s, 2) == {1} and not s.endings[0].same_claim, "kept, and not marked")


def witness_an_anomaly_is_active_while_two_visible_claims_hold():
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = assert_belief(assert_belief(s, H, HUMAN_TEAM), A, New(visibility=PRIVATE))
    s = contest(s, A, (0, 1, 2))
    s = end(s, H, 0)
    seen = [anomaly_status(s, 0, reader, 0) for reader in ("a", "h")]
    expect(seen == ["active", "resolved"], f"two claims hold, one of them hidden from h: {seen}")
    expect(contested(s, 0, "h"), "an ended claim is still contested by its visible peer")
    s = withdraw(s, A, s.contradictions[0].edge)
    expect(anomaly_status(s, 0, "a", 0) == "dismissed", "withdrawn")


def witness_a_hidden_claim_does_not_keep_an_anomaly_in_a_humans_queue():
    s = assert_belief(assert_belief(State(), H, HUMAN_TEAM), H, HUMAN_TEAM)
    s = assert_belief(s, A, New(visibility=PRIVATE))
    s = contest(contest(s, A, (0, 1, 2)), A, (0, 2))
    shown, unseen = (c.edge for c in s.contradictions)
    expect(anomaly_status(s, 0, "h", 0) == "active", "h sees two of its three claims")
    dismissed = withdraw(s, H, shown)
    expect(anomaly_status(dismissed, 0, "h", 0) == "dismissed", "h dismissed it")
    expect(not contested(dismissed, 1, "h"), "a claim of it alone is contested no more")
    expect(anomaly_status(s, 1, "h", 0) is None, "one visible claim does not show an anomaly")
    for edge in (unseen, 9):
        expect_refused("not found", withdraw, s, H, edge)


def witness_effective_time_outside_the_window_is_refused():
    s = assert_belief(State(), H, HUMAN_TEAM._replace(window=(2, 4)))
    for effective_at in (1, 4):
        expect_refused("effective time inside the window", end, s, H, 0, effective_at=effective_at)


def witness_same_claim_needs_a_successor_and_no_effective_time():
    s = assert_belief(State(), H, HUMAN_TEAM)
    expect_refused("same claim", end, s, H, 0, same_claim=True)
    expect_refused("same claim", end, s, H, 0, New(STATED), effective_at=1, same_claim=True)


def witness_extension_edge_blocks_replacement_only():
    s = assert_belief(State(), H, HUMAN_TEAM._replace(extension_edge=True))
    expect_refused("extension edge", end, s, H, 0, New(STATED))
    expect(not holds(end(s, H, 0), 0, 0), "it can be ended without a successor")
    s = end(s, H, 0, New(STATED, extension_edge=True), with_edges=True)
    expect_refused("extension edge", withdraw, s, H, s.endings[0].edge, end_successor=True)


def witness_llm_confidence_stays_below_one():
    expect_refused("llm confidence below one",
                   assert_belief, State(), A, AGENT_TEAM._replace(confidence=100))


def witness_only_the_host_observes():
    for run in (H, A):
        expect_refused("host only", host_observe, State(), run, run.actor, OK)
    s = linked_by(A)
    for operation, *args in ((observe,), (assert_belief, HUMAN_TEAM), (end, 0), (withdraw, 0),
                             (contest, (0, 1)), (rests_on, 0, (1,))):
        expect_refused("the host writes observations only", operation, s, SYS, *args)


def witness_only_a_human_names_a_method():
    expect_refused("an agent names no method", assert_belief, State(), A, New(TOOL))
    expect_refused("a human names a method", assert_belief, State(), H, New())


def witness_hidden_and_missing_are_refused_alike():
    s = assert_belief(State(), H, New(STATED, PRIVATE))
    s = host_observe(assert_belief(s, A, AGENT_TEAM), SYS, "h", OK)
    for b in (0, 9):
        expect_refused("not found", end, s, A, b)
        expect_refused("not found", contest, s, A, (1, b))
        expect_refused("not found", rests_on, s, A, 1, (b,))
        expect_refused("not found", assert_belief, s, A, New(sources=(b,)))
        expect_refused("not found", assert_belief, s, A, New(receipts=(b,)))
    s = end(s, H, 0)
    for edge in (s.endings[0].edge, 9):
        expect_refused("not found", withdraw, s, A, edge)


def linked_by(run):
    """An agent's and a human's belief; `run` declares that the first rests on the second,
    and files that they contradict each other."""
    s = assert_belief(assert_belief(State(), A, AGENT_TEAM), H, HUMAN_TEAM)
    return contest(rests_on(s, run, 0, (1,)), run, (0, 1))


def witness_agent_cannot_withdraw_a_rests_on_a_human_run_declared():
    s = linked_by(H)
    for run in (A, PLAYBOOK):
        expect_refused("a human's edge", withdraw, s, run, s.rests_on[0].edge)
    expect(assumptions(withdraw(s, H, s.rests_on[0].edge), 0) == set(), "a human may")


def witness_agent_cannot_withdraw_a_contradiction_a_human_run_filed():
    s = linked_by(H)
    for run in (A, PLAYBOOK):
        expect_refused("a human's edge", withdraw, s, run, s.contradictions[0].edge)
    expect(len(withdraw(s, H, s.contradictions[0].edge).withdrawals) == 1, "a human may")


def witness_agent_cannot_withdraw_an_imported_edge_above_its_cap():
    """No operation writes these edges; an import that keeps history may."""
    s = assert_belief(assert_belief(State(), H, HUMAN_TEAM), A, AGENT_TEAM)
    link = RestsOn(0, 0, 1, A.actor, AGENT, 2)
    expect_refused("above the agent cap", withdraw, s._replace(rests_on=(link,)), A, 0)
    for ended, successor in ((0, None), (1, 0)):
        ending = Ending(0, ended, successor, None, False, AGENT, 2, ())
        expect_refused("above the agent cap", withdraw, s._replace(endings=(ending,)), A, 0,
                       end_successor=successor is not None)


def witness_agent_withdraws_only_its_own_links():
    s, other = linked_by(A), A._replace(actor="another agent")
    expect_refused("declarer or a human", withdraw, s, other, s.rests_on[0].edge)
    expect_refused("filer or a human", withdraw, s, other, s.contradictions[0].edge)
    for run in (A, H):
        both = withdraw(withdraw(s, run, s.rests_on[0].edge), run, s.contradictions[0].edge)
        expect(len(both.withdrawals) == 2, f"{run.actor_class} may withdraw both")


def witness_malformed_requests_are_refused():
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = assert_belief(s, H, HUMAN_TEAM)
    expect_refused("empty window", assert_belief, s, H, HUMAN_TEAM._replace(window=(1, 1)))
    for confidence in (-1, 101):
        expect_refused("confidence between zero and one",
                       assert_belief, s, H, HUMAN_TEAM._replace(confidence=confidence))
    expect_refused("distinct evidence", assert_belief, s, H, HUMAN_TEAM._replace(sources=(0, 0)))
    expect_refused("two distinct claims", contest, s, H, (0,))
    expect_refused("two distinct claims", contest, s, H, (0, 0))
    expect_refused("a belief does not rest on itself", rests_on, s, H, 0, (0,))
    for assumptions_named in ((), (1, 1)):
        expect_refused("distinct assumptions", rests_on, s, H, 0, assumptions_named)


def witness_blast_radius_follows_edges_in_force():
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = assert_belief(s, A, AGENT_TEAM)
    s = rests_on(s, A, 1, (0,))
    expect(blast_radius(end(s, H, 0, New(STATED)), 2) == set(), "a plain replacement is a new claim")
    s = end(s, H, 0, New(STATED), same_claim=True)
    expect(blast_radius(s, 2) == {1}, "a same-claim successor inherits the dependents")
    expect(blast_radius(withdraw(s, H, s.rests_on[0].edge), 2) == set(), "a withdrawn edge is not followed")
    s = rests_on(s, H, 0, (1,))
    expect(blast_radius(s, 0) == {0, 1, 2}, "a cycle terminates and contains its root")


def witness_undermined_is_refuted_or_expired():
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = assert_belief(s, A, AGENT_TEAM._replace(sources=(0,)))
    s = assert_belief(s, A, AGENT_TEAM._replace(sources=(1,)))
    expect(undermined(end(s, H, 0), 1, "a", 5) == "refuted", "an ending with no effective time")
    scheduled = end(s, H, 0, effective_at=4)
    expect([undermined(scheduled, 1, "a", t) for t in (3, 4)] == [None, "expired"], "a scheduled end")
    expect(undermined(end(s, H, 0), 2, "a", 5) is None, "direct support only")


def witness_undermined_is_the_same_however_a_window_is_written():
    s = assert_belief(State(), H, HUMAN_TEAM._replace(window=(1, 2)))
    s = assert_belief(s, H, HUMAN_TEAM._replace(window=(1, None)))
    s = end(s, H, 1, effective_at=2)
    s = assert_belief(s, A, AGENT_TEAM._replace(sources=(0,)))
    s = assert_belief(s, A, AGENT_TEAM._replace(sources=(1,)))
    given, scheduled = ([undermined(s, b, "a", t) for t in PROBES] for b in (2, 3))
    expect(given == [None, None, "expired"], f"a given window: {given}")
    expect(scheduled == given, f"the same window by a scheduled end: {scheduled}")
    s = end(assert_belief(s, H, HUMAN_TEAM._replace(window=(1, None))), H, 4)
    s = assert_belief(s, A, AGENT_TEAM._replace(sources=(4,)))
    expect(undermined(s, 5, "a", 0) == "refuted", "one that will never hold is refuted before its start")


def witness_same_claim_with_a_past_window_undermines_dependents():
    """A same-claim successor given a window that is already over does not hold now, so
    N5 is checked only for a successor that keeps the old window."""
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = assert_belief(s, A, AGENT_TEAM._replace(sources=(0,)))
    expect(undermined(s, 1, "a", 2) is None, "supported before")
    s = end(s, H, 0, New(STATED, window=(0, 1)), same_claim=True)
    expect(undermined(s, 1, "a", 2) == "expired", "undermined by the same-claim replacement")


def witness_changed_since_names_the_cause():
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = assert_belief(s, H, HUMAN_TEAM)
    s = end(s, H, 0, New(STATED))
    s = withdraw(s, H, s.endings[0].edge, end_successor=True)
    expect(changed_since(s, 1, 0) == {1: "learned"}, "a change that was undone is not one")
    expect(changed_since(s, 3, 0) == {0: "restored", 2: "retracted"}, "each change has its cause")
    s = end(assert_belief(s, H, HUMAN_TEAM), H, 3, effective_at=2)
    expect(changed_since(s, 4, 0) == {3: "learned"}, "a scheduled end is not the cause of holding")
    late = end(s, H, 0, New(STATED))
    expect(changed_since(late, 6, 0) == {0: "superseded", 4: "learned"}, "a replacement")
    amended = end(withdraw(late, H, late.endings[-1].edge, end_successor=True), H, 0, effective_at=2)
    expect(changed_since(amended, 7, 0) == {0: "restored", 4: "retracted"}, "ended later instead")


WITNESSES = {name[len("witness_"):]: function
             for name, function in list(globals().items()) if name.startswith("witness_")}


def run_witnesses():
    failed = 0
    for name, function in WITNESSES.items():
        try:
            function()
            print(f"ok   witness {name}")
        except (WitnessFailed, Refused) as problem:
            failed += 1
            print(f"FAIL witness {name}: {problem}")
    return failed


# ── Checks ───────────────────────────────────────────────────────────────────
# Each is evaluated on every committed transition. The text after a name says which
# transitions put it to work; the search prints how many did.
CHECKS = {
    "H0": ("owner, visibility, method and confidence of an item never change",
           "a belief with a confidence existed"),
    "N2": ("at most one ending in force per belief at every recorded time and at present",
           "a belief has two or more endings"),
    "P2": ("an agent write changes neither whether a belief above its cap holds nor what it rests on",
           "an agent wrote beside a belief above its cap"),
    "N7": ("the same, for an agent's withdrawal",
           "an agent withdrew beside a belief above its cap"),
    "P3": ("no write changes a read as of a recorded time already reached",
           "a belief existed"),
    "N6": ("the same, for a withdrawal",
           "a withdrawal"),
    "I6": ("a successor's tier is at least the ended belief's",
           "a belief above the lowest tier was replaced"),
    "I7": ("a team belief has no private successor",
           "a team belief was replaced"),
    "N5": ("a same-claim replacement that keeps the window leaves undermined no belief that was not",
           "the replaced belief supported one that was not undermined"),
    "N8": ("an agent's external-tool belief directly cites an ok observation",
           "an agent wrote an external-tool belief"),
    "N9": ("a belief whose ending is withdrawn holds as it did before that ending",
           "an ending was withdrawn"),
    "N10": ("an agent never withdraws an edge a human wrote",
            "an agent withdrew an edge"),
    "N11": ("a belief cites only what its writer could see",
            "a belief was written with evidence"),
    "N12": ("an ingest writes an llm belief, visible as asked, as are its episodes",
            "a candidate was ingested"),
}


class Reads:
    """The reads the checks compare, computed at most once per state."""

    def __init__(self, s):
        self.s = s
        self.ids = range(len(s.beliefs))
        self.holds = [[holds(s, b, t) for t in PROBES] for b in self.ids]
        self.rests = [{r.edge for r in s.rests_on if r.resting == b and in_force(s, r)}
                      for b in self.ids]
        self._as_of = {}

    def as_of(self, recorded):
        """What held at each probe and the edges in force, whole, so that a change to the
        contents of an edge shows as well."""
        if recorded not in self._as_of:
            s = self.s
            self._as_of[recorded] = (
                [(b, t) for b in self.ids for t in PROBES if held(s, b, t, recorded)],
                [e for e in s.endings + s.rests_on + s.contradictions if in_force(s, e, recorded)])
        return self._as_of[recorded]

    def undermined(self):
        if "undermined" not in self._as_of:
            self._as_of["undermined"] = {
                (b, reader, now): undermined(self.s, b, reader, now)
                for b in self.ids for reader in (H.actor, A.actor) for now in PROBES}
        return self._as_of["undermined"]


def check_transition(before, after, run, same_claim, ingested, record):
    """Calls `record(name, exercised, passed)` for each check this transition concerns.
    `same_claim` is what the caller asked for, not what was stored, and so is `ingested`, the
    visibility of an ingest and None for any other operation."""
    a, b = before.s, after.s
    if a.beliefs:
        fixed = [(x.owner, x.visibility, x.method, x.confidence) for x in a.beliefs]
        confident = any(x.confidence is not None for x in a.beliefs)
        record("H0", confident, fixed == [(x.owner, x.visibility, x.method, x.confidence)
                                          for x in b.beliefs[:len(a.beliefs)]])
    record("H0", False, a.observations == b.observations[:len(a.observations)])

    withdrew = len(b.withdrawals) > len(a.withdrawals)
    if b != a._replace(observations=b.observations):
        # Whether or not the write moved the head, as it should have. Every recorded
        # time a reader could already have asked about counts, the head included.
        reached = range(max(a.head, b.head - 1) + 1)
        stable = all(before.as_of(c) == after.as_of(c) for c in reached)
        record("P3", bool(a.beliefs), stable)
        if withdrew:
            record("N6", True, stable)

    if run.actor_class == AGENT:
        above = [i for i in before.ids if TIER[a.beliefs[i].method] > AGENT_CAP]
        if above:
            same = all(before.holds[i] == after.holds[i] and before.rests[i] == after.rests[i]
                       for i in above)
            record("P2", True, same)
            if withdrew:
                record("N7", True, same)

    if b.endings:
        amended = max(collections.Counter(e.ended for e in b.endings).values()) > 1
        record("N2", amended, not amended or all(
            len(endings_in_force(b, i, c)) <= 1
            for i in after.ids for c in (*range(b.head + 1), NOW)))

    for e in b.endings[len(a.endings):]:
        if e.successor is None:
            continue
        old, new = b.beliefs[e.ended], b.beliefs[e.successor]
        record("I6", TIER[old.method] > 0, TIER[new.method] >= TIER[old.method])
        record("I7", old.visibility == TEAM, old.visibility == PRIVATE or new.visibility != PRIVATE)
        if (new.valid_from, new.valid_to) == (old.valid_from, old.valid_to) and same_claim:
            was, now = before.undermined(), after.undermined()
            sound = [key for key, status in was.items() if status is None]
            supported_by_old = any(
                e.ended in {last_version(a, x) for x in assumptions(a, key[0]).union(
                    a.beliefs[key[0]].sources)} for key in sound)
            record("N5", supported_by_old, all(now[key] is None for key in sound))

    for new in b.beliefs[len(a.beliefs):]:
        if new.writer_class == AGENT and new.method == TOOL:
            record("N8", True, any(b.observations[o].outcome == OK for o in new.receipts))
        cited = [b.beliefs[x] for x in new.sources] + [b.observations[o] for o in new.receipts]
        record("N11", bool(cited), all(visible(item, run.actor) for item in cited))

    if ingested is not None:
        wrote = b.beliefs[len(a.beliefs):] + b.observations[len(a.observations):]
        record("N12", True, b.beliefs[-1].method == LLM
               and all(item.visibility == ingested for item in wrote))

    for w in b.withdrawals[len(a.withdrawals):]:
        for e in b.endings + b.rests_on + b.contradictions:
            if e.edge == w.edge:
                if isinstance(e, Ending):
                    record("N9", True, tuple(after.holds[e.ended]) == e.held_before)
                if run.actor_class == AGENT:
                    record("N10", True, e.actor_class != HUMAN)


# ── Bounded search ───────────────────────────────────────────────────────────
def operations(s, slots):
    """Every operation offered in `s`: (run, function, arguments, keyword arguments).

    Observations of one owner with one outcome are interchangeable, because no rule or read
    tells them apart, so a second one is never offered. Runs at world times 0 and 1 and the
    window (0, 2) put each probe before, inside and after some window. The wall clock stays
    behind the head: one ahead of it only leaves gaps between stamps, and reads compare
    stamps by order alone."""
    ids = range(len(s.beliefs))
    room = len(s.beliefs) < slots
    for owner, outcome in itertools.product((H.actor, A.actor), (OK, ERROR)):
        if len(s.observations) < 2 and Observation(owner, outcome) not in s.observations:
            yield SYS, host_observe, (owner, outcome), {}
    for run in (H, A):
        methods = (STATED, TOOL, LLM) if run is H else (None,)
        receipts = [()] if run is H else [()] + [(o,) for o in range(len(s.observations))]
        if room:
            evidence = [((), r) for r in receipts] + [((b,), ()) for b in ids]
            for method, visibility, (sources, cited) in itertools.product(
                    methods, (TEAM, PRIVATE), evidence):
                new = New(method, visibility, None, sources, cited)
                yield run, assert_belief, (new,), {}
                yield run._replace(time=1), assert_belief, (new,), {}
                yield run, assert_belief, (new._replace(window=(0, 2)),), {}
            yield run, assert_belief, (
                New(methods[0], TEAM, confidence=50, extension_edge=True),), {}
            if len(s.observations) < 2:
                for visibility in (TEAM, PRIVATE):
                    yield run, ingest, (visibility,), {}
        for b in ids:
            for effective_at in (None, *PROBES):
                yield run, end, (b,), {"effective_at": effective_at}
            if room:
                for method, cited, visibility in itertools.product(
                        methods, receipts, (None, TEAM, PRIVATE)):
                    new = New(method, visibility, None, (), cited)
                    for effective_at in (None, *PROBES):
                        yield run, end, (b, new), {"effective_at": effective_at}
                    yield run, end, (b, new), {"same_claim": True}
                    given = new._replace(window=(0, 1))
                    yield run, end, (b, given), {}
                    yield run, end, (b, given), {"same_claim": True}
                    yield run, end, (b, new._replace(window=(1, 2))), {"effective_at": 1}
                yield run, end, (b, New(methods[0], extension_edge=True)), {"with_edges": True}
            for other in ids:
                yield run, rests_on, (b, (other,)), {}
                if b < other:
                    yield run, contest, ((b, other),), {}
            others = tuple(x for x in ids if x != b)
            if len(others) > 1:
                yield run, rests_on, (b, others), {}
    for run, edge in itertools.product((H, A, PLAYBOOK), range(next_edge(s))):
        yield run, withdraw, (edge,), {}
        yield run, withdraw, (edge,), {"end_successor": True}


def starts():
    """(name, belief slots, state): the empty store, and prepared stores that put withdrawals
    and amended endings within reach. Each is built through the operations themselves."""
    yield "an empty store", 3, State()
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = assert_belief(s, A, AGENT_TEAM)
    linked = contest(rests_on(s, A, 1, (0,)), A, (0, 1))
    yield "a contested human belief an agent's rests on", 3, linked
    s = assert_belief(State(), H, HUMAN_TEAM)
    s = assert_belief(s, A, AGENT_TEAM._replace(sources=(0,)))
    s = end(s, H, 0, effective_at=1)
    yield "a withdrawn scheduled ending", 3, withdraw(s, H, s.endings[0].edge)
    s = assert_belief(State(), A, AGENT_TEAM)
    s = assert_belief(s, H, HUMAN_TEAM)
    s = rests_on(s, H, 1, (0,))
    yield "a same-claim chain under a human belief", 4, end(s, A, 0, New(), same_claim=True)


def describe(step):
    run, function, args, kwargs = step
    shown = [repr(x) if not isinstance(x, New) else "New(" + ", ".join(
        f"{k}={v!r}" for k, v in x._asdict().items() if v not in (None, (), False)) + ")"
        for x in args] + [f"{k}={v!r}" for k, v in kwargs.items() if v is not None]
    when = f" at time {run.time}" if run.time else ""
    return f"{run.actor_class}{when}: {function.__name__}({', '.join(shown)})"


def expand(job):
    """Applies every operation to each (state, trace) of a chunk and checks the result."""
    chunk, slots, last = job
    refused, exercised, failures = collections.Counter(), collections.Counter(), {}
    committed, unwritten, reached = 0, 0, {}
    for s, trace in chunk:
        before = Reads(s)
        for run, function, args, kwargs in operations(s, slots):
            try:
                t = function(s, run, *args, **kwargs)
            except Refused as refusal:
                refused[refusal.rule] += 1
                continue
            if t is s:  # nothing was written
                unwritten += 1
                continue
            committed += 1

            def record(name, applies, passed):
                exercised[name] += applies
                if not passed and name not in failures:
                    failures[name] = trace + (describe((run, function, args, kwargs)),)

            ingested = args[0] if function is ingest else None
            check_transition(before, Reads(t), run, kwargs.get("same_claim", False), ingested, record)
            key = hash(t) if last else t
            if key not in reached:
                reached[key] = None if last else trace + (describe((run, function, args, kwargs)),)
    return committed, unwritten, refused, exercised, failures, reached


def search(depth, jobs, only=None, quiet=False):
    """Breadth first, so the first failure of a check has a shortest trace from its start."""
    total, refused, exercised = (collections.Counter() for _ in range(3))
    failures = {}
    # fork gives every worker the same string hashes, which the last level compares.
    with multiprocessing.get_context("fork").Pool(jobs) as pool:
        for name, slots, start in starts():
            bound = depth if start == State() else depth - 1
            seen, frontier = {start}, [(start, ())]
            states, before = 1, total.copy()
            for level in range(1, bound + 1):
                last = level == bound
                size = max(1, min(200, len(frontier) // (jobs * 8)))
                chunks = [(frontier[i:i + size], slots, last) for i in range(0, len(frontier), size)]
                fresh, hashes = [], set()
                for committed, unwritten, no, used, bad, reached in pool.imap(expand, chunks):
                    total["transitions"] += committed
                    total["unwritten"] += unwritten
                    refused += no
                    exercised += used
                    for check, trace in bad.items():
                        failures.setdefault(check, (name, trace))
                    if last:
                        hashes.update(reached)
                        continue
                    for t, trace in reached.items():
                        if t not in seen:
                            seen.add(t)
                            fresh.append((t, trace))
                if last:
                    hashes.difference_update(map(hash, seen))
                states += len(hashes) if last else len(fresh)
                frontier = fresh
                if only in failures:
                    return total, refused, exercised, failures
            total["states"] += states
            if not quiet:
                print(f"from {name}, to depth {bound}: {states} states, "
                      f"{total['transitions'] - before['transitions']} transitions", flush=True)
    return total, refused, exercised, failures


def run_search(depth, jobs):
    began = time.time()
    total, refused, exercised, failures = search(depth, jobs)
    print(f"states {total['states']}\ntransitions {total['transitions']}")
    print(f"accepted without a write {total['unwritten']}\nrefused {refused.total()}")
    for rule, count in sorted(refused.items()):
        print(f"  {count:>10} {rule}")
    for name, (statement, when) in CHECKS.items():
        verdict = "FAIL" if name in failures else "ok  " if exercised[name] else "FAIL"
        print(f"{verdict} {name} {statement}\n       exercised {exercised[name]} times: {when}")
        if name in failures:
            print_trace(*failures[name])
        elif not exercised[name]:
            print("       never exercised at this depth, so it says nothing")
    print(f"{time.time() - began:.0f} s with {jobs} jobs", file=sys.stderr)
    return sum(name in failures or not exercised[name] for name in CHECKS)


def print_trace(start, trace):
    print(f"       counterexample from {start}:")
    for step in trace:
        print(f"         {step}")


# ── Mutations ────────────────────────────────────────────────────────────────
# (check that must fail, what is broken, the model's text, its replacement). Each is applied
# alone to a copy of this file's source, which is then searched.
MUTATIONS = (
    ("H0", "an ending makes the ended belief private",
     "    return s._replace(head=stamp, beliefs=beliefs, endings=s.endings + (ending,),",
     "    beliefs = beliefs[:b] + (old._replace(visibility=PRIVATE),) + beliefs[b + 1:]\n"
     "    return s._replace(head=stamp, beliefs=beliefs, endings=s.endings + (ending,),"),
    ("H0", "an ending clears the confidence of the ended belief",
     "    return s._replace(head=stamp, beliefs=beliefs, endings=s.endings + (ending,),",
     "    beliefs = beliefs[:b] + (old._replace(confidence=None),) + beliefs[b + 1:]\n"
     "    return s._replace(head=stamp, beliefs=beliefs, endings=s.endings + (ending,),"),
    ("N2", "end accepts a belief that already has an ending in force",
     '    require(ending_of(s, b) is None, "one ending in force")\n', ""),
    ("N2", "a withdrawal ends a successor that already ended, at a stamp above the head it sets",
     '        require(ending_of(s, successor) is None, "the successor has an ending in force")\n'
     '        require(not s.beliefs[successor].extension_edge, "extension edge")\n'
     "        before = tuple(holds(s, successor, t) for t in PROBES)\n"
     "        endings += (Ending(next_edge(s), successor, None, None, False, run.actor_class, stamp,\n",
     '        require(not s.beliefs[successor].extension_edge, "extension edge")\n'
     "        before = tuple(holds(s, successor, t) for t in PROBES)\n"
     "        endings += (Ending(next_edge(s), successor, None, None, False, run.actor_class, stamp + 1,\n"),
    ("P2", "an agent may end a belief above its cap",
     "    require_authority(run, old)\n", ""),
    ("P2", "an agent may attach a rests-on to a belief above its cap",
     "    require_authority(run, s.beliefs[resting])\n", ""),
    ("N7", "an agent may withdraw the ending of a belief above its cap",
     '    require(run.actor_class == HUMAN or target.actor_class != HUMAN, "a human\'s edge")\n'
     "    # An agent's own writes never change a belief above its cap, but an imported edge may.\n"
     "    for b in changed:\n        require_authority(run, s.beliefs[b])\n", ""),
    ("N7", "an agent may withdraw a rests-on whoever declared it and whatever it is on",
     '    require(run.actor_class == HUMAN or target.actor_class != HUMAN, "a human\'s edge")\n'
     "    # An agent's own writes never change a belief above its cap, but an imported edge may.\n"
     "    for b in changed:\n        require_authority(run, s.beliefs[b])\n"
     "    if isinstance(target, RestsOn):\n"
     '        require(run.actor_class == HUMAN or run.actor == target.declarer, "declarer or a human")\n',
     "    if not isinstance(target, RestsOn):\n"
     '        require(run.actor_class == HUMAN or target.actor_class != HUMAN, "a human\'s edge")\n'
     "        for b in changed:\n            require_authority(run, s.beliefs[b])\n"),
    ("P3", "a stamp is not raised strictly above the head",
     "    return max(run.clock, s.head + 1)", "    return max(run.clock, s.head)"),
    ("P3", "a rests-on is stamped at the head, which stays where it is",
     "    stamp = next_stamp(s, run)\n    edges = tuple(RestsOn(",
     "    stamp = s.head\n    edges = tuple(RestsOn("),
    ("P3", "replacing a successor makes the ending that introduced it name the new one",
     "    return s._replace(head=stamp, beliefs=beliefs, endings=s.endings + (ending,),",
     "    earlier = tuple(e._replace(successor=successor) if e.successor == b and new else e\n"
     "                    for e in s.endings)\n"
     "    return s._replace(head=stamp, beliefs=beliefs, endings=earlier + (ending,),"),
    ("N6", "a withdrawal is stamped at the head, which stays where it is",
     "    stamp, endings = next_stamp(s, run), s.endings\n",
     "    stamp, endings = s.head, s.endings\n"),
    ("N6", "a withdrawal applies to every recorded time",
     "        w.edge == edge.edge and w.created <= recorded for w in s.withdrawals)",
     "        w.edge == edge.edge for w in s.withdrawals)"),
    ("N10", "an agent may withdraw a human's ending of a belief within its cap",
     '    require(run.actor_class == HUMAN or target.actor_class != HUMAN, "a human\'s edge")\n',
     "    require(run.actor_class == HUMAN or target.actor_class != HUMAN\n"
     '            or isinstance(target, Ending), "a human\'s edge")\n'),
    ("N10", "an agent may withdraw a rests-on or a contradiction its actor wrote as a human",
     '    require(run.actor_class == HUMAN or target.actor_class != HUMAN, "a human\'s edge")\n',
     "    require(run.actor_class == HUMAN or target.actor_class != HUMAN\n"
     '            or not isinstance(target, Ending), "a human\'s edge")\n'),
    ("I6", "a successor may have a lower tier",
     '        require(TIER[belief.method] >= TIER[old.method], "tier never falls")\n', ""),
    ("I7", "a team belief may get a private successor",
     '        require(old.visibility == PRIVATE or visibility != PRIVATE, "visibility never narrows")\n',
     ""),
    ("N5", "a same-claim replacement is stored without its mark",
     "    ending = Ending(edge, b, successor, effective, same_claim, run.actor_class, stamp, before)",
     "    ending = Ending(edge, b, successor, effective, False, run.actor_class, stamp, before)"),
    ("N8", "any cited observation promotes",
     "        promoted = any(s.observations[o].outcome == OK for o in new.receipts)",
     "        promoted = bool(new.receipts)"),
    ("N11", "a hidden episode or observation can be cited",
     "0 <= o < len(s.observations) and visible(s.observations[o], run.actor)",
     "0 <= o < len(s.observations)"),
    ("N12", "a candidate a human ingests is external-tool",
     "    new = New(LLM if run.actor_class == HUMAN else None,",
     "    new = New(TOOL if run.actor_class == HUMAN else None,"),
    ("N12", "the episodes of an ingest are team whatever was asked",
     "(Observation(run.actor, None, visibility),) * episodes",
     "(Observation(run.actor, None, TEAM),) * episodes"),
    ("N9", "holds ignores withdrawals",
     "        e.effective is not None and t < e.effective for e in endings_in_force(s, b))\n\n\ndef held(",
     "        e.effective is not None and t < e.effective for e in s.endings if e.ended == b)\n\n\ndef held("),
)


def run_mutations(depth, jobs):
    with open(__file__, encoding="utf-8") as file:
        # The table quotes the text it replaces, so it is cut from the searched copy.
        source, _ = file.read().split("# ── Mutations ─", 1)
    missed = 0
    for check, what, text, replacement in MUTATIONS:
        if source.count(text) != 1:
            raise SystemExit(f"mutation of {check} ({what}): its text is not in the model once")
        # Registered as a module so that the workers can unpickle its states.
        mutant = sys.modules["mutant"] = types.ModuleType("mutant")
        exec(compile(source.replace(text, replacement), "mutant", "exec"), mutant.__dict__)
        *_, failures = mutant.search(depth, jobs, only=check, quiet=True)
        caught = check in failures
        missed += not caught
        also = sorted(set(failures) - {check})
        print(f"{'ok   caught by' if caught else 'FAIL missed by'} {check}: {what}"
              + (f" (also {', '.join(also)})" if also else ""))
        if caught:
            print_trace(*failures[check])
    return missed


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--depth", type=int, default=3)
    parser.add_argument("--jobs", type=int, default=os.cpu_count())
    parser.add_argument("--witnesses", action="store_true", help="run only the witness traces")
    parser.add_argument("--mutations", action="store_true", help="run only the mutation checks")
    options = parser.parse_args()
    if options.mutations:
        return 1 if run_mutations(options.depth, options.jobs) else 0
    failed = run_witnesses()
    if not options.witnesses:
        failed += run_search(options.depth, options.jobs)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
