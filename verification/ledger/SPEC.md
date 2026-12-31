# Run-ledger memory: specification

## 1 Scope

This is the normative description of a memory store in which beliefs are written once and never changed. It says what each operation accepts, refuses and does, and what each read answers. `ledger_model.py` beside it is the executable form of sections 2 to 6. Where the two disagree, one of them has a defect; neither silently wins.

Some databases hold the memory schema that preceded this one, called the *earlier store* here. Section 7 says what an import of one must preserve and where the two differ.

Words used exactly:

- **World time** is when something is so. Windows, effective times and a run's own time are world times. `t` ranges over them.
- **Recorded time** is when something was written. Write stamps and the head are recorded times. `c` ranges over them.
- Windows are half-open: `[from, to)`. A missing `to` is unbounded.
- **Now** in a read is a world time the caller supplies, for a run its own time.
- **Refused** means an error is returned and nothing is written.
- A **witness** is a named trace in the model. A **check** is a property the model tests on every transition of its bounded search. A **crate test** is one the implementation has to supply.

The model is bounded and simplifies: ids are numbers, evidence is beliefs or observations (an episode behaves like an observation that has no outcome), assumptions are beliefs (one on an episode or observation changes none of the reads modelled), and text is absent.

## 2 State

### 2.1 Items

Every item has an id, an owner, a visibility (`private` or `team`), and `created`, the write stamp of its batch. Items are never changed or deleted.

| Item | Further contents |
|---|---|
| episode | text; event time |
| observation, a kind of episode | extension, function, argument digest, result digest, result size, outcome (`ok` or `error`), a small typed summary; always `private` |
| belief | text; method; optional confidence in [0, 1]; `valid_from`; optional `valid_to`; the actor class of its writer (from its run) |
| anomaly | the hub of one contradiction; always `private`, but section 5.7 decides who sees it |

A **run** has an id, an actor, an actor class, a kind, the concept and tool it ran, and the scopes its playbook declares that were off when it started. Its *own time* is fixed when the host mints the call.

### 2.2 Edges

Every edge carries the actor and run that wrote it, hence the actor class, and `created`.

| Edge | Contents | Withdrawable |
|---|---|---|
| derivation | derived belief; one or more distinct sources | no |
| ending | ended belief; optional successor; optional effective time; optional reason; same-claim mark | yes |
| rests-on | resting belief; one assumption | yes |
| contradiction | one anomaly; two or more distinct claims | yes |
| withdrawal | the withdrawn edge; optional reason | no |
| extension edge | declared by an extension; written with its belief | no |
| surfaced, informs-synthesis | the retrieval ledger | no |

Withdrawable edges have an opaque `edge id`, minted by the host and unique in the database. An anomaly id also names its contradiction.

### 2.3 The head

One node per database holds `last-stamp`, the stamp of the last batch that moved it. Schema initialisation creates it below every later stamp. `last-stamp` must be declared `@card(1)`: that is what makes the database refuse the second of two concurrent updates.

### 2.4 Derived, never stored as truth

| Value | Definition |
|---|---|
| tier | from the method (3.1) |
| state | no ending in force: `asserted`; one with a successor: `superseded`; one without: `retracted`. An ending whose effective time is still to come already counts. |
| in force, holds, held, supported, undermined, contested | section 5 |
| embedding pair | derived from the text, rebuildable, never consulted by any other read |

A store may keep a derived marker for speed. Section 5 defines every read whatever is stored.

## 3 Authority

### 3.1 Method and tier

| Method | Tier |
|---|---|
| `human-assertion` | `user-stated` |
| `external-tool` | `tool-derived` |
| `llm-synthesis` | `llm` |

`user-stated > tool-derived > llm`.

### 3.2 Actor class

The host sets the class of a run; no caller can.

| Class | May |
|---|---|
| `human` | name any method; act on every belief it can see |
| `agent` | not name a method; act within the **agent cap**, `tool-derived` |
| `host` | write observations, and nothing else |

A playbook runs as `agent`, also when a human starts it, unless that human opted in to run it with their own class.

**The method of an agent's belief** is `external-tool` when its evidence directly cites at least one observation with outcome `ok`, and `llm-synthesis` otherwise. A citation reached through another belief does not count.

Authority to change a belief follows its tier, not its owner: any human may end any belief they can see, and an agent may end any visible belief within the cap.

**What a human wrote, an agent does not withdraw.** An agent-class run may not withdraw an edge that a human-class run wrote, whoever the actor of either run is.

### 3.3 Visibility

`visible(x, actor)` is: `x` is `team`, or `actor` owns `x`. It must answer correctly for an actor that has no node in the graph. An owner always sees their own items. An observation is visible to its owner alone, and so is an episode unless its writer made it `team` (4.11). The summary of an observation (call, outcome, digests, time) may also be read by anyone who can see a belief that cites it.

An anomaly is the exception to `visible`: a reader sees it, and its contradiction, exactly when they see at least two of its claims. It can be neither evidence nor an assumption, for its owner either; an id that names one is refused there as one that names nothing.

An id the caller cannot see and an id that names nothing get the same refusal, with the same text.

## 4 Operations

### 4.1 Common rules

**Order.** Preconditions are checked in the order listed, and the first that fails gives the refusal. Every operation starts with the checks that read nothing.

**Atomicity.** One call is one batch in one transaction. All it writes carries one stamp. The exception is `ingest`, which writes one batch for each candidate (4.11).

**Which batches move the head.** Every batch that writes a belief, an ending, a withdrawal, a rests-on or a contradiction. Episodes and observations written on their own, and the retrieval ledger, do not.

**Protocol of a batch that moves the head:**

1. Open one read snapshot and read the head, `h`, from it.
2. Check the preconditions in the same snapshot.
3. Take the stamp `w`: the latest of the clock, one microsecond after `h`, and one microsecond after this process's previous stamp.
4. In the batch, first match the head where `last-stamp` equals `h`, at the full precision stored, and set it to `w`. Unless that matches exactly one row, the whole transaction is rolled back.
5. If that match finds nothing, or the commit is refused for a conflict, nothing was written: start again at 1. After a bounded number of attempts return `Contended`.

The match is on equality. Requiring only `last-stamp < w` would admit a batch whose preconditions were read before another process's commit, whenever its clock is ahead: two endings of one belief could then both be in force. With equality, everything read in step 2 is still so at the commit. One snapshot matters for refusals: preconditions read from two could give a refusal that was true at no single moment. Embedding a text happens before the transaction opens and is not repeated on a retry.

**After the commit** a call never returns an error. A follow-up read that fails is reported inside the successful reply.

**Error kinds** are those of `EpistemicError` in `core/gecko-extension-api/src/error.rs`, with one addition:

| Kind | Used when |
|---|---|
| `InvalidInput` | the request alone shows the mistake |
| `NotFound {field, resource, ids}` | an id names nothing the caller can see |
| `EntrenchmentViolation` | the caller lacks the authority. The text names `contest` as the way to dispute a belief. |
| `Refused {field, ended}` | what is stored rules out a request that could otherwise stand: the present state of a target the caller sees, or the method the cited evidence gives a belief |
| `Contended` (new) | the head moved on every attempt; the caller may retry |

`Storage`, `Unreachable` and `SchemaMismatch` keep their meanings and are not listed per operation. In the tables, *Model* is the name the refusal has in `ledger_model.py`.

### 4.2 `observe`

Records an episode the caller reports.

Inputs: `text`; `event_time`, default the run's time.

| # | Precondition | Refusal | Model |
|---|---|---|---|
| 1 | the class is `human` or `agent` | `InvalidInput` | the host writes observations only |

Effect: one episode, private to the actor, linked to the run. The head does not move. Reply: its id.

### 4.3 `host_observe`

Records a call the host executed. Callers have no way to reach it.

Inputs: the run the call belongs to; the call; digests, size, outcome, summary.

| # | Precondition | Refusal | Model |
|---|---|---|---|
| 1 | the class is `host` | `InvalidInput` | host only |

Effect: one observation, owned by the actor of the run. For a call made inside a playbook the host keeps it in the run's scratch and writes it in the batch of the first belief that cites it or the first rests-on that assumes it; if there is neither, it is never written. For a command run outside the sandbox it is written at once. Written on its own, it does not move the head.

### 4.4 A new belief

`assert` and `end` with a successor both take a **draft**: `text`; `method`; `confidence`; `evidence`, a list of item ids; `valid_from`; `valid_to`; `visibility`. Only the text is required of an agent, the text and the method of a human.

Draft checks, which read nothing:

| # | Precondition | Refusal | Model |
|---|---|---|---|
| D1 | a human's draft names one of the three methods | `InvalidInput` | a human names a method |
| D2 | an agent's draft names none | `InvalidInput` | an agent names no method |
| D3 | no evidence id is repeated | `InvalidInput` | distinct evidence |
| D4 | the confidence, if given, is a number in [0, 1] | `InvalidInput` | confidence between zero and one |
| D5 | if either bound is given, the window is not empty: `valid_from < valid_to`, a missing `valid_from` taking the operation's *default start* | `InvalidInput` | empty window |

Belief checks, which read the evidence:

| # | Precondition | Refusal | Model |
|---|---|---|---|
| B1 | every evidence id names a belief, episode or observation visible to the caller, stored, in this run's scratch or written by the same batch | `NotFound` `evidence` | not found |
| B2 | the method is `llm-synthesis` (3.2) only if the confidence is absent or below 1 | `Refused` `confidence` | llm confidence below one |

A refused confidence is never adjusted. Evidence may be a belief that no longer holds.

Writing the belief writes: the belief; its ownership and its link to the run; one derivation over its evidence, if any; the observations it cites that are still in the scratch; an `informs-synthesis` edge from each recall of this run that surfaced an item of the evidence; and the embedding pair when the embedder is ready. An embedder that is off, not ready or failing never refuses the write.

### 4.5 `assert`

Inputs: a draft; `proceed`, default false; `replaces`, an optional belief id. The default start is the run's time.

With `replaces`, once checks 1 and 2 below have passed, the call is `end(replaces, successor = the draft)`, a correction, and 4.6 applies instead of the rest of this section.

| # | Precondition | Refusal | Model |
|---|---|---|---|
| 1 | the class is `human` or `agent` | `InvalidInput` | the host writes observations only |
| 2 | not both `proceed` and `replaces` | `InvalidInput` | proceed or replace |
| 3 | D1 to D5 | as listed | |
| 4 | B1, B2 | as listed | |

Effect: the belief, with `visibility` or else `private`, and the window `[valid_from or default start, valid_to)`. The head moves. Reply: its id.

**Near-duplicates.** When a real embedder and the vector index are configured, and `proceed` is not given, the call first looks for beliefs that hold now, are visible to the caller and are nearly identical in text. For an agent it also looks for beliefs, visible to it and as alike, that a human ended as never having held: by an ending in force, without effective time and not marked as the same claim. If there are any of either it returns them with their similarity, and with each of the latter its ending (its edge, actor, time and reason, and the successor if visible), and writes nothing. That is a successful reply, not a refusal. It never happens for `assert_with_edges`.

**`assert_with_edges`** is the form for extensions: the same, plus one or more extension edges written in the same batch.

### 4.6 `end`

The one way a belief stops.

Inputs: `id`; `successor`, an optional draft; `effective_at`; `same_claim`, default false; `reason`; `max_tier`. The default start of the successor is `effective_at`, or else the run's time.

| Given | Meaning |
|---|---|
| nothing | the belief is retracted: as recorded from now on, it never held |
| `effective_at` | it holds until then |
| `successor` | a correction: the successor replaces it over the whole of its window |
| `successor`, `effective_at` | a world change: the old one holds until then, the successor from then |
| `successor`, `same_claim` | a correction that restates the same claim |

| # | Precondition | Refusal | Model |
|---|---|---|---|
| 1 | the class is `human` or `agent` | `InvalidInput` | the host writes observations only |
| 2 | `same_claim` only with a successor and without `effective_at`, even one equal to the start | `InvalidInput` | same claim |
| 3 | with `effective_at`, the successor's `valid_from` is absent or equal to it | `InvalidInput` | the successor starts at the effective time |
| 4 | with a successor, D1 to D5 | as listed | |
| 5 | the belief is visible to the caller | `NotFound` `id` | not found |
| 6 | an agent: its tier is within the cap | `EntrenchmentViolation` | above the agent cap |
| 7 | its tier is at most `max_tier`, if given | `EntrenchmentViolation` | above the caller's cap |
| 8 | it has no ending in force, scheduled ones included | `Refused` `id`, with `ended`: how it ends, the ending's edge id, its effective time if it has one, and the successor if the caller sees it | one ending in force |
| 9 | `effective_at` lies in `[valid_from, valid_to)` of the belief | `Refused` `effective_at` | effective time inside the window |
| 10 | with a successor, B1 and B2 | as listed | |
| 11 | the successor's tier is at least the belief's, for every actor | `EntrenchmentViolation` | tier never falls |
| 12 | a `team` belief's successor is not `private` | `Refused` `visibility` | visibility never narrows |
| 13 | with a successor, the belief carries no extension edge | `Refused` `id` | extension edge |

A belief whose window is over may still be ended.

Effect, in one batch, moving the head:

- The successor, if any, is written as in 4.4. Its visibility is the draft's, or else the belief's. Its owner is the caller. Its window is:

  | Bounds in the draft | `effective_at` | Window |
  |---|---|---|
  | none | absent | the belief's own window, both bounds |
  | none | given | `[effective_at, unbounded)`, also when the belief's window was bounded |
  | either or both | either | `[valid_from or default start, valid_to)` |

- One ending. Its effective time is `effective_at`, except that a time equal to the belief's `valid_from` is stored as none, because nothing of the old window is left.
- With `same_claim`, one new rests-on from the successor to each assumption that the belief has in force and the caller can see, declared by the caller in this run. The belief keeps its own.
- The belief's embedding pair is removed if the ending has no effective time, unless a human wrote it and it is not marked as the same claim: 4.5 still compares with that belief. One that held until some time keeps it, so that a run that began before then still recalls it; an index rebuild removes it once the belief is over.

Reply: the ended id; the edge id; the successor's id; the effective time as stored; and `undermined`: the beliefs visible to the caller that directly cite or rest on the ended belief or on one of its earlier versions (5.4), and are now undermined, sorted by id, at most 100, with a flag when there are more.

**`end_with_edges`** is the form for the owning extension. It always has a successor. It differs so:

- It takes the extension edges to write with the successor and the relations to drop. In place of 13: every relation of the belief's extension edges is among those written or dropped, otherwise `Refused` `id`. (The model reduces this to a flag.)
- `keep_assumptions` copies the assumptions as `same_claim` does, without marking the claim as the same. In any other form it is `InvalidInput` (model: keeping assumptions).

### 4.7 `withdraw`

Makes an ending, a rests-on or a contradiction stop counting, from this stamp on.

Inputs: `id`, an edge id or an anomaly id; `reason`.

| # | Precondition | Refusal | Model |
|---|---|---|---|
| 1 | the class is `human` or `agent` | `InvalidInput` | the host writes observations only |
| 2 | the id names a withdrawable edge, and the caller sees what it touches: the ended belief and successor; the resting belief and the assumption, whatever kind of item that is; at least two of the claims | `NotFound` `id` | not found |
| 3 | an agent: no human-class run wrote the edge | `EntrenchmentViolation` | a human's edge |
| 4 | an agent: the ended belief and successor, or the resting belief, are within the cap | `EntrenchmentViolation` | above the agent cap |
| 5 | an agent: its actor declared the rests-on | `EntrenchmentViolation` | declarer or a human |
| 6 | an agent: its actor filed the contradiction | `EntrenchmentViolation` | filer or a human |
| 7 | the edge is not already withdrawn | `Refused` `id` | already withdrawn |
| 8 | an ending with a successor: the successor has no ending in force, scheduled ones included | `Refused` `id` | the successor has an ending in force |
| 9 | an ending with a successor: the successor carries no extension edge | `Refused` `id` | extension edge |

Rule 4 cannot refuse for edges written by these operations, since an agent's own writes stay within the cap. It is needed for edges an import brings in. There is no tier rule for contradictions. Two visible claims are enough to withdraw one, as they are to see it: a claim hidden from a human must not keep an anomaly in their queue, and a contradiction decides nothing about whether any belief holds.

Effect, in one batch, moving the head:

- One withdrawal of the edge.
- If the edge is an ending with a successor, also one ending of that successor, without successor, effective time or mark, and, unless the caller is a human, the removal of its embedding pair. The caller does not ask for it; the reply reports it. A batch without it is never committed (model: the successor must be ended).
- If the edge is an ending, the ended belief gets its embedding pair again, computed before the transaction. A pair that is still there, because the ending had an effective time or a human retracted the belief, is left as it is, unless another model than the configured one produced it. If the embedder is not ready the batch commits without it and an index rebuild restores it.

Reply: the edge id and its kind; the belief brought back, if any; the successor ended with its new edge id, if any; and `undermined` as in 4.6, for the successor.

Consequences, all intended:

- Along a chain of replacements, withdrawal starts from the last.
- An ending whose successor carries an extension edge can never be withdrawn.
- The ending that a withdrawal writes on the successor is an ordinary one. Withdrawing it later is allowed, and then both beliefs hold.
- A withdrawal cannot be withdrawn. To undo it, write the edge again.

### 4.8 `contest`

Records that claims cannot all hold. It resolves nothing.

Inputs: `claims`, a list of belief ids.

| # | Precondition | Refusal | Model |
|---|---|---|---|
| 1 | the class is `human` or `agent` | `InvalidInput` | the host writes observations only |
| 2 | at least two claims, none repeated | `InvalidInput` | two distinct claims |
| 3 | every claim is a belief visible to the caller | `NotFound` `claims` | not found |

Neither tier nor holding matters. Effect: one anomaly and its contradiction; the head moves. Reply: the anomaly id and the edge id.

### 4.9 `rests_on`

Declares what a belief assumes.

Inputs: `resting`, a belief id; `assumptions`, a list of ids of beliefs, episodes or observations.

| # | Precondition | Refusal | Model |
|---|---|---|---|
| 1 | the class is `human` or `agent` | `InvalidInput` | the host writes observations only |
| 2 | at least one assumption, none repeated | `InvalidInput` | distinct assumptions |
| 3 | `resting` is not among them | `InvalidInput` | a belief does not rest on itself |
| 4 | `resting` is a belief visible to the caller, then every assumption is a visible belief, episode or observation, stored or in this run's scratch | `NotFound` `resting` or `assumptions` | not found |
| 5 | an agent: the resting belief is within the cap | `EntrenchmentViolation` | above the agent cap |

Assumptions may be of any tier. Cycles are allowed.

Effect: one rests-on for each pair that has none in force, and the observations among the assumptions that are still in the scratch, all in one batch, moving the head. If every pair already has one, nothing is written: no edge, no stamp, no head movement. Reply: for each assumption, in the order named, the edge id in force, new or existing.

A repeated declaration therefore records no second affirmation. An edge an agent declared stays that agent's to withdraw, even after a human declared the same pair.

### 4.10 `recall`

Reads as in 5.10. It then records, for the returned beliefs only, one retrieval event with a `surfaced` edge to each, and remembers them in the run's scratch. The event's method is `hybrid` for a present-time recall with an embedder and `typed` for any other. An edge carries the similarity, and none for a belief that has none. It does not move the head. A recall as of a past time that is asked outside a session, as over HTTP, belongs to no run: it is a read, which records nothing and takes no lock. One in a session or a playbook is recorded like any other.

### 4.11 `ingest`

Writes beliefs a caller drew from messages, each with the messages it cites.

Inputs: `messages`, each a `text`, an optional `author` and an optional `at`, default the run's time; `candidates`, each a `text`, the places in `messages` it is drawn `from`, and an optional `confidence`; `visibility`, default `private`.

| # | Precondition | Refusal | Model |
|---|---|---|---|
| 1 | there are 1 to 100 messages and 1 to 20 candidates; no text or author is blank, and no author has a line break; every `from` has 1 to 20 distinct places, all in `messages`; a confidence is in [0, 1) | refused before the ledger, naming the input | llm confidence below one |
| 2 | the class is `human` or `agent` | `InvalidInput` | the host writes observations only |

The candidates are taken in order, each compared and written by itself. For each:

- **Near-duplicates** are looked for as 4.5 does. If there are any the candidate is *similar*: the reply lists them and nothing is written. A listed belief may say the same or the opposite, which similarity does not tell apart.
- Otherwise one batch writes an episode for each message it cites that no earlier batch of the call wrote, and the belief, with the call's visibility and the window from the run's time on. The belief's method is `llm-synthesis` whoever calls, and its evidence is those episodes. The head moves. The reply has the belief's id, the episodes' ids, and the most similar beliefs that hold and are visible to the caller, from the snapshot the batch was checked against; none are named when nothing was compared. They are not recorded as a retrieval.

An episode's text is `<author>: <text>`, or the text alone without an author. Its event time is `at`. A message no written candidate cites is not stored.

A failure ends the call. While no candidate has been written it is the call's own; after that the call succeeds, and its reply says which candidate failed and which were not tried. Whether the one that failed was written may be unknown, as after any lost answer.

## 5 Reads

Unless a read says otherwise, a surface shows a reader only what is visible to them.

### 5.1 In force

    in_force(e, c)  =  created(e) ≤ c  and no withdrawal w of e has created(w) ≤ c
    in_force(e)     =  no withdrawal of e exists
    end(b, c), end(b)  =  the ending of b in force at c, or in force; at most one (N2)

### 5.2 `holds` and `held`

    window(b, t)   =  valid_from(b) ≤ t  and (b has no valid_to, or t < valid_to(b))
    holds(b, t)    =  window(b, t)
                      and (end(b) is none, or it has an effective time e and t < e)
    held(b, t, c)  =  created(b) ≤ c  and window(b, t)
                      and (end(b, c) is none, or it has an effective time e and t < e)

`holds` does not look at `created`. A run's own time may be earlier than the stamps of its writes, and it must still see them. So `holds(b, t)` is not `held(b, t, t)`.

### 5.3 The four named reads

| Read | Answer |
|---|---|
| `holds-at(b, t)` | `holds(b, t)` |
| `held-as-of(b, t, c)` | `held(b, t, c)` |
| `believed-at(t)` | every belief `b` with `holds(b, t)` |
| `believed-as-of(t, c)` | every belief `b` with `held(b, t, c)` |

They apply no visibility; their callers do. The rests-on and contradiction edges as of `c` are those in force at `c`.

### 5.4 Blast radius

A *version step* goes from an ended belief to its successor along an ending in force that has the same-claim mark. `earlier(x)` and `later(x)` are the beliefs reached from `x` by one or more version steps backwards and forwards.

    depends(x)  =  { d : x is a source of d, or a rests-on in force has d resting on x }
    hop(x)      =  for each y in {x} ∪ earlier(x), each d in depends(y):  {d} ∪ later(d)
    blast(r)    =  the least set with  hop(r) ⊆ blast(r)  and  hop(x) ⊆ blast(r) for x in blast(r)

It exists, is finite, and contains `r` itself exactly when `r` is on a cycle. The read for a belief `r` and a reader answers the beliefs in `blast(r)` other than `r` that are visible to the reader and hold now, sorted by id; a hidden or missing `r` is `NotFound`. Hidden beliefs are passed through, not shown.

*Optional:* the form as of `c` uses edges in force at `c` and derivations of beliefs created by `c`, and keeps the beliefs with `held(m, t, c)`. An implementation need not offer it.

### 5.5 Supported

For a belief with method `external-tool`: true when it directly cites at least one observation with outcome `ok`, otherwise false. For any other method it has no value. It can be false for a belief a human wrote or an import brought in.

### 5.6 Undermined

    last(s)         =  the end of the chain of version steps from s; s itself if there are none
    intact(s, now)  =  holds(last(s), max(now, valid_from(last(s))))

A support whose window has not started is thus judged by whether it will hold when it starts, and a scheduled end does not count against it.

The supports of `b` are its derivation sources and its assumptions in force. Those that are not beliefs, or that the reader cannot see, are skipped. A support that is not intact is **refuted** when `last(s)` has an ending in force without an effective time, and **expired** otherwise.

`undermined(b, reader, now)` is `refuted` if any support is refuted, else `expired` if any is expired, else none. It looks at direct supports only. It is shown on one belief's card, on a list page of at most 100, and in the replies of 4.6 and 4.7. It filters nothing.

### 5.7 Contested, and the status of an anomaly

`contested(b, reader)`: a contradiction in force has `b` and another claim visible to the reader. Whether they hold does not matter.

The status of an anomaly, for a reader who can see at least two of its claims (others do not see the anomaly):

| Status | When |
|---|---|
| `dismissed` | its contradiction is withdrawn |
| `active` | in force, and at least two visible claims hold now |
| `resolved` | otherwise |

As of `c`, both use `in_force(·, c)`; the status uses `held(·, c, c)`; an anomaly created after `c` is absent. The queue is ordered by anomaly id, newest first, and each row carries the number of distinct beliefs in the blast-radius reads of its visible claims. That number is always the present one; as of `c` the row leaves it out.

### 5.8 Changed since

`changed_since(c, now)` is the set of beliefs with `holds(b, now) ≠ held(b, now, c)`, each with a cause:

| Change | Cause | When |
|---|---|---|
| holds now, did not | `learned` | `created(b) > c` |
| | `restored` | otherwise: an ending in force at `c` was withdrawn |
| held, does not now | `superseded` | its ending in force has a successor |
| | `retracted` | it has none |

Only a belief that is new, or that has an ending or a withdrawal of an ending recorded after `c`, can be in the set. The read starts from those records, never from all beliefs.

The audit diff compares `held(b, t1, c1)` with `held(b, t2, c2)` for `c1 ≤ c2`, where each world time is the caller's or else the recorded time beside it, and `t1 ≤ t2` is required (`InvalidInput`). Added: `learned` if `created(b) > c1`; else `restored` if `held(b, t2, c1)` is false; else `became-effective`. Removed: `superseded` or `retracted` by `end(b, c2)`; `expired` if there is none.

### 5.9 Belief card

Its computed intervals are at most the following rows. `T` is `created(b)`; each ending `e` of `b` in order of creation adds a boundary at `created(e)`, and its withdrawal one at that stamp.

- Between boundaries where no ending is in force: world window `[valid_from, valid_to)`.
- Where an ending with effective time `x` is in force: `[valid_from, x)`.
- Where an ending without one is in force: no row.

A row's recorded window is the stretch between its boundaries, the last one unbounded. The card lists only edges in force. Withdrawn ones are on the timeline.

### 5.10 Recall rank

Present-time recall considers the beliefs that hold at the run's time and are visible to the actor. With an embedder, one is a candidate if its similarity to the text, by the configured model, is at least the floor, or if its text contains an identifier of the recall's text; the second needs no embedding. Without an embedder every one is a candidate.

    age     =  hours from created(b) to the run's time, or 0 if negative
    boost   =  0.05 · clamp( (1 + (confidence or 0.5)) · 0.5^(age / 168) / 2,  0, 1 )
    words   =  the share of the recall's distinct words that the belief's text contains, 0 if it has none
    ids     =  the share of the recall's distinct identifiers that the belief's text contains, 0 if it has none
    rank    =  similarity + boost + 0.1 · words + 0.1 · ids

A candidate without an embedding by the configured model takes max(floor, 0) in place of a similarity, and 0 without an embedder. Order: rank, then similarity, none counting as 0, both descending, then id ascending. The reported score is the similarity, or 0 without one. Recall as of a past time uses `believed-at` or `believed-as-of`, orders by `valid_from` descending, then id, and never looks at the text.

An identifier is a name with a digit, with one of `_ / # : . @ \` between word characters, or with a lowercase letter directly before a capital; or a number of three digits or more that is not a year from 1900 to 2099. A text contains it where no ASCII letter, digit or `_` adjoins an end of it that is itself one. Case does not matter, and the first 64 words and the first 64 identifiers of the recall's text count. The code that finds both is `lexical.rs` in the ledger.

The rank is computed outside the database.

### 5.11 Watermark

A token that changes whenever something a reader could see changes. It covers the counts of beliefs, endings, withdrawals, rests-on edges, anomalies, episodes (observations included, retrieval events not) and bundles, and the latest stamp of each. Runs, recalls, agent nodes and the head do not enter it.

### 5.12 Timeline

One event per ending and one per withdrawal, of all three kinds of edge.

| Event | Contents |
|---|---|
| `end` | edge id; belief; successor or null; effective time or null; same-claim mark; reason; actor; run; created |
| `withdrawal` | the withdrawn edge's id and kind; the items that edge touches; reason; actor; run; created |

Order: `created` descending, then `end` before `withdrawal`, then edge id descending. A cursor is that triple. A belief can have several `end` events, and an ending that was withdrawn stays listed. An `end` is shown to a reader who sees the belief and the successor; a withdrawal of a contradiction to one who sees two of its claims; any other withdrawal to one who sees every item the edge touches, and only visible items are named.

### 5.13 Run page

The run's facts, its actor class among them, the declared scopes that were off when it started, where the database records them, and what it wrote that the reader may see, in sections, each capped with a flag when there is more: beliefs; episodes; observations (those the reader owns, or whose summary they may read); contradictions (with at least two visible claims); rests-on, one row per edge; endings; withdrawals; retrievals (shown to their owner, and to anyone who sees a belief they informed). A contradiction, a rests-on or an ending that has since been withdrawn is marked. A run that wrote nothing the reader may see is `NotFound`.

## 6 Invariants

| Name | Statement | Held by | Checked by |
|---|---|---|---|
| H0 | The owner, visibility, method and confidence of an item never change. | no operation updates an item | model check H0 |
| P2 | An agent's write changes neither whether a belief above its cap holds, at any `t`, nor what it rests on. | 4.6 rule 6; 4.7 rules 3 to 5; 4.9 rule 5 | model check P2 |
| P3 | No write changes `held(b, t, c)`, or the edges in force at `c`, for a `c` up to the head before the write. | increasing stamps and the head (4.1) | model check P3; crate test with two processes |
| P4 | The blast radius exists, and computing it terminates on cycles. It may shrink, since edges can be withdrawn. | its definition as a least fixed point | witness `blast_radius_follows_edges_in_force` |
| I6 | A successor's tier is at least the ended belief's. | 4.6 rule 11 | model check I6 |
| I7 | A `team` belief has no `private` successor. | 4.6 rule 12 | model check I7 |
| P8 | A hidden target and a missing one are told alike. | one lookup, one text; near-duplicates list visible beliefs only | witnesses `hidden_and_missing_are_refused_alike` and `a_hidden_claim_does_not_keep_an_anomaly_in_a_humans_queue`; crate test for the text |
| I9 | Run, actor, actor class and stamps are the host's. | no operation takes them as input | crate test |
| I10 | No dependency read (5.4, 5.6, derivation chain) follows the retrieval ledger. | distinct relation types | crate test |
| N1 | Every observation was written by the host for a call it executed. | 4.3 rule 1 | witness `only_the_host_observes`; crate test |
| N2 | At most one ending is in force per belief, at every recorded time. | 4.6 rule 8; 4.7 rule 8; the head (4.1) | model check N2; witness `a_batch_prepared_on_an_older_head_is_refused`; crate test with two processes |
| N5 | A same-claim replacement whose successor keeps the window leaves undermined no belief that was not. | 5.6 follows version steps | model check N5 |
| N6 | A withdrawal changes no read as of a time before it. | the case of P3 for withdrawals | model check N6 |
| N7 | An agent's withdrawal changes neither whether a belief above its cap holds nor what it rests on. | 4.7 rules 3 to 5 | model check N7 |
| N8 | An agent's `external-tool` belief directly cites an `ok` observation. | 3.2 | model check N8 |
| N9 | A belief whose ending is withdrawn holds, at every `t`, exactly as before that ending; in recall by similarity once it is embedded, and by an identifier at once. | `holds` is computed from edges in force | model check N9; crate test for vector recall |
| N10 | An agent never withdraws an edge a human wrote. | 4.7 rule 3 | model check N10 |
| N11 | A belief cites only what its writer could see. | 4.4 rule B1 | model check N11; crate test |
| N12 | An ingest writes beliefs of method `llm-synthesis` alone, with the visibility asked for, which their episodes share. | 4.11 | model check N12; crate test |

N3 is section 7.

Limits that follow from the statements:

- N5 needs its condition. A same-claim successor given a window that is already over does not hold, so its dependents become `expired`: witness `same_claim_with_a_past_window_undermines_dependents`.
- N10 protects the record, not the wording. After a human retracts a belief, an agent may assert the same text again; 4.5 warns it.
- `tool-derived` says that a receipt exists and can be opened. It does not say that the receipt supports the claim.

## 7 The earlier store

**N3.** An imported history is believed alike: for every actor, world time `t` and recorded time `c`, the beliefs that hold, and that held, in the new database are those of the database it came from. `gecko-ledger-import` reads that database by query alone; its `verify` command reports each difference with its cause, and its live tests require no difference for the histories they write.

The ledger differs from the earlier store deliberately:

| Earlier store | Ledger |
|---|---|
| tiers `axiom` and `inferred`; a tier chosen apart from the method; a supersede with no method, which inherits the old tier | tier from the method; a human's successor always names one |
| four further derivation methods; visibility `shared` | absent |
| an agent names `external-tool` freely | only a cited `ok` observation gives it |
| an agent that names a method it may not use gets `EntrenchmentViolation` | an agent that names any method gets `InvalidInput` |
| an agent may declare that any visible belief rests on something | only one within its cap |
| a repeated `rests_on` writes a second edge; one edge holds several assumptions | nothing is written; one edge per pair |
| the resting side may be any memory item | a belief |
| evidence and assumptions may be any memory item, one's own anomalies included | beliefs, episodes and observations |
| an ending is final | it can be withdrawn |
| a belief cannot be ended at a date without a successor | `effective_at` alone |
| a plain supersede takes no evidence | a successor may cite evidence |
| `assert_belief_with_edges` accepts an empty list of edges | `assert_with_edges` needs at least one |
| carrying assumptions and marking the same claim are independent for every writer-level caller | `same_claim` always copies; only the extension form copies without the mark |
| a second end is refused after the checks of the successor; a time outside the window last of all | the order of 4.6 |
| narrowing visibility and dropping an extension edge give `InvalidInput` | `Refused`, which names the field |
| stamps increase within a process; an older clock can be refused as skew | stamps increase within a database; `Contended` replaces the skew refusal |
| `retract` replies with the transitive blast radius | `end` replies with the direct dependents now undermined |
| recall ages a belief from its run's time | from its stamp |

## 8 Not specified

- The schema, the TypeQL, the indexes, and any marker kept for speed.
- Performance.
- The number of attempts before `Contended`.
- The form of edge ids; treat them as opaque.
- The similarity at which two texts are near-duplicates.
- How the host runs a command outside the sandbox: the allowlist, timeouts, stored output.
- The fields of an observation's summary, beyond those in 2.1.
- The scope of each kind of extension edge, and the recall and list filters.
- Transport: routes, tool and function names, status codes, page sizes not given above.
- Embedding: the model, the search, its failure handling beyond 4.4 and 4.7.
- Synchronising bundles, except that it must not change anything of section 2.
- Importing a database of the earlier store. An import writes past the rules of section 4 and must still leave N2 true and the head at the greatest imported stamp.
- Undoing a whole run.
