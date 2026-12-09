# N38a: live-TypeDB differential oracle for epistemic memory

Ledger row: **N38** in `docs/refactor/OWED-WORK-LEDGER.md`, split into **N38a** (this
document: the memory oracle) and **N38b** (the cyber parity oracle, designed after N38a
lands). Policy: **D-ALPHA**. Bitemporal semantics are those of
[`2026-11-30-belief-bitemporal-design.md`](./2026-11-30-belief-bitemporal-design.md)
as amended by [`2026-12-07-n32-mem-bug-fixes-design.md`](./2026-12-07-n32-mem-bug-fixes-design.md).

## Intent

N32 fixed six bugs in `core/mem-gecko` that hand-written tests had missed, most of them
in the write guards and in read paths that disagreed with each other. N38a adds a
Tier-2 test that drives random multi-actor sequences of memory writes through the real
`MemWriter` against live TypeDB, predicts each outcome with a small, independent
pure-Rust model, and checks every read path against that model. It is the last
verification layer before Stage 4, and it must be able to catch every N32 bug.

## Goals

1. A pure-Rust reference model of bitemporal belief validity, visibility, entrenchment,
   lineage, contradiction and assumption edges, written from the semantics (sets,
   half-open intervals, successor chains), never by calling or copying writer code.
2. Random sequences of writes, including refused ones, where the model predicts each
   outcome: success with its effects, or a refusal of a named kind.
3. After every step: structural invariants on the raw rows, and a refused write changed
   nothing.
4. At the end of each sequence: every read path listed under End-of-sequence read checks
   agrees with the model, for every actor
   including one that never wrote.
5. Each N32 bug is caught: shown by reintroducing it and watching the suite fail, and
   kept reachable by hit counters asserted on every run.
6. Bounded CI time, a deep local profile via `PROPTEST_CASES`, and shrinking to a minimal
   failing sequence.

## Non-goals

- Cyber parity (N38b).
- New write guards. Cross-process clock step-back guards on `assert_belief`, `contest`
  and `rests_on` stay owed to N39; N38a models today's behaviour (they write at a
  stepped-back stamp) and the oracle documents what that breaks.
- Concurrency and races (`ConcurrentChange`, racing supersedes): N39.
- A harness shared with N41 or any other crate.
- A Lean or other formal proof of the model.
- Recall scoring: the model does not predict activation decay values.

## Anti-goals

- **A model that restates the implementation.** It never imports `precheck_assert`,
  `world_change_kept_rows`, `refusal_reason`, `tql::*`, or any `mem_gecko` internal. If a
  rule can only be written by reading the writer, it is written from the design docs
  instead, and a disagreement is a finding, not something to align by copying.
- **An oracle that cannot fail.** Every property is checked by seeding a bug and watching
  it go red (N37's rule).
- **Silent unreachability.** A generator change that stops producing an N32 trigger class
  fails the test.
- **Leaked databases.** The throwaway database is dropped even when the property fails.
- Never touching the database named `gecko`, nor a TypeDB this session did not start.

## Constraints

- `MemWriter` mints its own ids (`mem/bel/<ULID>`) and every global read (`believed-at`,
  `believed-as-of`, `knowledge-diff`, `select-for-context`, recall, `belief_list`,
  `timeline`, `belief_diff`, `anomaly_list`) scans the whole database, so concept-id
  prefixes cannot isolate cases.
- `WriteStamper::stamp` is `max(clock.now(), last + 1µs)` and `SharedConnection` caches
  one stamper per database for the connection's life (`write_lane`). Equal or stepped-back
  stamps need a fresh `GraphHandle::with_clock(FixedClock(t))`, as
  `Fixture::writer_stamping_at` does.
- `MemWriter::canonical_entity` and index reconciliation read `MemWriter`'s own clock
  (`MemWriter::with_clock`), not the handle's.
- `Refusal` is private; refusals surface as `EpistemicError::Storage(String)` with a
  message, or as `EntrenchmentViolation` / `InvalidInput`.
- `MemWriter` has no resolution writer; resolution beliefs are seeded by raw TQL.
  `assert_belief` creates one interval, so multi-interval beliefs are seeded by raw TQL.
- `mem-gecko` dev-deps already include `gecko-engine`, `gecko-semantic-index`,
  `typedb-driver` and `proptest`. The crate's `prop::prop_config` is `pub(crate)` and not
  reachable from `tests/`.
- Tier 2 tests need TypeDB on `localhost:1729`. `just test-it` runs them one at a time,
  but CI's `cargo nextest run --workspace …` runs them in parallel with every other
  Tier-2 test, so CI time is measured under that load.
- `retrieval_event_ops` and `retraction_ops` call `ensure_agent`: a successful recall
  with retrieval provenance on, or a successful retract, writes the actor's `agent` node.

## Approaches considered

**Scope of one PR.** (1) Split N38 into N38a (memory) and N38b (cyber): two focused
diffs in different crates, repo precedent (N26a/b, N28a/b, N29a/b). (2) One PR: one
oversized review over two independent oracles. (3) One PR with a narrower read set:
drops recall and the production read models, so N32 bugs 5 and 6 would not be caught,
missing the done-when bar. **Picked (1).**

**Refusals.** (A) The model predicts the refusal kind. (B) The model only checks that a
refusal wrote nothing. N32's worst bugs were guard bugs (a wrong tier ceiling, a fresh
actor told `NotCurrent` instead of `Superseded { successor }`), which (B) passes
silently. **Picked (A), with (B)'s no-side-effect check kept as a separate invariant.**

**Isolation.** Prefixes (rejected, see Constraints); a database per case (a schema apply
of core + mem each case, seconds per case); **one schema-initialised database per test
binary, wiped of instance data before every case and every shrink attempt (picked).**

**Runner.** The closure harness's `new_tree().current()` (no shrinking; a failure reports
the whole sequence); **proptest's `TestRunner::run` with shrinking bounded (picked).**

## Design

### Placement

A new test binary `core/mem-gecko/tests/memory_oracle/` (`main.rs` plus modules):
`model.rs` (the reference model, no TypeDB), `ops.rs` (symbolic operations and their
strategies), `harness.rs` (database, wipe, clocks, applying an op), `check.rs` (the
read-path comparisons and invariants), `coverage.rs` (hit counters). It reuses
`tests/common/mod.rs` (`drop_db_with_retry`) and `tests/common/provenance.rs` by `#[path]`
as the closure test does. `prop_config`'s seed and env rule are copied into the binary
(a test cannot reach the crate's `pub(crate)` helper); the copy names `prop.rs` as its
source.

### Runner

A plain `#[test]` (not `#[tokio::test]`) builds one multi-thread `tokio::runtime::Runtime`,
creates the throwaway database (`memoracle_<ulid>`) with core and mem schema, then runs
`TestRunner::new(cfg).run(&sequence(), |seq| rt.block_on(run_case(&db, seq)))`. The
database is dropped by a guard whose `Drop` runs `drop_db_with_retry` on the runtime,
so a failing or panicking run still drops it. `cfg` is the copied `prop_config(N)` plus
`max_shrink_iters = 64` and `max_shrink_time = 120_000` ms. Checks return
`TestCaseError` via `prop_assert!`/`prop_assert_eq!`; nothing in a case panics on a
property failure.

### Per-case reset

Before each case: one write transaction deletes every relation instance, then every
entity instance, then every attribute instance, in TypeQL 3.15 syntax (TypeDB 3 has no
`thing` root type; match by kind: `match relation $t; $r isa! $t; delete $r;`, then
`entity`, then `attribute`). The reset is pure; the concept pool `oracle/k0..k3` is
written by a separate step at the start of each case. Relations go first so no `@card(1..)` role check rejects an entity
delete. This removes `agent` and `doc-run` nodes too, so the
fresh actor is fresh on every case and shrink attempt. Nothing is re-seeded:
`seed_provenance` patches raw-inserted items in the transaction that inserts them, so it
runs inside the `SeedMultiInterval`/`SeedResolution` transactions, after those inserts
have written their own ownership, visibility and interval rows (otherwise it gives them a
`private` ownership by `seed-agent`). A test of the reset itself: after a case that wrote an agent node,
the wipe leaves zero entity and zero relation instances.

### Symbolic operations

Generated values never contain live ids, so sequences are `Clone + Debug`, deterministic,
and shrinkable.

- `ActorSlot::Writer(0..3)` (three writing actors, `team` membership is not modelled
  beyond visibility tags) and `ActorSlot::Fresh` (never the actor of a successful write;
  used for reads and for writes the model predicts are refused).
- `Target::Live(i)` (the i-th belief the model holds, modulo count), `Target::Current(i)`
  (the i-th belief still asserted; any belief when none is), `Target::Latest(k)` (the
  k-th most recently written belief), `Target::Missing` (an id never written). Uniform
  targeting alone left half of all supersedes refused as not current. Evidence and assumptions take an `ItemTarget`:
  `Belief(Target)` or `Episode(i)` (the i-th observed episode, modulo count), so observed
  episodes are referenced.
- `Stamp`: each op carries a `ClockStep`: `Advance(1..=N seconds)`, `SameStamp` (the
  previous op's stamp), `StepBack(1..=N seconds)`. The harness turns it into an
  absolute stamp `t` and applies the op through a `MemWriter` over a fresh
  `GraphHandle::with_clock(FixedClock(t))` with `MemWriter::with_clock(FixedClock(t))`,
  so every op is stamped exactly `t` and a fresh stamper is used per op.
- Operations:
  - `Assert { actor, visibility, method, tier: Option<Entrenchment>, confidence,
    valid_from: Option<offset>, valid_to: Option<offset>, evidence: Vec<ItemTarget>,
    policy }`;
  - `Supersede { actor, old: Target, mode: WorldChange | Correction, visibility,
    confidence, valid_from, valid_to, tier: Option<Entrenchment>,
    method: Option<DerivationMethod>, policy }` (the draft's visibility, confidence and
    tier, and `supersede_with`'s method, so a private or a team/shared successor and
    explicit tier plus method combinations are reachable), with `valid_from` drawn
    before, at, and after the old window, after `t` (future-effective), and, with high
    weight, exactly at the start of the old belief's earliest current row (applied as a
    correction) and at the start of a later current row of a multi-interval belief (a
    world change that keeps the earlier rows);
  - `Retract { actor, target, policy }`;
  - `Contest { actor, claims: Vec<Target> }`;
  - `RestsOn { actor, resting: Target, assumptions: Vec<ItemTarget> }`;
  - `Observe { actor }` (episodes, as evidence; an episode is visible to its owner
    only);
  - `SeedMultiInterval { owner: u8, visibility, rows: Vec<(vf, vt)> }` (raw TQL: a
    belief with 2–3 disjoint open rows, ownership by writer `owner`, and a
    `human-assertion` derivation whose source is a seed episode the same transaction
    writes, owned by `owner` and added to the model's episodes);
  - `SeedResolution { owner: u8, records: (k, k), methods: Vec<DerivationMethod> }`
    (raw TQL: a `resolution` belief over two of a fixed pool of `concept`s, with a
    `belief-validity` row at `t`, ownership, and one derivation edge per method from a
    seed episode as above; methods mix provable ones (exactly `type-join`,
    `cardinality`, `functional-dependency`) and others). Resolutions are then
    superseded and retracted through `MemWriter` like any belief.
  - Both seeds write every attribute `insert_belief_ops` writes (`title`, `confidence`,
    `entrenchment`, `base-activation`, `salience`, `last-access`, `belief-state`,
    `origin-kind`) with `last-access` at the op's stamp; without them `retrieval-score`
    drops the belief from `select-for-context` and indexed recall, and the agent policy
    refuses it as having no readable entrenchment. `seed_provenance` then also `put`s
    the agent `seed-agent` and the run `seed-run`, so a seed's snapshot diff includes
    them.
- `policy` is `WritePolicy::{Unrestricted, Agent}` applied with `with_write_policy`.
  Writing `MemWriter`s have retrieval provenance off.
- `ActorSlot::Fresh` on a write: when the model predicts the write succeeds, the harness
  skips it (it would write the fresh actor's `agent` node) and counts the skip. The
  decision is the model's, so it is stable under shrinking.
- A sequence is 4–16 chunks. A chunk is one random step or, one time in five, a
  motif: a short template, random in its parameters, setting up a trigger class random
  steps rarely line up (a bounded belief corrected at its own stamp; a superseded
  belief superseded again by another writer or the fresh actor, its successor visible
  or private; a provable resolution superseded by a future-effective world change; a
  world change at a later row of a multi-interval seed; two beliefs equal in every
  rank input; a retract stamped before its belief's row). Offsets are whole seconds on
  a fixed base date in the past, so every instant is exact and a read that used the
  wall clock would read after every row.

### The model

Plain Rust, keyed by model indices for beliefs, episodes and anomalies; live ids are
mapped in after each successful write.

- `Belief { owner, visibility, resolves: Option<(k, k)>, tier, confidence, salience
  (confidence or 0.5), last_access, rows: Vec<Interval>, lineage: Lineage }`.
- `Interval { valid_from, valid_to: Option, recorded_from, recorded_to: Option }`.
- `Lineage::Asserted | Superseded { by, mode: WorldChange { eff } | Correction } |
  Retracted`.
- Anomalies (claim sets with their stamp), `rests-on` edges (with stamp), derivation
  edges (assert evidence and seed sources; supersede writes no derivation edge).
- Rules, from the design docs and the public doc comments of `gecko_extension_api`
  (`validation`, `write_policy`, `epistemic`):
  - visibility: `team`/`shared`, or the owner (actor id comparison only); episodes
    owner-only;
  - currently believed row: `recorded_to` unset; holds at `vt`: a current row with
    `valid_from <= vt < valid_to`; held as of `(vt, tt)`: a row with `vt` in its world
    window and `recorded_from <= tt < recorded_to`;
  - id lists: contest needs at least two claims and no duplicate; rests_on needs at
    least one assumption, no duplicate, and the resting item not among its
    assumptions; assert evidence has no duplicate. Each is `InvalidInput`, before any
    visibility check;
  - assert, in order: under `Agent`, a method other than `llm-synthesis` or
    `external-tool` → `Entrenchment`; the tier ceiling (`for_method`, `axiom` for
    human assertion) → `Entrenchment`; under `Agent`, a tier above `tool-derived` →
    `Entrenchment`; confidence outside `[0, 1]`, or `1.0` from a probabilistic method or
    at the `llm` tier → `InvalidInput`; duplicate evidence → `InvalidInput`; an empty
    window → `InvalidInput`; then missing or invisible evidence → `MissingVisibleItem`;
  - supersede: the prechecks run before any link refusal, in the writer's stated order
    (agent method, tier ceiling, confidence with no method applied, invalid window,
    then a policy-dependent tail: under `Agent`, the agent tier cap, the `llm` tier at
    confidence 1.0, the "entrenchment is not readable" refusal, invariant 7; under
    `Unrestricted`, the old tier is read first, then the `llm` tier at confidence 1.0,
    explicit or inherited, then invariant 7), then
    the link refusals (not visible → superseded with the latest visible successor, or
    not current → window → clock skew). Under `Agent` a draft with no tier is `llm`,
    never the old tier. Two rulings follow from the stated contracts: under
    `WritePolicy::Agent` a missing or hidden old belief is refused as an entrenchment
    violation, fail-closed so an agent cannot probe ids
    ([`2026-12-01-mcp-memory-writes-design.md`](./2026-12-01-mcp-memory-writes-design.md),
    [`2026-12-02-mcp-run-write-policy-design.md`](./2026-12-02-mcp-run-write-policy-design.md));
    and a lower-tier supersede of a visible, already superseded belief is refused by
    invariant 7, before the transaction, not as `Superseded` (both causes are true, and
    the precheck takes no writer gate). Invariant 7 refuses a lower tier only when the
    old belief is visible. A world change keeps each current row starting before `eff`
    ending at `min(valid_to, eff)` and closes the rest; it requires the old belief to
    hold at `eff` (else `Window`, including an `eff` before every row), and one with no
    current row starting strictly before `eff` (so `eff` is the start of the row
    containing it) is applied as a correction; a correction closes every current row;
    the new belief inherits the window when the draft gives neither bound;
  - retract: under `Agent`, a missing or hidden target, or one above `tool-derived`, is
    `Entrenchment`; otherwise it closes every current row and returns the beliefs in
    the retracted belief's blast radius (the transitive closure over `rests-on`,
    assumption to resting, and derivation, source to derived), excluding itself,
    visible to the actor and holding at the run's `occurred_at`, sorted by id;
  - every close stamps `recorded_to = t`, every new row `recorded_from = t`.
- The model's outcome per op: `Ok(effects)` or `Err(ExpectedRefusal)` with kinds
  `InvalidInput`, `Entrenchment`, `NotCurrent`, `Superseded(model index)`, `Window`,
  `ClockSkew`, `MissingVisibleItem`. A small classifier in the test maps the real
  `EpistemicError` (variant plus message stem) to these kinds; a `Storage` message it
  cannot classify fails the case, naming the message. `Unreachable` is an
  infrastructure fault: it stops the run (no shrinking) and fails naming the error.

### Per-step checks

After every op:

1. The outcome kind matches the model's (and for `Superseded`, the successor id); on
   success, a retract's returned radius and a supersede's applied mode equal the
   model's.
2. A refused op changed nothing: a snapshot of every `belief`, `belief-validity` row
   (all four times), relation instance count by type, and `agent` node count is equal
   before and after.
3. Raw interval invariants over every `belief-validity` row: OP-7 (no two current rows of
   one belief overlap in world time), `valid_from < valid_to`,
   `recorded_from <= recorded_to`, and rule 6a: a row's `(valid_from, valid_to,
   recorded_from)` never changes, and `recorded_to` goes from unset to set at most once
   (checked against the previous step's snapshot).
4. History immutability. After each step at stamp `t`, up to three probes `(vt, t)` are
   recorded with their `believed-as-of(vt, t)` result. At the end of the case each is
   read again and must be unchanged, unless a later step that committed a write was
   stamped at or before `t`; a probe excused by a write stamped strictly before `t` (a
   step back in time) is counted (today's behaviour; N39 owns the guard). A refused or
   skipped step excuses nothing.
5. The stored beliefs are exactly those the model holds (listed by id, so a belief
   missing an attribute or an owner is still listed), no `belief-validity` row hangs on
   an unknown belief, model rows equal live rows, and each belief's state, entrenchment,
   confidence, salience, base activation, last access and (owner, visibility)
   ownerships equal the model's. Entity and relation counts by type are part of the
   refused-write snapshot.

Every id a read returns must be one the model holds, of the kind the read promises
(belief, item, concept or anomaly); an unknown id is a mismatch, never dropped. A
listed page must not report more pages.

### End-of-sequence read checks

For each actor in `Writer(0..3) ∪ Fresh`, at probe times from the sequence's own
boundaries (every `valid_from`, `valid_to`, `eff`, each stamp, and each ±1s), capped
per case by a deterministic sample that always keeps the boundary instants
themselves. "Now" at the end of a sequence is the maximum committed stamp plus one
second (a step-back can leave the last op's stamp below an earlier one), and every
"now" read and the reading `MemWriter`'s clock use it. The model tracks each belief's
`last-access` (its write stamp; nothing else writes it). Per-belief and per-probe
function checks are batched with `read_rows`; the Rust read models run on a smaller
sample of probes.

- **Holds-at family:** `holds-at` per belief and the raw `believed-at` function (not
  actor-gated) equal the model's ungated set; `gate`, the reader's `believed_at`,
  `belief_list` with `as_of`, and `held-since` (the containing row's start) equal the
  model's visible set. `select-for-context(aid, vt)` (ids only) equals the visible
  holding set restricted to `last-access <= vt`, because `retrieval-score` requires it;
  indexed recall is gated the same way.
- **As-of family:** `held-as-of`, `held-since-as-of` and the raw `believed-as-of`
  function (not actor-gated) against the ungated model; the reader's `believed_as_of`,
  `belief_list` with both `as_of` and `known_at` (`(vt, S)`), and with `known_at` alone
  (which reads `(S, S)`), against the visible model.
- **Knowledge diff:** the `knowledge-diff` function (ungated) and the reader's
  `knowledge_diff` (visible) against the model's `dropped`/`added`; `belief_diff` with
  `DiffQuery { from: S, to: now, as_of: Some(vt) }` against the visible model diff
  (its `removed` is `dropped`).
- **Visibility:** `visible-to` against the model for every item and actor; after all
  reads but before recall, zero `agent` nodes exist for the fresh actor.
- **Lineage:** `timeline` (explicit limit above the item count) lists exactly the
  supersedes whose two beliefs are visible to the actor, with the stored mode and
  `effective-at` equal to the model's, and the retracts of visible beliefs;
  `is_superseded` is true for superseded and retracted beliefs; `belief_card` is `None`
  for a hidden belief, and its `superseded_by` is `None` when the successor is hidden.
- **Edges:** `contradicts` per pair and `contested-as-of(b, S)` per stamp (ungated);
  `anomaly_list` (explicit limit) lists exactly the anomalies with at least two
  distinct claims visible to the actor; the reader's `blast_radius` is the raw closure
  (no visibility or holds filter; the target itself only on a cycle);
  `blast_radius_preview` is `None` for a hidden or non-belief target, else the closure
  minus the target, beliefs only, visible, holding at `now`; `derivation_chain` equals
  the model's.
- **Identity** (ungated): for each pooled concept, `canonical_entity` (the reading
  writer's clock at now), `canonical-entity-at(k, now)` and
  `canonical-entity-as-of(k, now, now)` equal the model's closure over provable
  resolutions (`k` itself included only when it has an edge); and
  `canonical-entity-as-of(k, vt, S)` for each probe.
- **Recall** (last). The recalling `MemWriter` sits on a counting `GraphStore` wrapper
  (reads and writes). Writing actors recall with retrieval provenance on; the fresh
  actor recalls with it off, so it still writes no `agent` node.
  - `max_chunks == 0` returns nothing and the counter sees zero reads and zero writes;
  - fallback recall returns distinct ids within the model's visible, holding set,
    truncated to `max_chunks`, and records no retrieval event;
  - indexed recall over a `StubIndex` returning every belief id the model knows
    (superseded, retracted, invisible and future-effective included), each with a
    similarity from a small set so ties occur, and `max_chunks` drawn both above and
    below the gated count: returns a subset of the gated set of length
    `min(max_chunks, gated)`, in the code's lexicographic order (rank, then similarity,
    then id), checked without recomputing rank: a candidate with salience and
    `last-access` both at least another's, one strictly, ranks strictly higher; equal
    salience and `last-access` compare by similarity, then id. The check applies to
    adjacent returned chunks and to every omitted gated candidate against the last
    returned one. Ids are distinct. With provenance on, exactly one `retrieval-event`
    per non-empty recall, surfacing exactly the returned ids; events are listed whether
    or not they surfaced anything;
  - as-of and known-at recall at (world time, system time) pairs before `now`, where
    the three query shapes differ (`as_of` alone, both, `known_at` alone read as
    `(S, S)`): with `max_chunks` at least the set size, the id sets equal the model's,
    and none records a retrieval event;
  - after recall, the fresh actor still has no `agent` node.

Out of scope, recorded: `reads::provenance`, `reads::runs`, `linked_beliefs` and
`knowledge_watermark`. They read run, provenance, domain-edge and watermark data the
oracle neither generates nor models; their visibility is pinned by their own tests.

### Coverage counters

Counters across the whole run, asserted at the end (each at least once in the CI
profile): same-stamp correction of a bounded belief; future-effective world change;
world change applied as a correction; world change over a multi-interval belief;
`Superseded { successor }` for a fresh actor; `NotCurrent` for a hidden successor;
`Window`; `ClockSkew`; an agent-policy entrenchment refusal; an assert tier-ceiling
refusal; `llm` at confidence 1.0 refused; a superseded resolution whose world change
is still future; a retracted or expired provable resolution; a fresh-actor read that
saw a `team`/`shared` belief; a private belief with a knowledge-diff entry checked for
a non-owner; indexed recall that gated out a candidate; indexed recall truncated with
provenance on; an indexed recall rank tie; a zero-chunk recall; a step-back that
excused an immutability probe; a skipped fresh-actor write.

### Proving the N32 bugs are caught

Bug 4's original form is `canonical_entity` walking a step gated on `belief-state`
rather than `holds-at` (the deleted `canonical-step`), caught by a retracted or expired
resolution. Bug 2's form is the timeline deriving the effect from rows, or storing
`world-change` for a downgraded correction (storing no mode cannot commit:
`supersession-mode` is `@card(1)`).

Bug 5 is visible only as I/O, through the counting wrapper. Bug 6's single-snapshot
property needs concurrent writes and is N39's; its reintroduction here is the rest of
`2af79a0` (recording before truncation, and an unstable tie order), caught by the
recording and order checks with `max_chunks` below the number of gated candidates.

On a scratch branch never pushed, each N32 bug is reintroduced one at a time (reverting
the specific fix, or the smallest equivalent edit where code moved) and the CI-profile
run must fail. The design-doc table at the end of the implementation records, per bug,
the edit and the failing check. Same for a few non-N32 seeded bugs (an off-by-one on a
half-open bound, a dropped visibility clause in one read).

### Case counts

Default CI profile: 48 sequences of 4–16 chunks (about 40 s alone, 57 s within the
parallel workspace run, against a 90 s target). `PROPTEST_CASES` overrides it for local
stress runs (e.g. 500); the coverage assertion applies only to the default profile.
Coverage counts belong to each test, not the process.

An unreachable server anywhere in a case (reset, seeding, a write, a snapshot or a
read) records the fault: every later case and shrink attempt returns at once, and the
test fails naming it.

### What a finding becomes

N37's bug rule, bounded:

- **Fixed in N38a,** test-first in its own commit: a small, local, unambiguous violation
  of an already-stated invariant or doc comment that changes no existing contract and no
  pinned test.
- **Ruled and recorded:** anything that would change an error contract, guard
  precedence, schema or wire shape. The model pins today's behaviour as a named ruling
  in this document, the finding gets a new ledger row, and `KNOWN-LIMITATIONS.md` says
  what a caller sees.
- **Stopped and asked:** a finding that is genuinely unexpected or large.

## Left to the builder

- Module split inside `tests/memory_oracle/` and names of the model types.
- The exact message stems the refusal classifier matches.
- How the snapshot for per-step checks is read (one `read_rows` or a few queries), as
  long as it reads all four times of every row.
- Whether reads go through `RouterGraphStore` or the raw router where both work.
- The final CI case count, within the time target, recorded in the ledger row.

## Done when

`just test-it` runs the oracle green with every coverage counter met; each N32 bug,
reintroduced alone, turns it red (recorded in the table); CI time is within the target;
clippy and fmt gates pass; the ledger row for N38a moves to Landed, N38b stays in Next
up, and `KNOWN-LIMITATIONS.md` records what the oracle found or confirms.

## Mutation results

Each bug was reintroduced alone on a local scratch branch (never pushed) and the oracle
run at the CI profile (48 cases, fixed seed). Every row is red. "Steps" is the length
of the shrunk failing sequence.

| Mutation | Edit | First failing check | Steps |
|---|---|---|---|
| N32 bug 1 | `precheck_assert` writes the method's tier, ignoring `draft.entrenchment` | an `llm-synthesis` assert claiming `axiom` succeeded; the model expected an entrenchment refusal | 5 |
| N32 bug 2, read | `timeline` reports a stored world change as a correction | `timeline`: `Correction` where the model has `WorldChange { eff }` | 5 |
| N32 bug 2, write | a world change applied as a correction stores `world-change` with `effective-at` | `timeline`: `WorldChange` where the model has `Correction` | 7 |
| N32 bug 3 | `believed_chunks_read` binds `$ag isa agent` for the actor | reader `believed_at` for an actor with no agent node: `{}`, the model `{1}` | 4 |
| N32 bug 4 | `canonical-step-at` gates on `belief-state "asserted"` instead of `holds-at` (the deleted `canonical-step`) | `canonical_entity`: a resolution superseded by a future world change is dropped before its effective time | 5 |
| N32 bug 5 | the zero-chunk early return removed | zero-chunk indexed recall did 1 read | 4 |
| N32 bug 6, recording | the retrieval event records every gated candidate, before truncation | indexed recall at `max_chunks` 1: the event surfaced 3 ids, 1 returned | 5 |
| N32 bug 6, ties | the id tie-break removed (ties in hash order) | indexed recall order: equal rank and similarity out of id order | 6 |
| N32 bug 6, similarity | similarity dropped from the order (rank, then id descending) | indexed recall order: lower similarity before higher at equal rank | 6 |
| supersede order | under `Agent`, the `llm` confidence check moved after the unreadable-tier refusal | an agent supersede of a missing belief at confidence 1.0 refused as an entrenchment violation; the model expected invalid input | 4 |
| invariant 7 | skipped when the draft names a tier | a lower-tier supersede of a visible, superseded belief reached the link (`Superseded`); the model expected an entrenchment refusal | 5 |
| as-of recall | `recall` reads `known_at` as `as_of` and drops recorded time | known-at recall at an earlier stamp: `{}`, the model `{0}` | — |
| `holds-at` | `valid-to` treated as inclusive | `holds-at(*, vt)` at a row's `valid-to` | 4 |
| `knowledge_diff_read` | the visibility clause dropped | reader `knowledge_diff` showed another actor's private belief | 4 |

The model restates the rule tables (method tiers, tier strengths, the agent's methods
and cap, the probabilistic method) as its own literals; it calls no `gecko_extension_api`
rule function.

Bug 4's mutation keeps a `$t == $t;` line, because TypeDB 3.15 refuses a function with an
unused argument (`[FRP1]`).
