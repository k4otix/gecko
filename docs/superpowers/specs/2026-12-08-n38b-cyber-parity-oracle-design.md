# N38b: live-TypeDB cyber parity oracle

Ledger row: **N38b** in `docs/refactor/OWED-WORK-LEDGER.md`, the cyber half of N38 (the
memory half, N38a, landed as #145 and #146). Policy: **D-ALPHA**. The pattern is N38a's
([`2026-12-08-n38a-mem-differential-oracle-design.md`](./2026-12-08-n38a-mem-differential-oracle-design.md)),
post-review: one schema-initialised database wiped per case, proptest shrinking bounded,
motifs for rare setups, coverage counters, and an infrastructure-fault stop.

## Intent

Cyber detection answers "which techniques are covered, blind or unassessed, and what
log sources would fix them" in two independent places: persisted TypeQL functions
(`claim-platforms`, `undetected-techniques` and their helpers in
`extensions/cyber-gecko/schema/cyber_functions.tql`) and the host-side Rust reads
(`claim_platform_statuses`, `blinded`, `coverage_gaps`, `recommend_sources` in
`extensions/cyber-gecko/src/detect/mod.rs`, over `telemetry.rs`). Today they are compared
on two hand-built fixtures (`the_evaluator_matches_claim_platforms`,
`coverage_gaps_matches_undetected_techniques_for_the_owner`), and both agree with each
other, not with a stated rule. N38b drives random whole detection graphs through live
TypeDB, predicts every read with a small, independent pure-Rust reference evaluator, and
checks both implementations against it, so a bug shared by both, or a liveness, dedup,
visibility or bitemporal case no fixture reaches, turns the suite red.

## Goals

1. A pure-Rust reference evaluator of cyber coverage, written from the rules stated in
   the function `@doc`s and the Rust doc comments, parameterized by
   `actor: Option<&ActorId>`:
   - `None` predicts the actor-free TypeDB functions: the full row set of
     `claim-platforms($now)` and the set of `undetected-techniques($now)`. They are
     actor-free, so the actor case cannot be derived from them by filtering afterwards.
   - `Some(actor)` predicts the host reads for that actor: `claim_platform_statuses`,
     `blinded`, `coverage_gaps` exactly, and `recommend_sources` by property checks.
2. Random detection graphs covering: techniques (with and without attack-id, parents and
   sub-techniques), tactics, strategies, analytics, requirements, data components,
   sensors, monitored environments; liveness flags (`retired-at`, `revoked true`,
   `deprecated true`) on all six liveness-checked kinds (technique, strategy, analytic,
   data component, sensor, environment) plus tactics; zero-requirement analytics; several
   analytics per (technique, platform); log-source-key vs. fallback-component coverage;
   `revoked-by` chains; and claims in every bitemporal
   state, by several writers at every visibility.
3. Every read is checked for the two writers and a fresh actor (no `agent` node).
4. Each seeded evaluator or function bug turns the suite red (mutation table below), and
   coverage counters fail a default run that misses a trigger class.
5. Bounded CI time (target: under 90 s in CI's parallel run, measured on the PR run),
   a deep local profile via `PROPTEST_CASES`, and shrinking to a minimal failing graph.

## Non-goals

- STIX and sensor-YAML ingest. `coverage_matches_the_rule_for_random_sensor_files`
  (`gecko-bin/tests/cyber_detect_test.rs`) stays and keeps covering sensor sync; ingest
  fuzzing is N39.
- `precision`, `disposition`, the catalog, matrix, navigator, neighborhood and
  detections reads.
- Restating `recommend::plan`'s tie-break order: it is pinned by its own unit tests and
  256-case unit proptest. The oracle checks plan properties (below), not the exact plan.
- Error paths already pinned by hand tests: a tactic with no attack-id
  (`a_tactic_without_an_attack_id_fails_coverage_gaps`), a gap component with no title,
  a titleless sensor with a fallback component. The generator never produces them.
- A harness shared with N38a or N41: N38a's harness is copied.
- Write-guard behaviour of the claim path (`claim`'s refusals are hand-tested).

## Anti-goals

- **An evaluator that restates the implementation.** It never imports or copies
  `telemetry::evaluate`, `listed`, `check_requirements`, `group_by_tactic`,
  `blind_gap_sets`, `missing_log_sources`, `replacement_of`, `recommend::plan` or any
  `cyber_gecko` internal, and never calls a `gecko_extension_api` rule function. Rules
  are restated from the docs as its own code; a disagreement is a finding, not something
  to align by copying.
- **An oracle that cannot fail.** Every property is shown red by a seeded bug.
- **Silent unreachability.** A generator change that stops producing a trigger class
  fails the default run.
- **Leaked databases.** The throwaway database is dropped even when a case panics.
- Never touching the database named `gecko`, nor a TypeDB this session did not start.

## Constraints

- The detect reads are `pub` and take `(graph, actor, now)` directly
  (`claim_platform_statuses` is `#[doc(hidden)] pub`). The oracle calls them, not the
  sandbox bridge, so `now` is the oracle's.
- `claim` refuses a dead technique, so claims are written with the cyber belief-edge
  writer's `assert_belief_with_edges` (as `claim_with_window` in `cyber_detect_test.rs`
  does), built over a `MemWriter` with the `BeliefEdgeRegistry` of core + mem + cyber.
  Its `technique-detection` edge keys the logic by `concept-id` and the technique by
  `attack-id`, so only techniques with an attack-id can be claimed.
- `holds-at($b, $vt)` is world time against the currently believed rows (no
  `recorded-to`); every detect read and both functions use it.
- `WriteStamper::stamp` is `max(clock.now(), last + 1µs)` per cached connection; a fixed
  stamp needs a fresh `GraphHandle::with_clock(FixedClock(t))` and
  `MemWriter::with_clock`, as N38a's `Db::writer_at` does.
- Visibility is the actor-id rule of `gecko_extension_api::visibility::visible_to_actor`:
  a belief is visible to its owner, and to every actor when `team` or `shared`, with no
  `agent` node required.
- Detect errors are `DetectError`; an unreachable server arrives as
  `DetectError::Epistemic(EpistemicError::Unreachable(_))`.
- Tier 2 tests need TypeDB on `localhost:1729`; CI runs them in parallel with every
  other Tier-2 test under `--features cyber`.

## Approaches considered

**How each case's graph reaches TypeDB.** (A) Parameterized TypeQL inserts of the
generated structure, with claims written through the real belief-edge writer on
fixed-clock handles: fast, and every liveness and claim state is reachable. (B)
Generate a STIX bundle and a sensor YAML per case and sync them: also exercises ingest,
but a sync per case is slow and states like a retired environment beside a live one are
hard to produce; ingest is already covered by the kept YAML proptest and N39. **Picked
(A).**

**What one case is.** (A) One graph checked at one fixed `now`, with claim windows and
supersede effective times placed around it. (B) A sequence of graph edits with checks
after each. None of the reads caches anything between calls, so (B) mostly retests the
same rules on similar graphs at a higher cost per case. **Picked (A).**

**`recommend_sources`.** (A) Property checks of the plan. (B) Exact equality, with the
evaluator restating the greedy planner's tie-breaks: mirrors code already pinned by the
planner's own tests. **Picked (A)** (user ruling, with the four required properties
below).

## Design

### Placement

A new test binary `gecko-bin/tests/cyber_oracle/` (`main.rs` plus modules), every file
`#![cfg(feature = "cyber")]` at the binary root: `graph.rs` (the generated graph type and
its strategies, no TypeDB), `model.rs` (the reference evaluator, no TypeDB), `harness.rs`
(database, reset, inserts, claim writes), `check.rs` (the comparisons),
`coverage.rs` (hit counters). The harness is N38a's post-review harness copied
(`Db` guard constructed before the first `apply_schema`, reset through `store().write`,
`CaseError` stopping without shrinking on `Unreachable`, per-test coverage and fault
state), with the cyber schema (`cyber_schema.tql` + `cyber_functions.tql`, as
`CyberGecko::schema()` gives them) applied after core and mem. The proptest config
(fixed seed, no regression files, `PROPTEST_CASES` honoured, `max_shrink_iters = 64`,
`max_shrink_time = 120_000`) is copied with a new seed constant.

### Runner and reset

As N38a: a plain `#[test]` builds one multi-thread runtime and one throwaway database
`cyberoracle_<uuid v4, simple>` (`uuid` is already a gecko-bin dev-dependency; no
`ulid` is added), then `TestRunner::run(&case(), |g| rt.block_on(run_case(&db, g)))`.
Before each case and each shrink attempt, one write transaction deletes every relation,
then entity, then attribute instance (TypeQL 3.15 kind matching). This removes `agent`
nodes, so the fresh actor is fresh in every case.

### The fixed `now`

`NOW` is pinned at `2026-01-01T00:00:00Z`, in the past, like N38a's base. Claim stamps,
windows and effective times are offsets around `NOW` (between `NOW − 3h` and
`NOW + 3h`). A read that falls back to `Utc::now()` anywhere then disagrees on future,
expired and world-change claims, and a counter requires such claims in every default
run.

### The generated graph

Generated values never contain live ids: the graph is `Clone + Debug`, built from small
index pools, so it shrinks and reproduces deterministically. Concept ids are minted from
indices (`oracle/technique/3`, …), attack-ids from indices (`T0003`, `AN0002`, …). A
technique or analytic without an attack-id gets the concept id `T0003~c` or `AN0002~c`,
so it sorts among the attack-ids and the two sort rules (gap rows with `None` last; the
listing and `by_tactic` gaps as one string order) are observable.

| Kind | Pool | Generated |
|---|---|---|
| platform | 3 exact strings (`windows`, `linux`, `macos`) | platform matching is exact in both implementations; case folding is ingest's job |
| log-source key | 4 | each requirement and sensor key; each key has 1–2 spellings (`name`) whose trimmed lowercase is the key, as ingest derives it |
| data component | 0–3 | title always present; `component-key` (trimmed lowercase title) present or absent |
| technique | 1–5 | a lifecycle (below); `parent: Option<index>` below its own index; `revoked_by: Option<index>`; 0–2 tactics |
| tactic | 0–3 | attack-id always, shortname, title present or absent; live or dead |
| strategy | 0–4 | detects 1–2 techniques |
| analytic | 0–8 | belongs to 1–2 strategies; 1–3 platforms; 0–3 requirements; attack-id present or absent, distinct (`@unique`) |
| requirement | per analytic | (component, log-source name/key, 0–2 channels) |
| sensor | 0–4 | title always; 1–3 platforms; 0–3 log-source keys (with names); 0–2 fallback components by `covered-component-name`, its key derived as ingest does, or a name matching no live component (stale); a name may be mixed- or upper-case while its lowercase matches a live `component-key` (not stale) |
| environment | 0–2 | 1–3 platforms |
| logic | 1–3 | plain `concept`s the claims name |
| claim | 0–6 | (writer, logic, claimed technique, visibility, state) |

Liveness: each strategy, analytic, data component, sensor, environment and tactic is
live, `retired-at`, `revoked true` or `deprecated true` (mostly live). A technique's
liveness and attack-id are one lifecycle enum, so no state ingest could not write is
representable:

| Lifecycle | Structure transaction | Claimable |
|---|---|---|
| `Live { has_attack_id }` | attack-id iff `has_attack_id` | iff `has_attack_id` |
| `RetiredAt { has_attack_id }` | `retired-at`, attack-id kept (as GC leaves it) | iff `has_attack_id`; the claim's row has `technique: Some`, `retired: None`, every platform unassessed |
| `DeadFromStart { flag, has_retired_id }` | `revoked true` or `deprecated true`; no attack-id; `retired-attack-id` iff `has_retired_id` | never |
| `RetireAfterClaims { flag }` | inserted live with an attack-id; retired by the final transaction (Insertion) | yes; the row has `technique: None`, `retired: Some` |

Schema invariants hold by construction: a sub-technique has at most one parent
(`subtechnique-of:subtechnique @card(0..1)`), and the parent index is below the
sub-technique's, so the hierarchy is acyclic; a technique has at most one outgoing
`revoked-by` (`revoked-by:revoked @card(0..1)`), chains and a cycle by motif; attack-ids
are `@unique` across all of `cyber-object`, so each kind mints from its own prefix
(`T`, `TA`, `DS`, `AN`, `DC`, `SE`, `EN`) and index. Every
derived attribute (`log-source-key`, `component-key`, `covered-component-key`) is
derived the way ingest derives it, so the graph is one ingest could write, except for
liveness, which is set freely. In about half the graphs every flag an item does not set
true is written `false`, as STIX ingest writes `revoked: false`, so a check that treats
any flag value as dead disagrees. A `retired-at` stamp falls 30 days before `NOW` or ten years
after it, by the item's concept id, so a check that compares it with a time instead of
testing its presence disagrees. A `revoked-by` edge may end at a live malware with an
attack-id, as the replacement rule reads any live cyber object.

**Claims.** Writers `oracle-w0` and `oracle-w1`, each claim `private`, `team` or
`shared`, in one `ClaimState` (an enum, so insertion and the evaluator match every
variant exhaustively: `Holding { bounded }`, `Future`, `Expired`, `Retracted`,
`Corrected`, `WorldChangePast`, `WorldChangeFuture`):

| State | Writes (stamps around `NOW`) | Holds at `NOW` |
|---|---|---|
| holding | assert, open or bounded window containing `NOW` | yes |
| future | assert with `valid_from > NOW` | no |
| expired | assert with `valid_to <= NOW` | no |
| retracted | assert, then `retract` | no |
| corrected | assert, then `supersede` `Correction` | no |
| world change, past | assert from before `NOW`, then `supersede` `WorldChange` effective before `NOW` | no |
| world change, future | assert from before `NOW`, then `supersede` `WorldChange` effective after `NOW` | yes (old rows truncated at `eff`) |

The successor of a supersede carries no edge, so it is never a claim. Supersede and
retract are by the claim's writer under the unrestricted policy, so the guards never
refuse them; an unexpected refusal fails the case as a setup error naming the claim.
A claim may name a technique that is retired after the claims (see Insertion) or one
already claimed by another claim. Several claims on one (logic, technique) are one
claim to the host reads, which key claims by (logic concept id, technique concept id):
the pair is a claim for an actor when any of its beliefs is visible to the actor and
holds at `NOW`. Every fact the reads keep per claim is a fact of the technique, so
the merge loses nothing; the evaluator keys claims the same way and orders them by that
key.

**Motifs.** Random weights rarely reach some shapes, so every case is a random graph
with one templated motif spliced in, with random parameters, and each motif carries
what it needs to be observed (its own holding claim, live environment and, where
relevant, a technique retired after the claims):
one analytic blind and another covered on the same
pair (`claim-platforms` returns both rows); a `revoked-by` chain to a live end, to a
dead end, and a cycle; a stale fallback component; a judgeability edge (no live
environment; only dead strategies); a recommend ratio tie; a requirement covered only
by fallback; and dead inputs: for each of `retired-at`, `revoked` and `deprecated`, a
covered analytic that also reads a component dead that way, and a claimed technique
whose only analytic is dead that way.

### Insertion

One write transaction per case inserts the structure with parameterized
`given … insert` writes (`GraphWrite::single`, values through `Params`, never
interpolated), entities before relations, liveness flags in the same transaction. Claims
follow, one `assert_belief_with_edges` (and its supersede or retract) per claim, each on
a fresh `FixedClock` handle at its stamp. Stamps strictly increase within a case. A
final write transaction then retires the techniques marked *retire after claims*, as a
re-sync of a revoked or deprecated ATT&CK object leaves them: it deletes the
technique's `attack-id`, adds the same value as `retired-attack-id`, and sets
`revoked true` or `deprecated true`. So a claim on a revoked or deprecated technique
has `technique: None` and `retired` naming the retired id, matching the graph a re-sync
writes; a claim on a `RetiredAt` technique keeps its attack-id and has no `retired`.

**Ruling (listing).** `cyber-object` owns `attack-id @unique`, and `telemetry` already
drops a repeated (attack-id, concept id) entry when one analytic reaches a technique
through two strategies, so in any graph the schema accepts `listed()` returns its input
unchanged. The evaluator still states the listing rule (it is the identity on
schema-valid graphs), but no motif, counter or mutation targets it: it cannot be
reached. The dedup branch stays as defensive code; this is recorded, not changed.

### The reference evaluator

Written from the stated rules, never from the code:

- **Live**: no `retired-at`, not `revoked true`, not `deprecated true`.
- **Holding claim**: the claim's model rows (N38a's interval model, restated for the
  four operations used: assert, retract, correction, world change) have a currently
  believed row whose `[valid-from, valid-to)` contains `NOW`.
- **Visible to an actor**: owned by the actor, or `team`/`shared`.
- **Declared platforms**: the union of the platforms of live environments.
- **Live analytic on (t, p)**: t live; a live strategy detects t; the analytic belongs to
  that strategy, is live, and has platform p.
- **Live requirement**: a requirement of the analytic on a live data component.
- **Requirement met on p**: a live sensor on p has its log-source key (collected), or a
  live sensor on p has a covered-component key equal to its component's
  `component-key` (fallback). Collected wins when both hold.
- **Analytic covered on p**: it has a live requirement and every live requirement is
  met; blind otherwise (zero live requirements is blind).
- **Pair status**: covered if any live analytic is covered; blind if it has live
  analytics and none is covered; unassessed if none (every pair of a dead technique).
- **Listing**: one analytic per attack-id, the smallest concept id, or per concept id
  for one without, sorted by that key as one string order (rows without an attack-id
  interleave by concept id, unlike the gap rows). Status counts every live analytic; `blinded` and
  `recommend_sources` read the listing.

Predictions:

- `claim-platforms(NOW)` (actor `None`): for each holding claim (any visibility, any
  technique liveness) and each declared platform, the set of status rows the function's
  three branches yield: `blind` iff some live analytic there is blind, `covered` iff
  some is covered, `unassessed` iff none. Compared as a set of
  (logic, technique, platform, status).
- `undetected-techniques(NOW)` (actor `None`): live techniques with no holding claim,
  of any visibility.
- `claim_platform_statuses` (actor): visible holding claims × declared platforms, one
  status each (covered over blind over unassessed).
- `coverage_gaps` (actor): exact equality on the whole report, order included: gap rows
  (live techniques with no visible holding claim) ordered with the rows that have an attack-id first, by attack-id, then the rows
  without one, by concept id (`None` last, unlike `Option`'s order);
  each row's live tactics' attack-ids (from live `technique-tactic` to a live tactic);
  sub-technique counts (live sub-techniques of the row's technique, and how many are not
  gaps) present iff it has a live sub-technique; `by_tactic` per live tactic with a live
  technique, sorted by tactic attack-id, including a tactic with no gaps: live count,
  gap count, and its gaps as one sorted list of strings, each a gap's attack-id or, for
  one without, its concept id. Each row's tactic attack-ids are sorted.
- `blinded` (actor): exact equality. `NotJudgeable` when no live environment exists
  (`sensor-file`) or no `strategy-detects` exists at all, dead ones included
  (`attack-detection-strategies`), checked in that order. Otherwise one detection per
  visible holding claim with a blind or unassessed declared platform: blind platforms
  list one entry per listed analytic, each with `no_log_sources` and its missing
  requirements grouped by key (smallest spelling, sorted component titles), sorted by
  spelling; unassessed platforms; `retired` present iff the technique has a
  `retired-attack-id`, naming the attack-id of the end of its `revoked-by` chain when
  that end is a live cyber object with an attack-id (none for a cycle or a dead end).
  `stale_sensor_components`: each live sensor's covered-component name whose lowercase
  matches no live component's `component-key`, sorted by (sensor title, name), whether
  or not any live environment declares the sensor's platforms.
- `recommend_sources` (actor): the same `NotJudgeable` errors. Otherwise, from the
  evaluator's blind pairs (a visible holding claim's blind declared platform with a
  listed analytic that has a live requirement, its gap sets the listed analytics'
  missing keys) and unfixable pairs:
  1. **One candidate, strictly missing keys.** Each step's keys are distinct, sorted
     and non-empty, and equal one candidate exactly: the remaining missing-key set
     (missing keys less those added by earlier steps there) of some listed analytic of
     a still-unfixed blind pair on `step.platform`. So none is collected by a live
     sensor there or added earlier, and two disjoint analytics' keys are never merged
     into one step (a merged `{a, b}` fixing two pairs would otherwise tie `{a}` on
     ratio and win on pairs).
  2. **Exact unblinds.** `step.unblinds` is exactly the set of still-unfixed blind pairs
     on `step.platform` that become runnable (some listed analytic's remaining gap set
     ⊆ keys added so far there) once `step.add` is added; none was runnable before. Its claim refs have no
     duplicates and follow claim-key order.
  3. **Greedy optimality.** At each step, no candidate (a remaining gap set of a
     listed analytic of a still-unfixed pair) fixes strictly more pairs per new key
     (compared by cross-multiplication), and on an equal ratio none fixes strictly more
     pairs. Platform and key order on full ties are not checked.
  4. **Exact metadata and unfixable.** Each `LogSourceToAdd` carries the smallest
     spelling and the union of channels of that (platform, key) over the blind pairs'
     listed analytics' missing requirements, never over an analytic of a covered pair
     (a covered pair contributes no metadata, even when another of its analytics is
     blind); `cumulative_unblinded` is the running total;
     every blind pair is unblinded exactly once and the plan ends when all are; and
     `unfixable` equals the evaluator's list exactly: `no-analytic` for an unassessed
     pair, `no-requirements` for a blind pair whose listed analytics have no live
     requirement, in claim then platform order.

### Per-case checks

Raw rows from `claim-platforms` and `undetected-techniques`, and every concept id in a
host report, are parsed strictly against the case's id map: an unknown id, an id of the
wrong kind or an unparseable status is a mismatch, never dropped by a `filter_map`.

Each case runs the two actor-free predictions once and the four host reads for
`oracle-w0`, `oracle-w1` and `oracle-fresh` (who never writes). After the reads, the
fresh actor still has no `agent` node. Every disagreement is a `TestCaseError` naming
the read, the actor and the first differing item; nothing in a case panics on a
property failure.

### Coverage counters

Counted per test, asserted at the end of the default profile (each at least 3 hits):
each pair status; a pair with both `blind` and `covered` function rows; a requirement
met only by fallback; collected and fallback both present; a zero-requirement analytic
on a blind pair; each of the six kinds and a tactic dead and changing a prediction (an
outcome that would differ were it live); a live tactic with no gaps; each claim state; a private claim hidden from another actor; a
`team`/`shared` claim seen by the fresh actor; a claim on a technique retired after it;
two beliefs on one (logic, technique) with different visibilities or states; `retired`
with a live replacement at the end of a chain of at least two hops (claimed and
retired → dead → live), with a live malware as the replacement, with none, and through
a cycle; a claim on a `RetiredAt`
technique; a stale component; a mixed-case fallback name matching a live
`component-key` (not stale); both
`NotJudgeable` reasons; dead-strategies-only judged; a multi-step plan; a ratio tie;
both unfixable reasons; a gap parent with a dead sub-technique beside a live one; a
gap parent with a claimed live sub-technique (`claimed > 0`); a gap in two tactics; the
dead-inputs motif; explicit `false` flags on a covered or blind pair; one per host read
whose prediction a year after `NOW` differs (a read on the wall clock disagrees there);
a blind analytic missing one key under both spellings. A dead item counts only when
reviving it changes a claim's status rows (a dead tactic, when it changes
`coverage_gaps`).

### Case counts

The default case count is set so the oracle runs in at most 18 s serially locally:
N38a's 24 cases took 18 s serially and 85 s in CI's parallel run (about 4.7×), so 18 s
is the ceiling for the 90 s target; the CI time is read
from the PR run and recorded in the ledger row. `PROPTEST_CASES` overrides it for local
stress runs; the coverage assertion applies only to the default profile.

### Harness tests

Copied from N38a and adapted: `the_reset_leaves_no_instances`,
`the_guard_drops_the_database_after_a_panic`, `an_infrastructure_fault_stops_the_run`,
`a_case_after_a_fault_returns_at_once`, `a_dead_server_stops_the_case_without_failing`
(a `DetectError::Epistemic(EpistemicError::Unreachable(_))` from a host read records the
fault and stops without shrinking), `a_coverage_counter_names_its_own_rule`,
`unknown_and_repeated_ids_are_mismatches`, plus
`a_graph_reads_the_same_twice` (one generated graph inserted twice gives equal reads)
and serviceless unit tests of the evaluator on hand-built graphs (each rule above, the
listing, the replacement chain end, the recommend property checker accepting a known
good plan and rejecting each of four broken ones).

### Proving the oracle can fail

Each mutation was applied alone to the working tree (never committed) and the oracle
run at the default profile (64 cases, fixed seed), then reverted. Every row is red.
The first run left two rows green, `function liveness` and `function component
liveness`: no generated graph put a dead analytic or a dead component where its
liveness changed `claim-platforms`. The dead-inputs motif (see Motifs) closed both. The
final review added nine rows (explicit `false` flags, one clock row per host read, and
technique, strategy and sensor liveness); `function sensor liveness` and both false-flag
rows were green until the generator wrote explicit `false` flags and the dead-inputs
motif gained dead sensors. A second review added two more: replacements limited to
techniques (red once a chain ended at a live malware) and `retired-at` compared with a
date (red once retired items were stamped on both sides of `NOW`).

| Mutation | Edit | First failing check | Shrunk graph (techniques / analytics / claims, motif) |
|---|---|---|---|
| function liveness | `live-analytic` drops the analytic's `deprecated` check | `claim-platforms(NOW)` | 10 / 9 / 9, DeadInputs |
| function fallback | `requirement-covered` drops the fallback branch | `claim-platforms(NOW)` | 2 / 1 / 1, FallbackOnly |
| function component liveness | `analytic-gaps` drops the component liveness checks | `claim-platforms(NOW)` | 10 / 9 / 9, DeadInputs |
| function environment | `claim-platforms` drops the environment's `retired-at` check | `claim-platforms(NOW)` | 2 / 0 / 1, NoLiveEnvironment |
| function holds-at | `undetected-techniques` ignores `holds-at` (any claim covers) | `undetected-techniques(NOW)` | 6 / 5 / 2, ReplacementCycle |
| function technique liveness | `live-analytic` drops the technique's `revoked` check | `claim-platforms(NOW)` | 6 / 2 / 2, ReplacementChain |
| function strategy liveness | `live-analytic` drops the strategy's `deprecated` check | `claim-platforms(NOW)` | 2 / 1 / 1, OnlyDeadStrategies |
| function sensor liveness | `requirement-covered` drops the sensor's `retired-at` check | `claim-platforms(NOW)` | 10 / 9 / 9, DeadInputs |
| false flag (function) | `live-analytic` treats any `deprecated` value as dead | `claim-platforms(NOW)` | 3 / 3 / 2, RatioTie |
| false flag (host) | `visible_claims` treats any technique flag value as dead | `claim_platform_statuses(oracle-w0)` | 3 / 3 / 2, RatioTie |
| evaluator zero-requirement | `AnalyticCheck::covered` drops the non-empty check | `claim_platform_statuses(oracle-w0)` | 4 / 5 / 4, BlindBesideCovered |
| evaluator platform | `check_requirements` drops the sensor platform filter | `claim_platform_statuses(oracle-w0)` | 4 / 4 / 3, BlindBesideCovered |
| visibility | `visible_claims` drops the visibility clause | `claim_platform_statuses(oracle-w1)` | 4 / 4 / 4, BlindBesideCovered |
| sub-techniques | `coverage_gaps` counts dead sub-techniques | `coverage_gaps(oracle-w0)` | 5 / 0 / 2, SubTechniques |
| judgeability | `require_judgeable` requires a live strategy | `blinded(oracle-w0)` | 2 / 1 / 1, OnlyDeadStrategies |
| recommend gap sets | `blind_gap_sets` drops its non-empty-requirements filter | `recommend_sources`: the planner errs on a pair with an empty gap set | 4 / 5 / 4, BlindBesideCovered |
| recommend ratio | `plan` compares pairs fixed, ignoring keys added | `recommend_sources(oracle-w0)`, property 3 | 1 / 3 / 2, StaleFallback |
| spelling | `missing_log_sources` keeps the largest spelling | `blinded(oracle-w0)` | 4 / 4 / 3, BlindBesideCovered |
| stale components | `stale_sensor_components` compares case-sensitively | `blinded(oracle-w0)` | 2 / 1 / 1, FallbackOnly |
| replacement | `replacement_of` returns the first hop | `blinded(oracle-w0)` | 6 / 3 / 3, ReplacementCycle |
| clock | `visible_claims` reads claims at `Utc::now()` | `claim_platform_statuses(oracle-w0)` | 4 / 4 / 4, BlindBesideCovered |
| clock: coverage_gaps | `coverage_gaps` passes `Utc::now()` | `coverage_gaps(oracle-w0)` | 4 / 4 / 4, BlindBesideCovered |
| clock: claim_platform_statuses | `claim_platform_statuses` passes `Utc::now()` | `claim_platform_statuses(oracle-w0)` | 4 / 4 / 4, BlindBesideCovered |
| clock: blinded | `blinded` passes `Utc::now()` | `blinded(oracle-w0)` | 4 / 4 / 4, BlindBesideCovered |
| clock: recommend_sources | `recommend_sources` passes `Utc::now()` | `recommend_sources(oracle-w0)`, property 4 | 4 / 4 / 4, BlindBesideCovered |
| replacement kind | `blinded` looks for replacements among techniques only | `blinded(oracle-w0)` | 6 / 2 / 2, ReplacementChain |
| retired-at compared | `live-analytic` counts an analytic retired after 2027-01-01 as live | `claim-platforms(NOW)` | 10 / 13 / 9, DeadInputs |

### What a finding becomes

N38a's rule:

- **Fixed in N38b,** test-first in its own commit: a small, local, unambiguous violation
  of an already-stated invariant or doc comment that changes no existing contract and no
  pinned test.
- **Ruled and recorded:** anything that would change an error contract, schema or wire
  shape. The evaluator pins today's behaviour as a named ruling in this document, the
  finding gets a new ledger row, and `KNOWN-LIMITATIONS.md` says what a caller sees.
- **Stopped and asked:** a finding that is genuinely unexpected or large.

## Left to the builder

- Module split inside `tests/cyber_oracle/` and names of the graph and evaluator types.
- Generator weights and pool sizes within the table, tuned so every counter has at
  least 3 hits at the default count.
- Whether the reads are compared as typed report structs or their JSON.
- How many insert writes the structure transaction batches.
- Whether the two hand parity tests in `cyber_detect_test.rs` stay (my call: they stay;
  they run on the real ATT&CK fixture and sensor sync).
- The final default case count, within the time target, recorded in the ledger row.

## Done when

`just test-it` runs the oracle green with every coverage counter met; each mutation in
the table turns it red (recorded); CI time is under the target on the PR run; clippy and
fmt gates pass; the N38b ledger row moves to Landed, and `KNOWN-LIMITATIONS.md` records
what the oracle found or confirms.
