# Full bitemporality on `belief` — design

**Status:** decisions ratified 2026-11-30 (§9), with review fixes folded in. Implementation
starts with probes P1–P7 (§6); see `docs/superpowers/plans/2026-11-30-belief-bitemporal.md`.
**Supersedes, once ratified:** decision **D-A** (owed-work ledger, 2026-11-24, refined
2026-11-25) and `docs/superpowers/specs/2026-11-25-belief-validity-window-design.md`.
**Inputs:** TypeDB's "Bitemporal modeling in TypeDB" post
(<https://typedb.com/blog/bitemporal-modeling-in-typedb>, 2026-11-25) and a second
architectural review.

---

## 1. Diagnosis

### 1.1 `belief` tracks one time axis, not two

- `episode` is genuinely bitemporal. It owns `event-time` (world time) and `ingest-time`
  (system time), and `mem.remember` takes an `eventTime`.
- `belief` owns `valid-from @card(1)` and `valid-to @card(0..1)`. Both are system time
  under a valid-time name:
  - `insert_belief_ops` sets `valid-from = ctx.occurred_at` (`core/mem-gecko/src/tql.rs:299`).
  - `BeliefDraft` and `mem.derive`/`mem.supersede` cannot carry world-time bounds.
  - `supersede` and `retract` rewrite `valid-to` in place, through `close_valid_to_op`
    (`tql.rs:427`).
- `believed-at($t)` checks `[valid-from, valid-to)` and `supersession.created-at <= $t`
  against the same `$t`, so it mixes the two axes. `canonical-step-at` inherits the
  single axis.

What this costs us:

- **"The world changed at T" and "we were wrong" look the same.** Supersede and retract
  both write `valid-to = now`.
- **Facts learned late can't be recorded.** "Host X has been internet-facing since
  Feb 15", learned on Mar 15, can only be stored as valid from Mar 15.
- **Future-effective or expiring beliefs can't be recorded**, such as "the exception
  expires Apr 1".
- **No audit diff.** We can't ask "what did we believe at T about T, versus what do we
  know now about T?" That is the post-incident reconciliation question.

### 1.2 Hard constraint: a committed valid-time interval is immutable

Truncating `valid-to` in place, even alongside a new system-time column, corrupts the
audit trail as soon as a world change arrives late:

> Jan 1: record B1 "Host X is internal", valid `[Jan 1, ∞)`, recorded `[Jan 1, ∞)`.
> Mar 15: learn that the world changed on Feb 15.
> If B1's `valid-to` is rewritten to Feb 15 and its `recorded-to` set to Mar 15, then
> `believed-as-of(vt = Feb 25, tt = Feb 25)` returns **nothing**. The record that on
> Feb 25 we still believed Host X was internal is gone.

**Rule (proposed invariant 6a):** once a `[valid-from, valid-to)` interval is committed,
it never changes. A write to an existing interval only ever closes its `recorded-to`.
Every revision appends a new interval.

### 1.3 Gaps to close in the same cut

| Gap | Where | Consequence |
|---|---|---|
| Domain functions read `belief-state` and skip the validity window | `undetected-techniques()` and `claim-platforms()` (`extensions/cyber-gecko/schema/cyber_functions.tql`); `precision` reads `$bel has valid-from` directly (`extensions/cyber-gecko/src/detect/mod.rs:1169`) | Once beliefs carry world-time windows, an expired or future-effective claim would count as coverage. `valid-from` also leaves `belief` (§2), which breaks `precision`'s read. |
| `contradiction` has no `created-at` | `mem_types.tql`; `contest_ops` (`tql.rs:498`) | "Was this contested as of T?" can't be answered. |
| Nothing stops two supersedes of one belief, or a supersede and a retract, from both committing | `supersession:superseded` has no `@card`; `KNOWN-LIMITATIONS.md` ("One retraction per belief") | Lineage forks. Under bitemporality, intervals would be closed twice. |
| Graph datetimes are naive, with no stated rule | `GraphValue::Datetime(dt) => Value::Datetime(dt.naive_utc())` (`gecko-engine/src/db/graph_store.rs:86`, `syncer/bundle.rs:466`) | Correct today, but nothing documents or tests the UTC convention. |

---

## 2. Where intervals live: Option A versus Option B

### 2.1 What we're choosing between

In the TypeDB post, `salary` is a leaf relation with no incoming edges. A late world
change there is easy: close the old row's system time and insert two new rows.

In gecko, a `belief` is an entity keyed by `concept-id` (`mem/bel/{ulid}`), and many edges
point at it:

- `derivation`, `rests-on`, `supersession`, `retraction`, `contradiction`;
- `surfaced`, `informs-synthesis`, `ownership`, `source-link`;
- every domain belief edge: cyber's `technique-detection` and `alert-disposition`, and
  `resolves`.

Guests and agents also hold the id.

**Option A: separate the belief's identity from its intervals.**
- `belief` stays the stable epistemic entity. It keeps its key, title, state, confidence,
  entrenchment, decay attributes and every edge.
- Its intervals become rows of a new substrate relation, `belief-validity`, played by
  `belief`.
- A revision appends rows that point at the **same** belief.

**Option B: put `recorded-from`/`recorded-to` on `belief` itself.** It comes in three
variants:
- **B-clone:** a world change clones B1 into a new entity B1′ with the truncated window.
- **B-mutate:** a world change rewrites B1's `valid-to`. §1.2 forbids this.
- **B-multi:** `belief` owns several `valid-from`/`valid-to` values. TypeDB attributes
  are unordered sets, so starts can't be paired with their ends. This variant is a
  non-starter.

### 2.2 Comparison

| Criterion | Option A (`belief-validity` rows) | Option B-clone |
|---|---|---|
| Rule from §1.2 | Holds by construction: rows are append-only except for closing `recorded-to`. | Holds, but only by cloning. |
| Incoming edges | Untouched. Every edge keeps pointing at B1, and the truncated window is a new row on B1. | B1′ has no `derivation`, `rests-on`, `ownership`, `source-link` or domain edges. Each one is either copied (writing on the edge's behalf, which multiplies belief-edge writes and breaks the expected row counts) or left on B1. If left on B1, `derivation-chain(B1′)` and `blast-radius` miss them, and `canonical-step` loses B1′'s `resolves`. |
| `BeliefEdgeDecl` seam | No change. Domain edges are written once, at assert. | The seam would need a "copy my edges to a clone" contract per domain. |
| Identity seen by guests | Stable. A guest that holds B1 can still name it. | The id the guest holds now refers to a closed row. The next `supersede(B1)` would have to resolve "the current clone of B1". |
| Semantic index (OP-4) | Index membership depends on whether the belief has a current interval (§5.4), with one embedding per belief. | Embeddings would move from B1 to B1′ to B2, and reconciliation would need to know about clones. |
| Read ergonomics | Every temporal read goes through one relation, `belief-validity (subject: $b)`. The logic lives in two predicates, `holds-at` and `held-as-of` (§4.1), so no caller writes window logic. | Reads stay on `belief`, but "the belief" becomes a set of clones. Every edge-walking function would have to union over clones. |
| Read cost on 3.15 | One more relation hop and two more attribute reads per temporal check. TypeDB 3 indexes role players, so the hop is cheap. Probe P6 measured it: `believed-at` over `holds-at` costs 3.9× today's; `gate` and `select-for-context` stay at or under 1× (§6). | No hop, but a clone union on every edge walk. |
| Belief-tier guard | `belief-validity` is played only by `belief`, so it joins the introspected surface automatically (`gecko_engine::db::surface`). The monopoly scan covers it with no code change. | No new type, but many more writes. |
| Migrating existing databases | A one-time backfill of rows from the legacy attributes (§7), followed by removing `belief owns valid-from`/`valid-to`. | Adds attributes to `belief`; existing beliefs would need backfilled recorded times anyway. |

**Recommendation: Option A.** Option B-clone fails because of the edge graph: gecko's
beliefs are hubs, not leaves, and every alternative to Option A either forks identity or
duplicates edges.

### 2.3 Schema (Option A)

```typeql
define
  attribute recorded-from value datetime;
  attribute recorded-to   value datetime;

  relation belief-validity @doc("One interval of a belief's bitemporal history: the belief held over world time [valid-from, valid-to) according to what the system recorded over [recorded-from, recorded-to); a committed interval is never changed except to close recorded-to."),
      relates subject @card(1) @doc("The belief this interval belongs to."),
      owns valid-from    @card(1),
      owns valid-to      @card(0..1),
      owns recorded-from @card(1),
      owns recorded-to   @card(0..1);

  belief plays belief-validity:subject @card(1..);
```

- **Removed:** `belief owns valid-from @card(1)` and `belief owns valid-to @card(0..1)`.
  The attribute *types* stay, because `belief-validity` owns them.
- **Why a relation and not an entity:** a relation whose only role is played by `belief`
  falls inside the belief-tier surface, which is computed as the relations whose roles
  only the closure of the root plays. It is therefore fingerprinted by sync and covered by
  the monopoly scan with no new code. An entity would have to be a subtype of
  `memory-item` to join the surface, and would then need ownership and a `source-link`.
- `resolution sub belief` inherits the `plays` statement.
- **`belief`'s `@doc` changes** to say that the belief's validity lives in its
  `belief-validity` intervals. This needs the `undefine @doc from belief sub memory-item;`
  migration pattern.
- **Open intervals** are represented by an absent attribute, never a sentinel date (as in
  the TypeDB post). No `valid-to` means "until further notice"; no `recorded-to` means
  "currently believed".
- **Windows are half-open on both axes:** `[from, to)`.

**Invariant kept by the writer (proposed OP-7; OP-6 is the Build/CI row):** a belief's currently believed rows,
those with no `recorded-to`, never overlap in valid time. Every write in §3 preserves
this. Probe P6 found that `return { $b }` does not repeat a belief that has two
overlapping currently believed rows, with the predicates called or inlined: a `{ belief }`
return is a set.

---

## 3. Writes under Option A

Notation:
- `now` is the **write stamp**: one value per write batch. The graph store takes it
  under the writer gate from the database's host-owned clock (§5.6, D-BT9). It is the only source of `recorded-from` and
  `recorded-to`, and of the `created-at` on `supersession`, `retraction` and
  `contradiction`, so an edge's time always equals the `recorded-to` it closes.
- `occurred_at` is `ctx.occurred_at`, the run's start. It is the **default world time**:
  `valid-from` when the draft gives none, and a world change's `eff`.
- `vf` and `vt` are the caller's world-time bounds.

Every op below is parameterized, uses no `try` in a write stage (`TYPEDB-NOTES.md`), and
runs in the one write batch of its call, so a refused op rolls back the whole call.

**Skew guard.** The link op of `supersede` and of `retract` (the op with `expecting(1)`
that already gates on asserted and `visible-to`) also requires that no currently believed
row of the old belief was recorded after `now`:

```typeql
not { $v0 isa belief-validity, links (subject: $o), has recorded-from $rf0;
      not { $v0 has recorded-to $rt0; }; $rf0 > $now; };
```

- A write stamped before an open row's `recorded-from` would leave an inverted system
  window. It is refused, and the batch rolls back as a whole, instead of skipping that
  row. This only happens when two processes' clocks disagree.
- `$rf0 == $now` is allowed. Within one process, stamps strictly increase, so equality
  only arises across processes whose clocks agree to the microsecond. That is not skew.
- The refusal shares the link op's index, so the writer re-reads B1's rows to word the
  error: "a currently believed interval of B1 was recorded after this write's clock (clock
  skew)" instead of "not a current belief visible to the caller".

### 3.1 `assert_belief` (`mem.derive`, and cyber's `assert_belief_with_edges`)

- Inserts B1 as today, minus `valid-from`.
- Inserts one row:
  ```typeql
  belief-validity (subject: $b), has valid-from == $vf, has recorded-from == $now{vto_frag};
  ```
  - `vf = draft.valid_from.unwrap_or(occurred_at)`.
  - `vto_frag` is `, has valid-to == $vto` when `draft.valid_to` is set, and empty
    otherwise. This is the same conditional-fragment technique `conf_frag` uses
    (`tql.rs:308`).
- **Validation, in `MemWriter` so every caller is covered:** when `valid_to` is set it
  must be strictly after `vf`. An empty or inverted window is refused with
  `InvalidInput`.
- **Allowed:** a past-closed window (a historical fact learned now) and a future
  `valid_from` (future-effective).

### 3.2 `supersede`, mode `world-change` (the default)

The world changed at `eff = new.valid_from.unwrap_or(occurred_at)`. B1 was right up to
`eff`.

1. Insert B2 with row `valid [eff, new.valid_to)` and `recorded [now, ∞)`.
2. The link op has `expecting(1)`. It requires B1 to be asserted and `visible-to` the
   caller, passes the skew guard, and carries the **window guard**: B1 has a currently
   believed row with `valid-from <= eff` and no `valid-to <= eff`. It inserts
   `supersession(..., created-at: now)`.
3. Flip B1's `belief-state` to `"superseded"`, as today.
4. **Truncate.** This is one parameterized pipeline with no row expectation. It matches
   at most one row (OP-7), and none when `eff` is B1's start.
   ```typeql
   match
     $o isa belief, has concept-id $oc; $oc == $oid;
     $v isa belief-validity, links (subject: $o), has valid-from $vf;
     not { $v has recorded-to $rt; };
     $vf < $eff;
     not { $v has valid-to $vto; $vto <= $eff; };
   update $v has recorded-to == $now;
   insert belief-validity (subject: $o), has $vf, has valid-to == $eff,
          has recorded-from == $now;
   ```
   - The pipeline reuses B1's `valid-from` attribute instance (`has $vf`; the typed form
     `has valid-from $vf` is refused with `[WCP1]` on 3.15), and
     the new row always has `valid-to == $eff`. So no optional value is copied and no
     `try` is needed.
   - `match` binds before `update`, so the `insert` can't see the row it just closed.
5. **Close later rows.** Any currently believed B1 rows with `valid-from >= eff` get
   `recorded-to == $now`, with no row expectation.

Outcomes:
- **`eff` outside every current row of B1** (B1 had already ended, or begins after `eff`):
  the link op matches 0 rows, so the call is refused and nothing is committed. To word the
  error, the writer re-reads B1 through `visible-to` (§5.2). If B1 is visible and asserted
  and the skew guard passes, the message is "B1 does not hold at the effective time {eff};
  use mode correction".
- **`eff == B1's start` (D-BT2):** a same-run assert-then-supersede, where `eff == vf ==
  occurred_at`, or any `eff` equal to the containing row's `valid-from` when no current
  row of B1 starts before `eff`.
  - Op 4 matches nothing, and op 5 closes every current row, because each has
    `valid-from >= eff`. B1 is closed with no truncated row, so it held for zero world
    time.
  - **That is a correction, and the call reports it as one:** the reply's `mode` is
    `"correction"` (§5.1).
  - B1's original row stays intact on system time, so `believed-as-of` still audits it.
    No empty `[t, t)` row is ever inserted.
  - The outcome matches what today's empty window recorded, so existing derive-then-
    supersede flows keep working.
  - **When B1 has several current rows**, the reply is `"correction"` only when no
    current row of B1 starts before `eff`, so the write closes every row. When `eff` is
    the start of a later row, op 4 truncates nothing but B1's earlier rows, which start
    before `eff`, stay current: B1 still holds over them, so the reply is
    `"world-change"`. Only the containing row and the rows after it are closed.
- Because both defaults are `occurred_at` rather than the write stamp, two writes in one
  run can't produce a microsecond-wide "world change".

What happens to B1's old end, and to later writes on B1:
- **B2's end is `new.valid_to`, never B1's old `valid-to`.** If B1's row ended after
  `eff`, that end survives only in B1's closed row r1, as the record of what was believed
  before. The successor states its own end, or has none.
- **A future-effective world change blocks later writes on B1.** In §4.3's example
  (recorded Feb 20, `eff` = Mar 1), B1 is `"superseded"` from Feb 20, so `retract(B1)` and
  `supersede(B1, …)` are refused, even though `gate` still returns B1 until Mar 1. This
  follows from requiring "asserted" in §3.4.
  - The caller acts on the head instead: `retract(B2)` or `supersede(B2, …)`.
  - "B1 was wrong all along" can't be expressed against B1 until `amend_window` exists
    (§8). Until then the error for this case names B2, B1's latest successor visible to
    the caller. A successor the caller cannot see is never named.

Result for the §1.2 example (B2 world-change, `eff` = Feb 15, `now` = Mar 15):

| Row | belief | valid | recorded |
|---|---|---|---|
| r1 | B1 | `[Jan 1, ∞)` | `[Jan 1, Mar 15)` |
| r2 | B1 | `[Jan 1, Feb 15)` | `[Mar 15, ∞)` |
| r3 | B2 | `[Feb 15, ∞)` | `[Mar 15, ∞)` |

- `believed-as-of(Feb 25, Feb 25)` → {B1} (r1). The audit trail is kept.
- `believed-at(Feb 10)` → {B1} (r2).
- `believed-at(Feb 25)` → {B2} (r3).
- Every edge on B1 is intact.

### 3.3 `supersede`, mode `correction`

B1 was wrong for its whole window, and B2 replaces it.

1. **B2's window:**
   - If the draft gives either bound, the window is the draft's. A missing `valid_from`
     is `occurred_at` and a missing `valid_to` is open-ended, as for `assert`.
   - If the draft gives neither bound, B2 **inherits B1's currently believed rows**, as
     two copy ops that run before the close:
   - one matches B1's open rows that have `valid-to` and inserts `belief-validity
     (subject: $n), has $vf, has $vto, has recorded-from == $now`;
   - one matches open rows with `not { $v has valid-to $x; }` and inserts without
     `valid-to`.

   Splitting the ops replaces `try` in a write stage.
2. The link op, with the skew guard, and the flip to `"superseded"` as in §3.2.
3. **Close** every currently believed B1 row (`recorded-to == $now`) with **no**
   re-insertion.

Result:
- `believed-as-of(Feb 25, Feb 25)` → {B1}, so the audit trail is kept.
- `believed-at(t)` returns B2 and never B1, for any `t`.

### 3.4 `retract` ("B1 was never true", no replacement)

1. The `retraction` link (with `expecting(1)`, now also carrying the skew guard, and
   `created-at == $now`) and the flip to `"retracted"`.
2. Close every currently believed B1 row, with no re-insertion. `close_valid_to_op` is
   deleted.

Result:
- `believed-as-of(t, t)` for `t` before the retraction → {B1}.
- `believed-at(t)` never returns B1, for any `t`.

### 3.5 `contest`

- `contradiction` gains `owns created-at @card(0..1)` (D-BT8), and `contest_ops` always
  stamps it with `now`.
- A contradiction written before this cut has no `created-at`. It counts in present-state
  reads and is excluded from `contested-as-of`.
- No backfill is possible, because nothing writes `event-time` on a `doc-run`
  (`ensure_run` only `put`s its `run-id`).
- **`contest` leaves `belief-state` alone** (recommended). A contradiction is a statement
  about a *set* of claims, and none of them is withdrawn. Flipping states would hide
  contested claims from `gate` and would need an un-flip when the contradiction resolves.
- The `"contested"` value stays unwritten, as today. Removing it is a separate U3-style
  decision.
- A new helper, `contested-as-of($b, $tt) -> boolean`, reads `created-at <= $tt`.

### 3.6 Concurrency

- **Supersede versus supersede.** `belief plays supersession:superseded @card(0..1)`
  makes the second commit fail, just as `retraction:retracted @card(0..1)` does today
  (`a_belief_with_two_retractions_is_refused_at_commit`).
  - No legitimate flow supersedes one belief twice. A supersede takes exactly one
    successor, and correcting a window later is a different operation (§8, deferred
    `amend_window`).
  - A legacy database that already holds a forked lineage fails `schema-init`, naming
    the type. Its cleanup is manual, like the other "violating rows fail the upgrade"
    cases.
- **Supersede versus retract.** Both close `recorded-to` on the **same** open
  `belief-validity` row, and both `update` B1's `belief-state`.
  - **The source predicts a conflict** (TypeDB `3.15.0-4-g498c95537`). At commit, each
    written `has` on a pre-existing owner whose cardinality is checked takes an exclusive
    lock on (owner, attribute type) (`concept/thing/thing_manager.rs:2144-2156,
    2213-2237`), and so does a checked `plays` cardinality (`:2240-2261`). The losing
    commit fails with `IsolationConflict::ExclusiveLock` (`storage/isolation_manager.rs:353-366`).
    `belief-state @card(1)` and `recorded-to @card(0..1)` both qualify.
  - So two **overlapping** transactions (supersede/supersede or supersede/retract) should
    already conflict. That contradicts KNOWN-LIMITATIONS' "can still both commit", and P4
    confirms which is true. Sequential writes are stopped by the `asserted` match, not by
    locks.
  - **Racing tests assert only that exactly one call commits.** The loser's error may be
    a lock conflict or a cardinality error, depending on timing.
  - If P4 contradicts the source, the race stays a documented limitation. The rejected
    alternative is an abstract `belief-ending` supertype of `supersession`/`retraction`
    with `@card(0..1)` on its role, which is a large restructure.

---

## 4. Read functions

### 4.1 Substrate predicates

Every read is built from two `check` predicates, so window logic is written once (the
TypeDB post's main recommendation). It uses the safe `not { … <= … }` form, never a bare
`$vto > $t`, which silently drops open-ended rows.

```typeql
fun holds-at($b: belief, $vt: datetime) -> boolean @doc("True iff belief $b has a currently believed interval whose half-open world-time window [valid-from, valid-to) contains $vt."):
    match
        $v isa belief-validity, links (subject: $b), has valid-from $vf;
        $vf <= $vt;
        not { $v has valid-to $vto; $vto <= $vt; };
        not { $v has recorded-to $rt; };
    return check;

fun held-as-of($b: belief, $vt: datetime, $tt: datetime) -> boolean @doc("True iff, as recorded at system time $tt, belief $b held at world time $vt: an interval of $b contains $vt in [valid-from, valid-to) and $tt in [recorded-from, recorded-to)."):
    match
        $v isa belief-validity, links (subject: $b), has valid-from $vf, has recorded-from $rf;
        $vf <= $vt;
        not { $v has valid-to $vto; $vto <= $vt; };
        $rf <= $tt;
        not { $v has recorded-to $rt; $rt <= $tt; };
    return check;
```

### 4.2 Present knowledge and historical knowledge

This mirrors the post's split between `salary-at` and `salary-as-of`.

```typeql
fun believed-at($vt: datetime) -> { belief } @doc("The beliefs currently believed to hold at world time $vt; belief-state is not read."):
    match
        $b isa belief;
        $v isa belief-validity, links (subject: $b), has valid-from $vf;
        $vf <= $vt;
        not { $v has valid-to $vto; $vto <= $vt; };
        not { $v has recorded-to $rt; };
    return { $b };

fun believed-as-of($vt: datetime, $tt: datetime) -> { belief } @doc("The beliefs that, as recorded at system time $tt, held at world time $vt; belief-state is not read."):
    match
        $b isa belief;
        $v isa belief-validity, links (subject: $b), has valid-from $vf, has recorded-from $rf;
        $vf <= $vt;
        not { $v has valid-to $vto; $vto <= $vt; };
        $rf <= $tt;
        not { $v has recorded-to $rt; $rt <= $tt; };
    return { $b };
```

These two scans **inline** `holds-at` and `held-as-of` instead of calling them. Probe P6 fired
its fallback: over 10,000 beliefs, `believed-at` calling `holds-at` took 3.9× today's
latency (300 ms against 77 ms), and the inlined body took 1.5× (117 ms). `believed-as-of`
has the same shape and is inlined on that evidence; it was not measured separately. A
`{ belief }` return is a set, so a belief with two matching rows is still returned once.
`gate`, `select-for-context` and every other caller that already holds `$b` keep calling
the predicates: `gate` and `select-for-context` measured at 0.9× and 1.0× today's.

- `believed-at` keeps its signature, so only its body changes. The supersession clause
  goes, because the rows now carry that history; see §7 for legacy databases.
- `believed-as-of` is new.

**When an interval started.** Two scalar helpers give the start of the row that answered,
for sorting and for cyber's window:

```typeql
fun held-since($b: belief, $vt: datetime) -> datetime @doc("The valid-from of belief $b's currently believed interval that contains world time $vt."):
    match
        $v isa belief-validity, links (subject: $b), has valid-from $vf;
        $vf <= $vt;
        not { $v has valid-to $vto; $vto <= $vt; };
        not { $v has recorded-to $rt; };
        let $start = $vf;
    return first $start;

fun held-since-as-of($b: belief, $vt: datetime, $tt: datetime) -> datetime @doc("The valid-from of the interval of belief $b that, as recorded at system time $tt, contains world time $vt."):
    match
        $v isa belief-validity, links (subject: $b), has valid-from $vf, has recorded-from $rf;
        $vf <= $vt;
        not { $v has valid-to $vto; $vto <= $vt; };
        $rf <= $tt;
        not { $v has recorded-to $rt; $rt <= $tt; };
        let $start = $vf;
    return first $start;
```

`let $start = $vf;` is required. A function declared `-> datetime` must return a value,
and `$vf` is an attribute instance (`validate_return_against_signature`, TypeDB
`compiler/annotation/function.rs:366-403`). `claim-platforms` uses the same `let $pv =
$p;` idiom.

Their rows are unique: OP-7 holds for current knowledge, and for an as-of read because
OP-7 held at every system time. So `first` is exact, not an arbitrary pick. Probe P2
confirmed that `let $vf in held-since(...)` binds a sortable value (TYPEDB-NOTES:
"`let $x in <single-valued fn>` yields one row").

**The as-of recall reads** (`tql.rs`):
- **`believed_at_chunks_read(at, actor)`** stops reading `$b has valid-from $vf` (it reads
  that today at `tql.rs:941`, which breaks once the attribute leaves `belief`). It
  becomes:
  ```typeql
  match $ag isa agent, has agent-id $aa; $aa == $aid;
        let $b in believed-at($t);
        true == visible-to($b, $ag);
        $b has concept-id $bid;
        let $vf in held-since($b, $t);
  sort $vf desc, $bid asc;
  fetch { "id": $bid, "title": $b.title };
  ```
- **`believed_as_of_chunks_read(vt, tt, actor)`** is new. It is the same read with
  `believed-as-of($vt, $tt)` and `held-since-as-of($b, $vt, $tt)`.
- **Sort order** is the same for both, and the same as today: newest start of the
  answering interval first, ties broken by concept id.

### 4.3 `gate`: single time, present state

```typeql
fun gate($n: belief, $agent: agent, $now: datetime) -> boolean @doc("Access predicate for present-state recall: true iff belief $n is currently believed to hold at $now and is visible to $agent."):
    match
        $n isa belief;
        true == holds-at($n, $now);
        true == visible-to($n, $agent);
    return check;
```

**`gate` stops reading `belief-state` and `is-superseded`.** This is required, not just
tidier:
- A world-change supersede can be **future-effective**: on Feb 20, record that B1 stops
  holding on Mar 1.
- B1 is then `"superseded"` but still holds until Mar 1, and B2 doesn't hold yet.
- A state-gated `gate` would return nothing between Feb 20 and Mar 1.

The intervals already exclude what the state check excluded. A corrected or retracted
belief has no currently believed rows, and a world-change-superseded belief's open row
ends at `eff`.

**`belief-state`'s role is narrowed** (D-BT5):
- It is the lineage and lifecycle label: preconditions ("supersede and retract need an
  asserted belief"), introspection, and the index's post-commit hooks.
- No temporal or gating function reads it.
- The writer keeps it in step with the intervals:

| State | Meaning | Guaranteed about intervals |
|---|---|---|
| `asserted` | The head of its lineage, not withdrawn. | Has ≥ 1 currently believed row. |
| `superseded` | Replaced by a successor; `world-change` and `correction` both set it. | `correction`: none currently believed. `world-change`: currently believed rows end at or before `eff`. |
| `retracted` | Withdrawn with no replacement. | None currently believed. |
| `contested` | Unwritten (§3.5). | — |

`is-superseded`, `retrieval-score` and `visible-to` are unchanged. `select-for-context`
is unchanged because it calls `gate`.

**`retract`'s blast-radius reply** (`visible_blast_radius_read`, `tql.rs:876-890`) reports
"the dependents that are still current". It switches from `is-superseded` to
`true == holds-at($m, $now)` for beliefs, so it agrees with `gate`: a dependent superseded
with a future `eff` still counts until `eff`. Non-belief memory items keep today's test.

**What a future-effective world change means for a running playbook.** A run whose
`occurred_at` is before `eff` still recalls B1, and may derive from it, until `eff`. That
is the intended reading: B1 holds until then. The state gate used to hide B1 immediately.

### 4.4 Identity reads (`resolves`)

The legacy attributes leave `belief`, so `canonical-step-at` **must** be rewritten.

- `canonical-entity-at($rec, $vt)` and `canonical-step-at`: the step uses
  `true == holds-at($res, $vt)` instead of reading the window on `$res`.
- `canonical-entity-as-of($rec, $vt, $tt)` and `canonical-step-as-of` are new and use
  `held-as-of`. **Ship them (D-BT11).** They are two short functions with one fixture,
  and they close the T5 caveat on invariant 6: identity views then compose bitemporally
  with `believed-as-of`.
The bodies and `@doc`s for the identity reads and `contested-as-of`:

```typeql
fun canonical-step-at($rec: concept, $t: datetime) -> { concept } @doc("The source records a provable resolution belief currently believed to hold at world time $t resolves $rec directly to, in either record role."):
    match
        $res isa resolution;
        true == holds-at($res, $t);
        true == provably-derived($res);
        { resolves (resolution-belief: $res, record-a: $rec, record-b: $other); }
        or { resolves (resolution-belief: $res, record-a: $other, record-b: $rec); };
    return { $other };

fun canonical-step-as-of($rec: concept, $vt: datetime, $tt: datetime) -> { concept } @doc("The source records a provable resolution belief that, as recorded at system time $tt, held at world time $vt resolves $rec directly to, in either record role."):
    match
        $res isa resolution;
        true == held-as-of($res, $vt, $tt);
        true == provably-derived($res);
        { resolves (resolution-belief: $res, record-a: $rec, record-b: $other); }
        or { resolves (resolution-belief: $res, record-a: $other, record-b: $rec); };
    return { $other };

fun canonical-entity-as-of($rec: concept, $vt: datetime, $tt: datetime) -> { concept } @doc("Transitive closure of source records resolved to the same entity as $rec, following provable resolution beliefs that, as recorded at system time $tt, held at world time $vt."):
    match
        { let $other in canonical-step-as-of($rec, $vt, $tt); }
        or { let $mid in canonical-step-as-of($rec, $vt, $tt); let $other in canonical-entity-as-of($mid, $vt, $tt); };
    return { $other };

fun contested-as-of($b: belief, $tt: datetime) -> boolean @doc("True iff belief $b was a claim of a contradiction recorded at or before system time $tt; a contradiction with no created-at is not counted."):
    match
        $c isa contradiction, links (claim: $b), has created-at $ca;
        $ca <= $tt;
    return check;
```

- `canonical-entity-at`'s body is unchanged, and its `@doc` gains "currently believed".
- **The identity fixture is raw TQL.** No writer creates a `resolution` (M3-r), so the
  test seeds `resolution`, `resolves` and `derivation` plus `belief-validity` rows
  directly, the way `closure_functions_test.rs` does today.
- `core/mem-gecko/tests/fixtures/closure_canonical_ref.tql`, the reference
  `canonical-step-at`, is updated to match.

- `canonical-entity` and `canonical-step` (present state) keep `belief-state "asserted"`
  for now. M3-r has no writer, so switching them to `holds-at($res, $now)` would add a
  `$now` parameter that no caller supplies. When M3-r reopens, they follow `gate`.

### 4.5 Domain functions (`cyber_functions.tql`, `detect/mod.rs`)

**Rule:** a domain function never reads `belief-state` or interval attributes to decide
whether a claim counts. It calls `holds-at` (present state) or `held-as-of` (as of).
Extend `extensions/README.md` to say so.

- `undetected-techniques($now: datetime)`: the inner negation becomes
  `not { technique-detection (detected-technique: $t, detection-claim: $b); true == holds-at($b, $now); };`
- `claim-platforms($now: datetime)`: replace `$b has belief-state "asserted"` with
  `true == holds-at($b, $now)`.
- Both signatures change, so they need a callee-first `redefine` (`[REP3]`).
  `coverage_gaps`, `claim_statuses`, `blinded` and `recommend_sources` (`detect/mod.rs`
  :238, :592, :494, :903) take only `graph` today. They gain `now: DateTime`, which the
  dispatcher passes as `ctx.occurred_at`, and they bind `given $now: datetime`.
- **`precision`** (`detect/mod.rs:1169`) reads `$bel has valid-from $t; $t >= $cut`,
  which breaks once `valid-from` leaves `belief`. It becomes:
  - `true == holds-at($bel, $now)`, so a disposition that was later corrected or retracted
    stops counting (today it's state-gated, so this keeps the meaning);
  - the window start comes from `let $t in held-since($bel, $now); $t >= $cut;` (§4.2),
    so cyber never matches `belief-validity` itself.
  - **The window stays on world time.** Cyber writes pass no `valid_from`, so it equals
    the recording time and the numbers don't change.
- **No as-of variants of the cyber functions in this cut.** ATT&CK liveness (`revoked`,
  `deprecated`, `retired-at`) isn't bitemporal, so `undetected-techniques-as-of` would
  combine as-of claims with present-state technique liveness: half an answer. Reopen when
  record-tier liveness gains history.

### 4.6 Reconciliation and audit diff

```typeql
fun knowledge-diff($vt: datetime, $tt: datetime) -> { belief, string } @doc("The beliefs whose holding at world time $vt differs between what was recorded at system time $tt and what is believed now: 'dropped' if believed then but not now (retracted or corrected), 'added' if believed now but not then (learned late)."):
    match
        $b isa belief;
        {
            true == held-as-of($b, $vt, $tt);
            not { true == holds-at($b, $vt); };
            let $change = "dropped";
        } or {
            true == holds-at($b, $vt);
            not { true == held-as-of($b, $vt, $tt); };
            let $change = "added";
        };
    return { $b, $change };
```

- **Post-incident reconciliation** is `knowledge-diff($vt, $vt)`: "what did we believe at
  T about T, versus what we know now about T". The reader wraps it with `visible-to`, as
  `believed_at_chunks_read` does.
- The `let` in each branch follows the shape `claim-platforms` already ships: every branch
  binds `$change`, so the variable is bound at `return`.

This answers the four payroll-style questions from the TypeDB post:

| # | Question | Read |
|---|---|---|
| Q1 | What do we now believe held at world time T? | `believed-at(T)` |
| Q2 | What did we believe at system time S about world time T? | `believed-as-of(T, S)` |
| Q3 | What did we believe at T about T (the "as known then" audit)? | `believed-as-of(T, T)` |
| Q4 | What has our knowledge about T changed since S? | `knowledge-diff(T, S)`; reconciliation is `knowledge-diff(T, T)` |

### 4.7 Overlap check for single-valued domain edges

The TypeDB post ships `overlapping-current-salaries()` as a pre-commit check, because
TypeQL can't express non-overlap as a schema constraint.

- **For prose beliefs:** not applicable. A belief has no subject key, so there is nothing
  to overlap on.
- **For single-valued domain edges** (for example, one verdict per alert at a time): the
  check is only meaningful per domain key, and a substrate function can't be generic over
  a domain relation's roles. The right shape would be:
  - a `BeliefEdgeDecl` flag such as `functional_on: &["alert"]`;
  - the seam then adds a guarded `not { … }` to the edge insert ("no other edge on this
    key whose belief holds anywhere in the new window"), so the overlap is refused inside
    the write rather than checked afterwards.
- **Recommendation: defer (D-BT10).** No shipped edge is single-valued today:
  `technique-detection` allows many claims per technique, and `alert-disposition`
  verdicts are counted, not replaced. Reopen when a domain declares one.

---

## 5. Rust, sandbox and provenance contract

### 5.1 `gecko-extension-api` (`epistemic.rs`)

```rust
pub struct BeliefDraft {
    // … existing fields …
    /// Start of the world-time window; `None` is the run's `occurred_at`.
    #[serde(default)]
    pub valid_from: Option<DateTime>,
    /// End of the world-time window (exclusive); `None` is open-ended.
    #[serde(default)]
    pub valid_to: Option<DateTime>,
}

/// How a supersede relates the new belief to the old one.
pub enum SupersedeMode {
    /// The world changed at the new belief's `valid_from` (default `occurred_at`):
    /// the old belief keeps holding up to that instant.
    WorldChange,
    /// The old belief was wrong for its whole window; the new belief replaces it.
    Correction,
}

pub struct RecallQuery {
    pub text: String,
    /// World time to recall at (as-of path; bypasses the index).
    #[serde(default)]
    pub as_of: Option<DateTime>,
    /// System time to recall as recorded at; `None` is current knowledge.
    #[serde(default)]
    pub known_at: Option<DateTime>,
}
```

Changes to the traits:

- `EpistemicWriter::supersede(ctx, old, new, reason, mode: SupersedeMode) -> Result<Superseded>`
  gains `mode` and returns `pub struct Superseded { pub id: MemId, pub mode: SupersedeMode }`,
  the mode actually applied (§3.2, §5.3).
- `EpistemicWriter::retract` keeps its signature.
- `EpistemicReader::believed_at(ctx, vt)` keeps its signature. Its meaning becomes current
  knowledge about `vt`.
- `EpistemicReader::believed_as_of(ctx, vt, tt) -> Vec<MemId>` is new.
- `EpistemicReader::knowledge_diff(ctx, vt, tt) -> Vec<(MemId, KnowledgeChange)>` is new.
  It is available to Rust only; the guest doesn't get it in this cut.
- `FilterMeta.valid_from` carries the current row's `valid-from`. It is stored, not
  filtered on, so this is informational only.

What recall does with each combination of `as_of` and `known_at` (D-BT3):

| `as_of` | `known_at` | Path |
|---|---|---|
| — | — | Present-state recall (index plus `gate` at `now`), as today. |
| T | — | `believed-at(T)`: current knowledge about T. **This is a semantic change.** Today `asOf` returns a retracted belief for times before its retraction; afterwards it doesn't. |
| T | S | `believed-as-of(T, S)` |
| — | S | `believed-as-of(S, S)`: "as we knew it then". |

The two as-of rows never touch the index (invariant 8).

### 5.2 `MemWriter` (`core/mem-gecko`)

- `insert_belief_ops` stops writing `valid-from`. A new `belief_validity_insert_op` writes
  the row.
- `supersession_ops` drops `close_valid_to_op` and adds:
  - the window guard in the link op, `truncate_validity_op` (§3.2 op 4, no expectation)
    and `close_validity_from_op` (op 5) for world-change;
  - `inherit_validity_ops` (§3.3) and `close_open_validity_op` for correction.
- `retraction_ops` adds `close_open_validity_op`.
- `contest_ops` adds `has created-at == $ca`.
- **Write stamp.** `supersession_ops`, `retraction_ops`, `contest_ops` and `rests_on_ops`
  take the batch's `now` (§5.6) for `created-at`, instead of `ctx.occurred_at`.
  `rests_on` follows the same clock for consistency, although it closes no interval.
- **The as-of chunk reads:** `believed_at_chunks_read` is rewritten and
  `believed_as_of_chunks_read` is new (§4.2).
- **Every other `belief`-owned `valid-from` reader is rewritten.** The audited list:
  - `believed_at_chunks_read`
  - `enumerate_beliefs_read`
  - `canonical-step-at`
  - cyber's `precision`

  The builder re-runs `rg -n 'valid-from|valid-to' core extensions gecko-runtime gecko-bin`
  before landing BT3, and every hit that isn't a `belief-validity` row or an `episode`
  must be gone.
- **One shared validator,** `validate_window(vf, vt)`, runs in `assert_belief`,
  `supersede` and `assert_belief_with_edges`.
  - For world-change, the "does B1 hold at `eff`" condition is enforced inside the link
    op, which has `expecting(1)`. A host-side pre-read would race.
- **Error rewriting** follows the existing `RowCountMismatch` pattern. Every refusal is at
  the link op. The writer then re-reads B1 through `visible-to` and words the error in
  this order:
  1. B1 is not visible or not asserted: "not a current belief visible to the caller".
     This is checked first, so nothing about another agent's belief leaks.
  2. An open row has `recorded-from > now`: the clock-skew wording.
  3. Otherwise (world-change only): "does not hold at the effective time {eff}; use mode
     correction".

  **As built, 2 and 3 are inferred in the other order.** The re-read checks the window
  (does B1 hold at `eff`) and words the refusal as skew only when the window holds, so a
  world change that fails both guards reports the window. Order 1 is unchanged, so the
  wording still never reveals an invisible belief (KNOWN-LIMITATIONS records this).
- **Whether a world change truncated or corrected** is decided from the pre-read of B1's
  current rows, taken before the write: it is a correction when none of them starts
  before `eff`, so the write closes them all. The batch's ops are the same either way
  (§3.2), so the pre-read only decides what the reply says and which index hook runs
  (§5.4). If it is stale, the link op still guards the write.

### 5.3 Host bridge (`core/gecko-engine/src/sandbox/mem_host.rs`)

- **`recorded_from` and `recorded_to` stay refused (D-BT12).** They are **not** added to
  `RESERVED_PROVENANCE_KEYS`. `check_payload` refuses them as unknown fields with an error
  naming the field, so a guest that tries to set recorded time fails loudly instead of
  getting a fabricated success. A test pins this for `derive`, `supersede` and `recall`.
- **`allowed_keys`:**
  - `Derive`: `text`, `evidence`, `method`, `confidence`, `valid_from`, `valid_to`
  - `Supersede`: `old`, `text`, `reason`, `confidence`, `mode`, `valid_from`, `valid_to`
  - `Recall`: `text`, `max_chunks`, `as_of`, `known_at`
- **Parsing:**
  - `valid_from`, `valid_to` and `known_at` go through `opt_rfc3339`, which already
    normalizes to UTC.
  - `mode` is a strict string, `"world-change"` or `"correction"`. Absent means
    world-change, and anything else is an error naming the field ("never fabricate
    success").
- **The `supersede` reply** becomes `{ "id": …, "mode": "world-change" | "correction" }`.
  `mode` is the mode that was **applied**, so a same-instant world change reports
  `"correction"` (§3.2). `EpistemicWriter::supersede` returns
  `Result<Superseded { id: MemId, mode: SupersedeMode }>`.
- `belief_draft_from_payload` fills `valid_from` and `valid_to`.

### 5.4 Semantic index (OP-4 restated, invariant 8)

**Index membership:** a belief is indexed iff it has a currently believed row that hasn't
ended (its `valid-to` is absent or after the reconcile or write time). Membership no
longer depends on `belief-state`.

- **Time passing only removes members; it never adds one.** A future-effective belief is
  indexed when it's written, and `gate` filters it until it holds. Stale extras are
  filtered by the authoritative `gate`, and recall never misses a member. A stale extra is
  dropped at the next reconcile (startup, or after drift).
  - **Known cost:** in a long-lived host, a stale extra can stay until the next startup
    and take an over-fetch slot in each recall. This goes in KNOWN-LIMITATIONS' "Semantic
    index files".
- **`enumerate_beliefs_read`** joins `belief-validity` with `not { recorded-to }` and
  `not { $v has valid-to $vto; $vto <= $now; }`, using a `given $now`. It stops reading
  `belief-state`.
- **Post-commit hooks:**
  - `assert`: index unless the window has already ended.
  - `supersede`, `correction`: `best_effort_replace`, as today.
  - `supersede`, `world-change`: B1's rows that start before `eff` stay current, each
    ending at `eff` or earlier. When one of them has not ended at `now` (B1 still holds
    over an earlier row, or `eff > now`), index B2 and **keep B1**; the next reconcile
    after those rows end drops it. Otherwise `replace`. A world change applied as a
    correction closes every row, so it always replaces.
  - `retract`: `best_effort_remove`, as today.
- **OP-4's new wording:** "a belief owns its embedding while it is currently believed to
  hold now or later; on a supersede effective now, ownership transfers to the successor."

### 5.5 Guest (`core/js-sandbox/src/main.rs`)

| Binding | Shape after this cut |
|---|---|
| `mem.derive` | `mem.derive(text, evidence?, { method, confidence, validFrom, validTo })` |
| `mem.supersede` | `mem.supersede(old, text, reason?, { confidence, mode, validFrom, validTo })`. `mode` is `"world-change"` (default) or `"correction"`; for world-change, `validFrom` is the effective time. |
| `mem.recall` | `mem.recall(q, { maxChunks, asOf, knownAt })` |
| `mem.retract`, `mem.contest` | Unchanged at the guest level. |

The guest only renames the options; the host remains the single authority on types.
**Run `just build-guest` and commit the regenerated `quickjs.wasm`**, then run the
guest-surface tests.

### 5.6 Invariant 2: recorded time comes from the host's write clock (D-BT9)

- **The stamp is taken under the writer gate, from a clock shared per database.**
  - `MemWriter` builds its ops with a placeholder value, `GraphValue::WriteStamp`, wherever
    a batch needs `now`. That covers:
    - `recorded-from` and `recorded-to`;
    - `created-at` on `supersession`, `retraction`, `contradiction` and `rests-on`;
    - the skew guard's `$now`.
  - `RouterGraphStore::write` resolves every placeholder in the batch to **one** stamp,
    *after* `handle.begin_write()` has acquired the writer gate (`graph_store.rs:209-218`).
    So the stamps follow commit order.
  - The stamp comes from a `WriteStamper` that sits next to the gate in the database's
    lane of the runtime's `SharedConnection`. Every router and `GraphHandle` onto that
    database shares it. The connection holds it strongly for its life, until the database
    is deleted through one of its routers, while the gate is held weakly and replaced
    once no router or handle holds it. `TypeDbRouter::delete_database` drops the name's
    lane, so lanes don't accumulate across throwaway databases and a database recreated
    under the name starts a fresh gate and stamper. A `MemWriter` built per
    run (`build_epistemic_writer`, `gecko-runtime/src/ops/mod.rs:162`) therefore can't
    reset it, and a run that starts after every earlier run has ended continues from the
    last stamp.
- **Stamps strictly increase per database:** `stamp = max(clock.now(), last + 1µs)`.
  - Two batches therefore never share a stamp, so an assert followed by a retract in the
    same process always leaves a non-empty system window and an audit trail.
  - An as-of read at a past `tt` is repeatable: no later commit can carry a
    `recorded-from` at or before a stamp already handed out.
  - The 1 µs step is far below TypeDB `datetime`'s nanosecond precision.
- **Across processes, the stamps are only as good as the hosts' clocks.** A write stamped
  before an open row's `recorded-from` is refused by the skew guard (§3) and commits
  nothing, rather than writing an inverted window. `==` is allowed.
- **What the clock is:**
  - the default `SystemClock` is `Utc::now()`;
  - tests inject a `FixedClock` or `StepClock` through `SharedConnection::with_clock`
    (every database's stamper reads it) or `GraphHandle::with_clock` (a stamper of the
    handle's own, starting with no previous stamp), so stamps are deterministic. A
    `FixedClock` yields `t, t+1µs, t+2µs, …`.
  - Two handles or processes with their own clocks reproduce cross-process skew in tests.
  - A poisoned `last` lock recovers with `.unwrap_or_else(|e| e.into_inner())`, per
    CLAUDE.md.
- **A store with no stamper refuses the placeholder** with an error. Today the only such
  store is the in-memory test double, which gets its own stamper. A placeholder is never
  silently replaced.
- **The writer needs the stamp after commit** for the index hook's "is `eff` after now?"
  check (§5.4). `GraphStore::write` returns `Result<Option<DateTime>>`: the stamp used, or
  `None` when the batch had no placeholder.
- **Unforgeable:** no `BeliefDraft` field, guest key or `BeliefEdgeDecl` path can set a
  recorded time or a `created-at`, and the guest's `recorded_from`/`recorded_to` are
  stripped (§5.3).
- **`ctx.occurred_at` keeps two roles:**
  - the run's identity anchor and recall's present-state `now`;
  - the **default world time** (§3).
- **One consequence to document:** a recall in the same run with `knownAt = occurred_at`
  won't see rows the run itself recorded, because they were stamped after
  `occurred_at`.
- **Testing through the runtime:** a guest end-to-end test runs on `SystemClock`, so
  `knownAt` is exercised with far-past and far-future values there. Exact-stamp
  behavior is tested at the `MemWriter`/store level with an injected clock.
- **Invariant 2's new wording:** "run identity (`run_id`, `actor`, `source`,
  `occurred_at`) and every system-time stamp are host-minted; the sandbox can't forge or
  omit them".

### 5.7 Time zones (`datetime` versus `datetime-tz`)

**Recommendation: stay on UTC-normalized `datetime`, and document and assert it (D-BT4).**

- The host already works in `chrono::DateTime<Utc>` end to end, and guest input is
  normalized to UTC (`opt_rfc3339`). `datetime-tz` would only add the ability to store a
  source offset, which nothing reads.
- TypeDB can't change an attribute's value type while instances exist. A migration would
  need new attribute labels (for example `valid-from-tz`) and a copy of every value, on
  top of this cut's own backfill, for no functional gain.
- **What to do:**
  - Make `graph_store.rs`'s `naive_utc()` conversion the single path, and route
    `syncer/bundle.rs:466` through it.
  - Add a unit test that a non-UTC RFC 3339 input is stored as the same instant.
  - Add a line to `extensions/README.md`: "every graph `datetime` is UTC".

---

## 6. TypeDB 3.15 constraints and probes

Constraints observed in `docs/refactor/TYPEDB-NOTES.md`:

- **No `try` in write stages.** Optional values use split ops (§3.1, §3.3). The TypeDB
  post's `try { $after has $vto; };` inside an `insert` is deprecated on 3.15 and isn't
  used.
- **`update` uses the `== $param` form** (`[REP35]`). Reusing a matched attribute
  instance in an `insert` is the instance form, not the value form, so `[REP1]` doesn't
  apply. It is written `has $vf`: the typed `has valid-from $vf` is refused with `[WCP1]`.
  Probe P2 confirmed the pipeline on 3.15.
- **Signature changes need callee-first `redefine`** (`[REP3]`/`[REX38]`):
  - `holds-at`, `held-as-of` and `held-since` are new, so `define` them first;
  - then redefine `believed-at`, `gate` and `canonical-step-at`;
  - then cyber's `undetected-techniques` and `claim-platforms`.
  - The schema planner must emit them in that order. Pin it with a re-apply test that
    plans nothing the second time.
- **`[REX27]`:** keep type statements out of function `redefine` text.

**Probes to run on live 3.15 before implementation** (one throwaway database each):

| Probe | Question | If it fails |
|---|---|---|
| P1 | Does `belief plays belief-validity:subject @card(1..)`, with the relation's only role played by one type, define? Is it checked at **commit** (so `define` and backfill can share one transaction)? | Ship `@card(0..)` and tighten in a later release. |
| P2 | Does a parameterized `match … update … insert` pipeline commit as one query, with countable rows, and does `has valid-from $vf` re-attach the matched attribute instance? | Split into two ops, with the insert matching on `recorded-to == $now`. |
| P3 | Are data writes allowed **after** `define` in a schema transaction? Then can the transaction delete belief's `valid-from`/`valid-to` ownerships and `undefine owns valid-from from belief;`? | The upgrade runs as two transactions (§7). |
| P4 | Do two concurrent transactions that both `update $v has recorded-to` on one row conflict at commit? And two that both `update $b has belief-state`? | Document the supersede-versus-retract race (§3.6). |
| P5 | Does `plays supersession:superseded @card(0..1)` refuse a second supersession committed by a racing transaction? | Fall back to a guard in the write's `match`, which is race-prone. |
| P6 | Cost of `believed-at`, `gate` and `select-for-context` over 10k beliefs (1–3 rows each) against today's baseline. Can `return { $b }` repeat a belief? | Inline the predicates in the hot paths. Budget: ≤ 2× today's latency. |
| P7 | Can a backfill copy a value across attribute types (`valid-from` → `recorded-from`, and `created-at` → `valid-to`/`recorded-*` for L3/L4) in pure TQL, for example `let $x = $vf; … has recorded-from == $x`? | The backfill is host-driven: read the legacy rows and write parameterized inserts in the schema transaction. |

**Probe verdicts** (TypeDB 3.15.0, 2026-11-30; `gecko-bin/tests/schema_probe_bitemporal.rs`,
observations in `TYPEDB-NOTES.md`):

| Probe | Verdict | Fallback fired? |
|---|---|---|
| P1 | `@card(1..)` defines and is checked at commit (`[CNT5]`). `define` and a backfill share one schema transaction. | No |
| P2 | The truncate pipeline commits as one query with one answer row. The instance is reused as `has $vf`; the typed `has valid-from $vf` is refused (`[WCP1]`), so §3.2 and §3.3 are corrected to `has $vf`. `held-since` returns a sortable value. | No (text corrected) |
| P3 | Data writes follow a `define` in a schema transaction. `undefine owns` is refused (`[SVL51]`) until the deletes run, then commits in the same transaction, over the shipped and the pre-tightening schema. The three stored functions are redefined first. One schema transaction is enough. | No |
| P4 | Overlapping updates of `recorded-to` or `belief-state` on one row conflict at commit (`[STC2]` isolation conflict). | No |
| P5 | With `belief plays supersession:superseded @card(0..1)`, the second of two overlapping supersessions conflicts at commit. Without the card both commit. | No |
| P6 | `gate` 0.9× and `select-for-context` 1.0× today's. `believed-at` over `holds-at` **3.9×**; inlined **1.5×**. A `{ belief }` return does not repeat a belief. | **Yes**: `believed-at` and `believed-as-of` inline the predicate (§4.2). |
| P7 | A value copies across attribute types in pure TQL: `has recorded-from == $vf`, and the `let` form. Only the instance form is refused (`[INF11]`). The backfill is pure TQL. | No |


---

## 7. Migrations and upgrade

### 7.1 Mechanism

Today `SchemaMigration`s run **before** a fragment's `define`, and `check_migrations` only
admits cleanups, type removals, range updates, `@doc` undefines and `redefine`s.
Backfilling intervals needs two new things:

1. **A migration phase.** `SchemaMigration` gains
   `phase: MigrationPhase::{BeforeDefine, AfterDefine}`, defaulting to `BeforeDefine`.
   The applier in `gecko-engine` runs:
   - the `BeforeDefine` entries;
   - the `define`;
   - the function `redefine`s;
   - the `AfterDefine` entries.

   All of this happens in the same schema transaction (or two, if P3 fails).
2. **Two new checked forms:**
   - **backfill:** `match …; not { R (role: $x); }; insert R (role: $x), …;`, where `R`
     is declared in the shipped schema. The `not { … }` guard makes it idempotent. The
     guard sits at the top level of the match stage, never inside an `or` or another
     `not`, and its body is exactly `R (role: $x);`; other top-level `not` filters may
     sit beside it.
   - **ownership removal:** `match $x isa T, has A $a; delete has $a of $x;` followed by
     `undefine owns A from T;`. It is legal only when the shipped schema has no
     `T owns A`.

   **The applier runs one query per entry** (`router.rs:839-845`). So ownership removal is
   **four** entries, in this order: delete belief's `valid-to` values; `undefine owns
   valid-to from belief;`; delete belief's `valid-from` values; `undefine owns valid-from
   from belief;`. TypeDB refuses `undefine owns` while instances still hold the attribute
   (`concept/type_/type_manager.rs:2116-2134`), which is why each delete comes first.

   **The trigger.** Every legacy entry shares one `applies_when`.
   - It must match belief's ownership in **both** vintages. The export prints `@card(1)`
     as `@card(1..1)` (`schema_migration_test.rs:694`), so a trigger spelled `@card(1)`
     never matches.
   - It must **not** match `belief-validity`, which owns both attributes in the shipped
     schema.
   - It is pinned by a test: export the `95ebac1` fixture, the pre-tightening fixture, a
     current-main database and a fresh shipped-schema database, then assert the trigger
     occurs exactly once in each legacy export and zero times in the shipped one (the
     pattern of `schema_migration_test.rs:673`).
   - The candidate is the line pair that closes belief's ownership block,
     `owns valid-to @card(0..1),\n  plays `. The builder confirms it against those
     exports before using it.
   - **It must disappear on upgrade.** If it survived, the backfill's `$b isa belief, has
     valid-from` would be a type error on every later `schema-init`. The last entry
     removes the ownership the trigger names, and the idempotence test pins this.

   **The P7 fallback hook.**
   - If TQL can't copy a value across attribute types, `SchemaMigration` gains a second
     body kind: `MigrationBody::Tql(&'static str) | MigrationBody::Rows { read: &'static
     str, write: fn(&serde_json::Value) -> GraphWrite }`.
   - The applier runs `read` in the schema transaction, then each row's `GraphWrite`,
     with the same `given` parameterization as every other write.
   - mem's `write` functions live in `tql.rs`, so the belief-tier monopoly holds.
   - `check_migrations` accepts `Rows` only `AfterDefine`, and only when the `write`
     result's query has the backfill shape.

   **Extension backfills.** The `AfterDefine` backfill form lets an extension migration
   write a belief-tier row. `check_migrations` runs only in tests, so the guard is
   `belief_tier_monopoly_test`, which already scans `tql` strings in every production
   file. A cyber migration that inserted `belief-validity` would fail it.

   **A `const fn` constructor.** `SchemaMigration::before(id, applies_when, tql)` and
   `SchemaMigration::after(…)` replace the about 50 struct literals (11 in
   `gecko-engine/src/db/mod.rs`, 19 in `cyber-gecko/src/migrations.rs`, plus the
   registry and tests). Adding `phase` is then one mechanical change.

3. **`mem/belief-valid-from-required` is deleted.**
   - Its `tql` is `redefine belief owns valid-from @card(1);`, and `check_migrations`
     admits a `redefine X;` only while the shipped schema contains `X`. Once `belief`
     stops owning `valid-from`, the entry fails the checker.
   - Running it on an old database would also be pointless, because the `AfterDefine`
     ownership removal undefines that ownership anyway.
   - **What it protected moves to `belief plays belief-validity:subject @card(1..)`.** A
     belief with no window used to fail on `valid-from @card(1)`. A pre-tightening
     belief with no `valid-from` matches none of L1–L5, gets no row, and now fails at
     commit on the `plays` cardinality, naming `belief-validity`. That gives the same
     outcome ("a belief missing a required field fails `schema-init`") with a different
     type in the message.
   - **The ownership-removal form must work whatever cardinality is stored**
     (`@card(0..1)` on pre-tightening databases, `@card(1)` after). It deletes the
     ownerships first, then `undefine owns valid-from from belief;`, which names no
     annotation.
   - **Test:** `a_pre_tightening_belief_without_valid_from_fails_the_upgrade_naming_belief_validity`
     (§11.6).

### 7.2 How legacy beliefs map to intervals

Legacy writers stamped `valid-from` with the recording time. The only writes of
`valid-to` were supersede and retract, at the time of the ending. So the system time of
legacy data can be recovered exactly:

| Legacy class | Detected by | Rows written |
|---|---|---|
| L1 asserted, open | `belief-state "asserted"`, no `valid-to` | valid `[vf, ∞)`, recorded `[vf, ∞)` |
| L2 asserted, closed (raw-written only) | `"asserted"`, has `valid-to` | valid `[vf, vt)`, recorded `[vf, ∞)` |
| L3 superseded | a `supersession (superseded: $b)` with `created-at` `ca` | world-change mapping: valid `[vf, ∞)` recorded `[vf, ca)`, **plus** valid `[vf, ca)` recorded `[ca, ∞)`. This is exactly what today's behavior means, so legacy `asOf` answers are kept. |
| L4 retracted | `retraction (retracted: $b)` with `created-at` `ca` | valid `[vf, ∞)`, recorded `[vf, ca)` |
| L3 ended early | L3's edge, with `vf < vt < ca` | valid `[vf, vt)`, recorded `[vf, ∞)`: what a world change at `ca` leaves on a row that already ended at `vt`. |
| L4 ended early | L4's edge, with `vf < vt < ca` | valid `[vf, vt)`, recorded `[vf, ca)` |
| L3 or L4 ended before it started | L3's or L4's edge, with `ca <= vf`, or `vt <= vf` | as L5: valid `[vf, ∞)`, recorded `[vf, vf)` |
| L5 state is `superseded`/`retracted` but has no edge (raw-written, fixtures only) | the state, with no edge | valid `[vf, ∞)`, recorded `[vf, vf)`: an empty system window, excluded everywhere |

- **L3 and L4 read `valid-to`** only to tell whether the window ended before `ca`. The
  edge's `created-at` is the authority otherwise, so databases from before B1 (no
  `valid-to`) map correctly. Each split is a separate `AfterDefine` entry with a disjoint
  match, each guarded by "no `belief-validity` yet": L3 is `vf < ca` with no `vt < ca`;
  L3 ended early is `vt < ca` with `vf < vt`; ended before it started is `ca <= vf`, or
  `vf < ca` with `vt <= vf`. L4 splits the same way.
- **The inverted windows of a backdated supersede** (`ca <= vf`) map to empty system
  windows, with the same outcome as today: no read returns them, and no currently
  believed row is empty or inverted.
- **Edge cases:**
  - **Both a supersession and a retraction**: possible only through a raw write or the
    race of §3.6. The **earlier** ending edge decides the class, so L4 applies if the
    retraction's `created-at` is earlier, and L3 otherwise. The L3 statement excludes a
    belief with an earlier retraction and the L4 statement excludes one with an earlier
    supersession, so exactly one matches.
  - **A legacy `valid-to` earlier than the ending edge's `created-at`**: a belief
    derived with an end and superseded or retracted later; the legacy writers never
    extended an earlier `valid-to` (`a_supersede_keeps_an_earlier_valid_to` in the
    2026-11-25 design). The belief held only until `valid-to`, so it keeps that end
    (the "ended early" rows above), and `believed-as-of(t, t)` matches the legacy
    `believed-at(t)` over `[vt, ca)` too.
  - **A raw `"contested"` belief**: `contest` never wrote that state, so such a belief can
    only come from a raw write. It is mapped like L1/L2 (asserted), because a
    contradiction never withdraws its claims (§3.5).
- **What the upgrade preserves, exactly:**
  - For L1–L4, including their ended-early and ended-before-start splits,
    `believed-as-of(t, t)` after the upgrade equals the legacy `believed-at(t)` before it,
    at every `t`.
  - **L5 is excluded.** Legacy `believed-at` returned a state-only ended belief for every
    `t >= vf` (KNOWN-LIMITATIONS, "`belief-state` is not read"). The mapping deliberately
    stops returning it, because nothing records when it ended.
  - **L4 under D-BT3:** after the upgrade, `believed-at(t)` (Q1, current knowledge) no
    longer returns a retracted belief for times before its retraction, whereas the legacy
    read did. `believed-as-of(t, t)` (Q3) still does. This is the intended D-BT3 change,
    and KNOWN-LIMITATIONS states it.
- **Order:** L3 (with its splits), L4 (with its splits), L5, then L1 and L2. Each is guarded by "no `belief-validity` yet", so
  the classes never write twice.
- **After the backfill:** remove `belief`'s `valid-from` and `valid-to` ownerships (the
  ownership-removal form).

### 7.3 `contradiction.created-at`

- **No backfill.** `contradiction owns created-at @card(0..1)` is purely additive, so a
  legacy contradiction keeps working without a time (§3.5).
- A backfill from the hub's run was considered and dropped: `ensure_run`
  (`tql.rs:248-252`) writes only `run-id`, so a `doc-run` has no `event-time` to copy
  from.

### 7.4 Each vintage

| Vintage | Path |
|---|---|
| Fresh database | No migrations; the shipped schema only. |
| Current main (B1 and N4 landed) | §7.2 backfill, then ownership removal. |
| `95ebac1` fixture (`previous_release_upgrades_to_the_shipped_schema`) | The same, plus its existing leftovers. Superseded beliefs without `valid-to` map through their edges (L3). |
| Pre-tightening fixture (`tightened_schema_applies_to_a_populated_database`) | The same. Its existing cleanups still run `BeforeDefine`. |
| A database with a forked supersession lineage | Fails `schema-init` on `supersession:superseded @card(0..1)`, naming the type. Clean up manually, then re-run. |

A database that can't be upgraded can always be dropped and recreated, but **beliefs
aren't rebuildable from bundles**. That is why this design backfills instead of refusing.

### 7.5 Belief-tier guard

- `belief-validity` joins `BELIEF_TIER_ROOT`'s surface automatically (§2.3).
- **`belief_tier_surface_test`:** add `belief-validity` to the expected relations.
- **`belief_tier_monopoly_test`:** add `belief-validity` to the positive controls, since
  mem's `tql.rs` must show a `belief-validity` write. No other production file may write
  it. Cyber reads it only through `holds-at`/`held-since`, and the scan is write-only.
- **`belief_tier_reconciliation_test`:** `sync_bundle` fingerprints the surface before and
  after its transaction, so the new relation must not change across a sync. Add an
  assertion that does that with beliefs present.

---

## 8. Non-goals and deferred items

- **`amend_window(B, new window)`**: correcting a belief's window without replacing the
  belief. It closes the row and appends a corrected one, and is the TypeDB post's
  "correction" operation. Option A makes it a two-op write. Defer until a playbook asks;
  it is the reason `supersession:superseded @card(0..1)` is safe.
- **"Ended with no successor"** (`mem.end(id, at)`, for example "host decommissioned").
  A world-change truncation with no successor and state kept as `asserted`. Defer.
- **As-of variants of the cyber functions** (§4.5).
- **Overlap guard for single-valued edges** (§4.7, D-BT10).
- **A guest `mem.diff`** for `knowledge_diff`.
- **`datetime-tz`** (§5.7).

---

## 9. Decisions (ratified 2026-11-30)

| ID | Decision |
|---|---|
| **D-BT1** | **Option A**: intervals live in the `belief-validity` relation, and identity stays on `belief` (§2). |
| **D-BT2** | Two supersede modes: `world-change` (the default, which keeps today's meaning) and `correction`. A world change with `eff` equal to the containing row's start, including a same-run assert-then-supersede, and no earlier current row remains **is applied as a correction** and reported as `mode: "correction"`; when an earlier current row remains, it is a world change. A world change with `eff` outside every current row is refused (§3.2). Revised 2026-11-30 after review: refusing it broke every same-run derive-then-supersede flow. |
| **D-BT3** | `asOf` means current knowledge about world time T (`believed-at`). `knownAt` selects system time S (`believed-as-of`), and `knownAt` alone means `(S, S)` (§5.1). The change for retracted beliefs is documented in KNOWN-LIMITATIONS. |
| **D-BT4** | Stay on UTC-normalized `datetime`. Unify the `naive_utc()` path, and document and test it (§5.7). |
| **D-BT5** | `belief-state` is a lineage label only. `gate`, `believed-*` and the domain functions don't read it, and the writer keeps it in step with the table in §4.3. |
| **D-BT6** | Upgrade by backfill, through the new `AfterDefine` migration phase and its two checked forms (§7). `mem/belief-valid-from-required` is deleted (§7.1). |
| **D-BT7** | `belief plays supersession:superseded @card(0..1)`. Whether supersede-versus-retract is closed depends on P4 (§3.6). |
| **D-BT8** | `contradiction owns created-at @card(0..1)`, always stamped from now on, with no backfill (§3.5, §7.3). `contest` doesn't change `belief-state`. |
| **D-BT9** | **Host write clock:** one stamp per batch, taken under the writer gate from a per-database stamper, `max(clock.now(), last + 1µs)`, with an injected clock in tests. Every recorded time and every `created-at` comes from it. The skew guard sits inside the link op that has `expecting(1)`, and allows `==` (§3, §5.6). |
| **D-BT10** | Defer the overlap helper (§4.7). |
| **D-BT11** | Ship `canonical-entity-as-of` alongside the rewritten `-at` (§4.4). |
| **D-BT12** | A guest's `recorded_from`/`recorded_to` stay **refused** as unknown fields, not silently stripped (§5.3). |

---

## 10. Amendment plan for ratified and living docs

Ratified documents are **not edited** (OWED-WORK-LEDGER, "Superseded and stale passages in
ratified text"). Instead, the ledger names the passages a reader should no longer trust,
and this design carries the replacement text. Living documents are edited.

### 10.1 `docs/refactor/OWED-WORK-LEDGER.md` (living)

- **"Decided 2026-11-30" block:** add rows D-BT1 to D-BT11 (§9). Mark **D-A / U4 as
  superseded by D-BT1/D-BT2/D-BT5**:
  - a belief's validity no longer "ends by closing `valid-to`";
  - `valid-to` is immutable once committed;
  - endings close `recorded-to` on `belief-validity` rows;
  - `believed-at`'s supersession clause is replaced by the backfilled intervals.
- **New track BT** (work rows, each blocked on the probes in §6):
  - BT0: probes P1–P7.
  - BT1: schema, predicates and functions (§2.3, §4).
  - BT2: migration phase, checked forms and backfill (§7).
  - BT3: writer and reader (§3, §5.2, §5.4).
  - BT4: host and guest, plus `build-guest` (§5.3, §5.5).
  - BT5: cyber reads (§4.5).
  - BT6: docs (this section).
- **"Superseded and stale passages":** add the bullets in §10.2–§10.4.
- **M3-r note:** `canonical-entity-at`/`-as-of` are rewritten and kept, with still no
  writer.

### 10.2 `docs/refactor/SPEC-W2-W3.md` §3.3 (ratified; listed in the ledger, not edited)

Stale once ratified:

- "each resolution constrained by its own validity window (`$res has valid-from $vf; …`)".
  Resolutions no longer own the window; read `holds-at($res, $t)`.
- "mirroring how `believed-at` … reads windows, not state": still true, but the windows
  are now `belief-validity` rows on two axes.
- The `canonical-entity-at` description: its as-of is world time over current knowledge.
  Historical knowledge is the new `canonical-entity-as-of`.

The replacement text is §4.4 of this design.

### 10.3 `docs/superpowers/specs/2026-11-25-belief-validity-window-design.md` (design; superseded whole)

Goals 1–2 and the "Decided with the user" note are superseded:

- `close_valid_to_op` is deleted;
- the supersession clause leaves `believed-at`;
- a same-instant supersede is applied as a correction instead of minting the empty window
  `[t, t)` (D-BT2).

Its legacy-database reasoning is replaced by §7.2's L3 mapping.

### 10.4 `docs/refactor/INVARIANTS.md` invariant 6 (ratified; listed in the ledger, not edited)

- **Stale:** the "verify against" anchors (`mem_types.tql` belief `valid-from`/`valid-to`;
  `mem_functions.tql` `believed-at`) and the T5 caveat (closed by D-BT11 for identity).
- **Replacement wording**, carried here and in the ledger: "Bitemporal is substrate:
  episodes carry `event-time`/`ingest-time`. Beliefs carry `belief-validity` intervals on
  two axes: world time `[valid-from, valid-to)` and system time
  `[recorded-from, recorded-to)`. A committed world-time interval is immutable; only
  `recorded-to` closes (6a). `believed-at(vt)` and `believed-as-of(vt, tt)` are substrate
  capabilities, and recorded time is host-stamped (invariant 2)."
- **New writer-enforced obligation, OP-7** (OP-6 is the Build/CI row): currently
  believed intervals of one belief never overlap. Add it to the OP table's
  "writer-enforced" list, which inherits invariant 2's contingency.
- **OP-4's new wording:** §5.4.
- **Invariant 2 and OP-1:** their wording extends to system-time stamps from the host
  write clock (§5.6). That is a stale passage in ratified text, so it goes on the ledger
  list.

### 10.5 `docs/refactor/KNOWN-LIMITATIONS.md` (living; edited when the work lands)

- **Rewrite "As-of recall, supersede and retract"** as "Bitemporal recall":
  - the Q1–Q4 table (§4.6);
  - `asOf`/`knownAt` semantics, including the `asOf` change for retracted beliefs;
  - world-change versus correction;
  - future-effective beliefs and `gate`;
  - the write clock and the clock-skew refusal (D-BT9);
  - `knownAt = occurred_at` doesn't see the run's own writes;
  - a future-effective world change blocks `retract`/`supersede` of B1 (use the head).
- **"One retraction per belief"** becomes "One ending per belief": supersede is guarded by
  `@card(0..1)`; the race with retract is per P4.
- **"Schema constraints and upgrades"** gains:
  - the backfill;
  - the legacy mapping L1–L5;
  - "a forked lineage fails the upgrade";
  - a belief without `valid-from` now fails the upgrade naming `belief-validity`;
  - a legacy contradiction has no `created-at`.
- **New short section, "Graph datetimes are UTC"** (D-BT4).
- **cyber `blinded`/coverage:** claims count only while they hold at the run's
  `occurred_at`.

### 10.6 Other living docs

- `extensions/README.md`: the domain-function rule (§4.5), UTC (§5.7), and that
  `belief-validity` is substrate-only.
- `docs/refactor/TYPEDB-NOTES.md`: record P1–P7 results, whichever way they come out.
- `CLAUDE.md`'s "Epistemic memory" paragraph: one sentence on intervals and
  `believed-as-of`.

---

## 11. Verification matrix

All live tests need TypeDB on `localhost:1729`, run with `-j 1` / `--test-threads=1`, and
use throwaway databases (never `gecko`). "New" means written in this cut.

### 11.1 `core/mem-gecko/tests/writer_reader_integration.rs`

| Test | Shows |
|---|---|
| `payroll_q1_believed_at_reads_current_knowledge` | Q1 |
| `payroll_q2_believed_as_of_reads_a_past_recording` | Q2 |
| `payroll_q3_as_known_then_audit` | Q3 |
| `payroll_q4_knowledge_diff_reports_dropped_and_added` | Q4 |
| `a_late_world_change_keeps_the_as_of_record` | The §1.2 example, end to end: `as_of(Feb 25, Feb 25)` = {B1}, `at(Feb 10)` = {B1}, `at(Feb 25)` = {B2}; B1's edges are unchanged; three rows as in the §3.2 table. |
| `a_world_change_never_rewrites_a_committed_valid_to` | Rule 6a: every row's `valid-from`/`valid-to` before the write equals its value after. |
| `a_correction_removes_the_old_belief_from_current_knowledge_only` | |
| `a_correction_inherits_the_old_window_when_none_is_given` | Including a multi-row window, and a row with no `valid-to` (the split copy ops). |
| `a_retracted_belief_leaves_believed_at_and_stays_in_believed_as_of` | |
| `a_world_change_outside_the_old_window_is_refused_and_commits_nothing` | |
| `a_same_instant_world_change_is_applied_as_a_correction` | D-BT2: no truncated row; B1's row is closed on system time; the reply's mode is `"correction"`. |
| `a_world_change_at_a_later_rows_start_is_a_world_change_that_keeps_earlier_rows` | D-BT2: with an earlier current row, `eff` at a later row's start closes only that row; the reply's mode is `"world-change"` and B1 still holds over the earlier row. |
| `a_future_effective_belief_is_excluded_from_gate_until_it_holds` | |
| `a_future_effective_world_change_keeps_the_old_belief_gated_in_until_eff` | `gate` doesn't read state (D-BT5). |
| `an_expiring_belief_leaves_gate_at_its_valid_to` | |
| `an_inverted_or_empty_draft_window_is_refused` | |
| `two_racing_supersedes_commit_one` | D-BT7 / P5 |
| `a_racing_supersede_and_retract_commit_one` | Conditional on P4; otherwise it pins the documented race. |
| `contest_stamps_created_at_and_contested_as_of_reads_it` | A contradiction with no `created-at` is excluded from the as-of read. |
| `belief_state_tracks_intervals` | Every row of the §4.3 table, after each write. |
| `knowledge_diff_is_scoped_to_the_callers_visibility` | |
| `a_future_effective_world_change_refuses_retract_of_the_old_belief` | Names the head. B2's end is `new.valid_to`, not B1's. |
| `a_close_stamped_before_an_open_row_is_refused_and_commits_nothing` | Skew guard, for retract and both supersede modes. Uses a `StepClock` that goes backwards across two writers. |
| `stamps_strictly_increase_per_database_in_commit_order` | Two writers on one database, with interleaved batches. Each batch gets one stamp, and stamps follow commit order. |
| `two_runs_in_one_process_never_trip_the_skew_guard` | Two `MemWriter`s built per run over one handle. |
| `edges_and_intervals_share_the_write_stamp` | Each edge's `created-at` (supersession, retraction, contradiction) equals the `recorded-to` it closes. |
| `as_of_recall_sorts_by_the_answering_intervals_start` | `believed_at_chunks_read` and `believed_as_of_chunks_read`. |
| `known_at_occurred_at_does_not_see_the_runs_own_writes` | Pins the §5.6 consequence. |

Existing tests to update: `believed_at_*`, `as_of_recall_*`, the gate tests, and every
test that asserts the empty window `[t, t)` (they become refusals, or move onto system
time).

### 11.2 Index (`core/mem-gecko/src/writer/tests.rs` and live)

- `index_membership_follows_current_intervals_not_state`
- `a_future_effective_world_change_keeps_the_old_vector_until_reconcile`
- `reconcile_drops_a_belief_whose_window_ended`

### 11.3 Host and guest (`mem_host.rs` unit tests; `gecko-bin/tests/mem_recall_e2e_test.rs`)

- `a_guest_recorded_from_or_recorded_to_is_refused_naming_the_field` (D-BT12), for
  `derive`, `supersede` and `recall`
- `supersede_mode_must_be_world_change_or_correction`
- `derive_accepts_valid_from_and_valid_to_as_rfc3339`
- `recall_known_at_routes_to_believed_as_of`
- An end-to-end guest run covering `mem.derive({validFrom})`,
  `mem.supersede(…, {mode: "correction"})` and `mem.recall(q, {asOf, knownAt})` against
  the rebuilt `quickjs.wasm`.

### 11.4 Cyber (`gecko-bin/tests/cyber_detect_test.rs`)

- `a_future_effective_claim_is_not_coverage`
- `an_expired_claim_reopens_the_gap`
- `a_corrected_disposition_leaves_precision`
- `claim_platforms_ignores_a_claim_that_does_not_hold_now`
- The existing `stix_full_bundle_resync_is_stable` (opt-in) still passes, and `blinded`
  timings stay within 10% of the S4 baseline.

### 11.5 Identity

- `canonical_entity_as_of_reads_a_superseded_resolution_as_recorded` (D-BT11), fixture
  written through the writer.

### 11.6 Schema and upgrade (`core/mem-gecko/tests/schema_migration_test.rs`, `gecko-bin/tests/schema_init_test.rs`)

- `previous_release_upgrades_to_the_shipped_schema` (`95ebac1`), extended with legacy
  beliefs in L1–L5 and a contradiction. After `schema-init`, each class has the rows in
  §7.2, and `belief` owns no `valid-from`/`valid-to`. For L1–L4, `believed-as-of(t, t)`
  returns what the legacy `believed-at(t)` returned before the upgrade. L5 is excluded,
  and for L4 Q1 differs as §7.2 states.
- `tightened_schema_applies_to_a_populated_database` (pre-tightening), extended the same
  way.
- `a_forked_supersession_lineage_fails_the_upgrade_naming_the_type`
- `a_pre_tightening_belief_without_valid_from_fails_the_upgrade_naming_belief_validity`
- `a_legacy_contradiction_upgrades_without_created_at`
- `mem_migrations_pass_check_migrations`: the existing check, now without
  `mem/belief-valid-from-required`.
- `the_bitemporal_upgrade_is_idempotent`: a second `schema-init` plans nothing and writes
  no rows.
- `check_migrations` unit tests for the `AfterDefine` backfill and ownership-removal
  forms: accepted shapes and refused shapes.
- `changed_function_body_reaches_an_initialized_database`, covering the callee-first
  order of §6.

### 11.7 Belief-tier guard

- `belief_tier_surface_test`: `belief-validity` is in the surface.
- `belief_tier_monopoly_test`: `belief-validity` is a positive control in mem's `tql.rs`,
  and there are no hits elsewhere.
- `belief_tier_reconciliation_test`: a sync over a database with intervals leaves the
  fingerprint unchanged.

### 11.8 Whole suite

- `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber`
- Both clippy runs and `cargo fmt --all -- --check`.
- `cargo check/clippy -p js-sandbox`.
- P6's latency budget recorded in `TYPEDB-NOTES.md`.
