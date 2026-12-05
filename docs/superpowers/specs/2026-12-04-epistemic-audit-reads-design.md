# Epistemic audit reads: the timeline, the diff and the anomaly queue (N28b)

Full design. Ledger row: **N28b** in
[`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md), split from N28 on 2026-12-04;
N28a (runs, [`2026-12-04-run-read-models-design.md`](./2026-12-04-run-read-models-design.md))
has landed. It extends the `gecko-server` v0 design,
[`2026-12-03-gecko-server-design.md`](./2026-12-03-gecko-server-design.md), and the belief read
models, [`2026-12-02-belief-read-models-design.md`](./2026-12-02-belief-read-models-design.md)
(N22), whose visibility rule, `ReadScope`, `BeliefRow` and single-snapshot reader it uses
unchanged. It carries N28a §7's hand-off items.

## 1. Intent

Studio's Memory Debugger (UI design, Stage 5: "Event-Stepped As-Of Timeline + Belief Diff
between two timestamps, Contradiction (`anomaly`) queue … read-only `View as`") needs three
reads the server does not have:

- **Timeline:** the discrete moments memory changed (every `supersede` and `retract`), so the
  as-of mode steps from event to event instead of sliding over continuous time.
- **Diff:** what a reader saw change between two of those moments, and why.
- **Anomalies:** the contradiction hubs, each with its visible conflicting claims and whether
  the conflict is still live.

All three are read-only: N28b changes no schema and no write path.

Done when `GET /memory/timeline`, `GET /memory/diff` and `GET /memory/anomalies` are served
under `/api/v0/db/{db}`, are in `openapi.json` (drift test green), are covered by mem-gecko,
runtime and HTTP integration tests against live TypeDB, answer on databases with no memory
schema and with a pre-bitemporal one, and honour `view_as`.

## 2. Goals, non-goals, anti-goals

**Goals**

- List supersede and retract events newest first, paged, each with both of its times where it
  has two.
- Diff two recorded times, optionally at a fixed world time, giving added and removed beliefs
  with a cause each.
- List anomalies newest first, paged, with their visible claims as `BeliefRow`s and an
  active/resolved status, filterable by status, optionally as known at a recorded time.

**Non-goals**

- Any schema change, including storing a supersede's mode or effective time (§4).
- Other event kinds on the timeline (derive, observe, contest, rests-on). They are additive
  later as new variants.
- Time-range or belief filters on the timeline; a change token.
- An as-of world time (`as_of`) on the anomaly queue; only `known_at` (§5.4).
- MCP tools or CLI subcommands for these reads.
- Fixing `contest`'s private anomaly ownership (the anomaly hub's own ownership is not read;
  §5.4).

**Anti-goals**

- An event, a diff entry, a claim, a count or a cause that reveals an item the reader cannot
  see.
- A diff cause read from the present when it should be read as of `to` (a later retraction
  relabelling an expiry).
- Reading `belief-state` to decide whether a belief holds (D-BT5): holding is interval truth.
- Binding `$ag isa agent` before a visibility check, so a fresh actor sees nothing:
  `tql::knowledge_diff_read` and `tql::believed_*_chunks_read` are not used.
- A response torn across a concurrent write: each read runs over one read transaction.
- A diff silently truncated: caps are explicit, with exact totals.
- Any read assembling extensions (`server_and_read_ops_never_assemble_extensions`).

## 3. Constraints

- All TQL is parameterized; only validated integer limits are inlined.
- Response types live in `mem-gecko::reads` / `gecko-runtime` (`schemars` behind `schema`);
  the server adds none. `just openapi` regenerates `openapi.json`; contract fixtures in
  `gecko-server/src/openapi/contract_tests.rs` cover each new response.
- Visibility uses `tql::visible_to_actor` (the read-only `VISIBLE_TO_AID` form).
- `memory-item` plays both supersession roles, so every supersession match narrows both ends
  to `belief` before reading belief attributes (TYPEDB-NOTES `[QUA8]`).
- `contradiction created-at` is `@card(0..1)` (D-BT8): never matched in a present-state
  query, only fetched, so pre-BT contradictions are not dropped.
- The server design's "one response shape per route" (§4 there).

## 4. Approaches

**Timeline axis.**

- **(A) Recorded time.** Chosen. Every supersede and retract has a host-stamped `created-at`
  (D-BT9), so the order is total. Stepping to an event sets `known_at = created_at`, which
  every as-of read already accepts (`known_at` alone means `(S, S)`, D-BT3). A world-change
  event also carries its `effective_at`.
- **(B) World time**, as the 2026-11-28 UI specs say. Rejected: they predate BT. A retraction
  or a correction does not move world time, and `believed-at` never returns a retracted or
  corrected belief, so stepping `as_of` across one shows nothing.
- **(C) Both axes as sort keys.** Rejected: world time is partial (only world changes have
  one), so the stream cannot be ordered by it.

**Supersede mode and effective time.**

- **(1) Derive from the superseded belief's intervals.** Chosen. Its rows never change after
  the supersede (`superseded @card(0..1)`; supersede and retract need `asserted`), and the
  mode `supersede` reports is the *applied* one (D-BT2: a world change at the containing
  row's start with no earlier row left is applied as a correction), so the derivation (§5.2)
  is exact for every write.
- **(2) Store `supersession-mode` and `effective-at`.** Rejected: it adds nothing the
  intervals don't hold, breaks supersede on unmigrated databases while other writes work, and
  would carry stored and derived paths side by side.

**Diff placement and coordinates.**

- **(A) A sibling route `GET /memory/diff?from=&to=[&as_of=]`.** Chosen. Without `as_of`
  each side is exactly what the Debugger shows when stepped to that time (`believed-as-of(t,
  t)`); with `as_of` world time is fixed and only knowledge changes (`believed-as-of(as_of,
  from)` vs `(as_of, to)`).
- **(B) The diff as optional `from`/`to` on `/memory/timeline`.** Rejected: two independent
  lists in one paged payload, a diff recomputed per cursor page, partial-pair rules.
- **(C) Fixed world time only.** Rejected: the diff would disagree with the two views the
  user stepped between.

**Anomaly status.** From interval truth (`holds-at` / `held-as-of`), not `belief-state`
(D-BT5): a future-effective world change, an expired belief, a future-dated belief and a
legacy `contested` state all make `belief-state` wrong about whether a claim holds.

## 5. Design

### 5.1 Common

- Three ops on `gecko_runtime::Database`, each reading through one `TransactionReader` /
  `ReadScope`, as the actor of the handle (`view_as` when given). Routes use `ReadDb`, take no
  `DbLocks` hold, and share `READ_ERRORS`.
- Every op probes `ConceptAttrs::read` first: no belief tier → empty result, `note: None`;
  belief tier without `belief-validity` → empty result, `note: Some(PRE_BITEMPORAL_NOTE)`.
- All input is validated before the probe or any transaction: `limit` in 1..=100 (default 25
  for both lists, as `belief_list` and `run_list`), `cursor` non-blank, `from <= to` (refused naming `to`), `status` a known value. A failure is
  `RuntimeError::InvalidInput` naming the query field.
- Outcomes carry `database`, `actor` (the reader) and `note`, as N28a's do.
- **Cursors** are sealed with N28a's `CursorSeal`, generalized: `CursorScope` gains a domain
  tag (`runs`, `timeline`, `anomalies`) in the AAD, so a cursor opens only on the route that
  issued it, and its filter fields become a list so each route binds its own (anomalies:
  `status`, `known_at`). The plaintext limit is parameterized per domain (a timeline cursor
  outgrows `MAX_RUN_ID_LEN`). Plaintexts are length-framed fields, never delimiter-split.

### 5.2 `GET /memory/timeline?limit=&cursor=`

Response `TimelineOutcome { database, actor, note, events, has_more, next_cursor }` (the
page is flattened, like `RunListOutcome`). Events, newest first:

```rust
#[serde(tag = "kind", rename_all = "kebab-case")]
enum TimelineEvent {
    Supersede { created_at, superseded: String, superseding: String,
                effect: SupersedeEffect, reason: Option<String>, run_id: Option<String> },
    Retract   { created_at, belief: String, retractor: String,
                reason: Option<String>, run_id: String },
}
#[serde(tag = "mode", rename_all = "kebab-case")]
enum SupersedeEffect { WorldChange { effective_at: Option<DateTime> }, Correction }
```

- **Visibility.** A supersede is shown iff both beliefs are visible to the reader (N22 card,
  N28a sections rule); a retract iff the retracted belief is. The corollary (a reader sees a
  team belief leave its diff while the private successor's event stays hidden) goes in
  `KNOWN-LIMITATIONS.md`.
- **`run_id`.** A retract's from `retraction:run`. A supersede's from the superseding belief's
  `source-link` to a `doc-run`, when it has one (a supersession edge records no run).
- **Effect**, from the superseded belief `o`'s rows and the event's `created_at` `ca`:
  1. A row of `o` with `recorded-from == ca` and a `valid-to` `vt` → `WorldChange {
     effective_at: Some(vt) }` (a standard world change; also the legacy migrated
     superseded-with-window shape).
  2. Else, `o` still has a row with no `recorded-to`, and rows with `recorded-to == ca` →
     `WorldChange { effective_at: Some(min valid-from of those rows) }` (a world change at the
     start of a later row).
  3. Else, `o` still has a row with no `recorded-to` → `WorldChange { effective_at: None }`
     (the legacy superseded-after-it-ended migration, which recorded no effective time).
  4. Else → `Correction`. The legacy superseded-before-it-started migration (an empty
     recorded window) also lands here; it held for no system time, so a correction is
     what any as-of read shows of it (builder's call, recorded in `KNOWN-LIMITATIONS.md`).
  One batched read fetches the rows of a page's superseded beliefs.
- **Order and paging.** Key `(created_at desc, kind rank, belief id desc)` where the belief id
  is the superseded or retracted belief: unique, since a belief plays at most one of the two
  roles once. Each relation is queried with the keyset predicate for its rank pushed in
  (earlier rank: `ca < c_at`; same: `ca < c_at` or `ca == c_at` and `bid < c_bid`; later:
  `ca <= c_at`), sorted and limited to `limit + 1`; the two are merged in Rust.
- **Boundaries.** Stepping to `known_at = created_at` shows the state *after* the event
  (half-open recorded-time windows). The state before the earliest event is any `known_at`
  earlier than it; the diff of one event is `from = previous event's created_at` (or a time
  before it), `to = its created_at`.

### 5.3 `GET /memory/diff?from=&to=&as_of=`

`from` and `to` (RFC 3339, recorded time) are required; `from > to` is `400 INVALID_INPUT`;
`from == to` is an empty diff. Times after now are accepted (my call). On the recorded axis nothing exists after now, so a
later `to` sees current knowledge; without `as_of` its world time is `to` too, so the diff
projects current knowledge forward: a belief whose `valid-to` falls in `(now, to]` is
`expired`, one whose `valid-from` does is `became-effective`. With `as_of` there is no
projection. Response `DiffOutcome { database, actor, note, added: Vec<AddedBelief>, removed:
Vec<RemovedBelief>, added_total, removed_total, truncated }` (the diff is flattened), where
`AddedBelief` and `RemovedBelief` flatten their `BeliefRow` and add `cause: AddedCause` /
`cause: RemovedCause`.

- **Sides.** Without `as_of`: `A = believed-as-of(from, from)`, `B = believed-as-of(to, to)`.
  With it: `A = believed-as-of(as_of, from)`, `B = believed-as-of(as_of, to)`. Each side is
  an id-only read filtered by `visible_to_actor`, unlimited, in the same transaction; `added =
  B \ A`, `removed = A \ B`, computed in Rust.
- **Caps.** Each list holds at most 100 entries, `id desc`; `added_total` / `removed_total`
  are the exact visible set sizes; `truncated` is set when either list was cut. Only the kept
  ids are hydrated, with one `reads::list::rows` call each.
- **Removed causes** (`superseded`, `retracted`, `expired`). Every write path gives a belief at
  most one ending edge, but a pre-BT database can hold both a supersession and a retraction on
  one belief; the cause is the earliest ending edge with `created_at <= to` (the BT
  migrations' tie-break), otherwise `expired`.
  The edge wins over expiry when both fall inside the window. `expired` occurs only without
  `as_of`. A supersession recorded before `from` whose world change takes effect inside the
  window is `superseded`. The cause never names the successor.
- **Added causes** (`learned`, `became-effective`). `learned` when the belief's earliest
  `recorded-from` is after `from`; otherwise `became-effective` (its world window opened
  inside the window). `became-effective` occurs only without `as_of`.
- **Hydration.** `BeliefRow` is present state: `state` and `holds_now` describe now, not
  `from`/`to`; `contested` is read `known_at: Some(to)`. Documented on the type.
- Every edge check is dated (`created_at <= to`), so a change recorded after `to` never
  relabels an entry.

### 5.4 `GET /memory/anomalies?status=&known_at=&limit=&cursor=`

Response `AnomalyListOutcome { database, actor, note, anomalies, has_more, next_cursor }`
(the page is flattened), where `AnomalyRow { id, condition: Option<String>, created_at:
Option<DateTime>, status: AnomalyStatus, claims: Vec<BeliefRow>, run_id: Option<String> }` and
`AnomalyStatus` is `active | resolved`.

- **Visibility.** An anomaly is shown iff at least two of its `belief` claims are visible to
  the reader (N28a's contradictions rule); the hub's own ownership is not read. `claims` are
  the visible ones only, sorted by id ascending (as `ContradictionView` and
  `RunContradiction`); no count reflects hidden claims. Only `belief` plays
  `contradiction:claim`.
- **Status.** `active` iff at least two visible claims hold: at `now` (`holds-at`), or, with
  `known_at`, as recorded then (`held-as-of(claim, known_at, known_at)`). Otherwise
  `resolved`. `?status=` filters on it.
- **`known_at`.** Lists only contradictions with `created-at <= known_at` (a contradiction
  with none is excluded, as `contested-as-of` does) and reads status then.
- **Order and paging.** `anomaly concept-id desc` (ULIDs, newest first). The shown/status gate
  is wrapped in `not { not { … } }` so a k-claim anomaly yields one row, not k·(k−1); cursor is
  the last anomaly id, sealed. If measurement shows the gated query too slow on a large
  database, the builder may scan in bounded batches like `run_list_within`; the sealed cursor
  already allows a cursor past hidden anomalies.
- **Several contradictions on one hub.** The schema allows it (`contest` writes one): the
  claims are their union and `created_at` the earliest dated one, as
  `reads/runs/page.rs::contradictions` does (my call). With `known_at`, only the hub's
  contradictions dated at or before it count, for whether it is shown, its claims, its status
  and its `created_at`; a later contradiction on the same hub contributes nothing.
- **Hydration.** Claims via one `rows` call with `Contested::Skip` and `contested = true`
  (every shown claim has a visible peer). `run_id` from the anomaly's `source-link`. As on the
  diff, a claim's `BeliefRow` is present state: with `known_at` in the past, an anomaly that was
  `active` then can show claims with `holds_now: false` or `state: "retracted"`.

### 5.5 Server

Three `ApiRouter::get` routes under tag `memory`: `memoryTimeline`, `memoryDiff`,
`listAnomalies`, each with a typed `ApiQuery`. Like `BeliefListQuery` and `RunListQuery`, these query structs
do not deny unknown fields: `ReadDb` reads `view_as` from the same raw query string, and a
`view_as` field on the struct would describe the parameter twice in `openapi.json`. `GET
/memory/anomalies` sits beside the existing `POST`.

## 6. Testing

- **mem-gecko** (`core/mem-gecko/tests/writer_reader_integration/`, live TypeDB):
  - timeline: each of the four effect cases, including a start-aligned multi-row world change
    and a migrated legacy fixture; hidden-successor supersede not shown; a fresh actor sees a
    team retraction; equal-timestamp events page without drop or duplicate across a page
    boundary (injected clock).
  - diff: each cause; a retraction after `to` leaves `expired`; a future-effective supersede
    recorded before `from` is `superseded`; expiry then retraction inside the window is
    `retracted`; with `as_of` no `expired`/`became-effective`; caps and exact totals; a
    fresh actor's diff over team beliefs.
  - anomalies: two visible claims needed; status from intervals (future-effective
    supersede keeps it `active`, an expired claim makes it `resolved`); `known_at` excludes
    undated and later contradictions; a six-claim anomaly takes one row of a page.
- **runtime** (`gecko-runtime/tests/`): input validation before I/O; no-belief-tier and
  pre-BT notes; cursor domain separation (a timeline cursor refused on anomalies) and filter
  binding; `server_and_read_ops_never_assemble_extensions` extended.
- **server** (`gecko-server/tests/`): routes with `view_as`, `400` on `from > to` naming `to`, openapi drift and contract fixtures.

## 7. Ledger and limitations

- On landing, N28b moves to Landed naming this doc and its pinning tests.
- `KNOWN-LIMITATIONS.md`: the timeline axis is recorded time (and why the UI specs' world-time
  wording no longer applies); hidden-successor corollary; legacy supersedes may show
  `effective_at: null`, and a legacy superseded-before-it-started one shows as a correction; a supersede's `run_id` is the superseding belief's run; diff and anomaly claim rows are
  present state; a diff `to` after now projects world time forward; anomaly status semantics and that only `known_at` is accepted.

## 8. Left to the builder

- Rust names beyond the ones above; the `kind rank` order between supersede and retract.
- The exact TQL of each read, and whether the anomaly gate needs the bounded scan.
- How `CursorSeal` is generalized (field list vs. per-domain scope type), keeping N28a's
  cursor tests green.
