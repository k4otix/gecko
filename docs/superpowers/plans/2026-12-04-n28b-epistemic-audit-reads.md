# N28b Epistemic Audit Reads Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Serve `GET /memory/timeline`, `GET /memory/diff` and `GET /memory/anomalies` under `/api/v0/db/{db}`: read-only, visibility-scoped, `view_as`-aware audit reads over the bitemporal belief tier.

**Architecture:** Three read modules in `mem-gecko::reads` (timeline, diff, anomalies) run over one `ReadScope` each; three `gecko_runtime::Database` ops validate input, probe `ConceptAttrs`, open one snapshot and seal cursors with a generalized `CursorSeal`; one server route file exposes them through the typed `ApiRouter`, regenerating `openapi.json`.

**Tech Stack:** Rust, TypeDB 3.15 / TypeQL, axum, serde/schemars, ring (AES-256-GCM), cargo-nextest.

**Spec:** `docs/superpowers/specs/2026-12-04-epistemic-audit-reads-design.md` (read it first; section refs below are to it).

## Global Constraints

- No schema change, no write-path change (§2 non-goals).
- All TQL parameterized through `Params`/`IdParams`; only validated integer limits inlined.
- Visibility only through `tql::visible_to_actor` (binds `$aid`); never `$ag isa agent` first; never `tql::knowledge_diff_read`, `tql::believed_at_chunks_read`, `tql::believed_as_of_chunks_read`.
- Holding is interval truth (`holds-at`, `held-as-of`, `believed-as-of`), never `belief-state` (D-BT5).
- Every supersession match narrows both ends: `$o isa belief; $n isa belief;` (`[QUA8]`).
- `contradiction created-at` is matched only when `known_at` is given; otherwise only fetched.
- Page `limit` 1..=100, default 25; diff lists capped at 100 each (`DIFF_CAP`).
- Each op reads through one `self.snapshot(..)` transaction.
- Outcome types carry `database`, `actor`, `note` (`skip_serializing_if = "Option::is_none"`); `schemars` derive behind `cfg_attr(feature = "schema", …)`.
- Query structs on these routes do **not** use `deny_unknown_fields` (§5.5).
- Comments greenfield (CLAUDE.md); `@doc` unaffected (no schema change).
- Integration tests: live TypeDB `localhost:1729`, throwaway databases, one at a time (`cargo nextest run -j 1 …`; nextest refuses `-- --test-threads=1`); never touch `gecko`.

## Review Focus

1. **A fresh actor (no `agent` node) reading team/shared items** — must see them on all three routes. Pinned in Tasks 3, 4, 5.
2. **Events with identical `created_at` straddling a page boundary** — no drop, no duplicate. Pinned in Task 3 (`equal_stamps_page_without_drop_or_duplicate`).
3. **A change recorded after `to` relabelling an older diff entry** — must not. Pinned in Task 4 (`a_retraction_after_to_leaves_expired`).
4. **A cursor from one route replayed on another, or with other filters** — refused as `cursor`. Pinned in Task 1 and Task 6.
5. **A pre-bitemporal or memory-less database** — empty result with the right note, never `500`. Pinned in Task 6.

---

### Task 1: Generalize `CursorSeal` (domains, filter lists, per-domain length)

**Files:**
- Modify: `gecko-runtime/src/ops/run_cursor.rs` (rename module to `cursor.rs`; update `mod` in `gecko-runtime/src/ops/mod.rs` and `use` sites in `gecko-runtime/src/lib.rs`, `gecko-runtime/src/ops/runs.rs`)

**Interfaces:**
- Produces:
  - `pub(crate) enum CursorDomain { Runs, Timeline, Anomalies }` with `fn tag(self) -> &'static str` (`"runs"`, `"timeline"`, `"anomalies"`) and `fn max_position(self) -> usize` (`Runs` → `MAX_RUN_ID_LEN` = 256; `Timeline` → 1024; `Anomalies` → 1024).
  - `pub(crate) struct CursorScope<'a> { pub domain: CursorDomain, pub database: &'a str, pub reader: &'a str, pub filters: &'a [Option<&'a str>] }`; `aad()` frames the domain tag first, then database, reader, each filter (presence byte + u64 BE length + bytes, as today).
  - `CursorSeal::seal(&self, scope, position: &[u8]) -> Result<String, RuntimeError>`; `CursorSeal::open(&self, scope, token) -> Result<Vec<u8>, RuntimeError>`. Token length bounds computed from `scope.domain.max_position()`; `seal` returns `RuntimeError::Internal` for a position over `max_position()`, so no `next_cursor` is issued that `open` would refuse (unit test `seal_refuses_an_oversized_position`).
  - `run_list` passes `filters: &[actor, kind, concept_id]`, domain `Runs`, and decodes the opened bytes as UTF-8 (invalid → the existing `invalid()` error).

- [ ] **Step 1: Write the failing unit tests** in the module's `tests`:
  - `a_cursor_opens_only_in_its_domain`: seal `b"x"` with `Runs` scope, open with an otherwise-equal `Timeline` scope → `InvalidInput { field: "cursor" }`.
  - `filters_are_positional`: `filters: &[Some("a"), None]` vs `&[None, Some("a")]` → refused.
  - `a_timeline_position_may_exceed_a_run_id`: a 900-byte position seals and opens under `Timeline`; the same 300-byte position sealed under `Runs` is refused by `open` (token longer than the `Runs` bound).
  - Existing tests updated to the new scope shape stay green.
- [ ] **Step 2:** `cargo nextest run -p gecko-runtime --no-default-features --lib cursor` → new tests FAIL to compile.
- [ ] **Step 3: Implement** the interfaces above.
- [ ] **Step 4:** `cargo nextest run -j 1 -p gecko-runtime --no-default-features --lib` → PASS; `cargo nextest run -p gecko-runtime --no-default-features --test runs_test` (live TypeDB) → PASS (N28a cursor tests unchanged).
- [ ] **Step 5: Commit** `runtime: cursor seals carry a domain and a filter list`.

### Task 2: Supersede effect classifier (pure)

**Files:**
- Create: `core/mem-gecko/src/reads/timeline.rs` (types + classifier in this task; the read in Task 3)
- Modify: `core/mem-gecko/src/reads/mod.rs` (`mod timeline; pub use timeline::{…}`)

**Interfaces:**
- Produces (all `Debug, Clone, PartialEq, Serialize, Deserialize`, `cfg_attr(feature = "schema", derive(schemars::JsonSchema))`):
  ```rust
  #[serde(tag = "mode", rename_all = "kebab-case")]
  pub enum SupersedeEffect { WorldChange { effective_at: Option<DateTime> }, Correction }
  pub fn supersede_effect(rows: &[IntervalView], created_at: DateTime) -> SupersedeEffect
  ```
  `IntervalView` is the existing `reads::card::IntervalView` (all of the superseded belief's rows, open and closed).

- [ ] **Step 1: Write failing unit tests** (`#[cfg(test)] mod tests` in `timeline.rs`), one per §5.2 case, with `ca = 2026-03-01T00:00:00Z`:
  - `a_truncated_row_gives_its_valid_to`: rows `[Jan1,∞) rf=Jan1 rt=ca`, `[Jan1,Feb15) rf=ca` → `WorldChange { effective_at: Some(Feb15) }`.
  - `a_start_aligned_world_change_gives_the_earliest_closed_start`: `[Jan1,Feb1) open`, `[Feb10,Feb20) rt=ca`, `[Feb25,∞) rt=ca` → `Some(Feb10)`.
  - `an_open_row_with_nothing_at_ca_is_a_legacy_world_change`: `[Jan1,Feb1) rf=Jan1 open` → `WorldChange { effective_at: None }`.
  - `no_open_row_is_a_correction`: `[Jan1,∞) rt=ca` → `Correction`; and the legacy before-it-started shape `[Jan1,∞) rf=Jan1 rt=Jan1` → `Correction`.
  - Serialization: `Correction` → `{"mode":"correction"}`; world change → `{"mode":"world-change","effective_at":…}`.
- [ ] **Step 2:** `cargo nextest run -p mem-gecko --no-default-features --lib timeline` → FAIL.
- [ ] **Step 3: Implement** `supersede_effect` in the §5.2 order (case 1 first).
- [ ] **Step 4:** same command → PASS.
- [ ] **Step 5: Commit** `mem: classify a supersede's effect from its intervals`.

### Task 3: Timeline read

**Files:**
- Modify: `core/mem-gecko/src/reads/timeline.rs`, `core/mem-gecko/src/reads/mod.rs`
- Create: `core/mem-gecko/tests/writer_reader_integration/reads_timeline.rs`; register in `main.rs`

**Interfaces:**
- Consumes: `supersede_effect`, `IntervalView` (Task 2); `per_id`, `IdParams`, `ReadScope::params`, `visible_to_actor`.
- Produces:
  ```rust
  #[serde(tag = "kind", rename_all = "kebab-case")]
  pub enum TimelineEvent {
      Supersede { created_at: DateTime, superseded: String, superseding: String,
                  effect: SupersedeEffect, reason: Option<String>, run_id: Option<String> },
      Retract { created_at: DateTime, belief: String, retractor: String,
                reason: Option<String>, run_id: String },
  }
  pub enum EventKind { Supersede, Retract }          // rank: Supersede = 0, Retract = 1
  #[derive(Serialize, Deserialize)] pub struct TimelineKey { pub created_at: DateTime, pub kind: EventKind, pub belief: String }
  impl TimelineKey { pub fn encode(&self) -> String; pub fn decode(s: &str) -> Option<TimelineKey> } // serde_json: self-delimiting, never split on a delimiter (stands in for §5.1's length framing)
  pub struct TimelineQuery { pub limit: NonZeroUsize, pub after: Option<TimelineKey> }
  pub struct TimelinePage { pub events: Vec<TimelineEvent>, pub has_more: bool, pub next_cursor: Option<String> } // the encoded key; the runtime seals it in place, as `RunPage`
  pub async fn timeline(scope: &ReadScope<'_>, q: &TimelineQuery) -> Result<TimelinePage>
  impl TimelineEvent { pub fn key(&self) -> TimelineKey }
  ```
- Order: `(created_at desc, rank asc, belief desc)` where `belief` is the superseded/retracted id. Keyset per kind vs cursor `(c_at, c_rank, c_bid)`: rank < c_rank → `$ca < $cat`; equal → `{ $ca < $cat; } or { $ca == $cat; $bid < $cbid; }`; rank > c_rank → `$ca <= $cat`. Each query: `sort $ca desc, $bid desc; limit {limit+1};`, merged in Rust, cut to `limit + 1`.
- Supersede query binds `$s isa supersession, links (superseded: $o, superseding: $n), has created-at $ca; $o isa belief…; $n isa belief…;` both visible; fetches `$s.supersession-reason` and the run ids of `$n` via `[ match source-link (memory: $n, origin: $r); $r isa doc-run, has run-id $rid; fetch {…}; ]`, keeping the least (order-independent). Retract binds `$x isa retraction, links (retracted: $b, retractor: $ra, run: $run), has created-at $ca;` with `$b` visible, fetching `$ra`'s `agent-id`, `$run`'s `run-id`, `$x.retraction-reason`.
- Effects: one `per_id` over the page's superseded ids fetching all `belief-validity` rows.

- [ ] **Step 1: Write failing integration tests** in `reads_timeline.rs` (use `Fixture`, `writer_stamping_at`, `ctx_at`, helpers from `reads_runs.rs`):
  - `events_come_newest_first_with_both_kinds`: assert A, B, C; supersede A (world change); retract B → events `[Retract{belief:B}, Supersede{superseded:A, effect: WorldChange{Some(eff)}}]`, `has_more == false`.
  - `a_correction_and_a_start_aligned_world_change_are_classified`: correction → `Correction`; assert a belief, give it two rows with `rewrite_rows` (`support.rs:461`), then supersede as a world change with `eff` at the second row's start → `WorldChange { Some(start) }`.
  - `legacy_supersede_shapes_are_classified`: `raw_seed` (read as `seed-agent`, raw seeds are private to it) (a) a superseded belief with one open row recorded before the supersession's `created-at` and nothing at it → `WorldChange { effective_at: None }`; (b) one whose only row has `recorded-from == recorded-to` → `Correction`.
  - `a_supersede_with_a_private_successor_is_hidden`: alice supersedes team belief with a private belief → bob's timeline has no event; alice's has it.
  - `a_fresh_actor_sees_a_team_retraction`: reader `"nobody"` (no agent node) sees alice's retraction of a team belief, with `retractor == "alice"` and `run_id` set.
  - `equal_stamps_page_without_drop_or_duplicate`: `raw_seed` one supersession and two retractions all with `created-at` = T, plus one at T−1s; page with `limit = 1` four times, following `next_cursor` → exactly the four events, in key order, last `has_more == false`.
  - `a_supersede_names_its_successors_run`: `run_id == Some(ctx.run_id)` of the superseding write.
- [ ] **Step 2:** `cargo nextest run -j 1 -p mem-gecko --no-default-features --test writer_reader_integration reads_timeline` → FAIL.
- [ ] **Step 3: Implement** `timeline` per the interfaces.
- [ ] **Step 4:** same command → PASS.
- [ ] **Step 5: Commit** `mem: the supersede and retract timeline`.

### Task 4: Diff read

**Files:**
- Create: `core/mem-gecko/src/reads/diff.rs`; modify `reads/mod.rs`
- Create: `core/mem-gecko/tests/writer_reader_integration/reads_diff.rs`; register in `main.rs`

**Interfaces:**
- Consumes: `rows`, `Contested::Read { known_at }` (make `Contested`/`rows` visible to `diff.rs`, already `pub(super)`), `visible_to_actor`, `per_id`.
- Produces:
  ```rust
  pub const DIFF_CAP: usize = 100;
  pub struct DiffQuery { pub from: DateTime, pub to: DateTime, pub as_of: Option<DateTime> } // caller guarantees from < to
  #[serde(rename_all = "kebab-case")] pub enum AddedCause { Learned, BecameEffective }
  #[serde(rename_all = "kebab-case")] pub enum RemovedCause { Superseded, Retracted, Expired }
  pub struct AddedBelief { #[serde(flatten)] pub row: BeliefRow, pub cause: AddedCause }
  pub struct RemovedBelief { #[serde(flatten)] pub row: BeliefRow, pub cause: RemovedCause }
  pub struct BeliefDiff { pub added: Vec<AddedBelief>, pub removed: Vec<RemovedBelief>,
                          pub added_total: u64, pub removed_total: u64, pub truncated: bool }
  pub async fn belief_diff(scope: &ReadScope<'_>, q: &DiffQuery) -> Result<BeliefDiff>
  ```
- Sides: id-only `match let $b in believed-as-of($vt, $tt); $b has concept-id $bid; {visible_to_actor("$b","d")} fetch { "id": $bid };` with `(vt,tt)` = `(from,from)`/`(to,to)`, or `(as_of,from)`/`(as_of,to)`. `added = B \ A`, `removed = A \ B`; each sorted id desc, cut to `DIFF_CAP`; `truncated` iff either was cut; totals are the uncut sizes.
- Hydrate kept ids with `rows(scope, ids, Contested::Read { known_at: Some(to) })`.
- Added cause: `Learned` iff `row.recorded_from > from`, else `BecameEffective`; `recorded_from == None` (the schema forbids it) is `EpistemicError::Storage`.
- Removed cause: one `per_id` over kept removed ids fetching every `supersession (superseded: $b)` and `retraction (retracted: $b)` `created-at` with kind; the earliest with `created_at <= to` gives `Superseded`/`Retracted`; none → `Expired`. Ties at one instant: `Superseded` (the migrations' `$sca <= $ca` rule). No successor id is fetched.
- Doc comment on `BeliefDiff`: rows are present state; `contested` is as of `to`.

- [ ] **Step 1: Write failing integration tests** in `reads_diff.rs` (writer at fixed stamps T1 < T2 < T3 < T4 via successive `writer_stamping_at`):
  - `each_cause_is_reported`: learned (asserted in window), retracted, superseded (correction) and its successor learned, expired (`valid_to` inside window, no edge), became-effective (asserted before `from` with `valid_from` inside window).
  - `a_retraction_after_to_leaves_expired`: belief expires at T2, retracted at T4; diff `(T1, T3)` → `Expired`.
  - `a_supersede_before_from_taking_effect_inside_is_superseded`: world change recorded at T0 < from with `eff` in `(from, to]` → `Superseded`.
  - `expiry_then_retraction_inside_the_window_is_retracted`.
  - `with_as_of_only_knowledge_changes`: same data, `as_of` fixed → no `Expired`, no `BecameEffective`.
  - `caps_and_exact_totals`: 105 beliefs learned in window → `added.len() == 100`, `added_total == 105`, `truncated`, `removed` empty, ids desc.
  - `a_fresh_actor_diffs_team_beliefs` and `a_hidden_belief_is_never_in_a_diff` (private belief of alice absent for bob, and not counted in totals).
- [ ] **Step 2:** `cargo nextest run -j 1 -p mem-gecko --no-default-features --test writer_reader_integration reads_diff` → FAIL.
- [ ] **Step 3: Implement** `belief_diff`.
- [ ] **Step 4:** same command → PASS.
- [ ] **Step 5: Commit** `mem: the belief diff between two recorded times`.

### Task 5: Anomaly list read

**Files:**
- Create: `core/mem-gecko/src/reads/anomalies.rs`; modify `reads/mod.rs`
- Create: `core/mem-gecko/tests/writer_reader_integration/reads_anomalies.rs`; register in `main.rs`

**Interfaces:**
- Produces:
  ```rust
  #[serde(rename_all = "kebab-case")] pub enum AnomalyStatus { Active, Resolved }
  impl AnomalyStatus { pub fn as_str(self) -> &'static str; pub fn from_str(s: &str) -> Option<Self> }
  pub struct AnomalyQuery { pub status: Option<AnomalyStatus>, pub known_at: Option<DateTime>,
                            pub limit: NonZeroUsize, pub cursor: Option<String> } // cursor = last anomaly id
  pub struct AnomalyRow { pub id: String, pub condition: Option<String>, pub created_at: Option<DateTime>,
                          pub status: AnomalyStatus, pub claims: Vec<BeliefRow>, pub run_id: Option<String> }
  pub struct AnomalyPage { pub anomalies: Vec<AnomalyRow>, pub has_more: bool, pub next_cursor: Option<String> }
  pub async fn anomaly_list(scope: &ReadScope<'_>, q: &AnomalyQuery) -> Result<AnomalyPage>
  ```
- Candidate query: `$x isa anomaly, has concept-id $xid;` + cursor `$xid < $cursor;` + a shown gate over the **union** of the hub's contradictions, the same predicate the page detail uses: `not { not { $ca isa contradiction, links (hub: $x, claim: $c1); $cb isa contradiction, links (hub: $x, claim: $c2); not { $c1 is $c2; }; <both visible>; }; };` (each of `$ca`, `$cb` dated `created-at <= $kt` when `known_at`), + for a `status` filter the same double-negation gate with both claims holding (`true == holds-at($c, $now)`, or `true == held-as-of($c, $kt, $kt)`), negated for `Resolved`; `sort $xid desc; limit {limit+1};`.
- Page detail: one `per_id` over the page's ids fetching `condition`, each (dated) contradiction's visible claims with `created-at`, and the hub's `source-link` → `doc-run` `run-id`; one holds read per claim set (same predicate as the gate) to set `status`; claims sorted id asc, deduped; `created_at` = earliest dated; `rows(scope, claim_ids, Contested::Skip)` then `contested = true` on each.
- Doc comment on `AnomalyRow`: claim rows are present state.

- [ ] **Step 1: Write failing integration tests**:
  - `an_anomaly_needs_two_visible_claims`: contest (team, private-of-alice) → bob sees nothing; contest (team, team, private-of-alice) → bob sees it with two claims.
  - `status_comes_from_intervals`: contest A,B; supersede A as a world change with `eff` after now → still `Active`; contest C,D where D has `valid_to` before now → `Resolved`; `status=resolved` returns only the latter.
  - `known_at_excludes_later_and_undated_contradictions`: seed a contradiction with no `created-at` and one after `known_at` → neither listed; a hub with a dated C1 ≤ `known_at` and a later C2 → claims from C1 only; a hub with one visible claim in each of two dated contradictions is shown (union) and its status agrees with `?status=`.
  - `a_six_claim_anomaly_takes_one_row`: one six-claim anomaly and two two-claim ones, `limit = 2` → two rows, `has_more`, the cursor page returns the third.
  - `a_fresh_actor_sees_a_team_anomaly` with `run_id` set.
- [ ] **Step 2:** `cargo nextest run -j 1 -p mem-gecko --no-default-features --test writer_reader_integration reads_anomalies` → FAIL.
- [ ] **Step 3: Implement** `anomaly_list`.
- [ ] **Step 4:** same command → PASS; also run the whole `writer_reader_integration` binary once.
- [ ] **Step 5: Commit** `mem: the anomaly queue with interval-derived status`.

### Task 6: Runtime ops

**Files:**
- Create: `gecko-runtime/src/ops/audit.rs`; modify `ops/mod.rs`, `lib.rs` (re-exports; extend `server_and_read_ops_never_assemble_extensions` with the three ops)
- Create: `gecko-runtime/tests/audit_test.rs` (copy `runs_test.rs`'s `unique`, `shared`, `Cleanup`, `runtime_at`, `raw_db` helpers)

**Interfaces:**
- Consumes: Tasks 1–5.
- Produces (`pub`, re-exported from `gecko_runtime`):
  ```rust
  pub const MAX_AUDIT_PAGE: usize = 100;  pub const DEFAULT_AUDIT_PAGE: usize = 25;
  pub struct TimelineOpts { pub limit: Option<NonZeroUsize>, pub cursor: Option<String> }
  pub struct TimelineOutcome { database, actor, #[serde(flatten)] page: TimelinePage, note }
  pub struct DiffOpts { pub from: DateTime<Utc>, pub to: DateTime<Utc>, pub as_of: Option<DateTime<Utc>> }
  pub struct DiffOutcome { database, actor, #[serde(flatten)] diff: BeliefDiff, note }
  pub struct AnomalyListOpts { pub status: Option<AnomalyStatus>, pub known_at: Option<DateTime<Utc>>, pub limit: Option<NonZeroUsize>, pub cursor: Option<String> }
  pub struct AnomalyListOutcome { database, actor, #[serde(flatten)] page: AnomalyPage, note }
  ```
  Decided here: outcomes flatten their page/diff and diff entries flatten their `BeliefRow` (precedent `RunListOutcome`, `BeliefCard`), so the wire has no `page`/`diff`/`row` wrapper the spec's §5 sketches show; the spec's `AnomalyOutcome` is named `AnomalyListOutcome` to match `RunListOutcome`/`BeliefListOutcome`. mem-gecko's `TimelinePage` is re-exported as is; `memory_timeline` seals its `next_cursor` in place.
  ```rust
  impl Database {
      pub async fn memory_timeline(&self, o: TimelineOpts) -> Result<TimelineOutcome, RuntimeError>;
      pub async fn memory_diff(&self, o: DiffOpts) -> Result<DiffOutcome, RuntimeError>;
      pub async fn anomaly_list(&self, o: AnomalyListOpts) -> Result<AnomalyListOutcome, RuntimeError>;
  }
  ```
- Order in each op (as `run_list`): validate (`limit` via `at_most("limit", …, MAX_AUDIT_PAGE)`, `cursor` `non_blank`, `from > to` → `InvalidInput { field: "to", message: "to must not be before from" }`), open the cursor (timeline: `TimelineKey::decode` of the opened UTF-8, failure → `cursor`; anomalies: UTF-8 id; filters `[status, known_at.to_rfc3339()]`), `ConceptAttrs::read` (no belief tier → empty, `note: None`; no `belief_validity` → empty, `note: Some(PRE_BITEMPORAL_NOTE)`), `from == to` → empty diff with no read, snapshot, read, seal `next_cursor`.

- [ ] **Step 1: Write failing tests** in `audit_test.rs`:
  - `audit_reads_answer_as_view_as`: alice derives beliefs (always private), the test flips some to team with `raw_write` (`match $b isa belief, has concept-id $id; $o isa ownership, links (owned: $b); update $o has visibility "team";`, values as in `runs_test.rs:189-200`), supersedes and retracts, contests two team beliefs; `as_actor(&db, "bob")` (the helper in `runs_test.rs`) sees only the team events/anomaly.
  - `bad_inputs_are_refused_before_io` (on `runtime_at("127.0.0.1:1")`, as `runs_test.rs:268-272`): `limit 101` → `limit`; blank cursor → `cursor`; forged cursor → `cursor`; `from > to` → `to`.
  - `no_memory_schema_gives_empty_results` and `a_pre_bitemporal_schema_gives_the_note` (use `raw_db` with `CORE_SCHEMA` only / with `fixtures/mem_types_pre_bitemporal.tql` + `fixtures/mem_functions_pre_bitemporal.tql`, as `runs_test.rs:229-236`).
  - `a_timeline_cursor_is_refused_on_anomalies` and `an_anomaly_cursor_is_bound_to_its_filters` (status changed → `cursor`).
  - `timeline_pages_follow_sealed_cursors`: three events, `limit 1`, cursors are hex and contain no belief id.
  - `server_and_read_ops_never_assemble_extensions` extended (lib test).
- [ ] **Step 2:** `cargo nextest run -j 1 -p gecko-runtime --no-default-features --test audit_test` → FAIL.
- [ ] **Step 3: Implement** the ops.
- [ ] **Step 4:** same command, plus `cargo nextest run -p gecko-runtime --no-default-features --lib` → PASS.
- [ ] **Step 5: Commit** `runtime: timeline, diff and anomaly reads`.

### Task 7: Server routes, OpenAPI, docs

**Files:**
- Create: `gecko-server/src/routes/memory_audit.rs`; modify `gecko-server/src/routes/mod.rs` (`let r = memory_audit::routes(r);`)
- Modify: `gecko-server/src/openapi/contract_tests.rs` (`every_response_schema_has_a_fixture` needs one per reachable component: `TimelineOutcome`, `TimelinePage`, `TimelineEvent` (both kinds), `SupersedeEffect` (both modes), `DiffOutcome`, `BeliefDiff`, `AddedBelief`, `RemovedBelief`, `AddedCause`, `RemovedCause` (every variant), `AnomalyListOutcome`, `AnomalyPage`, `AnomalyRow`, `AnomalyStatus` (both); pattern of `RunRow`/`ConceptStatus`)
- Regenerate: `gecko-server/openapi.json` (`just openapi`)
- Create: `gecko-server/tests/audit_routes_test.rs`
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/OWED-WORK-LEDGER.md`

**Interfaces:**
- Consumes: Task 6 ops and types.
- Produces routes (tag `memory`, errors `READ_ERRORS`, extractor `ReadDb`):
  - `GET /api/v0/db/{db}/memory/timeline` id `memoryTimeline`, query `TimelineQuery { limit: Option<NonZeroUsize>, cursor: Option<String> }`.
  - `GET /api/v0/db/{db}/memory/diff` id `memoryDiff`, query `DiffQuery { from: DateTime<Utc>, to: DateTime<Utc>, as_of: Option<DateTime<Utc>> }`.
  - `GET /api/v0/db/{db}/memory/anomalies` id `listAnomalies`, query `AnomalyListQuery { status: Option<AnomalyStatus> (kebab), known_at: Option<DateTime<Utc>>, limit, cursor }`.
  Each field carries a one-line doc comment (it becomes the parameter description).

- [ ] **Step 1: Write failing tests** in `audit_routes_test.rs` (pattern of `runs_routes_test.rs`): `audit_routes_serve_and_accept_view_as` (200 on all three, `view_as=bob` hides alice's private event); `diff_from_after_to_is_400_naming_to`; `diff_without_from_is_400`; `unknown_status_is_400`; `cursors_page_over_http`. Add the contract fixtures.
- [ ] **Step 2:** `cargo nextest run -j 1 -p gecko-server --no-default-features --features cyber` → the new route and fixture tests FAIL (the drift test fails only once routes exist without a regenerated `openapi.json`).
- [ ] **Step 3: Implement** the routes; run `just openapi`.
- [ ] **Step 4:** same command → PASS.
- [ ] **Step 5: Docs.** `KNOWN-LIMITATIONS.md`, new "Audit reads" entry: timeline axis is recorded time (the 2026-11-28 UI specs' world-time wording predates BT); hidden-successor corollary; legacy supersedes may show `effective_at: null` and a legacy superseded-before-it-started one shows as a correction; a supersede's `run_id` is the superseding belief's run; diff and anomaly claim rows are present state; a diff `to` after now projects world time forward; anomaly status semantics and `known_at` only. Ledger: move N28b to Landed naming the spec and the pinning tests from Tasks 3–7; update the header's reconciled line.
- [ ] **Step 6: Full CI set:**
  ```bash
  cargo nextest run -j 1 --workspace --exclude js-sandbox --no-default-features --features cyber
  cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings
  cargo clippy -p gecko-mcp --no-default-features --features stdio,cyber --all-targets -- -D warnings
  cargo fmt --all -- --check
  ```
  Expected: all green.
- [ ] **Step 7: Commit** (named paths only) `server: timeline, diff and anomaly routes`.
