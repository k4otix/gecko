# N32: epistemic memory bug fixes and visibility/bitemporal deduplication

Ledger row: **N32** in `docs/refactor/OWED-WORK-LEDGER.md`. Policy: **D-ALPHA** (no schema
or database layout is locked; schema changes rebuild databases, no migrations or shims).

## Intent

Fix six confirmed correctness bugs in `core/mem-gecko` before Stage 4, and collapse the
duplicated visibility and bitemporal code paths that let several of them happen. N38's
differential oracle must later be able to catch every one of these bugs; N32 ships each
fix with a regression test watched failing first.

## Goals

1. `assert_belief` writes the entrenchment tier the caller asked for, within a ceiling set
   by the derivation method.
2. The timeline reports a supersede's effect exactly, from what the write recorded.
3. A fresh actor (no `agent` node) sees `team`/`shared` beliefs on every read path, and a
   refused supersede/retract is worded by its real cause.
4. Present-state identity resolution (`canonical_entity`) agrees with `holds-at` at now.
5. A zero-chunk recall does no I/O and records nothing.
6. Index-seeded recall gates every candidate in one snapshot, in one round trip, with a
   deterministic order.
7. One visibility rule, one bitemporal point dispatch.

## Non-goals

- Cross-process clock step-back guards on `assert_belief`/`contest`/`rests_on` (N38/N39).
- The N37 property matrix for entrenchment × method × policy (N37 pins the rule set here).
- Any change to `ContextBudget::max_chunks`'s type (stays `usize`; outer boundaries
  already enforce `>= 1`).
- Migrations of existing databases (D-ALPHA: rebuild).

## Anti-goals

- No fallback that turns a bad stored combination into a default (`supersession-mode`
  without `effective-at` is a `Storage` error, never `effective_at: None`).
- No visibility read that requires an `agent` node to exist, and no write that creates
  one before a check.
- No regression of the inlined-scan performance documented in `TYPEDB-NOTES.md`
  (`believed-at`/`believed-as-of` keep their inlined windows).

## Constraints

- `mem-gecko` has no production dependency on `gecko-engine`; `TransactionReader` is out
  of reach. `GraphReader::read_rows` (one transaction, one `query_with_rows`, in
  `RouterGraphStore`) is the single-snapshot batch; it promises no row order and wants
  distinct rows.
- TypeQL 3.15 has no `now()`; every time-gated function takes `$now`/`$t`.
- `WriteStamper::stamp` strictly increases within a process (+1µs). Equal recorded stamps
  arise only across stampers (other processes, or tests with separate stampers on one
  clock tick).
- `@doc` on every new schema type/attribute/function; all TQL parameterized.
- Frozen fixture `core/mem-gecko/tests/fixtures/closure_canonical_ref.tql` is not edited.

## Approaches considered

**Timeline effect (bug 2).** (A) Fix `supersede_effect`'s Case 1 by requiring
`recorded_to.is_none()`, keeping effects reverse-engineered from interval rows. (B) Store
`supersession-mode` and `effective-at` on `supersession` at write time and read them
back. **Chosen: B.** Under D-ALPHA the schema change is free; it deletes
`supersede_effect`, the second `interval_rows` round trip in `timeline`, and the whole
class of reverse-engineering bugs, and makes "world change with unknown time"
unrepresentable. N28b chose A only because the schema was locked then.

**Assert entrenchment ceiling (bug 1).** (a) The requested tier may not rank above the
method's tier; (b) any tier up to the write policy's cap, as `supersede` allows.
**Chosen: (a), with `HumanAssertion` allowed up to `axiom`** (the user's pick): an LLM
synthesis claiming `tool-derived` would block later LLM revisions as if a tool backed it,
breaking invariant 7's tie between provenance and defeasibility. `HumanAssertion` is
already refused under `WritePolicy::Agent`, and `axiom` exceeds the agent cap, so agents
can never promote.

**Visibility single source.** (1) The Rust clause emits `true == visible-to(...)` so the
schema function is the only rule; (2) the Rust clause stays inlined (`not { not { … } }`)
for scan performance, and the schema function exists for `gate`, pinned equal by a live
parity test. **Chosen: 2** (my call): inlined clauses are the documented fast path for
scans, and a parity test gives the same guarantee.

**Recall snapshot (bug 6).** (i) Open a `TransactionReader` — not reachable from
mem-gecko; (ii) `read_rows` over the deduplicated candidate ids. **Chosen: ii.**

## Design

### Bug 1 — entrenchment honored, with a ceiling

- `precheck_assert` resolves the effective tier once:
  `draft.entrenchment.unwrap_or(Entrenchment::for_method(method))`, and returns it in a
  small validated value (e.g. `CheckedAssert { entrenchment, valid_from }`) that
  `belief_ops` consumes. `belief_ops` never recomputes the tier.
- Ceiling: `Entrenchment::Axiom` for `HumanAssertion`, else `for_method(method)`. A
  requested tier above the ceiling is `EntrenchmentViolation` (same variant as
  `check_tier`). Lower tiers are allowed.
- `check_tier(effective)` still applies (agent cap).
- Confidence: refuse `confidence == 1.0` when `method.probabilistic()` **or** the effective
  tier is `Llm` (so `HumanAssertion` downgraded to `llm` at 1.0 is refused, as supersede
  refuses it).
- `tql::insert_belief_ops` takes `Entrenchment`, not `&str`; `tql::entrenchment_for` is
  deleted; `supersede`'s `new_entrenchment == Entrenchment::Llm.as_str()` string
  comparison becomes a typed comparison. Supersede's "inherit the old tier as stored"
  path parses the stored string to `Entrenchment`; an unparseable stored tier falls back
  to `Inferred` as today (it is ranked least).
- `BoundEdgeWriter::assert_belief_with_edges` goes through `belief_ops` and is covered.
- Doc comment on `BeliefDraft::entrenchment` (`gecko-extension-api/src/epistemic.rs`)
  states the ceiling rule.

### Bug 2 — supersede mode stored on `supersession`

Schema (`mem_types.tql`):

- `attribute supersession-mode @doc(…), value string @values("world-change", "correction");`
- `supersession owns supersession-mode @card(1), owns effective-at @card(0..1)` — reuse a
  datetime attribute named `effective-at` (new, with `@doc`), present iff mode is
  `world-change`.

Write (`writer/beliefs.rs`, `tql::supersession_ops`):

- Replace the `window: SupersessionWindow` + `applied: SupersedeMode` pair with one
  resolved enum passed to `supersession_ops`, e.g.
  `Resolved::WorldChange { eff }` / `Resolved::Correction { inherit }` (a world change
  whose pre-read finds no row starting before `eff` resolves to `Correction` with
  `inherit = false` and closes every row, as `applied` does today). Mode, `effective-at`,
  the link guard and the interval ops all derive from it.
- The link op proves the resolution in the transaction. Both branches of a requested
  world change keep `holds-at($o, $eff)` (my call: a world change at a time the belief
  never held stays refused with `Refusal::Window`, as today). `WorldChange { eff }` also
  requires an open row of `$o` with `valid-from < $eff`; a world change downgraded to a
  correction (`Resolved::Correction { inherit: false, downgraded_from: Some(eff) }` or
  similar) requires that no open row of `$o` has `valid-from < $eff`. A requested
  correction adds no row guard. Each row guard is an existence check wrapped as
  `not { not { … }; };` (`TYPEDB-NOTES.md`), never a bare match: a multi-interval belief
  with several open rows before `$eff` would otherwise yield several rows and fail
  `expecting(1)`. A mismatch with the pre-read matches no row and rolls back, so the
  stored mode can never disagree with the rows.
- Refusal wording for that race (my call): `refusal_reason` re-reads the old belief's
  current rows and re-resolves; when the resolution differs from the one written, the
  refusal is a new `Refusal::ConcurrentChange` ("… changed while this supersede was
  written; retry"), checked after the not-visible/not-current/window causes and before
  `ClockSkew`. A test drives it by resolving against a stale pre-read (e.g. a
  `GraphStore` wrapper that returns a stale `current_rows` reply).
- Every raw `supersession (…)` seed in tests gains `has supersession-mode`.
- `BELIEF_ATTRS` in `gecko-bin/tests/no_drag_test.rs` gains `supersession-mode` and
  `effective-at`.

Read (`reads/timeline.rs`):

- The supersede query fetches `supersession-mode` and `effective-at`; `interval_rows` and
  `supersede_effect` are deleted. `SupersedeEffect::WorldChange { effective_at: DateTime }`
  (no `Option`). An impossible stored combination (world-change without `effective-at`,
  correction with one, unknown mode) is `EpistemicError::Storage`.
- `legacy_supersede_shapes_are_classified` is deleted; `just openapi` regenerates
  `gecko-server/openapi.json`; the contract test that pins the effect shape is updated.
- Regression test (watched failing on main first): a bounded belief (`valid_to` set)
  asserted, then corrected at the **same recorded stamp** by a second writer handle
  (`writer_stamping_at(t)` twice, as in `interval_reads.rs`), read back as `Correction`.
  One writer would stamp `T` and `T + 1µs` and never reach main's Case 1.

### Bug 3 — fresh-actor visibility, one rule

- The canonical rule is `gecko_extension_api::visibility::visible_to_actor` (inlined,
  `not { not { … } }`, binds the actor id string). Every Rust-built read **and** write
  match in `tql.rs` uses it: `VISIBLE_TO_AID` and `visible_item_clause` are deleted, and
  no query binds `$ag isa agent` to check visibility. Writes still bind `$ag` where they
  insert an `ownership` (after `ensure_agent` in the same batch); the check itself never
  depends on it.
- Schema: `visible-to($n: memory-item, $aid: string)`,
  `gate($n: belief, $aid: string, $now: datetime)`,
  `select-for-context($aid: string, $now: datetime)` — bodies match the Rust rule; `@doc`s
  updated. `visible-to` is used only by `gate`; the Rust reads do not call it.
- Affected reads (at least): `believed_at_chunks_read`, `believed_as_of_chunks_read`,
  `visible_belief_state_read`, `current_rows_read` (also fixes its duplicate rows),
  `visible_successor_read`, `knowledge_diff_read`, `gated_candidate_read`,
  `read_entrenchment_read`, the `select-for-context` read, the derivation/retrieval
  evidence matches, and `supersession_ops`' link op. The builder greps for every
  `isa agent` and `visible-to(` in `core/mem-gecko/src` and converts each visibility use.
- Parity test (Tier 2, live TypeDB): for a set of items × visibilities × actors (owner,
  other existing agent, fresh actor), `visible_to_actor` and `visible-to` agree.
- Flip `as_of_recall_for_an_actor_with_no_history_is_empty` to assert the shared belief
  is visible; drop the agent-seeding workaround in `gate_visibility.rs`; update
  `KNOWN-LIMITATIONS.md`'s fresh-actor note. Add fresh-actor tests for diff, as-of recall,
  present recall, and for `refusal_reason` after a rolled-back supersede and retract
  (reason must be the real cause, not `NotCurrent`).

### Bug 4 — identity resolution follows `holds-at`

- Delete `canonical-entity`/`canonical-step` from `mem_functions.tql`.
  `MemWriter::canonical_entity(rec)` reads `canonical-entity-at(rec, now)` with `now` from
  the writer's clock. (The timestamp variants already gate on `holds-at`.)
- Update `closure_functions_test.rs` to check `canonical-entity-at` (already in the frozen
  fixture), `schema_acceptance_test.rs`, `fixture_functions.rs`, `gecko-bin/tests/schema_probe_w3.rs`
  (`SHIPPED_CANONICAL_STEP`) and `lib.rs`'s schema-contains assertion.
- Regression test: a resolution superseded by a future-effective world change still
  resolves through `canonical_entity` before `eff`.
- `held-since`/`held-since-as-of`: not a bug under OP-7 (at most one current row contains
  `$vt`). Add `sort $start asc;` before `return first $start;` for determinism if TypeDB
  3.15 accepts it in a function body; if not, leave it with a comment. Never `max` (its
  optional return breaks `let … in` callers).

### Bug 5 — zero-chunk recall

- `MemWriter::recall` returns `Ok(vec![])` when `budget.max_chunks == 0`, before any of the
  three paths (indexed, fallback, as-of). Regression test with a counting `GraphStore`
  mock: zero reads, zero writes.

### Bug 6 — one-snapshot, deterministic indexed recall

- Deduplicate ANN candidate ids, then one `read_rows` over `gated_candidate_read`'s query
  with one `given` row per candidate; the query fetches `"id"` so rows map back to
  similarity. Delete `fetch_gated`, `RECALL_FETCH_CONCURRENCY` and the stream fan-out.
- Order: rank (decayed activation) desc, then similarity desc, then id asc
  (`total_cmp`). `recall_fallback`: rank desc, then id asc.
- Sort and truncate to `budget.max_chunks` **before** `record_retrieval`, so the
  `retrieval-event` and the run scratch record only returned chunks (`record_retrieval`'s
  doc comment says so).
- Mock `read_reply` in `writer/tests.rs` includes `"id"`.

### `BitemporalPoint` reuse

- The duplicated `(as_of, known_at)` dispatch in `reads/list.rs`, `writer/reader.rs`
  (`recall`), and `reads/diff.rs` goes through `BitemporalPoint::resolve` — only when
  `as_of` or `known_at` is set. In `list.rs`, `(None, None)` means no temporal filter (all
  beliefs, retracted and expired included) and must stay distinct from
  `BitemporalPoint::Present`; Rust-built
  interval clauses use `BitemporalPoint::held_at_clause`/`recorded_by_clause` where they
  match. `believed-at`/`believed-as-of` keep their inlined schema windows.

### `skew_guard`

Unchanged: equal recorded stamps pass. They occur only across stampers on one clock tick,
and refusing them would turn same-tick cross-process writes into false skew errors. A
zero-width `[T, T)` system row it permits is invisible to half-open reads. Cross-process
step-back guards are N38/N39.

## Left to the builder

- Exact names of the resolved supersede enum and `CheckedAssert`.
- Whether `effective-at` is a new attribute or an existing datetime attribute reused
  (new is the default; reuse only if one already means exactly this).
- Test file placement within `tests/writer_reader_integration/`.
- Commit split (one commit per bug is the expected shape).

## Done when

All six bugs have regression tests watched failing first; fresh actors see consistent
visibility and refusal reasons on every path; `recall_indexed` is single-snapshot with a
deterministic order; zero-chunk recall does no I/O; CI's candle-free suites, clippy and
fmt pass, and `just test-it` passes against a live TypeDB; `openapi.json` is regenerated;
the ledger row is closed.
