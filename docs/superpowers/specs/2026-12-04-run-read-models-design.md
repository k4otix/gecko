# Run read models: the Activity Log and the Run Page (N28a)

Full design. Ledger row: N28 in
[`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md), split here into **N28a** (runs,
this doc) and **N28b** (the as-of timeline with its diff, and the anomaly queue), which is
read-only and designed after N28a lands. It extends the `gecko-server` v0 design,
[`2026-12-03-gecko-server-design.md`](./2026-12-03-gecko-server-design.md), and the belief read
models, [`2026-12-02-belief-read-models-design.md`](./2026-12-02-belief-read-models-design.md)
(N22), whose visibility rule, `ReadScope` and single-snapshot reader it uses unchanged.

## 1. Intent

Studio's Activity Log and Run Page (Stage 4, UI design §"First-Class Run Page") let a person
click any `run_id` badge (on a claim, a verdict, a retraction, a playbook result) and see
everything that run did to memory: what it recalled, what it observed, which beliefs it
derived, superseded and retracted, the assumptions it declared and the contradictions it
raised. Today a `doc-run` holds only its `run-id`, so the graph cannot say when a run
happened, who ran it, or what it ran; and runs that only retract or only declare `rests-on`
carry no kind at all, because those writes link the run through a role, not a `source-link`.

N28a records those facts on `doc-run` when a run first writes, and serves two reads.

Done when `GET /api/v0/db/{db}/runs` and `GET /api/v0/db/{db}/runs/{run_id}` are served, are in
`openapi.json` (drift test green), are covered by runtime and HTTP integration tests against
live TypeDB, answer on a database whose schema predates N28a, and every memory write records
its run's facts.

## 2. Goals, non-goals, anti-goals

**Goals**

- Record, on the run's `doc-run`, the actor, the kind of run, the concept a playbook run
  executed, and the set of tools an MCP session called.
- List runs newest first, a page at a time, filtered by actor, kind and concept.
- Open one run with everything it wrote, as the reader is allowed to see it.

**Non-goals**

- **Run outcomes.** Duration, args, `console.log` output, the result and the error of a
  playbook run are not stored; they live in the server's job record for about an hour.
  Studio shows them from the job when it still has it.
- **Runs that wrote nothing.** A `doc-run` is created by a run's first memory write, as
  today. A read-only or failed-before-writing playbook run, a read-only MCP session and a
  temporal recall have no `doc-run`; `GET /runs/{run_id}` answers `404` for them. (Decided:
  creating it eagerly would give an empty page that does not even say the run failed, would
  make a read-only playbook write, and would break one on an unmigrated schema.)
- **Inferring facts for older runs.** A run written before N28a shows `null` actor, kind and
  concept, and no filter matches it on those fields (§5.4).
- **Time-range filters** on `/runs`, and a change token for the Activity Log. Studio
  refreshes `/runs` on navigation. Both are additive later.
- The timeline, the diff and the anomaly queue (N28b). MCP tools or CLI subcommands for these
  reads.
- Recording the run on a `supersession` edge, or fixing `contest`'s private anomaly ownership.
- `record_prediction`, which writes no `doc-run`: it is on no production path (ledger M2) and
  the sandbox does not reach it. It gets run facts when M2 reopens.

**Anti-goals**

- Telling "this run does not exist" apart from "this run wrote nothing you can see" (N22).
- A count, a flag or a field that reflects an item the reader cannot see.
- A run's concept link that sync can delete, or that retires a playbook concept on sync.
- A memory write failing, or being misclassified, because its batch gained ops.
- Either read assembling extensions (`server_and_read_ops_never_assemble_extensions`).
- A page torn across a concurrent write: each read runs over one read transaction.

## 3. Constraints

- All TQL is parameterized; only validated integer limits are inlined.
- Response types live in `gecko-runtime` (`schemars` behind `schema`); the server adds none.
  `just openapi` regenerates `openapi.json`, committed with the routes.
- Visibility uses `visible_to_actor` (the read-only `VISIBLE_TO_AID` fragment), never a
  `$ag isa agent` binding, so a fresh actor with no `agent` node still sees team and shared
  items.
- A schema change is a define plus, where needed, a `MEM_MIGRATIONS` entry that
  `check_migrations` accepts; the upgrade tests from every historical vintage stay green.
- The banned-label guard `shipped_mem_schema_declares_no_diet_labels` lists `tool-name`; no
  new label may collide with it.

## 4. Approaches

- **(1) Record run facts on `doc-run`; take the start time from the run id.** Chosen. Each
  write records the actor, the kind, the concept (as a string) and the tool on its run, once.
  A run id is a ULID, which carries its mint time to the millisecond, so `started_at` and the
  newest-first order come from the id for every run, old ones included, with no backfill.
- **(2) As (1), plus a stored start time and a migration that backfills old runs.** Rejected:
  the backfill needs a new entity-attribute form in `check_migrations` and must assemble a
  time from five sources (`recorded-from`, `ingest-time`, two `created-at`s, and a
  contradiction `created-at` that pre-BT rows lack), for almost nothing the id doesn't give.
- **(3) Read-only, no schema change.** Rejected: it cannot answer `?concept_id=` (the concept
  never reaches the graph), and retraction-only and `rests-on`-only runs have no kind.

## 5. Design

### 5.1 Schema

`mem_types.tql` gains four attributes and their ownership on `doc-run`:

```
attribute run-actor value string;    # the run's actor id
attribute run-kind value string;     # origin kind; open set (invariant 9), not @values
attribute run-concept value string;  # a concept id, as a string, never a relation
attribute run-tool value string;     # a tool an MCP session called

doc-run owns run-actor @card(0..1),
        owns run-kind @card(0..1),
        owns run-concept @card(0..1),
        owns run-tool @card(0..);
```

Each gets a one-sentence `@doc`. `doc-run` keeps its unused `owns event-time @card(0..1)`, so
no `undefine owns` migration is needed.

Dedicated labels, not `agent-id` / `origin-kind` / `concept-id`: reusing a label that other
types already own would make the older-schema probe pass on a pre-N28a database and the read
fail with `[QUA8]` (§5.5); and `concept-id` on `doc-run` would make it look like an
`okf-concept` key. *(My call, from the review.)*

The concept is a string, not a relation to `concept`, because `doc-run` is not a
`memory-item`: a relation from it is outside the belief-tier surface, so sync's concept GC and
retirement would delete it silently when the playbook leaves its bundle. A string survives
renames and removals, never retires a playbook, and keeps `GET /concept`'s `linked_beliefs`
scoped to belief-tier edges. The Run Page joins the concept by id when it still exists (§5.4).
Tests that build `ExecutableDoc { concept_id }` with no concept in the graph keep working.

`doc-run`'s `@doc` ("A single execution run of a playbook code block…") is stale: runs are
also MCP sessions and manual HTTP writes. It is rewritten, with one `undefine @doc from
doc-run;` entry in `MEM_MIGRATIONS`, verified by
`previous_release_upgrades_to_the_shipped_schema` and
`tightened_schema_applies_to_a_populated_database`. *(My call; CLAUDE.md requires `@doc` to
describe the type as it is.)*

### 5.2 Recording the facts

`ensure_run` stays the single `put $run isa doc-run, has run-id == $rid;` it is today. Each
write batch that calls it also gets **stamp ops appended at the end of the batch**:

| Fact | Written | Rule |
|---|---|---|
| `run-actor` | every batch | written when absent; a run never changes actor |
| `run-kind` | every batch | written when absent, from `origin_kind(&ctx.source)` |
| `run-concept` | `ExecutableDoc` only | written when absent |
| `run-tool` | `Tool` only | added when that value is not yet owned |

"Written when absent" is a match on the run with `not { $run has run-actor $_; }` and an
insert, so it matches zero or one row and needs no `expecting`. A `put` of the whole run
pattern is not used: the second call of a session would fail to match it and insert a second
`doc-run` with the same `@key`.

A run whose source changes kind within one run is not produced today (a session is one kind:
`Tool` for MCP, `Manual` for an HTTP request, `ExecutableDoc` for a playbook); if it were, the
first kind wins. `Sync { bundle }` is handled like the others (`run-kind` `sync`); nothing
constructs it in production.

Appending moves the end of the batch, and four writers locate their `expecting(1)` link op by
position: `retract` through the constant `RETRACTION_LINK_OP`, and `contest`, `rests_on` and
`resolve_prediction` as `ops.len() - 1` (`core/mem-gecko/src/writer/beliefs.rs`). Each of
their builders (`retraction_ops`, `contest_ops`, `rests_on_ops`, `resolve_prediction_ops`)
returns its link-op index with its ops, as `BeliefOps` already does, and the constant and the
`len() - 1` lookups go. A test per writer pins that a refused write is still classified by
its link op (`name_missing_ids`, the missing-prediction rewrite, the retract refusal).

On a database whose schema predates N28a, the stamp ops name labels it lacks, so **every
memory write fails until `schema-init` (or a sync, which applies the schema first) runs**, as
with BT. That includes a present-state recall, which writes a retrieval-event, over HTTP, MCP
and in playbooks; the failure is TypeDB's storage error. `KNOWN-LIMITATIONS.md` says so.
(Decided: the writer does not probe the schema and skip the stamps. `MemWriter` is built per
call, so a probe would cost a read transaction on every write, and a cached answer above it
would go stale when `schema-init` runs from another process.) Reads do not fail (§5.5).

### 5.3 Visibility of a run and of its items

A run's page shows the items below, each under its own rule. The rules are the ones N22's
card and provenance already apply, so a reader sees the same thing on a run page as on a
belief card.

| Section | An item is shown when |
|---|---|
| beliefs | the belief, `source-link`ed to the run, is `visible-to` the reader |
| episodes | the episode (not a retrieval-event), `source-link`ed to the run, is visible |
| retrievals | the reader owns the retrieval-event, or it `informs-synthesis` a belief visible to the reader; `surfaced` lists only visible items; `candidate_count` only for its owner; no retrieval id is returned |
| superseded | a belief of the run supersedes it, and both are visible |
| retracted | a `retraction` with `run: $run` whose retracted belief is visible |
| rests-on | a `rests-on` with `run: $run` whose resting item is visible and at least one of whose assumptions is visible; only visible assumptions are listed |
| contradictions | an anomaly `source-link`ed to the run with at least two visible claims; only visible claims are listed |

The contradiction rule does not read the anomaly's own ownership: `contest` writes it private
to its author, while `contested` on the belief list counts visible peer claims. Gating on the
hub would show Bob `contested: true` in the list and nothing here.

**A run is visible to the reader iff at least one section has an item.** Otherwise it is absent
from `/runs` and `GET /runs/{run_id}` answers `404 NOT_FOUND`, exactly as for an id that never
existed. The run's own facts (actor, kind, concept, tools) are shown only on a visible run;
they say no more than the owners already shown on its beliefs.

### 5.4 Reads

Both reads live in `mem-gecko::reads` (a new `runs` module beside `list`, `card` and
`provenance`), take a `ReadScope`, and are exposed by `gecko-runtime` ops on `Database`, which
open one `TransactionReader` per call and accept `view_as` as the belief reads do.

**`GET /api/v0/db/{db}/runs`**: one page of runs, newest first.

- Query: `actor`, `kind`, `concept_id`, `limit` (default 25, at most 100), `cursor`.
- Order and paging: `run-id` descending with `$rid < $cursor`, as the belief list pages by
  id. A ULID sorts by its time. Non-ULID ids (test fixtures such as `legacy-run`) are
  lowercase and sort above every ULID; `KNOWN-LIMITATIONS.md` notes it.
- **Scan bound and sealed cursors (added after the final review).** The list reads run ids
  100 at a time and stops after ten batches; a page cut short there is returned as is,
  possibly empty, with `has_more: true` and a cursor resuming below the last run read. Every
  `next_cursor` is that position sealed with AES-256-GCM under a key the runtime draws on
  first use and a random nonce, with the database, the reader and the filters as
  associated data, so a cursor names no run, and one that is altered, raw, replayed for
  another database, reader or filter, or from before a restart is a `400` on `cursor`
  before any read.
- Filters match the **stored** facts only; a run written before N28a matches none of them.
- Each row: `run_id`, `started_at` (from the ULID; `null` for a non-ULID id), `actor`, `kind`,
  `concept_id`, `tools` (sorted), and per-section counts of the items the reader can see.
  `started_at` is when the run id was minted: for an MCP session, when the session opened,
  which can be long before its writes.
- Page: `{ database, actor, runs, has_more, next_cursor, note }`; `actor` is the reader
  (`view_as` or the configured actor), as on the N22 and N27 DTOs, and `note` is set only by
  §5.5. The single read carries the same `database`, `actor` and `note`, with the run under
  `run` (nested, since the run's own `actor` would collide with the reader's).
- Validation before any I/O, each a `400 INVALID_INPUT` naming the field: `actor` parsed by
  `ActorName::try_from` (as the belief list's `owner`); a blank `kind`, `concept_id` or
  `cursor`; `limit` over 100.

`kind` is the raw stored string; the response carries it as a string, not an enum, since
`origin-kind` is an open set (invariant 9).

**`GET /api/v0/db/{db}/runs/{run_id}`**: one run.

- The row's fields, plus `concept` when `run-concept` is recorded: `{ id, status, title,
  retired_at }`, where `status` is `live`, `retired` (it has `retired-at`) or `missing` (no
  concept with that id is in the graph; `title` and `retired_at` are then absent), so Studio
  knows whether the concept link resolves.
- The seven sections of §5.3, each `{ items, has_more }`, at most 100 items. The count on the
  `/runs` row is the uncapped visible count. Rows, with their order *(my call)*:

| Section | Row | Order |
|---|---|---|
| beliefs | the belief list's `BeliefRow`, plus its domain edges (N22 §3.5), read for all of the section's beliefs together rather than once per belief | id desc |
| episodes | `id`, `title`, `event_time`, `ingest_time` | id desc |
| retrievals | `event_time`, `method`, `surfaced` (`id`, `similarity`, `was_used`, visible items only), `candidate_count` (owner only), `informed` (the visible beliefs it informed): N22's `RetrievalView` fields; no retrieval id | retrieval-event id desc (a ULID, so newest first even when a playbook's retrievals share one `event_time`); the id orders the rows but is not returned |
| superseded | `superseded` (a `BeliefRow`), `superseded_by` (the run's belief id), `reason`, `created_at` | `created_at` desc, then id |
| retracted | `belief` (a `BeliefRow`), `reason`, `retractor`, `created_at` | `created_at` desc, then id |
| rests-on | `resting` (id), `assumptions` (visible ids, sorted), `declarer`, `created_at` | `created_at` desc, then resting id |
| contradictions | `anomaly` (id), `condition`, `claims` (visible ids, sorted), `created_at` (absent on pre-BT rows) | anomaly id desc |
- `404 NOT_FOUND` when the run is missing or not visible to the reader (§5.3).

The `{run_id}` segment accepts any non-blank value without `/` up to the id length cap, not
only a ULID, so fixture runs stay reachable. The check runs on the decoded value, since axum
decodes `%2F` to `/`. *(My call.)*

### 5.5 Older schemas

The reads probe the schema text once per call, as N27's `ConceptAttrs` does. A new
`type_owns(schema, "doc-run", "run-actor")` helper sits beside `type_plays` in
`core/gecko-engine/src/db/required.rs`; a label probe alone would pass on pre-N28a databases
only if the labels were reused, which they are not, but the owns probe states the real
condition.

Two probes classify the database, mirroring N27's `LinkedBeliefMode`
(`gecko-runtime/src/ops/knowledge/concept.rs`): whether `belief-validity` is defined (the BT
schema, which `BeliefRow`, `holds-at` and `contradiction.created-at` need; every older
vintage, the pre-tightening ones without `retraction` and `rests-on:run` included, lacks it),
and whether `doc-run` owns `run-actor`.

- **No memory schema:** `/runs` is an empty page with no note; `/runs/{run_id}` is `404`.
- **Pre-BT memory schema:** nothing is read. `/runs` is an empty page whose `note` names
  `schema-init`; `/runs/{run_id}` is `404 NOT_FOUND` with a message naming `schema-init`
  (the message is the same for every id, so it reveals nothing about any run).
- **BT schema without the run facts:** rows carry `null` facts, a filter on `actor`, `kind` or
  `concept_id` matches nothing, and the page carries a `note` naming `schema-init`; the
  sections are read as usual.

### 5.6 Server

- Two routes, tag `runs`, `GET` only, through `ReadDb` (so `view_as` is accepted). Like the
  belief and knowledge reads, they take no `DbLocks` hold and never answer `409`.
- `{db}` extraction changes from `Path<String>` to a `#[derive(Deserialize)] struct DbPath {
  db: String }`, which axum matches by name, so a route with a second path parameter works; a
  `RunIdPath` extractor validates the second segment and describes itself to the OpenAPI
  registry.
- Errors: `INVALID_INPUT`, `DATABASE_NOT_FOUND`, `STORAGE_ERROR`, `TYPEDB_AUTH_FAILED`,
  `TYPEDB_CONNECTION_CONFIG`, the `view_as` errors, and `NOT_FOUND` on the single read. A
  stream that errors mid-read is an error, never an empty section.

## 6. Testing

- **Writer (live TypeDB):** each write op records the four facts; a second write in the same
  session adds nothing but a new tool; an MCP-shaped session calling `recall` then `derive`
  owns both tools; a retraction-only and a `rests-on`-only run record their kind; refusal
  classification of `retract` is unchanged.
- **Schema:** the migration list passes `check_migrations`; the historical-vintage upgrade
  tests stay green; the banned-label guard passes.
- **Visibility:** for each section, another actor's private item is hidden and a team item is
  shown; a run whose only items are another actor's private items is absent from `/runs` and
  `404` on the page; a fresh actor with no `agent` node sees a team belief's run; a
  contradiction with one visible claim is hidden, one with two shows only those; a superseded
  belief replaced by a private belief is hidden from a non-owner; a retrieval is shown to a
  non-owner only through a visible belief it informed, without `candidate_count`; counts on
  `/runs` match the page.
- **Listing:** newest-first order, cursor across a page boundary, each filter, a pre-N28a run
  with `null` facts that no filter matches, a non-ULID run id.
- **Older schemas:** a BT schema without the run facts answers both reads with the note; a
  pre-BT memory schema gives an empty page with the note and `404`; a database with no memory
  schema gives an empty page and `404`.
- **Rows:** a `rests-on` whose assumptions are all hidden is not shown and does not make its
  run visible; retrievals of one playbook run sharing an `event_time` come newest first;
  `concept.status` is `live`, `retired` and `missing` in turn; a `%2F` run id, a blank filter
  and a bad `actor` are refused with `400`.
- **HTTP** (`gecko-server/tests/`): routing of the two-parameter route, `view_as`, error codes;
  the drift and wire-conformance tests cover the new types.
- `server_and_read_ops_never_assemble_extensions` extended to both ops.

## 7. Ledger

- N28's row is split: **N28a** is this doc; **N28b** keeps the timeline, diff and anomalies,
  carrying from the review: BT axis semantics (a retraction or correction does not move the
  world-time axis; a world-change supersession has both a world `eff` and a system
  `created-at`; half-open boundaries), a diff computed from two `believed-*` reads in Rust
  rather than `knowledge-diff` (and not through `tql::knowledge_diff_read`, which binds
  `$ag isa agent` first and returns nothing for a fresh actor), an anomaly shown iff two of
  its claims are visible with active/resolved status, and paging on both.
- `KNOWN-LIMITATIONS.md` "Knowledge reads": a playbook's derived beliefs are reached through
  `/runs?concept_id=`, not `linked_beliefs`.
- On landing, N28a moves to Landed, naming this doc and its pinning tests, and
  `KNOWN-LIMITATIONS.md` records: memory writes, present-state recall included, fail on a
  pre-N28a schema until `schema-init`; older runs have `null` facts and match no filter; runs that wrote nothing
  have no page; outcomes are not stored; `started_at` is the mint time; non-ULID ids sort
  first.

## 8. Left to the builder

- The Rust names of the ops, response types and the `runs` module's helpers.
- The exact TQL of the stamp ops and of the run-visibility gate in the list query (a
  disjunction over the sections, made distinct per run), measured on a database with many
  runs.
- How the domain-edge read is batched over a section's beliefs.
- How per-section counts are computed for a page of runs (grouped queries per section).
