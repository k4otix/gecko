# Knowledge and schema read models over HTTP (N27)

Full design. Ledger row: N27 in
[`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md). It extends the `gecko-server` v0
design, [`2026-12-03-gecko-server-design.md`](./2026-12-03-gecko-server-design.md), whose
conventions (route registry, extractors, error envelope, `openapi.json` drift test) it uses
unchanged.

## 1. Intent

Studio's Knowledge Explorer (Stage 4 and 5) has to browse what a sync put in the graph: the
bundles, the concepts in them, one concept in full, and the schema with its `@doc` notes.
Today the server answers only for playbooks (`GET /playbooks`, `GET /playbook`), which hide
every concept without a program and refuse retired ones, and the admin TypeQL route, which is
off by default. N27 adds four typed reads so Studio builds against stable, documented routes
rather than hand-written TypeQL.

Done when `GET /bundles`, `GET /concepts`, `GET /concept?id=` and `GET /schema` are served
under `/api/v0/db/{db}/`, are in `openapi.json` (drift test green), are covered by HTTP
integration tests against live TypeDB, and work on a database synced before the O2, O7, O7b
and O3 attributes existed.

## 2. Goals, non-goals, anti-goals

**Goals**

- List a database's bundles with their OKF metadata and live/retired concept counts.
- List its concepts, a page at a time, filtered by bundle, OKF type, tag, trust tier, OKF
  status, staleness, whether it has a program, and whether it is retired.
- Open one concept with everything the graph holds about it, retired ones included.
- Return the live schema text, `@doc` notes included.

**Non-goals**

- `POST /api/v0/db/{db}/ext/{ext}/{func}`, generic extension dispatch. Dropped from N27 and
  moved to the ledger's Deferred table (reopen when a second extension, or an app embedding
  the runtime with its own extension, needs generic HTTP dispatch). Why: every cyber function
  already has a typed route; the only dispatch path that reaches them is the playbook host
  bridge, whose `Result<Value, String>` flattens typed errors (`NOT_FOUND`, `INVALID_INPUT`
  with its field, `ENTRENCHMENT_VIOLATION`) into one string; it reconciles the semantic index
  and takes a shared database hold even for a read; and it would put an untyped payload in
  `openapi.json`.
- A structured schema (types, owned attributes, roles, functions, each with its `@doc`).
  `GET /schema` returns the text only. Deferred to the ledger (reopen when Studio's Schema
  Explorer, Stage 5, is designed): no consumer exists yet to fix its shape, and adding fields
  or a companion route later is additive.
- MCP tools or CLI subcommands for these reads. HTTP only.
- Search over concept text, prefix filters, and sort orders other than `concept_id`.

**Anti-goals**

- A read failing on an older database because a query names a label its schema lacks
  (TypeDB refuses unknown labels).
- One malformed stored value (bad `metadata-json`, an odd attribute) failing a whole page or
  a whole concept.
- A concept response torn across a concurrent sync or belief write.
- A linked belief the reader cannot see appearing in a concept response.
- Any of the four reads assembling extensions (pinned by
  `server_and_read_ops_never_assemble_extensions`).

## 3. Constraints

- All TQL is parameterized; values go through `given` rows, never interpolation. Only a
  validated integer `limit` is inlined, as N24 does.
- Responses are typed in `gecko-runtime` (`schemars` behind the `schema` feature) and the
  server adds no shapes of its own; `just openapi` regenerates `openapi.json`, committed with
  the routes.
- Route ids carrying `/` go in a query parameter (`?id=`), as `/playbook` does.
- Integration tests run on throwaway databases with `--test-threads=1`; never the `gecko`
  database.

## 4. Approaches

- **(a) Runtime read ops on `Database`, thin server routes.** Chosen. It is how N24's
  playbook discovery and N22's belief reads are built: `gecko-runtime` owns the queries and
  the response types, the route only extracts and calls. MCP or the CLI can reuse the ops
  later without a second implementation.
- **(b) Routes that run TypeQL themselves.** Rejected: it splits query text out of
  `gecko-runtime`, where `ConceptAttrs` and the error mapping live, and leaves nothing to reuse.
- **(c) A generic "fetch any entity" route.** Rejected: untyped in `openapi.json`, and it
  cannot apply the OKF absence rules (§5.3) or visibility.

## 5. Design

### 5.1 Older schemas

`ConceptAttrs` (`gecko-runtime/src/ops/playbooks.rs`) reads the schema once per call and says
which optional labels it defines. It widens to cover every label the four reads may name and
an older database may lack:

- bundle attributes `okf-version`, `okf-license`;
- concept attributes `retired-at`, `timeout-ms`, `okf-status`, `generated-by`, `trust-tier`,
  `stale-after`;
- relations `verification`, `concept-supersession`, and the O3 citation attributes
  (`source-id`, `source-title`, `source-author`, `usage-count`, `source-last-modified`,
  `usage-window-from`, `usage-window-to`).

Labels are not enough for one case: `concept plays citation:cited-resource` arrived with O3
as a new role-play on labels that already existed, and TypeDB refuses a query in which a type
plays a role its schema does not give it. So `ConceptAttrs` also probes, in the schema text,
whether `concept` plays `citation:cited-resource` (a plays probe beside `defines_attribute`
in `core/gecko-engine/src/db/required.rs`). When it does not, a concept has no concept-targeted
citations and `cited_by` is empty, and the read names neither. *(My call.)*

A query names a label only when it is defined. When it is not, the field is absent from the
answer and a filter on it behaves as if every concept lacked it (so `trust_tier=unverified`
matches all, `trust_tier=human-reviewed` matches none). The widening keeps N24's playbook
reads working unchanged.

### 5.2 `GET /api/v0/db/{db}/bundles`

Extractor `PlainDb`. Every bundle, sorted by `name`, not paged (a database holds a handful).
Each row:

| Field | From |
|---|---|
| `name` | `bundle-name` |
| `path` | `bundle-path`, when stored (machine-local provenance, as `GET /status` shows it) |
| `title`, `description` | when stored |
| `okf_version`, `okf_license` | when defined and stored |
| `synced_at` | `synced-at`, when stored |
| `live_concepts` | concepts it contains with no `retired-at` |
| `retired_concepts` | concepts it contains with a `retired-at` |

The response is `{ database, bundles }`. The counts are grouped reads, not one query per
bundle.

### 5.3 `GET /api/v0/db/{db}/concepts`

Extractor `PlainDb`. One page of concepts (`isa concept`, so cyber's STIX objects, which are
`cyber-object sub concept`, are listed too; memory items, a sibling of `concept`, are not), in
`concept_id` order, with N24's keyset paging: `limit` defaults to 50 and is at most 200,
`cursor` is the previous page's `next_cursor`, and one row past the page sets `has_more`.

Query parameters, all optional, combined with AND:

| Parameter | Matches |
|---|---|
| `bundle` | concepts this bundle contains |
| `type` | OKF `concept-type`, exactly |
| `tag` | concepts with this `tag`, exactly |
| `trust_tier` | `unverified`, `machine-confirmed` or `human-reviewed`; `unverified` also matches a concept with no `trust-tier` (absence means unverified) |
| `okf_status` | the stored `okf-status`, exactly; `stable` also matches a concept with no `okf-status` (absence means stable) |
| `stale` | `true`: `stale-after` at or before now (this includes the 1970-01-01 sentinel for an unreadable value); `false`: no `stale-after`, or one after now |
| `has_program` | whether it has a `code-block` that is not all whitespace (N24's `NON_BLANK` test) |
| `retired` | `true`: retired only; `false`: live only; absent: both |

An unknown `trust_tier` value is `400 INVALID_INPUT` on field `trust_tier`; a blank `bundle`,
`type`, `tag`, `okf_status` or `cursor` is `400 INVALID_INPUT` on that field. "Now" for
`stale` is read once per request, on the server.

Each row carries no body and no code:

| Field | |
|---|---|
| `concept_id` | |
| `entity_type` | the concept's exact schema type (`concept`, `attack-pattern`, …) |
| `concept_type` | OKF `concept-type`, when stored |
| `title`, `description` | when stored |
| `bundles` | the bundles containing it, sorted; empty for a concept written outside a sync |
| `tags` | sorted |
| `trust_tier` | as stored; absent means unverified |
| `okf_status` | as stored; absent means stable |
| `stale_after` | when stored |
| `is_stale` | the `stale` rule above, so Studio need not repeat the sentinel rule |
| `has_program` | as above |
| `retired_at` | when retired |

The response is `{ database, concepts, has_more, next_cursor }`.

### 5.4 `GET /api/v0/db/{db}/concept?id=`

Extractor `ReadDb` (takes `view_as`). One concept, read in **one read transaction** so a
concurrent sync or belief write cannot tear the answer. An unknown id is `404 NOT_FOUND`
(resource `concept`); a blank one is `400 INVALID_INPUT`. A retired concept is returned, not
refused.

The response is `{ database, actor, … }` (as the belief reads name the actor they read as)
with every field of a list row (§5.3) plus:

- **Content:** `body` (whole, not truncated), `code_blocks` (sorted: `code-block` is a
  set-valued attribute with no stored order), `program` (the block `gecko run` executes, as
  N24's `first_program` picks it, when there is one), *(my call)*
  `engine`, `scopes` (sorted), `resource_uri`, `timestamp`, `synced_at`, `file_hash`,
  `generated_by`, and N24's `PlaybookTimeout` flattened as on `/playbook` (top-level
  `timeout_ms` or `timeout_error`).
- **Metadata:** `metadata` is the parsed `metadata-json` when it parses as a JSON object;
  `metadata_raw` is the stored text only when it does not (bad JSON, or JSON that is not an
  object). At most one is present, so the
  OpenAPI type is unambiguous.
- **Verifications:** every `verification` event, `{ verified_by, verified_at }`, sorted by
  `verified_at`.
- **Supersession:** `superseded_by` (the concepts that replace this one) and `supersedes`
  (the concepts this one replaces), each a sorted list of concept ids.
- **Citations:** every `citation` this concept makes, each with its target as either
  `{ "concept": <concept_id> }` or `{ "external": <target-url> }`, and the O3 signals when
  stored: `source_id`, `source_title`, `source_author`, `usage_count`,
  `source_last_modified`, `usage_window_from`, `usage_window_to`, `link_text`. Also
  `cited_by`, the sorted ids of concepts citing this one.
- **Links:** `links_out` and `links_in`, the `concept-link`s from and to this concept, each
  `{ concept_id, link_text? }`.
- **Hierarchy:** `parents` and `children`, sorted concept ids.
- **Linked beliefs:** see §5.5.

Every list is sorted so the same graph gives the same bytes.

### 5.5 Linked beliefs

The beliefs linked to a concept are those at the other end of a relation the concept plays a
role in, where that relation is on the belief-tier surface (`belief_tier_surface`,
`core/gecko-engine/src/db/surface.rs`, rooted at the substrate's root type, as sync uses it
to decide what to retire). The read follows any surface relation, with no list of edge names
in it: mem's own `source-link` as well as every extension's declared belief edge (cyber's
detection claims and dispositions, an embedded extension's own). mem's writers link a memory
to its `doc-run`, not to a concept, so in practice the linked beliefs today come from
extension edges.

The other end of such a relation can be any memory item: a belief, an episode (through
`source-link`) or an anomaly. `linked_beliefs` holds **beliefs only**, as its name says;
episodes and anomalies are N28's (the Run page and Anomalies). *(My call.)*

Only beliefs visible to the actor (`view_as`, else the configured actor) are returned, by the
read-only `VISIBLE_TO_AID` rule; an actor with no `agent` node still sees team and shared
beliefs. A belief can reach the concept through several relations (`source-link` and a cyber
edge, or both roles of `resolves`), so there is **one entry per belief**: the belief list's
row (`BeliefRow`) plus `relations`, the sorted, distinct labels of the relations linking it.
Entries are sorted by belief id, newest first as the belief list sorts. At most **100**
beliefs are returned; `linked_beliefs_truncated` is `true` when more are visible. *(My call
on the entry shape.)*

Two schemas cannot answer, and neither fails the concept read:
- a database with no belief tier (no substrate root type) answers `linked_beliefs: []`;
- a database whose mem schema predates the belief-validity rows `BeliefRow` reads (PR #111),
  because it has not been through schema-init or a sync since, answers `linked_beliefs: []`
  with `linked_beliefs_note` saying the memory schema is older than this server and that
  `schema-init` or a sync migrates it. The note is the codebase's pattern for a partial answer
  that is still an answer. *(My call.)*

### 5.6 `GET /api/v0/db/{db}/schema`

Extractor `PlainDb`. `{ database, schema }`, where `schema` is the text
`TypeDbRouter::database_schema` returns: the live TypeQL `define`, `@doc` annotations and
functions included. Not parsed.

### 5.7 Errors

Each route lists exactly the codes it can answer, as the registry requires: the list
reads `INVALID_INPUT`, `DATABASE_NOT_FOUND`, `STORAGE_ERROR`, `TYPEDB_AUTH_FAILED`,
`TYPEDB_CONNECTION_CONFIG`; `GET /concept` adds `NOT_FOUND` and the `view_as` errors the
belief reads answer with. A failed read on a lost connection is reported as such, never as
"not found" (a stream that errors mid-read is an error, not an end).

## 6. Testing

- Runtime integration tests (live TypeDB, throwaway database) for each op, over a bundle
  built to hit every field: a retired concept with a belief edge, a concept with every O3
  citation signal and one citing another concept, both directions of links, hierarchy and
  supersession, a malformed `metadata-json`, a stale and an unreadable `stale_after`, and
  absent `trust-tier` / `okf-status`.
- Filter tests for each `/concepts` parameter, including the absence rules and `retired`'s
  three states, and paging across a page boundary.
- An older-schema test: a database whose schema lacks the optional labels of §5.1, and in
  which `concept` does not play `citation:cited-resource`, answers all four reads.
- Linked-belief tests: a belief linked through two relations appears once with both labels;
  an episode linked by `source-link` is not listed; a pre-PR #111 mem schema gives the note;
  visibility (a private belief of another actor is hidden; a fresh actor
  sees team beliefs), the cap and its flag, and a database with no belief tier.
- HTTP tests in `gecko-server/tests/` for routing, `view_as` handling and error codes; the
  OpenAPI drift and wire-conformance tests cover the new types.
- `server_and_read_ops_never_assemble_extensions` extended to the four ops.

## 7. Ledger

- N27's row is rewritten to these four routes; `POST /ext/{ext}/{func}` and the structured
  schema go to the Deferred table with the reopen triggers in §2.
- On landing, N27 moves to Landed, naming this doc and its pinning tests, and
  `KNOWN-LIMITATIONS.md` records that `GET /schema` is unparsed text and that linked beliefs
  are capped at 100.

## 8. Left to the builder

- The Rust names of the ops and response types, and which module holds them.
- Whether linked-belief discovery lives in `mem-gecko::reads` (next to `belief_list` and its
  visibility rule) or in `gecko-runtime`, and how it reuses `belief_tier_surface`.
- How the single read transaction of §5.4 is shared between the concept query and the belief
  read.
- The exact grouped queries for bundle counts and for list rows' multi-valued fields.
