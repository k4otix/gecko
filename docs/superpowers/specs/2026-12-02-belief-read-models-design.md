# N22 — Belief read models — Design

**Status:** Approved 2026-12-02
**Ledger:** N22 (`docs/refactor/OWED-WORK-LEDGER.md`)
**Implements:** the belief list, belief card, provenance and visible-and-current blast-radius
read models of Stage 2 in `2026-11-29-gecko-runtime-and-cli-json-design.md` (the "runtime
spec"). Builds on N16 (`Database::with_actor`), N19–N21 (`gecko-mcp`, recall, memory writes).
The Stage 3 routes these DTOs will serve are listed in
`docs/superpowers/specs/2026-11-28-gecko-ui-architecture-and-ux-design.md` (`/memory/beliefs`,
`/memory/belief`, `/memory/provenance`, `/memory/blast-radius`).

## Intent

An agent over `gecko-mcp` can recall, derive, supersede, contest and retract (N20, N21), but it
cannot look at what it knows: list beliefs, open one, ask why it is believed, or see what a
retraction would undermine before doing it. N22 adds four read-only views as `Database`
operations returning DTOs that Stage 3 HTTP will reuse, and exposes them as MCP tools.

Every view answers as one actor and never shows that actor a hidden belief's id or content,
or a count from which hidden items could be counted. One residual is accepted (§3.4): a
blast-radius preview can show that a hidden link exists.

## Goals, non-goals, anti-goals

**Goals**
- `Database::belief_list`, `belief_card`, `provenance`, `blast_radius_preview`, each answering
  as `Database::actor()` (so `with_actor` gives Stage 3 its "View as" for free).
- Four always-listed, read-only MCP tools over them.
- One read transaction per view (no torn snapshot under a concurrent write).
- Fix the preview half of `visible_blast_radius_read` for an actor with no `agent` node, and
  keep `retract` and the preview reporting the same dependents.

**Non-goals**
- "View as" over MCP. The MCP server reads only as `[identity] actor`; `[mcp] allow_query` is
  already the admin escape hatch. Adding `[mcp] allow_view_as` later is additive
  (`McpConfig` is `deny_unknown_fields`).
- CLI commands for these views; Stage 3 HTTP routes; the other Stage 2 read models (timeline,
  anomalies, run page, concept/schema reads, ATT&CK matrix).
- Changing the public `EpistemicReader` trait.
- Changing the serde form of `gecko-extension-api` enums.

**Anti-goals** (would make this a failure even if it works)
- Any read that distinguishes "does not exist" from "exists but not visible to you".
- Exposing a hidden belief's id or content, or a count or flag that counts hidden items (a
  candidate count over the visible surfaced items, `contested: true` with no visible peer).
  Provenance additionally never walks through a hidden node.
- A read that assembles extensions or opens the semantic index.
- An MCP result over 1 MiB turned into an `INTERNAL` error instead of a cut or an
  `INVALID_INPUT` naming the knob.

## Approaches

- **A. A read module in `mem-gecko`, mapped to DTOs in `gecko-runtime` — chosen.** `mem-gecko`
  gains read functions taking `&dyn GraphReader`; their TypeQL lives in `tql.rs`. Each view runs
  against a new `TransactionReader` (in `gecko-engine`) wrapping one read transaction, so it sees
  one snapshot without changing `GraphReader`. Provenance is walked hop by hop in Rust in that
  transaction, which lets it prune at hidden nodes and bound depth and size. `Database` maps the
  results to kebab-case DTOs; `gecko-mcp` exposes them.
- **B. Add the views to `EpistemicReader`.** Rejected: churns an extension-facing contract no
  extension needs; every implementer must follow.
- **C. Write the queries in `gecko-runtime`.** Rejected: breaks "mem owns its queries"
  (`core/mem-gecko/src/tql.rs` header) and scatters schema-specific TypeQL.

## Design

### 1. Visibility, as one rule for every view

All four views apply the same rule, read-only, for an actor that may have no `agent` node:

- **A belief** is visible iff an `ownership` of it has `visibility` `team` or `shared`, or the
  actor owns it. Absent `visibility` means private.
- **Any other memory item** (episode, anomaly) is visible iff the same holds; in practice
  these have no `visibility`, so only their owner sees them.
- **A retrieval event is the one exception (decided 2026-12-02).** It is shown, in
  provenance only, to anyone who can see a belief it informed, so a team belief's recall
  context is not blank for everyone but its author. It is trimmed instead of hidden: its
  surfaced items go through the rule above, its `candidate_count` is shown only to its
  owner (so nobody can count the hidden items), and its own id is never shown. A non-owner
  therefore learns that a recall informed the belief, and its method, and nothing else.

`mem-gecko/src/tql.rs` gains one parameterized fragment builder,
`visible_to_actor(var, tag)`, binding `$aid` (the actor id parameter) and never `$ag isa agent`
first. It wraps the disjunction in `not { not { … }; }` (as `visible_item_clause` does) so a
team belief the actor also owns yields one row, not two; `tag` suffixes its variables so it can
appear several times in one query ([REP44]). It works for every `memory-item` subtype, so it
does not call `visible-to` (typed `belief` only). A live test pins that an owned team belief
produces exactly one row.

**The target gate.** `belief_card`, `provenance` and `blast_radius_preview` first read the
target: `$b isa belief, has concept-id == $id` plus `visible_to_actor($b)`. No row ⇒
`RuntimeError::NotFound { resource: "belief", id, message: "belief `<id>` not found" }`, the
same wording whether the id does not exist, names a hidden belief, or names a non-belief
(episode, anomaly, concept). A blank id is `InvalidInput { field: "id" }` before any I/O.

### 2. `TransactionReader`

`gecko-engine/src/db/graph_store.rs` gains `TransactionReader`, holding a `GraphHandle` and one
read `Transaction`, implementing `GraphReader` (`read`, `read_rows`) by running each query in
that transaction. It shares `entries` / `collect_documents` with `RouterGraphStore` and maps
driver errors through `handle.connection_failure(&e)` →
`EpistemicError::Unreachable`, so a server lost mid-view is still `TYPEDB_UNREACHABLE` and the
shared connection is dropped (N15). `RouterGraphStore` gets a `snapshot()` (name is the
builder's) that opens one. The runtime holds it on the stack for the duration of a view; it
closes when the view returns. `mem-gecko` never sees `typedb-driver`.

### 3. The mem read module

`core/mem-gecko/src/reads.rs` (name is the builder's): free functions over
`&dyn GraphReader`, an `&ActorId` and `now: DateTime`, returning plain mem-side structs that
`gecko-runtime` maps to DTOs. They take no `MemWriter`, mint no run, touch no index.

#### 3.1 Belief list

Filters (all optional, combined with AND):

| Filter | Meaning |
|---|---|
| `state` | the raw `belief-state` lineage label (`asserted`, `superseded`, `retracted`, …). Not a validity test (D-BT5). Never defaulted. |
| `contested` | `true`: the belief is a claim of a `contradiction` with **at least one other claim visible to the actor**. `false`: no such contradiction. Guarded with `not { not { … } }` / `not { … }` so a belief in several contradictions yields one row. |
| `entrenchment` | exact match. |
| `owner` | an `ActorName`; the belief has that owner. Visibility still applies: Alice's private beliefs never list for Bob, whatever `owner` says. |
| `visibility` | `private` matches absent or `"private"`. |
| `time` | `as_of` and `known_at`, read exactly as recall reads them (`reader.rs` temporal routing): neither ⇒ `Any` (no time condition, so superseded and retracted beliefs list too); `as_of` alone ⇒ `believed-at(as_of)`; `known_at` alone ⇒ `believed-as-of(known_at, known_at)`; both ⇒ `believed-as-of(as_of, known_at)`. |

`contested` with `known_at` set counts only contradictions with `created-at <= known_at`; a
contradiction without `created-at` (pre-upgrade) is excluded, matching `contested-as-of` and
`KNOWN-LIMITATIONS.md`. Otherwise it is present-state.

**Order and paging.** Always `concept-id` descending, whatever the filters (ids are
`mem/bel/<ULID>`, so newest first). `cursor` is the last id of the previous page; the next page
reads `concept-id < cursor`. The read fetches `limit + 1` rows, so `has_more` and `next_cursor`
are exact with no count query. `limit` defaults to 25; over `MAX_BELIEF_PAGE` (100) it is
refused with `InvalidInput { field: "limit" }`, never clamped; zero is unrepresentable
(`NonZeroUsize`). A blank `cursor` is `InvalidInput { field: "cursor" }` before any I/O. There
is no total count.

**Row:** `id`, `text` (the belief's `title`), `state`, `holds_now` (`holds-at(now)`),
`confidence`, `entrenchment`, `visibility`, `owners`, `contested` (as defined above),
`recorded_from`: the earliest `recorded-from` across all its intervals, open or closed, so a
superseded or retracted belief has one too. Optional attributes are fetched, never matched with
`has`, so a belief missing one is not dropped.

#### 3.2 Belief card

After the target gate:

- the row fields above;
- `retrieval_provenance` (the write-once flag);
- `intervals`: every `belief-validity` row (`valid_from`, `valid_to`, `recorded_from`,
  `recorded_to`), sorted by `(recorded_from, valid_from)`;
- `supersedes` / `superseded_by`, each with the other belief's id, the `supersession-reason`
  and `created_at`;
- `rests_on`: its assumptions (beliefs or episodes);
- `contradictions`: each with its visible peer claims and `created_at`; a contradiction with no
  visible peer is omitted;
- every linked memory item above is filtered by the visibility rule;
- `retraction`: `at`, `reason`, `retractor` and `run_id` when retracted;
- `domain_edges` (§3.5).

The anomaly hub's id and `condition` are not shown (the anomalies read model is Stage 3).

#### 3.3 Provenance

A DAG, not a nested tree. Options: `max_depth: Option<usize>` (default 8, `0..=32`; 0 returns
the root with its origins and retrievals only) and `max_nodes: Option<NonZeroUsize>` (default
100, ceiling 500, counting the root); over a ceiling is `InvalidInput`.

**Walk.** Breadth-first over `derivation (derived: $x, source: $s)` from the target, one query
per hop covering the whole frontier. A source not visible to the actor is not added and is not
walked through (so `B ← P(hidden) ← T` never shows `T`). Each hop's new ids are sorted before
enqueueing, so truncation is deterministic. A source already visited records its edge but is
not re-enqueued or recounted (diamonds). A visited set also stops cycles in raw-written data.
`truncated: true` only when something was actually left out: a node at `max_depth` that still
has a visible, unvisited derivation source, or a visible source not added because `max_nodes`
was reached. A chain exactly `max_depth` long whose leaves are roots is not truncated.

**After the walk,** in the same transaction, one `read_rows` each for:
- `origins`: the `source-link` origins of every node, as a typed enum: `doc-run` (run id),
  `concept` (concept id) or `external-resource` (target URL), with `origin-kind` when present;
- `retrievals`: for every visible **belief** node, its `informs-synthesis` retrieval events.

**Outcome, three separate ledgers** (invariant 8's firewall — never merged into one parent
list):
- `nodes`: `id`, `kind` (`belief` / `episode` / `anomaly`), `text: Option<String>` (fetched;
  an anomaly has no `title`), and for beliefs `state` and `holds_now`;
- `derivations`: `derived`, `sources` (visible only), `method`, `confidence`. A derivation whose
  sources are all hidden is kept with `sources: []` — every derived belief has one, so it shows
  nothing its existence does not;
- `origins` as above;
- `retrievals`: `synthesized` (the belief it informed), `method`, `surfaced` (`id`,
  `similarity`, `was_used`, visible items only), and `candidate_count` only when the actor owns
  the retrieval event, else `None`. A retrieval whose surfaced items are all hidden is kept with
  `surfaced: []`. The retrieval event's own id is not shown.

#### 3.4 Blast-radius preview

After the target gate, the dependents of `blast-radius($r)` that are beliefs, visible to the
actor and `holds-at(now)` — exactly what `retract` would report. The dependent-matching body is
one shared fragment used by both `visible_blast_radius_read` (retract, post-commit) and the
preview, rewritten onto `visible_to_actor`. The target itself is **not** gated on state inside
the shared body, because retract runs it after the target is already retracted; the preview's
target gate does the visibility check.

**Outcome:** `target` (`id`, `state`, `holds_now`, `entrenchment`) and `dependents` (`id`,
`text`, `entrenchment`, `visibility`, `owners`), sorted by id. A target already superseded or
retracted still gets its dependents computed; its `state` tells the caller `retract` would be
refused.

**Dependents reached through a hidden belief are reported (decided 2026-12-02).**
`blast-radius` recurses over `rests-on` and `derivation` through every memory item and only the
final dependent is filtered. With R ← P (hidden) ← D, the preview and `retract` both list D:
retracting R really undermines D, and under-reporting impact defeats the preview. P's id,
owner and content are never shown, but the viewer can infer some hidden link exists, which
provenance (pruned at hidden nodes) does not show. This is `retract`'s existing behaviour and
is recorded in `KNOWN-LIMITATIONS.md`.

A live test runs the preview and then `retract` on the same belief, including as a fresh actor
with no `agent` node, and asserts identical dependent ids.

#### 3.5 Domain edges

Discovered from the live schema in the view's transaction, never from the extension registry,
so a read never assembles extensions and a typo in `[extensions] enabled` cannot break it:

1. Read the relations a `belief` (or a supertype) plays a role in, with their roles and owned
   attributes (as `gecko_engine::db::surface` reads role players).
2. Drop mem's own relations and every relation the cuts removed that older databases keep as
   inert leftovers (`KNOWN-LIMITATIONS.md` and the populations-cut and second-cut designs list
   them: e.g. `scoped`, `divergence-precedence`, `consolidation-step`, `goal-hierarchy`,
   `execution`, `tool-invocation`, `contextualizes`, `evidence`, `justification`, `support`,
   `attack`, `sighting-of`). Only relations go in the list; the builder takes it from those
   documents, not from this sentence. A relation with no instances simply yields no rows.
3. Validate every introspected label before it enters a query (the label rule
   `surface.rs` applies).
4. For each remaining relation, read the instances where the target plays the belief role:
   every owned attribute of the relation itself, and for each other player only compact
   identifying fields: its type label, `concept-id`, `title` and `retired-at` when its type
   owns them, and its `@key` attributes (for a declared edge, its `RoleDecl.key`). Never a
   player's other attributes: a `concept` owns `body`, `code-block` and `metadata-json`, which
   would put whole documents on every cyber card. These fields are **fetched**, never required with `has` in the
   match, so a retired concept whose optional `attack-id` was stripped still shows its edge
   (with `concept-id` and `retired-at`). No player is assumed to own `concept-id`.
5. A player that is a `memory-item` subtype goes through the visibility rule; any other
   player (a `concept` or an extension's own entity, which has no `ownership`) is never
   gated; an edge with any hidden
   memory-item player is dropped whole, since keeping it without that player would still show
   a hidden item exists. The belief-edge registry forbids memory-item players on declared
   edges, so this only bites a relation written outside the registry; it is the designer's
   call, pinned by one test.

This reads relations from out-of-crate extensions (`with_extension`) and from extensions this
binary was built without. Values are typed JSON (`GraphValue` → `serde_json::Value`). Players
are keyed by role as `BTreeMap<String, Vec<DomainEdgePlayer>>`, since a role may have several
players; each list and the edges (by `(relation, players)`) are sorted, so snapshots are
deterministic.

### 4. `gecko-runtime` operations and DTOs

`gecko-runtime/src/ops/beliefs.rs`: four `Database` methods (not `MemSession`), each opening
one `TransactionReader` and answering as `self.actor()`:

```rust
pub async fn belief_list(&self, opts: BeliefListOpts) -> Result<BeliefListOutcome, RuntimeError>;
pub async fn belief_card(&self, id: &str) -> Result<BeliefCard, RuntimeError>;
pub async fn provenance(&self, opts: ProvenanceOpts) -> Result<ProvenanceOutcome, RuntimeError>;
pub async fn blast_radius_preview(&self, id: &str) -> Result<BlastRadiusPreview, RuntimeError>;
```

- `BeliefListOpts` uses typed fields: `Option<BeliefState>`, `Option<bool>`,
  `Option<Entrenchment>`, `Option<ActorName>`, `Option<Visibility>`, `as_of` and `known_at`
  as `Option<DateTime<Utc>>` (as `RecallOpts`), `Option<NonZeroUsize>` limit,
  `Option<String>` cursor.
- Every outcome derives `Serialize, Deserialize`, lives beside its operation, and is
  snapshot-tested. Enums from `gecko-extension-api` (`BeliefState`, `Entrenchment`,
  `Visibility`, `DerivationMethod`) serialize through a `#[serde(with = …)]` adapter over
  `as_str` / `from_str`, so the wire form is kebab-case like the schema and MCP inputs. Their
  own derive is untouched (the `.hnsw` snapshot embeds them).
- Each outcome carries `database` and `actor`, like `RecallOutcome`.
- These operations never assemble extensions or touch `RunResources`;
  `server_and_read_ops_never_assemble_extensions` gains them.

### 5. MCP tools

Four tools on `self.db`, always listed (independent of `allow_writes` and `allow_query`),
annotated `read_only_hint = true, idempotent_hint = true, destructive_hint = false`:

| Tool | Arguments | Over 1 MiB |
|---|---|---|
| `beliefs` | the list filters as kebab-case strings; `as_of`, `known_at` (RFC 3339, as `recall`); `limit`; `cursor` | `InvalidInput { field: "limit" }`, as `recall_result` does |
| `belief` | `id` | `InvalidInput { field: "id" }` naming the size (a card is bounded by its edges; this is the guard, not a design point) |
| `provenance` | `id`, `max_depth`, `max_nodes` | `InvalidInput { field: "max_nodes" }` |
| `blast_radius` | `id` | dependents cut to fit, with `truncated`, `total` and a note, as `retract_result` cuts `blast_radius` |

The `provenance` tool's description says it follows derivations only: assumptions are on
`belief`, downstream impact is `blast_radius`. Parsing of filter strings uses the
enums' `from_str`; an unknown value is `InvalidInput` naming the field. `tool_names`,
`GeckoMcp::instructions` (one sentence: inspect beliefs, open one, see why it is believed, and
preview a retraction), and `default_gecko_toml` comments are updated.

## Testing

Tier 1 (serviceless): DTO snapshots and kebab-case wire form; option validation (blank id,
blank cursor, limit / depth / node ceilings, unknown filter strings) before I/O; MCP result cutting
and size errors; `tool_names`; the never-assemble pin.

Tier 2 (live TypeDB), each written failing first:
- **Indistinguishable not-found** for nonexistent, hidden, and non-belief ids across card,
  provenance and preview.
- **Fresh actor** (no `agent` node) sees team/shared beliefs in list, card and preview, and no
  `agent` node is written by any view.
- **No duplicate rows** for an owned team belief (list paging stays exact).
- **List**: each filter; `owner = alice` as `bob` hides Alice's private beliefs; `contested`
  only with a visible peer, and as-of contested excludes later and undated contradictions;
  cursor paging over > one page with exact `has_more`; the four `as_of` / `known_at`
  combinations.
- **Card**: hidden supersessor / assumption / contradiction peer are omitted; intervals sorted;
  domain edges from a cyber claim carry no player `body` / `code-block` / `metadata-json`; a
  mem-only database (no cyber types) reads a card without error; an edge to a retired
  technique still shows; a role with two players keeps both.
- **Provenance**: pruning at a hidden intermediate; a diamond counted once; truncation is
  deterministic; a chain exactly `max_depth` long ending in roots is not truncated; an anomaly
  node has `text: None`; an `external-resource` origin shows; derivation with all-hidden
  sources kept with `sources: []`; retrieval with
  surfaced trimmed, and `candidate_count` only for the retrieval's owner.
- **Preview ↔ retract** report identical dependents, including for a fresh actor.
- **Snapshot**: open a `TransactionReader`, read, commit a write on another connection, read
  again and see the pre-write state (Tier 2, under `tests/`, since `src/` stays serviceless).

Gecko-mcp stdio test: the four tools list and answer.

## Docs

`KNOWN-LIMITATIONS.md` gains the visibility consequences (contested hidden when the only peer is
private; derivation sources hidden; no total count on the list; a blast-radius preview can
reveal that a hidden link connects the target to a visible dependent). `extensions/README.md` notes
that a belief-edge relation appears on the belief card generically. The ledger row moves to
Landed in the item's PR.

## Left to the builder

- Module, type and helper names; how `snapshot()` is exposed on `RouterGraphStore`.
- Whether `VISIBLE_TO_AID` is re-expressed through `visible_to_actor` or kept beside it.
- How the per-hop provenance query and the domain-edge introspection are phrased in TypeQL,
  provided labels are validated and values parameterized.
- Exact MCP argument names beyond those above, and the wording of notes.
- Verifying on 3.15 that `concept-id < $cursor` string comparison and the `not { not { … } }`
  guard behave as this design assumes; if either does not, stop and raise it.
