# N30: cyber STIX catalog and ego-graph neighborhood

**Ledger item:** N30 (`docs/refactor/OWED-WORK-LEDGER.md`), which closes Stage 3. **Branch:**
`n30-cyber-stix`. **Builds on:**
[`2026-12-06-n29b-cyber-detections-design.md`](./2026-12-06-n29b-cyber-detections-design.md)
(two-step reads, claim cells, `BitemporalPoint` helpers),
[`2026-12-06-n29a-cyber-matrix-design.md`](./2026-12-06-n29a-cyber-matrix-design.md)
(`basis`, liveness, claim strength, the `uses` re-sync and its timing gate) and
[`2026-12-05-n29-pre-cyber-visibility-design.md`](./2026-12-05-n29-pre-cyber-visibility-design.md)
(visibility rule). **Consumer:** Studio's Interactive Graph Explorer and Quick Jump
(`2026-11-28-gecko-studio-cyber-wireframe-spec.md` §5.5, Stage 4/5).

## Intent

Studio's Graph Explorer pivots from a threat group through its techniques to the detection
rules claimed against them, and lets the user expand any node by a hop. Its seed picker
and Quick Jump need a searchable list of the STIX objects. No read serves either today:
`/concepts` filters by OKF fields only and cannot search, and nothing returns a typed
neighborhood of a STIX object.

N30 adds two read-only routes, finishing the Stage 3 `v0` API, and closes the re-sync debt
N29a deferred to it: dropped links of the relation types the neighborhood reads must not
survive a re-sync, or the explorer would draw edges MITRE removed.

## Goals

1. `GET /api/v0/db/{db}/cyber/stix`: a searchable, filterable, paged catalog of the STIX
   adversary and defense objects. Current state only, viewer-independent.
2. `GET /api/v0/db/{db}/cyber/stix/neighborhood?id=`: a capped 1–2 hop typed ego-graph
   around any concept: the STIX relations between objects plus the detection rules claimed
   against techniques (`technique-detection`), the claims read at N29a's bitemporal point
   for the reader (`view_as`).
3. A STIX re-sync deletes dropped `mitigates`, `indicates` and `attributed-to` links, as it
   already does for `uses`.
4. Both routes behind `CyberEnabled`, in `openapi.json`, with wire-conformance fixtures and
   HTTP/security integration tests: the `v0` server serves the full Stage 3 surface.

## Non-goals

- No schema change, no stored function, no MCP tool, no write route.
- No telemetry in the neighborhood: no `strategy-detects`, `strategy-analytic`,
  `analytic-requirement`, data components, log sources, sensors or verdicts. Those are
  `/cyber/detection`'s, and the Option C graph was rejected for duplicating them.
- No generic `concept-link` edges in the neighborhood (they would pull arbitrary OKF
  Markdown links off rule nodes), and no re-sync cleanup of them.
- No `observed-as` edges (no adapter writes them).
- No `targets` edges and no `targets` re-sync cleanup. Its only target player is
  `host-asset`, which no sync creates, so ATT&CK `targets` SROs (group → identity or
  location) fail `shape.admits` and become generic concept-links. A typed `targets` link
  can only come from another writer, and a re-sync deleting it would lose that writer's
  data. When a host-asset writer exists, `targets` joins the edge set and its writer owns
  its cleanup.
- No full-text or semantic search; `q` is a substring match (a STIX id only exactly, or by substring when `q` contains `--`).
- No history of STIX objects: only claims move in time. No `as_of` on the catalog.
- No server-side layout, no 3-hop walks, no edges between two hop-2 nodes.

## Anti-goals

- Output that depends on TypeDB row order or hash order, including which nodes a cap keeps.
- A 2-hop graph around a group whose node budget is spent on unrelated groups while the
  detection rules on its techniques are dropped (the pivot this route exists for).
- An edge whose endpoint is not in `nodes`.
- A private claim leaking a rule node, or its edge, to another reader; an `agent` node
  written by a read.
- A claim on a retired technique silently vanishing from a rule's neighborhood.
- A `tool-derived` claim shown as AI: claims carry the entrenchment, never a human/AI flag.
- Sensors, monitored environments, host assets, or ATT&CK metadata objects
  (`x-mitre-matrix`, collections, identities, marking definitions) listed in the catalog.
- A catalog page that streams every object's multi-KB description to slice 50 rows.
- Silently clamping a bad parameter instead of refusing it.

## Approaches

**Neighborhood.**

- **A. Hop-by-hop walk in Rust over batched reads (chosen).** Per hop, one parameterized
  `read_rows` query per (relation, direction) that the frontier's subtypes can play, plus
  the claim read at the point; Rust dedupes, ranks and caps. Fits `cyber-gecko::detect`
  (one snapshot, `ScriptedReader` unit tests, deterministic ranking).
- **B. One multi-hop TypeQL query.** Rejected: nothing can be ranked or capped inside the
  query, so a 2-hop walk from a hub (T1059, a tactic, APT29) returns tens of thousands of
  rows first, and heterogeneous optional attributes hit `[QUA8]`.
- **C. A cached in-memory adjacency rebuilt on sync.** Rejected: a second source of truth
  with its own invalidation, for a graph that reads live in about 100 ms; claims would
  still need a live read per request.

**Catalog.** One sensible way: a slim scan of the filter and sort keys, filter / sort /
slice in Rust, then enrich only the page. TypeQL text matching over optional attributes
is fragile (`TYPEDB-NOTES.md`), and fetching descriptions before paging moves megabytes.

The user picked B (STIX relations plus claimed detection rules) over STIX-only and the
full threat-to-telemetry graph, and picked A for the walk.

## Constraints carried in

- `cyber-gecko` may not depend on `gecko-engine`, `typedb-driver` or `mem-gecko`
  (`scripts/check-extension-deps.sh`). Both reads live in `cyber-gecko::detect` over
  `&dyn GraphReader`, unit-tested with `ScriptedReader`. `gecko-runtime/src/ops/cyber.rs`
  stays a thin wrapper: `require_cyber`, input validation, one snapshot
  (`self.snapshot`), cursor sealing, `detect_read_error`.
- All reads on the one `TransactionReader` run sequentially, never `try_join!`.
- All TQL parameterized. Relation and role labels come from `RelShape` (fixed schema
  identifiers, the only text interpolated); values go through `given` rows.
- `[QUA8]`: `cyber-object` owns none of `platform`, `kill-chain-phase`,
  `tactic-shortname`, and plain `concept` owns none of `attack-id`, `retired-attack-id`,
  `revoked`, `deprecated`. Subtype-specific attributes are read with subtype-scoped
  queries; a variable that may bind a plain concept never fetches a cyber attribute.
- Liveness: ingest writes explicit `false` for `revoked` and `deprecated`, and moves a
  retired object's ATT&CK id to `retired-attack-id`. **Live** = `revoked != true`,
  `deprecated != true`, and no `retired-at`. Never `is_some()`.
- Visibility: `gecko_extension_api::visibility::visible_to_actor` (team, shared, or
  owned) on every claim read; never create an `agent`.
- Holding: `BitemporalPoint::held_at_clause` (inlined, not the `holds-at` function call),
  dedup by `belief_id` in Rust (overlapping intervals emit more than one row).
- `BTreeMap`/`BTreeSet` on every output and capping path.
- Inputs are validated before any handle is opened; a bad value is `400 INVALID_INPUT`
  naming the field, never clamped. Only an absent value takes its default.
- `ApiQuery` (`serde_urlencoded`) cannot take repeated keys, so list-valued parameters are
  one comma-separated string, parsed against a closed enum; a blank, unknown or duplicate
  token is `400`.
- Query structs are plain structs with named fields (`openapi/describe.rs`). A `ReadDb`
  query struct declares no `view_as` and no `deny_unknown_fields` (as `MatrixQuery`).
- One `now` per request.

## `GET /cyber/stix` — the catalog

`PlainDb` (refuses `view_as` with `400`, as `/cyber/sensors` and `/concepts`),
`CyberEnabled`, current state, no `basis`, no `as_of`/`known_at`. No STIX synced is
`200` with no rows.

### Kinds

A closed kebab-case enum `StixKind` (`Copy + Eq + Ord`), in this display order:
`intrusion-set`, `threat-actor`, `campaign`, `malware`, `tool`, `attack-pattern`,
`course-of-action`, `tactic`. The scan matches each with `isa!` on that exact type, so
no other `cyber-object` subtype can appear.

*My call:* `threat-actor` is in (the overlay already treats it as an adversary
alongside groups and campaigns), and so is `tactic` (a seed for "every technique in a
tactic" with `technique-tactic` opted in). `indicator` and `observable` are out: they are
IOC records, unbounded in non-ATT&CK bundles, and no Stage 4 screen seeds from one; they
still appear as neighborhood nodes over `indicates`. Data sources, data components,
detection strategies and analytics are out (telemetry; see Non-goals).

### Parameters

| Param | Meaning | Default / bounds |
|---|---|---|
| `type` | comma-separated `StixKind`s | all kinds |
| `q` | case-insensitive substring of the title and ATT&CK id, and (when retired rows are included) `retired-attack-id`; a STIX id matches exactly, or by substring when `q` contains `--` | none; trimmed, `1..=200` chars after trim, blank is `400` |
| `platform` | a stored `platform` value, compared case-insensitively | none; a kind without platforms never matches |
| `tactic` | a tactic's ATT&CK id (`TA0002`), compared case-insensitively: techniques linked to it by `technique-tactic` | none; non-techniques never match. An unknown tactic id matches nothing (`200`, empty) |
| `include_retired` | include revoked, deprecated and retired objects | `false` |
| `limit` | page size | `50`, `1..=200` (`MAX_STIX_PAGE`) |
| `cursor` | the previous page's `next_cursor` | none |

`q`, `platform` and `tactic` are trimmed; one that is blank after trimming, or longer
than 200 chars, is `400 INVALID_INPUT` naming it. A blank, unknown or duplicate `type`
token is `400`.

### Order

Each matching row has a sort key `(rank, kind, attack_key, title_key, concept_id)`:

- `rank` is `0` when there is no `q`. With `q`: `0` when `q` equals the ATT&CK id,
  retired ATT&CK id or STIX id (case-insensitively), `1` when the title starts with `q`,
  `2` otherwise. Quick Jump on `T1059` puts T1059 first.
- `kind` in the `StixKind` order above.
- `attack_key` sorts rows with an ATT&CK id (live or retired) first, by that id, as
  matrix's `display_key`, cut at 64 bytes on a char boundary.
- `title_key` is the title lowercased **then** cut at 256 bytes on a char boundary
  (lowercasing can grow the byte length). No title sorts last.
- `concept_id` is never cut: catalog rows are STIX objects, whose ids `derive_id` builds
  as `stix/<type>/<uuid>` (well under 100 bytes).

### Two-step read

1. **Slim scan** (one query per selected kind, subtype-scoped): `concept-id`, `title`,
   `attack-id`, `retired-attack-id`, `stix-id`, `revoked`, `deprecated`, `retired-at`,
   plus `platform` for kinds that own it. For `tactic` filtering, one read of
   `technique-tactic` pairs for the named tactic. Filter, key and sort in Rust; `total`
   is the match count; take the rows after the cursor's key, `limit` of them.
2. **Enrich the page** with `read_rows` over the page's concept ids: `description`,
   `platform`s, the tactic ATT&CK ids for techniques, the parent technique for
   sub-techniques, the replacement for revoked objects (`revoked-by`).

### Cursor

A new `CursorDomain::Stix` sealing the last row's sort key in a compact binary encoding,
`max_position` 2048. The cut key parts plus a derived concept id fit with room to spare
for any conformant STIX id (`type--UUID`). `derive_id` does not bound a malformed id, so a
bundle with a STIX id over about 1.6 KB on a page boundary makes sealing fail with a
`500`; this is recorded in `KNOWN-LIMITATIONS.md` rather than guarded. `CursorScope` binds the canonicalized filters,
positionally: the sorted, deduplicated kind list, the trimmed lowercased `q`, the
lowercased `platform`, the uppercased `tactic`, and `include_retired`. The scope's reader is `""`
(the catalog is viewer-independent, so a cursor is not bound to an actor). A cursor from
another domain, database or filter set is `400 INVALID_INPUT` on `cursor`. Resume is by
key, so a row removed between pages shifts nothing.

### Response

```json
{
  "database": "attack-prod",
  "total": 132,
  "has_more": false,
  "rows": [{
    "concept_id": "stix/intrusion-set/<uuid>",
    "kind": "intrusion-set",
    "attack_id": "G0016",
    "retired_attack_id": null,
    "stix_id": "intrusion-set--<uuid>",
    "title": "APT29",
    "description": "…",
    "live": true,
    "revoked": false,
    "deprecated": false,
    "retired_at": null,
    "platforms": [],
    "tactics": [],
    "parent": null,
    "replaced_by": null
  }],
  "next_cursor": null
}
```

`has_more` and `next_cursor` as every other paged route (`ConceptListOutcome`):
`has_more` is true exactly when `next_cursor` is set. `total` counts every match.
`platforms`, `tactics` (ATT&CK ids) sorted; empty for kinds that have none. `parent` and
`replaced_by` are concept ids. Nullable fields use `skip_serializing_if` or `null`
consistently with `ConceptRow` (the builder's call, checked by the contract tests).

## `GET /cyber/stix/neighborhood` — the ego-graph

`ReadDb` (`view_as`), `CyberEnabled`. Resolves `(as_of, known_at, now)` with
`BitemporalPoint::resolve`; echoes `actor`, `as_of`, `known_at`; carries
`basis: { claims: ClaimsBasis, attack: ReferenceBasis, documents: ReferenceBasis }`
(STIX relations and rule titles are as currently synced). Same error set as
`/cyber/detection` (`JUDGED_READ_ERRORS`).

### Seed

`id` is a **concept id** only, as `/cyber/detection?id=` and `/concept?id=`: every
catalog row and every returned node carries one, so a client never needs another form.
Any concept answers, retired or not, cyber subtype or plain (so a rule node can be
expanded). A missing id or a non-concept is `404 NOT_FOUND`. The seed is always node 0,
at `hop: 0`. The seed read fetches only `entity_type` and `retired-at` on `concept`
(`[QUA8]`); its display fields come from the enrichment step like every other node.

### Parameters

| Param | Meaning | Default / bounds |
|---|---|---|
| `id` | seed concept id | required, non-blank, ≤ 1024 bytes |
| `hops` | `1` or `2` | `1` |
| `edges` | comma-separated `EdgeKind`s | the default set below |
| `include_retired` | admit non-live neighbors over any edge | `false` |
| `max_nodes` | node cap, seed included | `150`, `2..=500` |
| `max_edges` | edge cap | `600`, `1..=2000` |
| `as_of`, `known_at`, `view_as` | the claim point and reader | as `/cyber/matrix` |

*My call on `hops` defaulting to 1:* one hop is always small and Studio's "expand"
gesture is one hop; 2 is opt-in.

### Edge kinds

A closed kebab-case enum `EdgeKind`, in **priority order** (used for ranking):

| `EdgeKind` | relation | source → target | default |
|---|---|---|---|
| `technique-detection` | `technique-detection` (belief) | rule → technique | on |
| `subtechnique-of` | `subtechnique-of` | sub → parent | on |
| `revoked-by` | `revoked-by` | revoked → replacement | on |
| `attributed-to` | `attributed-to` | attributee → actor | on |
| `uses` | `uses` | user → used | on |
| `mitigates` | `mitigates` | mitigation → mitigated | on |
| `indicates` | `indicates` | indicator → indicated | on |
| `technique-tactic` | `technique-tactic` | technique → tactic | off (a tactic hub is 200+ techniques) |

Typed relations are read from the `RelShape` values in `stix/mod.rs` (the `REL_SHAPES`
table plus the standalone `SUBTECHNIQUE_OF`, `REVOKED_BY` and `TECHNIQUE_TACTIC`
constants), exposed `pub(crate)` through one lookup from `EdgeKind` to its `RelShape`, so
the relation and role labels stay single-sourced and checked against the schema by the
existing `typed_relation_players` test. `REL_SHAPES`' `detects` (strategy-detects) and
`targets` entries have no `EdgeKind`.

### The walk

Traversal is undirected; returned edges keep their canonical direction (source → target
in the table).

For each hop, for the frontier (hop 1: the seed; hop 2: every admitted hop-1 node, live
or not; `include_retired` governs admission only, so a dead technique kept over a claim
is still expanded and reaches its replacement over `revoked-by`):

1. **Stop early.** If no node slot is left (`max_nodes` reached at hop 1), hop 2 does
   not run: no reads, `truncated.nodes` is already true, and hop-1 ↔ hop-1 edges are
   not returned for that request. A hub that fills the cap at hop 1 costs one hop.
2. **Plan queries from subtypes.** Bucket frontier nodes by `entity_type`. For each
   enabled typed `EdgeKind`, run the outgoing read only for the frontier nodes whose type
   is in `source_players`, and the incoming read only for those in `target_players`;
   skip empty buckets. For `technique-detection`, run the incoming read (rules claiming
   it) for frontier `attack-pattern`s and the outgoing read (techniques it claims) for
   every frontier node (any concept can be claimed logic). A group seed runs 7 reads at
   hop 1 with the default edges (claims out, `revoked-by` both ways, `attributed-to`
   both ways, `uses` out, `indicates` in); a rule seed runs 1.
3. **Read slim.** Each read is one `read_rows` over the bucket's concept ids. A typed
   STIX read returns `(frontier_id, neighbor_id, neighbor entity_type, revoked,
   deprecated, retired-at)`: every typed-relation player is a `cyber-object`, so these
   type-check. A claim read returns `(frontier_id, neighbor_id, neighbor entity_type,
   belief id, entrenchment, confidence)`, its neighbor bound as `concept` (no cyber
   attributes, `[QUA8]`), with `held_at_clause` and `visible_to_actor`; the point and
   actor are bound in every row. No title or ATT&CK id is read during the walk, so a hub's
   duplicate hop-2 rows carry no display fields.
4. **Candidates.** Every (edge, neighbor) found. Drop a non-live neighbor unless
   `include_retired`, **except**:
   - over `technique-detection`, in either direction: a claim on a dead technique, or by
     a retired rule, stays (as in `/cyber/detections`), so liveness is not needed during
     the walk for claim neighbors;
   - over **outgoing** `revoked-by` (revoked → replacement, reached from the dead side):
     a dead seed or a dead claimed technique reaches its live replacement.

   **Incoming** `revoked-by` (from a live replacement back to the object it replaced)
   has no exemption: with `include_retired=false`, a live T1059.001 does not pull in its
   revoked predecessors.
5. **Admit nodes.** New neighbors (not already admitted) are ranked by
   `(best EdgeKind priority reaching it, its concept id)` and admitted in that order until
   `max_nodes` is reached. All of hop 1 is ranked and admitted before hop 2 starts. At
   hop 2, claims rank first, so the rules on a group's techniques are admitted before the
   other groups that use them.
6. **Collect edges.** Every candidate edge whose two endpoints are both admitted, deduped
   by `(kind, source, target)`.

**Edge boundary, stated:** `hops=1` returns the seed's star (seed ↔ hop-1 edges only).
`hops=2` returns seed ↔ hop-1, hop-1 ↔ hop-1 and hop-1 ↔ hop-2 edges, because the hop-2
reads run from every hop-1 node, unless hop 1 filled the cap (step 1), when `hops=2`
returns what `hops=1` would. Edges between two hop-2 nodes are never returned (that
needs a third pass).

**Enrich after the cap.** Once nodes and edges are fixed, two `read_rows` over the
admitted nodes only (at most `max_nodes`): `title` and `retired-at` on `concept` for
every node, and `attack-id`, `retired-attack-id`, `revoked`, `deprecated` on
`cyber-object` for the admitted cyber nodes. The node's `live` is computed here.

Edges are ranked by `(EdgeKind priority, source, target)` and cut at `max_edges`. Cutting
an edge never removes a node, so a node may be returned with no edge to it; `truncated`
says so.

### Claim edges

One edge per (rule, technique) pair, not one per belief: `claim_count` (holding visible
beliefs), `strongest` (the first by matrix's `claim_order`: entrenchment strength, then
confidence, then belief id) as `{ belief_id, entrenchment, confidence }`, and
`human_verified` (any holding claim `user-stated` or `axiom`). This matches `/cyber/matrix`
and `/cyber/detections`, and one drawn line per pair is what the explorer renders.
*My call*; the per-belief list is one click away on `/cyber/detection`.

`human_verified` is computed by a new shared `is_human_verified(Option<Entrenchment>)`
in `detect`, which `matrix.rs` and `detections.rs` switch to.

### Response

```json
{
  "database": "attack-prod",
  "actor": "human:eddie",
  "as_of": null,
  "known_at": null,
  "basis": { "claims": "current", "attack": "current", "documents": "current" },
  "seed": "stix/intrusion-set/<uuid>",
  "hops": 2,
  "nodes": [
    { "concept_id": "stix/intrusion-set/<uuid>", "entity_type": "intrusion-set",
      "title": "APT29", "attack_id": "G0016", "retired_attack_id": null,
      "live": true, "hop": 0 },
    { "concept_id": "detections/encoded_powershell", "entity_type": "concept",
      "title": "Encoded PowerShell command line", "attack_id": null,
      "retired_attack_id": null, "live": true, "hop": 2 }
  ],
  "edges": [
    { "kind": "uses", "source": "stix/intrusion-set/<uuid>", "target": "stix/attack-pattern/<uuid>" },
    { "kind": "technique-detection", "source": "detections/encoded_powershell",
      "target": "stix/attack-pattern/<uuid>", "claim_count": 2, "human_verified": true,
      "strongest": { "belief_id": "…", "entrenchment": "user-stated", "confidence": 0.9 } }
  ],
  "truncated": { "nodes": false, "edges": false, "omitted_nodes": 0, "omitted_edges": 0 }
}
```

- `nodes` in `(hop, concept_id)` order; `edges` in `(kind priority, source, target)`
  order.
- `entity_type` is the exact schema type, as `ConceptRow.entity_type` (open: a seed may be
  any concept subtype). `live` for a plain concept is "no `retired-at`".
- `retired_attack_id` carries a dead object's ATT&CK id (ingest moves it off
  `attack-id`), so a dead technique kept over a claim is still labelled.
- `edges` is a tagged enum (`#[serde(tag = "kind", rename_all = "kebab-case")]`, as
  `RequirementMet`): the typed-relation variants carry only `source`/`target`; the
  `technique-detection` variant carries the claim fields. Every variant is checked by
  the contract tests' `unevaluatedProperties: false`.
- `omitted_nodes` / `omitted_edges` count candidates found but not returned, a lower bound
  on what exists (candidates come only from admitted nodes).

## Re-sync: dropped links (closes the N29a carry-over)

Generalize `uses_removals` / `UsesResync` to `link_removals` / `StixLinkResync` over
`uses`, `mitigates`, `indicates` and `attributed-to`: per relation, one
unparameterized read of every stored pair (as `STORED_USES`), and one parameterized delete
of each pair whose source is in the bundle (its subtype in that shape's `source_players`)
but which the bundle no longer asserts. `StixRelations.uses_sources` becomes per-relation
source sets, and each relation keeps `uses_removals`' empty-source guard (a bundle with
no indicators reads nothing for `indicates`). Only STIX sync writes these relations today (the migrations only sweep
orphans), so a deleted pair is always one a previous STIX sync wrote. `targets` is
excluded (see Non-goals).

**Gate:** the opt-in `stix_full_bundle_resync_is_stable` (`GECKO_ATTACK_BUNDLE`) is timed
before and after, both numbers go in the PR; the re-sync must stay within a few seconds
of today. The three added relations are small next to `uses` (about 19k) in Enterprise 20.1. If
the gate fails, stop and bring it back to the user.

`KNOWN-LIMITATIONS.md` (the "A re-sync removes dropped `uses` links only" entry) is
rewritten: the four typed relations are cleaned; `targets` is not (STIX sync never
writes it); generic concept-links still survive a re-sync, and no cyber read uses them.

## Code layout

- `extensions/cyber-gecko/src/detect/catalog.rs`: `StixKind`, `CatalogRequest`, the slim
  scan, the sort key, enrichment, `StixCatalogPage`. Takes the decoded cursor key and
  returns the last row's key; sealing stays in `gecko-runtime`.
- `extensions/cyber-gecko/src/detect/neighborhood.rs`: `EdgeKind`, `NeighborhoodRequest`
  (validated `Hops`, caps, edge set), the walk, `Neighborhood`.
- `extensions/cyber-gecko/src/detect/request.rs`: the validated newtypes (as
  `PrecisionWindow`).
- `extensions/cyber-gecko/src/detect/report.rs`: the reply types (schemars).
- `extensions/cyber-gecko/src/stix/mod.rs`: `RelShape` table made `pub(crate)`;
  `link_removals` / `StixLinkResync`.
- `gecko-runtime/src/ops/cyber.rs`: `cyber_stix(opts)` and `cyber_neighborhood(id, opts)`.
  `gecko-runtime/src/ops/cursor.rs`: `CursorDomain::Stix`.
- `gecko-server/src/routes/cyber.rs`: `cyberStix`, `cyberStixNeighborhood`;
  `openapi.json` regenerated (`just openapi`); fixtures for the contract tests.
- `docs/refactor/OWED-WORK-LEDGER.md`: N30 row moved to done, Stage 3 closed.

## Tests

- **Unit (`ScriptedReader`)**, catalog: whitelist (a `sensor` and an `x-mitre-matrix` row
  never listed); liveness with explicit `false`; `q` across each field including
  `retired-attack-id` only when retired are included; rank order (exact id before title
  prefix before substring); platform and tactic filters; page and resume by key;
  enrichment only of the page (the scripted reader sees ≤ `limit` ids).
- **Unit**, neighborhood: query planning by subtype (a rule seed issues one read); hop-1
  before hop-2; claim-priority admission (a group with more techniques' users than the
  cap still keeps the rules); determinism under shuffled scripted rows; induced-edge
  boundary (no hop-2 ↔ hop-2 edge); hop 2 issues no read when hop 1 filled the cap; no
  dangling edges; edge cap leaving nodes; a live replacement does not admit its revoked
  predecessor without `include_retired`, and a dead seed reaches its replacement; walk
  reads never fetch cyber attributes on a claim neighbor, and enrichment reads only
  admitted ids;
  retired technique kept over a claim, dropped over `uses`; per-pair claim grouping and
  `is_human_verified` (a `tool-derived` claim is not human-verified); every parameter's
  `400`.
- **Unit**, re-sync: a dropped `mitigates` / `attributed-to` / `indicates` pair is
  deleted; a kept pair, a pair whose source is outside the bundle, and any stored
  `targets` pair are not.
- **Live (`gecko-runtime`)**: catalog paging across a re-sync; neighborhood with a
  private claim seen by its owner and not by another `view_as`; `known_at` before a claim
  hides its rule node; live re-sync dropping one SRO of each of the three added types.
- **HTTP (`gecko-server`)**: `403` without cyber, `400` for `view_as` on `/cyber/stix`,
  `404` for an unknown seed, `400` for `hops=3`, `edges=uses,uses`, `edges=`, a foreign
  cursor; `openapi.json` drift and wire conformance.
- **Opt-in latency** (`GECKO_ATTACK_BUNDLE`, Enterprise 20.1), with the re-sync gate:
  catalog search (`q=power`) and full listing, and 2-hop neighborhoods around APT29 and
  T1059 with default caps. Numbers recorded in `KNOWN-LIMITATIONS.md`. *Target (my
  call):* each under 500 ms locally; a miss is reported, not shipped silently.

## Left to the builder

- Exact TQL per read, and whether a typed-relation read returns the neighbor's display
  fields inline or in one follow-up `read_rows` per hop.
- `null` vs omitted for absent optional fields, as long as the contract tests pass.
- Module boundaries inside `detect` beyond the two new files.
