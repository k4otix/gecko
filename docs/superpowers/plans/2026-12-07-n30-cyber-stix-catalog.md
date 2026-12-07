# N30 STIX Catalog & Neighborhood Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Serve `GET /cyber/stix` (searchable STIX catalog) and
`GET /cyber/stix/neighborhood?id=` (capped 1–2 hop typed ego-graph with claimed detection
rules), and make a STIX re-sync delete dropped `mitigates`/`indicates`/`attributed-to`
links. This closes Stage 3.

**Architecture:** Both reads live in `cyber-gecko::detect` over `&dyn GraphReader` and are
unit-tested with `ScriptedReader`. `gecko-runtime/src/ops/cyber.rs` wraps each in one
snapshot (and cursor sealing for the catalog), and `gecko-server/src/routes/cyber.rs`
exposes them. The re-sync change generalizes `uses_removals` in `cyber-gecko::stix`.

**Tech Stack:** Rust, TypeDB 3.15 (TypeQL via `GraphReader`), axum, schemars, nextest.

**Spec:** `docs/superpowers/specs/2026-12-07-n30-cyber-stix-catalog-design.md`. Read it
before any task; this plan does not repeat its rationale.

## Global Constraints

- `cyber-gecko` must not depend on `gecko-engine`, `typedb-driver` or `mem-gecko`
  (`scripts/check-extension-deps.sh`).
- All TQL parameterized; only `RelShape` relation/role labels and `StixKind` type labels
  (fixed schema identifiers) are interpolated.
- `[QUA8]`: never fetch `attack-id`, `retired-attack-id`, `revoked`, `deprecated` on a
  variable that may bind a plain `concept`; never fetch `platform`/`kill-chain-phase` on
  `cyber-object`.
- Live = `revoked != Some(true)` and `deprecated != Some(true)` and no `retired-at`.
- Reads on one `TransactionReader` run sequentially; never `try_join!`.
- `BTreeMap`/`BTreeSet` on every output and capping path; no output depends on TypeDB
  row order.
- Bad input is `400 INVALID_INPUT` naming the field, validated before any handle opens;
  never clamped. Only an absent value takes its default.
- Claim reads: `BitemporalPoint::held_at_clause` + `visible_to_actor`; dedupe by belief id;
  never write an `agent`.
- Comments are greenfield (CLAUDE.md "Code-quality conventions"): no `N30`, no "now", no
  changelog phrasing.
- Fast build/test path: `--no-default-features --features cyber`.
- Live tests need TypeDB on `localhost:1729`; run with `--test-threads=1`; never touch
  the `gecko` database.
- Constants: `DEFAULT_STIX_PAGE = 50`, `MAX_STIX_PAGE = 200`, `MAX_STIX_TEXT = 200`
  (chars, for `q`/`platform`/`tactic`), `DEFAULT_MAX_NODES = 150`, `MAX_MAX_NODES = 500`
  (min 2), `DEFAULT_MAX_EDGES = 600`, `MAX_MAX_EDGES = 2000` (min 1),
  `MAX_SEED_ID_LEN = 1024` (bytes), `CursorDomain::Stix` `max_position = 2048`, title
  sort key cut at 256 bytes after lowercasing, ATT&CK sort key cut at 64 bytes.

## Review Focus

1. **`q` with TypeQL/regex metacharacters or non-ASCII** (`"`, `\`, `.*`, `é`, `İ`): a
   literal case-insensitive substring match in Rust, never an error. Test in Task 2.
2. **A catalog cursor whose row was removed by a re-sync between pages**: the next page
   resumes after the key, with no error and no duplicate. Test in Task 3.
3. **A seed that is a belief id, or blank/whitespace**: `404` / `400`, not `500`. Tests in
   Tasks 5 and 6.
4. **A rule seed whose only claims are private to another reader**: `200` with the seed
   alone and no claim edges, not `404` and no leak. Test in Task 5.
5. **One belief whose overlapping validity intervals yield several rows**: one edge,
   `claim_count` counts the belief once. Test in Task 4.

---

### Task 1: Re-sync deletes dropped `mitigates`, `indicates`, `attributed-to` links

**Files:**
- Modify: `extensions/cyber-gecko/src/stix/mod.rs` (`StixRelations.uses_sources` ~L133,
  collection ~L314/482, `STORED_USES`/`DELETE_USES`/`uses_removals`/`UsesResync`
  ~L934–1000, tests ~L2021)
- Modify: `gecko-runtime/src/ops/sync.rs:267`
- Modify: `gecko-bin/tests/cyber_stix_sync_test.rs:16`, `:458` (the `sync_stix` helper),
  `:2153` (uses of `UsesResync`); unit tests `uses_sources_lists_every_user_in_the_bundle`
  (`stix/mod.rs:1999`, becomes `link_sources_lists_every_source_in_the_bundle`) and
  `no_dropped_pairs_no_write` (`:2042`)
- Test: `gecko-bin/tests/cyber_stix_sync_test.rs` (next to
  `a_resync_removes_a_dropped_uses_link_and_keeps_the_rest` ~L2069)
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (entry "A re-sync removes dropped `uses`
  links only", ~L1075)

**Interfaces:**
- Produces: `pub const RESYNC_RELATIONS: [&str; 4] = ["attributed-to", "indicates",
  "mitigates", "uses"]`; `StixRelations.link_sources: BTreeMap<&'static str,
  Vec<String>>` (keyed by relation label, replaces `uses_sources`; a concept is a source
  of a relation when its type is in that shape's `source_players`);
  `pub async fn link_removals(graph: &dyn GraphReader, rels: &StixRelations) ->
  Result<Vec<GraphWrite>, EpistemicError>`; `pub struct StixLinkResync<'a>(pub &'a
  StixRelations)` implementing `SyncHook`. `UsesResync`/`uses_removals` are removed.

- [ ] **Step 0: Time the gate before changing anything.** With `GECKO_ATTACK_BUNDLE` set
  to Enterprise 20.1, run
  `cargo nextest run -p gecko-bin --no-default-features --features cyber --test cyber_stix_sync_test stix_full_bundle_resync_is_stable -j1 --no-capture`
  and record the re-sync time it prints for the PR. The test silently skips when
  `GECKO_ATTACK_BUNDLE` is unset, and a skip reads as a pass: if the variable is not set,
  stop and ask the user for the Enterprise 20.1 bundle path.
- [ ] **Step 1: Write failing unit tests** in `stix/mod.rs` tests (rename
  `uses_removals_deletes_only_dropped_pairs` → `link_removals_deletes_only_dropped_pairs`):
  - `link_removals_deletes_only_dropped_pairs`: stored pairs for each of the four
    relations (one kept, one dropped each, one whose source is outside the bundle) →
    exactly four delete writes, in `RESYNC_RELATIONS` order, each with only the dropped
    `(src, tgt)` row.
  - `link_removals_skips_a_relation_with_no_sources`: a bundle with no indicators issues no
    stored-pairs read for `indicates` (the `ScriptedReader` scripts no reply for it).
  - `link_removals_never_reads_targets`: no query text contains `isa targets`.
- [ ] **Step 2: Run** `cargo nextest run -p cyber-gecko --no-default-features link_removals`
  → FAIL (not defined).
- [ ] **Step 3: Implement** `link_removals` and `StixLinkResync`: per relation in
  `RESYNC_RELATIONS` with a non-empty source set, one unparameterized stored-pairs read
  built from the relation's `RelShape` roles (as `STORED_USES`), then one parameterized
  delete (as `DELETE_USES`) of the sorted dropped pairs. Switch `sync.rs:267` to
  `StixLinkResync`.
- [ ] **Step 4: Run** unit tests → PASS.
- [ ] **Step 5: Write live tests** in `cyber_stix_sync_test.rs`. No fixture has these
  SROs: build the bundles in the test, as `group_bundle`/`uses_sro` do (~L2019–2045).
  - `a_resync_removes_dropped_mitigates_indicates_and_attributed_to_links`: a bundle with
    one SRO of each type plus a kept one of each; a second bundle drops one of each →
    the dropped three are gone, the kept three remain.
  - `a_resync_never_deletes_a_targets_link`: hand-insert a `host-asset` and a `targets`
    link from a bundle group (as the existing insert at ~L1890), re-sync → the link
    survives.
- [ ] **Step 6: Run** `cargo nextest run -p gecko-bin --no-default-features --features cyber --test cyber_stix_sync_test resync -j1` → PASS (needs TypeDB).
- [ ] **Step 7: Re-run the Step 0 gate** (same command, `--no-capture`) and record the time. It must stay within a few
  seconds of Step 0; if not, stop and report to the user.
- [ ] **Step 8: Rewrite the `KNOWN-LIMITATIONS.md` entry**: a re-sync removes dropped
  `uses`, `mitigates`, `indicates` and `attributed-to` links; `targets` is never cleaned
  (STIX sync never writes it); generic concept-links survive and no cyber read uses them.
  Put both gate times in the "Measured on Enterprise ATT&CK 20.1" entry.
- [ ] **Step 9: Commit** `cyber: a re-sync drops removed mitigates, indicates and attributed-to links`.

---

### Task 2: Catalog read in `cyber-gecko`

**Files:**
- Create: `extensions/cyber-gecko/src/detect/catalog.rs`
- Modify: `extensions/cyber-gecko/src/detect/request.rs` (validated inputs),
  `extensions/cyber-gecko/src/detect/report.rs` (reply types),
  `extensions/cyber-gecko/src/detect/mod.rs` (`mod catalog;` + re-exports)

**Interfaces:**
- Produces (`request.rs`):
  - `pub enum StixKind { IntrusionSet, ThreatActor, Campaign, Malware, Tool,
    AttackPattern, CourseOfAction, Tactic }`: `Copy, Eq, Ord` (declaration order =
    display order), serde/schemars kebab-case; `pub const ALL: [StixKind; 8]`;
    `pub fn as_str(self) -> &'static str` (the schema label); `pub fn owns_platform(self)
    -> bool` (attack-pattern, malware, tool).
  - `pub struct CatalogFilter { pub kinds: BTreeSet<StixKind>, pub q: Option<String>,
    pub platform: Option<String>, pub tactic: Option<String>, pub include_retired: bool }`
    with `pub fn new(kinds: Option<&str>, q: Option<&str>, platform: Option<&str>,
    tactic: Option<&str>, include_retired: bool) -> Result<CatalogFilter, DetectError>`.
    It stores `q`/`platform` trimmed and lowercased and `tactic` trimmed and uppercased.
    Fields: `type` (comma list; blank, unknown or duplicate token → `400` on `type`;
    absent → all), `q`, `platform`, `tactic` (blank after trim or > `MAX_STIX_TEXT`
    chars → `400` on that field). `pub fn cursor_filters(&self) -> Vec<Option<String>>`
    returns, in order: the kinds joined by `,` in `Ord` order, `q`, `platform`, `tactic`,
    and `include_retired` as `"true"`/`"false"`.
  - `pub struct CatalogKey { rank: u8, kind: StixKind, no_attack: bool, attack_key:
    String, no_title: bool, title_key: String, concept_id: String }`, deriving
    `Ord` in that field order, with `pub fn to_bytes(&self) -> Vec<u8>` (a compact binary
    encoding: `rank`, kind index, flags, then each string as a `u16` big-endian length
    and its UTF-8 bytes; no JSON, so control characters do not grow) and
    `pub fn from_bytes(b: &[u8]) -> Option<CatalogKey>` (any malformed or trailing byte →
    `None`).
  - `pub struct CatalogRequest { pub filter: CatalogFilter, pub limit: NonZeroUsize,
    pub after: Option<CatalogKey> }` with `pub fn new(filter, limit: Option<usize>,
    after: Option<CatalogKey>) -> Result<CatalogRequest, DetectError>` (0 or >
    `MAX_STIX_PAGE` → `400` on `limit`).
- Produces (`report.rs`): `pub struct StixRow { concept_id, kind: StixKind, attack_id:
  Option<String>, retired_attack_id: Option<String>, stix_id: Option<String>, title:
  Option<String>, description: Option<String>, live: bool, revoked: bool, deprecated:
  bool, retired_at: Option<DateTime>, platforms: Vec<String>, tactics: Vec<String>,
  parent: Option<String>, replaced_by: Option<String> }` and `pub struct CatalogPage {
  pub total: u64, pub rows: Vec<StixRow>, pub last: Option<CatalogKey> }` (`last` is set
  exactly when more rows follow; `CatalogPage` is not serialized).
- Produces (`catalog.rs`): `pub async fn stix_catalog(graph: &dyn GraphReader, req:
  &CatalogRequest) -> Result<CatalogPage, DetectError>`.

Reads, in order (the tests script them in this order): one slim scan per selected kind
in `StixKind` order (`isa!` that label; fetch `concept-id`, `title`, `attack-id`,
`retired-attack-id`, `stix-id`, `revoked`, `deprecated`, `retired-at`, plus `platform`
when `owns_platform`); when `tactic` is set and `AttackPattern` is selected, one unparameterized read of every
`technique-tactic` pair as (technique concept id, tactic `attack-id`), the tactic id
compared to the filter in Rust after uppercasing both (never bound, since a stored id
need not be uppercase); then
the page enrichment as `read_rows` over the page's ids (description; for techniques the
tactic ATT&CK ids and the parent; `revoked-by` replacement), one reply per id under
`ScriptedReader`. No page rows means no enrichment read.

Ranking, `rank` and key cuts are as the spec's "Order" section. `q` matching lowercases
both sides with `str::to_lowercase` and uses `str::contains`. `retired-attack-id` is
matched only when `include_retired`.

- [ ] **Step 1: Write failing unit tests** in `catalog.rs` (`#[cfg(test)] mod tests`,
  `ScriptedReader`):
  - `catalog_filter_refuses_bad_input`: `type=""`, `type="tool,tool"`, `type="sensor"`,
    `q="  "`, `q` of 201 chars, `platform=" "`, `tactic=""` → `InvalidInput` naming
    `type`/`q`/`platform`/`tactic`; `CatalogRequest::new(.., Some(0), ..)` and
    `Some(201)` → `limit`.
  - `catalog_never_scans_unlisted_types`: every scan query contains `isa! <label>` for a
    `StixKind` label only (no `cyber-object`, no `sensor`).
  - `catalog_liveness_reads_explicit_false`: a row with `revoked: false, deprecated:
    false` is live; `revoked: true` is excluded unless `include_retired`.
  - `catalog_q_matches_each_field_literally`: `q` hits on title, ATT&CK id and STIX id;
    on `retired-attack-id` only with `include_retired`; `q=".*"` and `q="\""` match only
    literal text; `q="é"` matches `"Évasion"`.
  - `catalog_ranks_exact_id_then_title_prefix_then_substring`: `q="t1059"` puts the row
    with `attack-id` `T1059` first, then a title starting with `t1059`, then others.
  - `catalog_filters_by_platform_and_tactic`: `platform="windows"` matches `Windows`;
    a group never matches a platform; `tactic="ta0002"` keeps only the linked techniques;
    an unknown tactic id returns `total 0`, not an error.
  - `catalog_pages_by_key`: `limit=2` over 5 rows → `total 5`, 2 rows, `last` set;
    resuming with `after = last` returns rows 3–4; the last page has `last: None`.
  - `catalog_key_round_trips_and_refuses_garbage`: `from_bytes(to_bytes(k)) == Some(k)`
    for a key with non-ASCII and control characters; a truncated or extended byte string
    → `None`; a key with a 64-byte attack key, 256-byte title key and a 100-byte concept id
    encodes in ≤ 2048 bytes.
  - `catalog_enriches_only_the_page`: with 5 matches and `limit=2`, the enrichment read
    is called for exactly the 2 page ids (assert via `ScriptedReader::calls`).
- [ ] **Step 2: Run** `cargo nextest run -p cyber-gecko --no-default-features catalog` → FAIL.
- [ ] **Step 3: Implement** the types and `stix_catalog`.
- [ ] **Step 4: Run** → PASS. Also `cargo clippy -p cyber-gecko --no-default-features --all-targets -- -D warnings`.
- [ ] **Step 5: Commit** `cyber: the STIX catalog read`.

---

### Task 3: Catalog runtime op and cursor

**Files:**
- Modify: `gecko-runtime/src/ops/cursor.rs` (`CursorDomain::Stix`: `tag()` `"stix"`,
  `max_position` 2048)
- Modify: `gecko-runtime/src/ops/cyber.rs` (opts, outcome, `cyber_stix`)
- Modify: `gecko-runtime/src/lib.rs` (re-export the opts, outcome, `StixRow` and
  `StixKind`, as `DetectionOpts` is)
- Test: `gecko-runtime/tests/cyber_test.rs` (new `mod stix_reads`)

**Interfaces:**
- Consumes: Task 2's `CatalogFilter`, `CatalogRequest`, `CatalogKey`, `stix_catalog`,
  `StixRow`.
- Produces: `pub struct StixCatalogOpts { pub kinds: Option<String>, pub q:
  Option<String>, pub platform: Option<String>, pub tactic: Option<String>, pub
  include_retired: bool, pub limit: Option<usize>, pub cursor: Option<String> }`
  (`Default`); `pub struct StixCatalogOutcome { pub database: String, pub total: u64, pub
  has_more: bool, pub next_cursor: Option<String>, pub rows: Vec<StixRow> }`
  (Serialize/Deserialize, schemars under `schema`); `impl Database { pub async fn
  cyber_stix(&self, opts: StixCatalogOpts) -> Result<StixCatalogOutcome, RuntimeError> }`.

`cyber_stix`: `require_cyber`; build `CatalogFilter` (errors via `self.detect_error`);
bind `let owned = filter.cursor_filters();` then
`let filters: Vec<Option<&str>> = owned.iter().map(Option::as_deref).collect();` (as
`runs.rs:140-150`), and
`CursorScope { domain: CursorDomain::Stix, database: &self.name, reader: "", filters: &filters }`;
open the cursor and decode with `CatalogKey::from_bytes` (undecodable → `invalid_cursor()`);
build `CatalogRequest`; then `self.snapshot(doing)` and `stix_catalog`; seal `page.last`.
`has_more == next_cursor.is_some()`.

- [ ] **Step 1: Write failing live tests** in `mod stix_reads` (`cyber_runtime()`,
  `unique`, `Cleanup`). The cursor seal key is per `GeckoRuntime`, so each cursor test
  keeps **one** `db` handle across pages and re-syncs (a second `cyber_runtime()` would
  refuse the cursor):
  - `stix_catalog_lists_only_catalog_kinds`: seed with `matrix_reads::with_matrix_extras`
    (`cyber_test.rs:1038-1107`, has an `x-mitre-matrix`) plus `sync_sensors` → no row
    has a `sensor`/`monitored-environment`/`x-mitre-matrix` concept id; every `kind` is a
    `StixKind`.
  - `stix_catalog_pages_with_a_sealed_cursor`: `walkthrough::bundle()`, `limit=1` pages
    through all rows with no duplicate; `has_more` false on the last page.
  - `stix_catalog_cursor_survives_a_removed_row`: `type=attack-pattern&limit=1` gives
    page 1 (T1053, first by ATT&CK id); parse `walkthrough::bundle()`, drop that object,
    re-sync it on the same `db`, fetch page 2 with the cursor → `Ok`, no repeat.
  - `stix_catalog_refuses_a_cursor_for_other_filters`: the cursor from
    `type=attack-pattern&limit=1` replayed with `type=tactic` →
    `RuntimeError::InvalidInput { field: "cursor", .. }`.
  - `stix_catalog_is_empty_without_stix`: schema only → `total 0`, no rows.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --no-default-features --features cyber --test cyber_test stix_reads -j1` → FAIL.
- [ ] **Step 3: Implement** `CursorDomain::Stix` (add a case to the domain round-trip
  unit test in `cursor.rs`) and `cyber_stix`.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `runtime: the STIX catalog op`.

---

### Task 4: Neighborhood walk in `cyber-gecko`

**Files:**
- Create: `extensions/cyber-gecko/src/detect/neighborhood.rs`
- Modify: `extensions/cyber-gecko/src/stix/mod.rs` (`RelShape` and its fields
  `pub(crate)`; `pub(crate) fn relation_shape(relation: &str) -> Option<RelShape>` over
  `REL_SHAPES`, `SUBTECHNIQUE_OF`, `REVOKED_BY`, `TECHNIQUE_TACTIC`)
- Modify: `extensions/cyber-gecko/src/detect/request.rs`, `report.rs`, `mod.rs`
- Modify: `extensions/cyber-gecko/src/detect/matrix.rs:136`, `detections.rs:599` (switch
  to the shared helper); `matrix.rs:256` `claim_order` → `pub(crate)`

**Interfaces:**
- Produces (`mod.rs`): `pub(crate) fn is_human_verified(e: Option<Entrenchment>) -> bool`
  (`UserStated | Axiom`).
- Produces (`request.rs`):
  - `pub enum EdgeKind { TechniqueDetection, SubtechniqueOf, RevokedBy, AttributedTo,
    Uses, Mitigates, Indicates, TechniqueTactic }`: `Copy, Eq, Ord` (declaration order =
    priority), kebab-case; `pub fn as_str(self)`; `pub fn relation(self) -> &'static str`
    (schema label); `pub const DEFAULTS` = all but `TechniqueTactic`.
  - `pub enum Hops { One, Two }` (serialized as `1`/`2`).
  - `pub struct NeighborhoodRequest { pub seed: String, pub hops: Hops, pub edges:
    BTreeSet<EdgeKind>, pub include_retired: bool, pub max_nodes: usize, pub max_edges:
    usize }` with `pub fn new(seed: &str, hops: Option<u8>, edges: Option<&str>,
    include_retired: Option<bool>, max_nodes: Option<usize>, max_edges: Option<usize>)
    -> Result<NeighborhoodRequest, DetectError>`. Errors name `id` (blank or >
    `MAX_SEED_ID_LEN` bytes), `hops` (not 1 or 2), `edges` (blank, unknown, duplicate
    token), `max_nodes` (outside `2..=500`), `max_edges` (outside `1..=2000`).
- Produces (`report.rs`): `pub struct GraphNode { concept_id, entity_type: String,
  title: Option<String>, attack_id: Option<String>, retired_attack_id: Option<String>,
  live: bool, hop: u8 }`; `pub struct EdgeClaim { belief_id: String, entrenchment:
  Option<Entrenchment> (kebab option, as `ClaimCell`), confidence: Option<f64> }`;
  `#[serde(tag = "kind", rename_all = "kebab-case")] pub enum GraphEdge {
  TechniqueDetection { source, target, claim_count: u32, human_verified: bool,
  strongest: EdgeClaim }, SubtechniqueOf { source, target }, RevokedBy {..}, AttributedTo
  {..}, Uses {..}, Mitigates {..}, Indicates {..}, TechniqueTactic {..} }`;
  `pub struct Truncation { nodes: bool, edges: bool, omitted_nodes: u32, omitted_edges:
  u32 }`; `pub struct NeighborhoodBasis { claims: ClaimsBasis, attack: ReferenceBasis,
  documents: ReferenceBasis }`; `pub struct Neighborhood { basis, seed: String, hops: u8,
  nodes: Vec<GraphNode>, edges: Vec<GraphEdge>, truncated: Truncation }`.
- Produces (`neighborhood.rs`): `pub async fn neighborhood(graph: &dyn GraphReader,
  actor: &ActorId, point: &BitemporalPoint, req: &NeighborhoodRequest) ->
  Result<Neighborhood, DetectError>`; an unknown seed is `DetectError::NotFound {
  resource: "concept", .. }`.

Every walk read binds the frontier variable with a type, never a bare
`$f has concept-id`: `isa cyber-object` for typed-relation reads, `isa concept` for the
outgoing claim read, `isa attack-pattern` for the incoming claim read (the typed join
`detect/telemetry.rs:147-148` uses; an untyped per-row lookup costs a scan per row,
`stix/mod.rs:934-936`).

Under `ScriptedReader`, `read_rows` is one `read` per row, so every walk read needs one
scripted reply per frontier id in its bucket (e.g. 3 hop-1 techniques × each planned
read). Read order (scripted in this order): seed read (`concept-id`, `entity_type` via
`isa!`-label fetch, `retired-at` on `concept`); per hop, the planned reads in `EdgeKind`
order, outgoing before incoming, each a `read_rows` over its bucket (one scripted reply
per id); after the walk, the title read over all admitted ids, then the `cyber-object`
read over admitted ids whose `entity_type != "concept"` (a custom non-cyber subtype just
returns no row). The walk, candidate rules, `revoked-by` direction rule, stop-early rule,
admission ranking and edge boundary are exactly the spec's "The walk" section.
`strongest` uses `claim_order` on `ClaimCell { belief_id, logic_id: rule, entrenchment,
confidence }`.

- [ ] **Step 1: Write failing unit tests** in `neighborhood.rs`:
  - `neighborhood_request_refuses_bad_input`: `id=""`, a 1025-byte id, `hops=3`,
    `hops=0`, `edges=""`, `edges="uses,uses"`, `edges="concept-link"`, `max_nodes=1`,
    `max_nodes=501`, `max_edges=0`, `max_edges=2001` → each names its field.
  - `a_rule_seed_issues_one_walk_read`: seed `entity_type: "concept"`, default edges,
    `hops=1` → exactly one walk read (outgoing claims), then the two enrichment reads.
  - `a_group_seed_plans_by_subtype`: an `intrusion-set` seed, default edges, `hops=1`,
    issues exactly these 7 walk reads in this order: claim outgoing, `revoked-by` out,
    `revoked-by` in, `attributed-to` out, `attributed-to` in, `uses` out, `indicates` in;
    and none for claim incoming, `subtechnique-of`, `mitigates` or `technique-tactic`.
    (`intrusion-set` plays both `revoked-by` roles and `indicates:indicated`.)
  - `hop_two_keeps_rules_over_other_users`: group seed, `hops=2`, `max_nodes=6`, hop 1
    admits 3 techniques; hop 2 offers 2 rules (claims) and 5 other groups (`uses`) →
    both rules admitted before any other group.
  - `hop_two_does_not_run_when_hop_one_fills_the_cap`: `max_nodes=3`, 5 hop-1 neighbors
    → no hop-2 read; `truncated.nodes`, `omitted_nodes == 3`.
  - `output_ignores_row_order`: the same scripted rows in two orders → equal
    `Neighborhood`.
  - `no_edge_between_two_hop_two_nodes_and_none_dangling`: every edge's endpoints are in
    `nodes`; a hop-2 ↔ hop-2 relation in the data is absent.
  - `edge_cap_keeps_nodes`: `max_edges=1` → 1 edge, all admitted nodes kept,
    `truncated.edges`.
  - `a_claim_keeps_a_dead_technique_but_uses_does_not`: rule seed claiming a revoked
    technique → node with `live: false`, `retired_attack_id` set; group seed `uses` of a
    revoked technique → not admitted unless `include_retired`.
  - `revoked_by_reaches_forward_not_back`: a live technique with an incoming `revoked-by`
    from a revoked one → predecessor not admitted by default, admitted with
    `include_retired`; a revoked seed → its replacement admitted.
  - `claims_group_per_pair`: two beliefs on one (rule, technique) pair, one `llm` 0.9 and
    one `user-stated` 0.5, plus a duplicate row of the second belief → one edge,
    `claim_count 2`, `human_verified true`, `strongest` the `user-stated` belief.
  - `tool_derived_is_not_human_verified`: `is_human_verified(Some(ToolDerived))` false.
  - `walk_never_fetches_cyber_attributes_on_claim_neighbors`: no claim-read query text
    contains `attack-id`, `revoked` or `deprecated`; the cyber enrichment read's bound
    ids exclude `entity_type == "concept"` nodes.
  - `unknown_seed_is_not_found`.
- [ ] **Step 2: Run** `cargo nextest run -p cyber-gecko --no-default-features neighborhood` → FAIL.
- [ ] **Step 3: Implement** the types, `relation_shape`, `is_human_verified` (switch
  `matrix.rs` and `detections.rs` to it), and `neighborhood`.
- [ ] **Step 4: Run** `cargo nextest run -p cyber-gecko --no-default-features` (all,
  including the existing matrix/detections tests and `typed_relation_players`) → PASS;
  clippy as in Task 2.
- [ ] **Step 5: Commit** `cyber: the STIX neighborhood walk`.

---

### Task 5: Neighborhood runtime op

**Files:**
- Modify: `gecko-runtime/src/ops/cyber.rs`, `gecko-runtime/src/lib.rs` (re-export the
  opts, outcome and `GraphNode`, `GraphEdge`, `EdgeClaim`, `Truncation`,
  `NeighborhoodBasis`, `EdgeKind`)
- Test: `gecko-runtime/tests/cyber_test.rs` (`mod stix_reads`)

**Interfaces:**
- Consumes: Task 4's `NeighborhoodRequest::new`, `neighborhood`, report types.
- Produces: `pub struct NeighborhoodOpts { pub hops: Option<u8>, pub edges:
  Option<String>, pub include_retired: Option<bool>, pub max_nodes: Option<usize>, pub
  max_edges: Option<usize>, pub as_of: Option<DateTime<Utc>>, pub known_at:
  Option<DateTime<Utc>> }` (`Default`); `pub struct NeighborhoodOutcome { pub database:
  String, pub actor: String, pub as_of: Option<DateTime<Utc>>, pub known_at:
  Option<DateTime<Utc>>, pub basis: NeighborhoodBasis, pub seed: String, pub hops: u8,
  pub nodes: Vec<GraphNode>, pub edges: Vec<GraphEdge>, pub truncated: Truncation }`;
  `impl Database { pub async fn cyber_neighborhood(&self, id: &str, opts:
  NeighborhoodOpts) -> Result<NeighborhoodOutcome, RuntimeError> }`.

Shape as `cyber_detection`: `require_cyber`, validate via `NeighborhoodRequest::new`
before any handle, one `now`, `BitemporalPoint::resolve`, `self.snapshot`, errors via
`detect_read_error` (a `NotFound` becomes `RuntimeError::NotFound`).

- [ ] **Step 1: Write failing live tests** in `mod stix_reads` (claims via
  `mem_session().claim` as `detection_reads` does). For the group pivot, seed with
  `matrix_reads::with_matrix_extras` / `seed_extras` (G0016 uses T1059.001). For the
  retired-rule seed, make `detection_reads::sample_copy` and `seed_with` (~L2079, L2097)
  `pub(crate)` and use them:
  - `neighborhood_pivots_group_to_rules`: G0016 using T1059.001, a team claim from a
    rule on T1059.001; `hops=2` from the group → nodes include the technique (hop 1) and
    the rule (hop 2) and a `technique-detection` edge.
  - `neighborhood_hides_a_private_claim_from_another_reader`: a private claim; seed the
    rule as its owner → edge present; as another `view_as` actor → `200`, seed only, no
    edges.
  - `neighborhood_before_a_claim_was_known_hides_it`: `known_at` before the claim → no
    rule node from the technique seed.
  - `neighborhood_unknown_or_belief_seed_is_not_found`: an unknown id and a belief id →
    `RuntimeError::NotFound`.
  - `neighborhood_accepts_a_retired_rule_seed`: a rule retired by a later sync is still a
    valid seed (`live: false`).
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --no-default-features --features cyber --test cyber_test stix_reads -j1` → FAIL.
- [ ] **Step 3: Implement** `cyber_neighborhood`.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Time the walk early.** Write `neighborhood_latency_on_a_full_bundle`
  (gated on `GECKO_ATTACK_BUNDLE` as `matrix_latency_on_a_full_bundle`; if unset, ask the
  user for the path rather than reading a skip as a pass): `hops=2` around APT29
  (`G0016`'s concept id) and T1059 with default caps, run with `--no-capture`. Over
  500 ms: switch the slow typed-relation reads to one unparameterized read of every pair
  of that relation filtered in Rust (as `STORED_USES`), re-time, and report both numbers.
- [ ] **Step 6: Commit** `runtime: the STIX neighborhood op`.

---

### Task 6: HTTP routes, OpenAPI and contract fixtures

**Files:**
- Modify: `gecko-server/src/routes/cyber.rs` (query structs, handlers, registry entries
  after `cyberDetection`)
- Modify: `gecko-server/src/openapi/contract_tests.rs` (`fixtures()`)
- Regenerate: `gecko-server/openapi.json` (`just openapi`)
- Test: `gecko-server/tests/cyber_test.rs`

**Interfaces:**
- Consumes: Tasks 3 and 5.
- Produces: `pub struct StixQuery { #[serde(rename = "type")] pub kinds: Option<String>,
  pub q, pub platform, pub tactic: Option<String>, pub include_retired: Option<bool>,
  pub limit: Option<usize>, pub cursor: Option<String> }` (plain `Deserialize,
  JsonSchema`, like `MatrixQuery`); `pub struct NeighborhoodQuery { pub id: String, pub
  hops: Option<u8>, pub edges: Option<String>, pub include_retired: Option<bool>, pub
  max_nodes: Option<usize>, pub max_edges: Option<usize>, pub as_of, pub known_at }` (no
  `view_as`, no `deny_unknown_fields`). Routes: `GET /api/v0/db/{db}/cyber/stix`, op id
  `cyberStix`, `PlainDb`, `READ_ERRORS`; `GET /api/v0/db/{db}/cyber/stix/neighborhood`,
  op id `cyberStixNeighborhood`, `ReadDb`, `JUDGED_READ_ERRORS`, `required_id(&q.id)`.
  Both take `CyberEnabled`.

- [ ] **Step 1: Write failing HTTP tests** in `gecko-server/tests/cyber_test.rs`. The
  `cyber(...)` helper (L50-58) builds a fresh runtime per call and the cursor seal key is
  per runtime, so the two cursor tests build one `AppState` and send every request
  through it:
  - `stix_catalog_lists_and_pages`: `200`, `has_more`/`next_cursor` agree.
  - `stix_catalog_refuses_view_as`: `?view_as=x` → `400`.
  - `stix_catalog_bad_type_is_400`: `?type=sensor` → `400`, field `type`.
  - `neighborhood_accepts_view_as_and_names_the_actor`.
  - `neighborhood_unknown_seed_is_404`; `neighborhood_blank_seed_is_400` (`id=%20`).
  - `neighborhood_bad_params_are_400`: `hops=3`, `edges=uses,uses`, `edges=`.
  - `stix_catalog_foreign_cursor_is_400`: a cursor from `type=attack-pattern&limit=1`
    replayed with `type=tactic` → `400`, field `cursor`.
  - `stix_routes_are_403_without_cyber`: both routes → `403 FEATURE_DISABLED`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-server --no-default-features --features cyber --test cyber_test stix neighborhood -j1` → FAIL.
- [ ] **Step 3: Implement** the handlers and registry entries; run `just openapi`. Add
  `fixtures()` entries (following `matrix_fixtures`, `contract_tests.rs:1308`) named for
  **every** reachable component, or `every_response_schema_has_a_fixture` fails:
  `StixCatalogOutcome`, `StixRow` (every optional field set, and none), `StixKind` (each
  variant), `NeighborhoodOutcome`, `GraphNode` (each optional-field shape), `GraphEdge`
  (every variant), `EdgeClaim` (`entrenchment` set and `None`), `Truncation`,
  `NeighborhoodBasis`. The server imports these only through `gecko_runtime`, so Tasks 3
  and 5 re-export them from `gecko-runtime/src/lib.rs`.
- [ ] **Step 4: Run** the HTTP tests, then the drift and wire-conformance tests:
  `cargo nextest run -p gecko-server --no-default-features --features cyber` → PASS.
- [ ] **Step 5: Commit** `server: the STIX catalog and neighborhood routes` (include
  `openapi.json`).

---

### Task 7: Latency, docs, ledger, full verification

**Files:**
- Test: `gecko-runtime/tests/cyber_test.rs` (next to `matrix_latency_on_a_full_bundle`)
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/OWED-WORK-LEDGER.md`,
  `CLAUDE.md` (HTTP server paragraph: name `cyber/stix` and `cyber/stix/neighborhood`
  among the reads, one clause)

- [ ] **Step 1: Write** `stix_reads_latency_on_a_full_bundle`, gated on
  `GECKO_ATTACK_BUNDLE` exactly as `matrix_latency_on_a_full_bundle`: sync Enterprise
  20.1 + sample sensors + sample bundle, claim 50 techniques, then time and print the
  catalog with no filter (`limit=200`) and with `q=power`. (The neighborhood timings are
  Task 5 Step 5's; re-run that test here too.)
- [ ] **Step 2: Run** it with `GECKO_ATTACK_BUNDLE` set, `-j1 --no-capture`. Target: each
  under 500 ms. Record the numbers in `KNOWN-LIMITATIONS.md`'s "Measured on Enterprise
  ATT&CK 20.1" entry. A miss is reported to the user, not hidden.
  Add one `KNOWN-LIMITATIONS.md` entry: a malformed STIX id over about 1.6 KB on a
  catalog page boundary makes the catalog cursor fail to seal (`500`); conformant ids
  (`type--UUID`) cannot.
- [ ] **Step 3: Update the ledger**: move N30 from "Next up" to the done table with its
  tests named (as N29b's row), mark Stage 3 closed, bump "Last reconciled".
- [ ] **Step 4: Full CI verification**:
  ```bash
  cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1
  cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber
  cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings
  cargo clippy --workspace --exclude js-sandbox --no-default-features --features cyber --all-targets -- -D warnings
  cargo clippy -p gecko-mcp --no-default-features --features stdio,cyber --all-targets -- -D warnings
  cargo fmt --all -- --check
  scripts/check-extension-deps.sh
  ```
  All pass (TypeDB running).
- [ ] **Step 5: Commit** `docs: close N30 and Stage 3`.
