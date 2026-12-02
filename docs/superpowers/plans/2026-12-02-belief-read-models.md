# N22 — Belief read models — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Four visibility-safe, read-only belief views (list, card, provenance, blast-radius preview) as `Database` operations and always-listed MCP tools.

**Architecture:** `mem-gecko` gains a `reads` module of free functions over `&dyn GraphReader` that owns all the TypeQL. Each view runs inside one `TransactionReader` (new, `gecko-engine`) so it sees one snapshot. `gecko-runtime` validates options, opens the reader, maps "absent" to one `NotFound`, and wraps the views in outcomes. `gecko-mcp` exposes them with the 1 MiB rules.

**Tech Stack:** Rust 2024, TypeDB 3.15 (`typedb-driver`), `rmcp`, `serde`, `tokio`, `cargo nextest`.

**Spec:** `docs/superpowers/specs/2026-12-02-belief-read-models-design.md` (approved 2026-12-02). Reviewed by Fable 2026-12-02; its findings are folded in. Executors read the spec; this plan does not restate its rules, it cites them by section.

## Global Constraints

- Every view answers as one actor and never exposes a hidden belief's id or content, or a count that counts hidden items (spec Intent, anti-goals).
- No read writes anything: never an `agent` node, never a run, never an index touch (`RunResources`), never extension assembly.
- Not-found wording, verbatim and identical for card, provenance and preview: `RuntimeError::NotFound { resource: "belief", id, message: "belief `<id>` not found" }`.
- All TQL lives in `core/mem-gecko/src/tql.rs` or `core/mem-gecko/src/reads/`; every value goes through `Params`; every introspected label is validated before interpolation.
- Optional attributes are fetched (`$x.attr`), never matched with `has` (spec §3.1, §3.5).
- Belief list: order `concept-id` desc; `limit` default 25, `MAX_BELIEF_PAGE = 100`, over it `InvalidInput { field: "limit" }`.
- Provenance: `max_depth` default 8, `0..=32`; `max_nodes` default 100, `1..=500`; over a ceiling `InvalidInput` naming the field.
- Wire form of `BeliefState`, `Entrenchment`, `Visibility`, `DerivationMethod` is kebab-case; their own `derive(Serialize)` is unchanged.
- Gates before every commit, each by its own exit code: `cargo fmt --all -- --check`; `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`; the same with `--features cyber`.
- Suite: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`; TypeDB 3.15 on `127.0.0.1:1729`; never touch the `gecko` database.
- Stage named paths only. Comments are greenfield (no plan/task ids in code).

## Review Focus

1. **A team belief the actor also owns** — must appear once, so pages are exactly `limit` long and the cursor never skips (Task 2 pins it).
2. **An id that names an episode, anomaly or concept** passed to card/provenance/preview — must be the same not-found as a missing belief, not a type error or a partial card (Task 4 pins it for all three views via Task 8).
3. **A server lost mid-view** — must surface as `TYPEDB_UNREACHABLE`, not a storage error or a truncated result, and drop the dead connection (Task 1 pins it through the relay harness).
4. **A substrate-only database** (no cyber types) opening a card — must not error on unknown labels (Task 5 pins it).
5. **A belief whose `title` is missing or whose optional attributes are absent** — must still list and open, with `None` fields, never be dropped (Task 2 pins it with a raw-seeded belief).

---

## Plan-level rulings (deviations from the spec's letter, flagged for review)

- **Ruling R1 — one set of view structs, serialized once.** The spec (§4) puts a kebab adapter on runtime DTO fields and has the runtime "map" mem's structs. Mirroring ~15 structs field by field adds code and drift without changing the wire. Instead: `gecko-extension-api` gains `pub mod kebab` (a `serde(with)` adapter over `as_str`/`from_str`, plus `kebab::option`); mem's view structs derive `Serialize, Deserialize` with it; runtime outcomes wrap them (`#[serde(flatten)]`) and add `database` and `actor`. The wire contract is the same kebab-case JSON the spec describes. The enums' own derives are untouched.
  Conditions: `mem-gecko` gains a `serde` dependency (workspace, `derive`), and every `Option` field under `kebab::option` also carries `#[serde(default)]`.
- **Ruling R3 — domain-edge keys come from key hints, not schema annotations.** Matching on `@key` returns `[REP254]` on 3.15, so a read cannot discover a player's key. `GeckoRuntime` collects lazily, behind a `OnceLock<Vec<KeyHint>>` on `RuntimeInner` filled on the first `belief_card` (so `build()` still calls no factory and assembles nothing, and `[extensions] enabled` is never read), the `BeliefEdgeDecl`s it knows from code: cyber's `CYBER_BELIEF_EDGES` under the `cyber` feature and each builder-registered extension's `belief_edges()`. It passes them to mem as `KeyHint { relation, role, key }`; mem validates all three labels with `is_schema_label` before any enters a query (a builder-registered extension's decls have not been through `BeliefEdgeRegistry`), and refuses an invalid hint with `EpistemicError::InvalidInput`. A declared edge's player gets its `RoleDecl.key`; every player gets `concept-id`, `title` and `retired-at` when its type owns them (read with `$t owns $a`, which carries no annotation). This is the spec's own §3.5 sentence ("for a declared edge, its `RoleDecl.key`") made buildable.
- **Ruling R2 — row `text` is `Option<String>`.** `title` is `@card(0..1)` on `okf-concept`; the spec's "never fabricate" rule forbids defaulting it. Rows, card and provenance nodes all carry `text: Option<String>`.

---

### Task 1: `TransactionReader`

**Files:**
- Modify: `core/gecko-engine/src/db/graph_store.rs` (add type; share `entries`, `collect_documents`, `validate_read_rows`)
- Modify: `core/gecko-engine/src/db/mod.rs` (re-export)
- Test: `core/mem-gecko/tests/writer_reader_integration/reads_snapshot.rs` (+ `mod reads_snapshot;` in `main.rs`); `gecko-runtime/tests/connection_test.rs` (its private `Relay` harness)

**Interfaces:**
- Produces: `pub struct TransactionReader` with `pub async fn open(handle: GraphHandle) -> Result<TransactionReader, DbError>` and `impl GraphReader for TransactionReader`. Driver errors map through `handle.connection_failure(&e)` → `EpistemicError::Unreachable(message)`, else `EpistemicError::Storage`; `GraphOpError::Refused(e)` passes through.

- [ ] **Step 1: Write the failing test** `a_transaction_reader_sees_one_snapshot`: open a `Fixture`, seed one belief with `MemWriter`, open `TransactionReader::open(router.graph_handle().await?)`, read the belief count (`match $b isa belief; fetch { "id": $b.concept-id };`) → 1; write a second belief through the `MemWriter`; read again through the same reader → still 1; a fresh reader → 2.
- [ ] **Step 2: Run** `cargo nextest run -p mem-gecko --no-default-features --test writer_reader_integration reads_snapshot -j 1` → FAIL (type missing).
- [ ] **Step 3: Implement `TransactionReader`** holding `(GraphHandle, typedb_driver::Transaction)`; `read`/`read_rows` run on the held transaction, reusing `entries`, `validate_read_rows` and `collect_documents` exactly as `RouterGraphStore` does. It has no stop flag of its own; the runtime classifies the `Unreachable` it returns.
- [ ] **Step 4: Write the failing test** `a_cut_connection_mid_view_is_unreachable_and_drops_it` in `gecko-runtime/tests/connection_test.rs`, modelled on `a_cut_connection_mid_store_is_unreachable_and_flagged`: open a `TransactionReader` through the relay, read once, cut the relay, read again → `EpistemicError::Unreachable(_)` and `!conn.is_connected()`.
- [ ] **Step 5: Run** the Step 2 command and `cargo nextest run -p gecko-runtime --no-default-features --test connection_test mid_view -j 1` → PASS.
- [ ] **Step 6: Gates, commit** `gecko-engine: TransactionReader, one read transaction behind GraphReader`.

### Task 2: `reads` module, visibility fragment, belief list (filters, paging)

**Files:**
- Create: `core/mem-gecko/src/reads/mod.rs`, `core/mem-gecko/src/reads/list.rs`
- Modify: `core/mem-gecko/src/tql.rs` (add `visible_to_actor`), `core/mem-gecko/src/lib.rs` (`pub mod reads;`)
- Modify: `core/gecko-extension-api/src/semantic.rs`, `epistemic.rs` (add `pub mod kebab` + `KebabEnum` impls; Ruling R1); `core/mem-gecko/Cargo.toml` (`serde`)
- Test: `core/mem-gecko/tests/writer_reader_integration/reads_list.rs`; Tier-1 serde test in `gecko-extension-api`

**Interfaces:**
- Produces (in `mem_gecko::reads`):
  - `pub struct ReadScope<'a> { pub graph: &'a dyn GraphReader, pub actor: &'a ActorId, pub now: DateTime }`
  - `pub struct BeliefQuery { pub state: Option<BeliefState>, pub entrenchment: Option<Entrenchment>, pub owner: Option<ActorId>, pub visibility: Option<Visibility>, pub limit: usize, pub cursor: Option<String> }` (Task 3 adds `contested: Option<bool>`, `as_of: Option<DateTime>`, `known_at: Option<DateTime>`)
  - `pub struct BeliefRow { id: String, text: Option<String>, state: BeliefState, holds_now: bool, confidence: Option<f64>, entrenchment: Option<Entrenchment>, visibility: Visibility, owners: Vec<String>, contested: bool, recorded_from: DateTime }` (all `pub`, serde per R1)
  - `pub struct BeliefPage { pub beliefs: Vec<BeliefRow>, pub has_more: bool, pub next_cursor: Option<String> }`
  - `pub async fn belief_list(scope: &ReadScope<'_>, q: &BeliefQuery) -> Result<BeliefPage, EpistemicError>`
  - `tql::visible_to_actor(var: &str, tag: &str) -> String` (binds `$aid`; never `$ag isa agent`; `not { not { … } }`-wrapped; works for any `memory-item`)
  - `gecko_extension_api::kebab::{serialize, deserialize}` and `kebab::option::{serialize, deserialize}` over `pub trait KebabEnum: Sized { fn as_str(&self) -> &'static str; fn from_str(s: &str) -> Option<Self>; }`

- [ ] **Step 1: Write the failing Tier-1 test** `kebab_adapter_round_trips_every_variant` in `gecko-extension-api`: a struct with `#[serde(with = "kebab")] e: Entrenchment` serializes `UserStated` as `"user-stated"`; an unknown string is a deserialize error; `kebab::option` maps `None` ↔ `null`. Run `cargo nextest run -p gecko-extension-api --no-default-features kebab` → FAIL; implement; → PASS.
- [ ] **Step 2: Write the failing live tests** in `reads_list.rs`:
  - `an_owned_team_belief_lists_once` — owner `a` writes a `Team` belief; `belief_list` as `a`, `limit` 10 → exactly one row with that id.
  - `a_fresh_actor_lists_team_and_shared_but_not_private` — `a` writes private, team, shared; list as `"nobody"` → team and shared ids only; then `raw_fetch` for `agent-id == "nobody"` → empty (no node written).
  - `owner_filter_still_enforces_visibility` — `alice` writes private P and team T; list as `bob` with `owner: alice` → only T.
  - `filters_state_entrenchment_visibility` — one assertion per filter, using supersede/retract to make `superseded`/`retracted` states.
  - `paging_is_exact_newest_first` — seven **team beliefs owned by the lister** (so a duplicating visibility fragment breaks paging), `limit` 3: pages of 3, 3, 1; `has_more` true, true, false; ids strictly descending across pages; no id twice.
  - `a_belief_without_optional_attributes_still_lists` — raw-seed (its own TQL, not `seed_provenance`, whose ownership is private) a belief with `belief-state`, `salience`, `base-activation`, `last-access`, one `belief-validity` row and a `team` `ownership`, but no `title`, `confidence` or `entrenchment`; it lists with `text: None`, `confidence: None`, `entrenchment: None`.
  - `recorded_from_is_the_earliest_interval_even_when_closed` — a superseded belief's row carries its first `recorded-from`.
- [ ] **Step 3: Run** `cargo nextest run -p mem-gecko --no-default-features --test writer_reader_integration reads_list -j 1` → FAIL.
- [ ] **Step 4: Implement** `visible_to_actor` and `belief_list`; the row's `contested` is computed in Task 3 (this task's tests do not assert it). The page query sorts `concept-id` desc, applies `concept-id < $cursor` when set, and limits to `limit + 1` (an interpolated integer the runtime has validated; `limit` cannot go through `Params`). Row details may be fetched by a second `read_rows` batched over the page's ids in the same reader; its documents come back unordered, so re-order them by the page's ids. `recorded_from` is the minimum over the fetched intervals, taken in Rust (a `reduce` fetch subquery is `[FER20]`). Visibility `private` matches an absent attribute or `"private"`; row `visibility` maps absent to `Private`.
- [ ] **Step 5: Run** Step 3's command → PASS. If `concept-id < $cursor` or the `not { not { … } }` guard misbehaves on 3.15, stop and raise it (spec "Left to the builder").
- [ ] **Step 6: Gates, commit** `mem-gecko: belief list read with actor-safe visibility and keyset paging`.

### Task 3: Belief list time filter and `contested`

**Files:**
- Modify: `core/mem-gecko/src/reads/list.rs`, `core/mem-gecko/src/tql.rs`
- Test: `core/mem-gecko/tests/writer_reader_integration/reads_list.rs`

**Interfaces:** Consumes Task 2's `BeliefQuery`/`belief_list`. Adds `contested`, `as_of`, `known_at` to `BeliefQuery` and computes `BeliefRow::contested`.

- [ ] **Step 1: Write the failing tests:**
  - `time_filters_follow_recall_routing` — four cases: neither (superseded and retracted beliefs list); `as_of` alone = `believed-at`; `known_at` alone = `believed-as-of(known_at, known_at)`; both = `believed-as-of(as_of, known_at)`. Assert ids per case against a supersede made at a known stamp.
  - `contested_needs_a_visible_peer` — `b` contests team T1 against team T2: T1 lists `contested: true` for `a` (anomaly owned by `b`); `b` contests team T3 against its private P: T3 is `contested: false` for `a` and `contested: true` for `b`; `contested: Some(true)` filter returns T1 once even after a second contradiction over T1.
  - `as_of_contested_ignores_later_and_undated_contradictions` — a contradiction stamped after `known_at` and a raw-seeded one with no `created-at` do not count under `known_at`; both count present-state.
- [ ] **Step 2: Run** `… reads_list -j 1` → FAIL.
- [ ] **Step 3: Implement** the time routing (the `match (as_of, known_at)` of `reader.rs`'s recall) and the `contested` predicate (`not { not { … } }` for true, `not { … }` for false; `created-at <= $known_at` when `known_at` is set).
- [ ] **Step 4: Run** → PASS. **Step 5: Gates, commit** `mem-gecko: belief list time filter and visible-peer contested`.

### Task 4: Belief card (without domain edges) and the target gate

**Files:**
- Create: `core/mem-gecko/src/reads/card.rs`
- Modify: `core/mem-gecko/src/reads/mod.rs` (shared `target_visible(scope, id) -> Result<bool, EpistemicError>`), `tql.rs`
- Test: `core/mem-gecko/tests/writer_reader_integration/reads_card.rs`

**Interfaces:**
- Produces:
  - `pub struct BeliefCardView { #[serde(flatten)] pub row: BeliefRow, pub retrieval_provenance: Option<String>, pub intervals: Vec<IntervalView>, pub supersedes: Vec<SupersessionLink>, pub superseded_by: Option<SupersessionLink>, pub rests_on: Vec<String>, pub contradictions: Vec<ContradictionView>, pub retraction: Option<RetractionView>, pub domain_edges: Vec<DomainEdge> }`
  - `IntervalView { valid_from, valid_to: Option, recorded_from, recorded_to: Option }`; `SupersessionLink { id, reason: Option<String>, created_at }`; `ContradictionView { peers: Vec<String>, created_at: Option<DateTime> }`; `RetractionView { at, reason: Option<String>, retractor: String, run_id: String }`
  - `pub async fn belief_card(scope: &ReadScope<'_>, id: &str) -> Result<Option<BeliefCardView>, EpistemicError>` — `None` means not found (missing, hidden, or not a belief)
  - `pub(crate) async fn target_visible(scope: &ReadScope<'_>, id: &str) -> Result<bool, EpistemicError>` (reused by Tasks 6, 7)
- Declares `DomainEdge` and `DomainEdgePlayer` (shapes in Task 5) in `reads/edges.rs`; the card returns `domain_edges: vec![]` until Task 5 fills it.

- [ ] **Step 1: Write the failing tests:**
  - `missing_hidden_and_non_belief_ids_are_all_none` — a missing id, `a`'s private belief read as `b`, an episode id, an anomaly id, a concept id → `None` each.
  - `a_fresh_actor_opens_a_team_card` — `a`'s team T with a team supersessor, a team assumption and a team contradiction peer; card as `"nobody"` shows all three links; no `agent` node for `nobody` afterwards.
  - `card_filters_every_linked_item` — `a`'s team T rests on `b`'s private P and on `a`'s episode E; T is superseded by `b`'s private S; read as `a`: `rests_on == [E]`, `superseded_by == None`; read as `b`: `rests_on == [P]` excludes E, `superseded_by.id == S`.
  - `card_intervals_are_sorted_and_retraction_names_its_run` — supersede then retract: intervals ordered by `(recorded_from, valid_from)`; `retraction.run_id` equals the retracting run; `supersedes[0].reason` equals the reason given.
  - `contradiction_with_no_visible_peer_is_omitted` — the T3/P case of Task 3 shows no contradiction on T3's card for `a`.
- [ ] **Step 2: Run** `… reads_card -j 1` → FAIL. **Step 3: Implement.** **Step 4:** → PASS.
- [ ] **Step 5: Gates, commit** `mem-gecko: belief card read; one not-found for missing, hidden and non-belief ids`.

### Task 5: Domain edges on the card

**Files:**
- Create: `core/mem-gecko/src/reads/edges.rs`
- Modify: `core/mem-gecko/src/reads/card.rs`; `core/gecko-extension-api/src/migration.rs` (make the label predicate public as `pub fn is_schema_label(s: &str) -> bool`) and `core/gecko-engine/src/db/label.rs` (delegate to it); `gecko-runtime/src/builder.rs`, `lib.rs` (collect key hints, Ruling R3)
- Test: `core/mem-gecko/tests/belief_edge_integration.rs` (its own `Fixture`, which has no `raw_seed`/`belief_vis`; add the helpers the tests need there)

**Interfaces:**
- Shapes (declared in Task 4): `pub struct DomainEdge { pub relation: String, pub belief_role: String, pub attrs: BTreeMap<String, serde_json::Value>, pub players: BTreeMap<String, Vec<DomainEdgePlayer>> }`; `pub struct DomainEdgePlayer { pub type_label: String, pub fields: BTreeMap<String, serde_json::Value> }`.
- Produces: `pub struct KeyHint { pub relation: String, pub role: String, pub key: String }`; `ReadScope` gains `pub key_hints: &'a [KeyHint]`; `pub(crate) async fn domain_edges(scope: &ReadScope<'_>, id: &str) -> Result<Vec<DomainEdge>, EpistemicError>`.
- The skip list is a `const` of relation labels: mem's own relations plus every relation the populations-cut and second-cut designs removed (`docs/superpowers/specs/2026-11-24-populations-cut-design.md`, `…-second-cut-design.md`). Entities are not in it.

- [ ] **Step 0: Probe on 3.15** (a scratch test, deleted after): through `GraphReader::read`, fetch (a) the relations and roles `belief` plays, as type and role labels, from `match $t label belief; $t plays $r; $rel relates $r;` with `label(...)` lets; (b) the attributes a type owns via `$t owns $a`; (c) a relation instance's players by role via `links ($role: $p)` and its owned attributes. If any form is refused, stop and raise it. Record the working forms in `TYPEDB-NOTES.md` in Task 10.
- [ ] **Step 1: Write the failing tests** against the real probe schema (`probe-link` relates `probe-claim` (belief), `probe-subject` (concept), `probe-object` (`probe-target`, which owns `probe-ref @unique` and `probe-tag`); `probe-link` owns `probe-verdict @card(1)`):
  - `a_card_shows_a_probe_edge_with_compact_player_fields` — the subject concept has `title`, `body`, `code-block`; the card's edge has `attrs["probe-verdict"]`, the subject's `concept-id` and `title`, and **no** `body` or `code-block` key.
  - `a_key_hint_adds_the_declared_key` — with `KeyHint { relation: "probe-link", role: "probe-object", key: "probe-ref" }` the object player carries `probe-ref`, and `probe-tag` is absent; without the hint `probe-ref` is absent.
  - `a_retired_player_without_its_optional_key_still_shows` — strip the subject's optional attribute and set `retired-at`; the edge remains with `retired-at`.
  - `a_role_with_two_players_keeps_both` — sorted.
  - `a_substrate_only_database_reads_a_card` (in `reads_card.rs`, plain `Fixture`) — `domain_edges` empty, no error. A regression pin: it already passes at Task 4.
  - `an_edge_with_a_hidden_memory_item_player_is_dropped` — raw-define a relation (outside the registry) with roles a belief and an episode play; another actor's episode → edge absent; the actor's own episode → edge present; a concept player is never gated.
  - `cut_leftover_relations_are_skipped` — raw-define one cut relation label (`support`) with `belief plays support:…`, **insert an instance linking the target belief**, and assert the card reads without error and shows no `support` edge.
- [ ] **Step 2: Run** `cargo nextest run -p mem-gecko --no-default-features --test belief_edge_integration card -j 1` and `… reads_card` → FAIL.
- [ ] **Step 3: Implement** with the forms Step 0 confirmed: introspect the relations `belief` and its supertypes play, validate each label with `is_schema_label`, drop the skip list, then one fetch per remaining relation: the relation's owned attributes, and per player its type label plus those of `concept-id`, `title`, `retired-at` and any hinted key that its type owns. In `gecko-runtime`, collect the key hints lazily (Ruling R3) and add Tier-1 tests `key_hints_come_from_code_without_assembly` (cyber feature: contains `technique-detection`'s key; `extensions.get().is_none()`; `build()` calls no factory) and, in mem, `an_invalid_key_hint_label_is_refused`.
- [ ] **Step 4:** → PASS. **Step 5: Gates, commit** `mem-gecko: belief card domain edges from the live schema, compact players`.

### Task 6: Provenance

**Files:**
- Create: `core/mem-gecko/src/reads/provenance.rs`
- Modify: `tql.rs`
- Test: `core/mem-gecko/tests/writer_reader_integration/reads_provenance.rs`

**Interfaces:**
- Produces: `pub struct ProvenanceBounds { pub max_depth: usize, pub max_nodes: usize }`; `pub struct ProvenanceView { pub root: String, pub nodes: Vec<ProvNode>, pub derivations: Vec<DerivationEdge>, pub origins: Vec<OriginLink>, pub retrievals: Vec<RetrievalView>, pub truncated: bool }`; `ProvNode { id, kind: NodeKind, text: Option<String>, state: Option<BeliefState>, holds_now: Option<bool> }`; `enum NodeKind { Belief, Episode, Anomaly }` (kebab); `DerivationEdge { derived, sources: Vec<String>, method: DerivationMethod, confidence: Option<f64> }`; `OriginLink { memory, origin: Origin, kind: Option<String> }`; `enum Origin { DocRun { run_id }, Concept { concept_id }, ExternalResource { target_url } }` (`#[serde(tag = "type", rename_all = "kebab-case")]`); `RetrievalView { synthesized, method: Option<String>, candidate_count: Option<i64>, surfaced: Vec<SurfacedView> }`; `SurfacedView { id, similarity: Option<f64>, was_used: Option<bool> }`.
- `pub async fn provenance(scope: &ReadScope<'_>, id: &str, bounds: ProvenanceBounds) -> Result<Option<ProvenanceView>, EpistemicError>`.

- [ ] **Step 1: Write the failing tests:**
  - `the_walk_stops_at_a_hidden_node` — team B ← `b`'s private P ← team T (derivations); as `a`: nodes `{B}`, B's derivation `sources: []`, T absent.
  - `a_diamond_is_one_node_two_edges` — C ← A ← E and C ← B ← E: E appears once; two derivation edges reach it.
  - `truncation_is_deterministic_and_honest` — fan-out of 5 sources, `max_nodes: 3` twice → identical node ids, `truncated: true`; a chain of exactly `max_depth` ending in a root → `truncated: false`; `max_depth: 0` → root only, its origins and retrievals.
  - `anomaly_nodes_have_no_text` and `an_external_resource_origin_shows` (raw-seeded `source-link` to an `external-resource`).
  - `a_non_owner_sees_trimmed_retrieval_context` — `a` recalls (stub index surfacing team X and `a`'s private Y), derives team D from it; as `b`: one retrieval for D, `surfaced == [X]`, `candidate_count: None`; as `a`: both surfaced, `candidate_count: Some(_)`; when only Y was surfaced, `b` sees the retrieval with `surfaced: []`.
  - `missing_hidden_and_non_belief_roots_are_none` (missing, hidden, episode, concept ids).
  - `a_fresh_actor_walks_team_provenance` — team B derived from team A; as `"nobody"`: both nodes, one edge; no `agent` node written.
- [ ] **Step 2: Run** `… reads_provenance -j 1` → FAIL.
- [ ] **Step 3: Implement** the BFS of spec §3.3: one `read_rows` per hop over the frontier ids, visibility via `visible_to_actor` on each source, new ids sorted before enqueueing, a visited set; `truncated` per the spec's two conditions; then one `read_rows` for origins of all nodes and one for retrievals of all belief nodes, all on `scope.graph`.
- [ ] **Step 4:** → PASS. **Step 5: Gates, commit** `mem-gecko: provenance DAG read, pruned at hidden nodes`.

### Task 7: Blast-radius preview, shared with `retract`

**Files:**
- Create: `core/mem-gecko/src/reads/blast.rs`
- Modify: `core/mem-gecko/src/tql.rs` (`visible_blast_radius_read` onto `visible_to_actor`; one shared dependent fragment)
- Test: `core/mem-gecko/tests/writer_reader_integration/reads_blast.rs`

**Interfaces:**
- Produces: `pub struct BlastPreviewView { pub target: BlastTarget, pub dependents: Vec<BlastDependent> }`; `BlastTarget { id, state: BeliefState, holds_now: bool, entrenchment: Option<Entrenchment> }`; `BlastDependent { id, text: Option<String>, entrenchment: Option<Entrenchment>, visibility: Visibility, owners: Vec<String> }`; `pub async fn blast_radius_preview(scope: &ReadScope<'_>, id: &str) -> Result<Option<BlastPreviewView>, EpistemicError>`.

- [ ] **Step 1: Write the failing tests:**
  - `a_fresh_actor_previews_team_dependents` — team D rests on team R (owner `a`); preview of R as `"nobody"` → `[D]`; no `agent` node for `nobody` afterwards.
  - `the_preview_matches_what_retract_reports` — R with dependents: team D1 (holding), team D2 already retracted (not holding), `b`'s private D3; preview as `"nobody"`, then `retract` R as `"nobody"` (retract needs visibility, not ownership): the report's radius ids equal the preview's (`[D1]`). Repeat as `a`.
  - `a_dependent_through_a_hidden_belief_is_reported` — R ← `b`'s private P ← team D: preview of R as `a` lists D, never P (spec §3.4 decision).
  - `missing_hidden_and_non_belief_targets_are_none` (missing, hidden, episode, concept ids) and `a_retracted_target_still_reports_its_state`.
- [ ] **Step 2: Run** `… reads_blast -j 1` and `… retract -j 1` → the new tests FAIL, existing retract tests PASS.
- [ ] **Step 3: Implement**; `retract_committed` keeps calling the shared read with no state gate on the target.
- [ ] **Step 4: Run** `… reads_blast`, `… retract`, `… gate_visibility` → PASS.
- [ ] **Step 5: Gates, commit** `mem-gecko: visible-and-current blast-radius preview, shared with retract`.

### Task 8: Runtime operations and outcomes

**Files:**
- Create: `gecko-runtime/src/ops/beliefs.rs`
- Modify: `gecko-runtime/src/ops/mod.rs`, `gecko-runtime/src/lib.rs` (exports; `server_and_read_ops_never_assemble_extensions`)
- Test: `gecko-runtime/tests/beliefs_test.rs`; Tier-1 tests in `beliefs.rs`

**Interfaces:**
- Consumes: `mem_gecko::reads::*` (Tasks 2–7), `TransactionReader::open` (Task 1).
- Produces (exported from `gecko_runtime`):
  - `pub const MAX_BELIEF_PAGE: usize = 100; pub const MAX_PROVENANCE_DEPTH: usize = 32; pub const MAX_PROVENANCE_NODES: usize = 500;`
  - `pub struct BeliefListOpts { pub state: Option<BeliefState>, pub contested: Option<bool>, pub entrenchment: Option<Entrenchment>, pub owner: Option<ActorName>, pub visibility: Option<Visibility>, pub as_of: Option<DateTime<Utc>>, pub known_at: Option<DateTime<Utc>>, pub limit: Option<NonZeroUsize>, pub cursor: Option<String> }` (`Default`)
  - `pub struct ProvenanceOpts { pub id: String, pub max_depth: Option<usize>, pub max_nodes: Option<NonZeroUsize> }`
  - Outcomes, each `{ database: String, actor: String, #[serde(flatten)] view }`: `BeliefListOutcome` (over `BeliefPage`), `BeliefCard` (over `BeliefCardView`), `ProvenanceOutcome` (over `ProvenanceView`), `BlastRadiusPreview` (over `BlastPreviewView`)
  - `impl Database { pub async fn belief_list(&self, opts: BeliefListOpts) -> Result<BeliefListOutcome, RuntimeError>; pub async fn belief_card(&self, id: &str) -> Result<BeliefCard, RuntimeError>; pub async fn provenance(&self, opts: ProvenanceOpts) -> Result<ProvenanceOutcome, RuntimeError>; pub async fn blast_radius_preview(&self, id: &str) -> Result<BlastRadiusPreview, RuntimeError>; }`
  - Re-export `BeliefState`, `Visibility` from `gecko_extension_api` alongside `Entrenchment`.

- [ ] **Step 1: Write failing Tier-1 tests** (no TypeDB; they must fail before any connect): `blank_id_is_refused_before_io` (card, provenance, preview → `InvalidInput { field: "id" }`), `blank_cursor_is_refused_before_io`, `limit_over_the_page_ceiling_is_refused` (101 → `field: "limit"`), `provenance_bounds_over_their_ceilings_are_refused` (`max_depth: 33`, `max_nodes: 501`), `outcomes_serialize_kebab_case` (hand-built snapshots of all four outcomes: `"state":"asserted"`, `"entrenchment":"user-stated"`, `"visibility":"team"`, `"method":"llm-synthesis"`, an `Origin` of each kind, each `NodeKind`, and the flattened `database`/`actor`; each round-trips through `Deserialize`). Extend `server_and_read_ops_never_assemble_extensions` to call all four (with a database that does not exist is fine; assert `extensions.get().is_none()` and `resources.is_untouched()`).
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --no-default-features --lib beliefs` → FAIL.
- [ ] **Step 3: Implement**: validate; open the store's `GraphHandle` the way `MemSession::store` does; `TransactionReader::open`; build `ReadScope { actor: ActorId::new(self.actor().as_str()), now: Utc::now(), … }`; map `None` to the Global Constraints not-found; map `EpistemicError` through `inner.graph_error` (options are already validated, so a mem-side `InvalidInput` is not re-labelled `field: "input"`) and `DbError` through `inner.db_error`.
- [ ] **Step 4: Write failing live tests** in `gecko-runtime/tests/beliefs_test.rs` (pattern of `memory_test.rs`): `not_found_is_identical_across_views` (missing, hidden, episode id: the three `ErrorEnvelope`s are byte-identical apart from `id`); `view_as_reads_another_actors_scope` (`db.with_actor("bob")` hides Alice's private belief from list and card); `a_missing_database_answers_as_query_does` (the four views return the same `ErrorCode` as `query` on a database that does not exist, as `recall_test.rs` pins for recall).
- [ ] **Step 5: Run** `cargo nextest run -p gecko-runtime --no-default-features --test beliefs_test -j 1` → PASS after implementation; rerun Step 2 → PASS.
- [ ] **Step 6: Gates, commit** `gecko-runtime: belief list, card, provenance and blast-radius preview`.

### Task 9: MCP tools

**Files:**
- Modify: `gecko-mcp/src/server.rs` (four tools + input structs), `gecko-mcp/src/result.rs` (four result builders), `gecko-mcp/src/main.rs` (`tool_names`), `gecko-runtime` `default_gecko_toml` comment if it lists tools
- Test: `gecko-mcp/tests/server_test.rs` (update the exact tool sets at its tool-list assertions and extend `the_tools_carry_their_hints`), `gecko-mcp/tests/stdio_test.rs` (update its exact tool set; add a stdio call per read tool), Tier-1 in `result.rs` / `main.rs`

**Interfaces:**
- Tools `beliefs`, `belief`, `provenance`, `blast_radius`, annotated `read_only_hint = true, idempotent_hint = true, destructive_hint = false`, on `self.db`, listed regardless of policy.
- Inputs (`deny_unknown_fields`): `BeliefsInput { state, contested, entrenchment, owner, visibility, as_of, known_at, limit, cursor }` (strings parsed via `from_str` / `rfc3339`; unknown value → `InvalidInput` naming the field; `owner` via `ActorName`); `BeliefInput { id }`; `ProvenanceInput { id, max_depth, max_nodes }`; `BlastRadiusInput { id }`.
- `result.rs`: `beliefs_result` (over 1 MiB → `InvalidInput { field: "limit" }`), `belief_result` (→ `field: "id"`), `provenance_result` (→ `field: "max_nodes"`), `blast_radius_result` (cuts `dependents` with `keep_leading`-style fitting; adds `dependents_total: usize`, `dependents_truncated: bool` and a note, mirroring `retract_result`).

- [ ] **Step 1: Write failing Tier-1 tests:** `tool_names` always contains the four (with and without writes/query); `an_oversized_blast_preview_is_cut_not_an_error`; `an_oversized_belief_page_names_limit`; `an_unknown_state_names_its_field`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber --lib` → FAIL. **Step 3: Implement.** Tool descriptions: `provenance` says it follows derivations only (assumptions are on `belief`, downstream impact on `blast_radius`); `GeckoMcp::instructions` gains one sentence: inspect beliefs, open one, see why it is believed, and preview a retraction. **Step 4:** → PASS.
- [ ] **Step 5: Write the failing live tests**: in `stdio_test.rs`, `the_read_tools_list_and_answer_over_stdio` (the four are listed; each answers one call); and in-process `the_read_tools_answer` (pattern of `writes_test.rs`): with writes on, `derive` a belief, then `beliefs` lists it, `belief` opens it, `provenance` returns its root, `blast_radius` returns an empty `dependents`; `belief` on a missing id returns the not-found envelope. Run `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -j 1` → PASS after Step 3.
- [ ] **Step 6: Gates, commit** `gecko-mcp: beliefs, belief, provenance and blast_radius read tools`.

### Task 10: Docs and ledger

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/TYPEDB-NOTES.md`, `extensions/README.md`, `docs/refactor/OWED-WORK-LEDGER.md`, `README.md` if it lists MCP tools

- [ ] **Step 1:** `KNOWN-LIMITATIONS.md`: contested hidden when the only peer is private; derivation sources hidden (`sources: []`); no total count on the list; a blast-radius preview can show that a hidden link connects the target to a visible dependent; "view as" is not offered over MCP.
- [ ] **Step 2:** `extensions/README.md`: a belief-edge relation appears on the belief card generically, with compact player fields.
- [ ] **Step 2b:** `TYPEDB-NOTES.md`: the schema-introspection fetch forms Task 5's probe confirmed on 3.15.
- [ ] **Step 3:** Ledger: move N22 to Landed since the review, naming the design doc and the pinning tests; update the "Last reconciled" line at merge time.
- [ ] **Step 4:** Full suite `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1` and `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -j 1` → PASS; gates; commit `N22: docs and ledger`.
