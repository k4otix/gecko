# N27 Knowledge and Schema Read Models Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Serve `GET /bundles`, `GET /concepts`, `GET /concept?id=` and `GET /schema` under `/api/v0/db/{db}/`, typed in `openapi.json`, working on older databases.

**Architecture:** `gecko-runtime` gains read ops on `Database` in a new `ops/knowledge/` module, modelled on N24's playbook discovery (`ops/playbooks.rs`): it owns the TypeQL, the schema probes and the response types. Linked-belief discovery is a new `mem-gecko::reads` function beside `belief_list`, so visibility stays in one place. `gecko-server` adds one thin route module.

**Tech Stack:** Rust, TypeDB 3.15 (`typedb-driver`), axum 0.8, serde/schemars, nextest.

**Spec:** `docs/superpowers/specs/2026-12-03-knowledge-read-models-design.md` (read it whole; section numbers below are its).

## Global Constraints

- Build and test with `--no-default-features` (plus `--features cyber` for the workspace suite). Integration tests need TypeDB on `127.0.0.1:1729` (admin/password), use throwaway databases that delete themselves, and run one at a time (`-j 1` / `--test-threads=1`). Never touch the database named `gecko`.
- All TQL is parameterized through `given` rows; only a validated integer `limit` and schema labels read from the schema itself (validated with `validate_schema_label`) are inlined.
- No live-TypeDB test in `src/`: serviceless unit tests only there; live tests go under `tests/`.
- Comments are greenfield: describe what the code does now. No task numbers, plan tags or changelog phrasing in code.
- Response types derive `schemars::JsonSchema` behind `cfg_attr(feature = "schema", …)` like `PlaybookDetail`; optional fields use `#[serde(default, skip_serializing_if = "Option::is_none")]`.
- Every list in a response is sorted (spec §5.4, last line).
- `next_cursor` serializes as `null` when absent, as N24's `PlaybookListOutcome` does (no `skip_serializing_if` on it).
- Datetimes in fetched documents are the driver's naive-UTC strings (`2026-12-04T02:50:23.272376000`, no `Z`); they are parsed only through `knowledge::datetime` (Task 2).
- Every value the schema permits degrades in place, never failing a page or a concept: bad `metadata-json`, an out-of-range `timeout-ms` (`timeout_error`), the 1970 `stale-after` sentinel. `Internal` is reserved for a document shape the schema makes impossible, and names the field.
- Page sizes: concepts default **50**, max **200**. Linked beliefs cap **100**.
- `trust_tier=unverified` also matches a concept with no `trust-tier`; `okf_status=stable` also matches one with no `okf-status`; `stale` means `stale-after <= now`, now read once per request.
- `metadata` is present only when `metadata-json` parses as a JSON **object** (`serde_json::Map<String, Value>`); `metadata_raw` is present only when it does not.
- `PlaybookTimeout` is flattened on the concept detail (top-level `timeout_ms` / `timeout_error`), as on `PlaybookSummary`.
- The four ops never assemble extensions (extend `server_and_read_ops_never_assemble_extensions`, `gecko-runtime/src/lib.rs:690`).
- Gates before each commit, each checked by its own exit code: `cargo fmt --all -- --check`; `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`; the same with `--features cyber`.
- Stage named paths only (`git add <path> …`), never `git add -A`. Never stage `docs/superpowers/specs/2026-11-28-*.md`.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A concept id with `/`, spaces, `%` or quotes in `?id=` is looked up verbatim (Task 6 test `concept_id_is_looked_up_verbatim`).
2. A concept in two bundles, with several tags and several code blocks, is **one** row in `/concepts`, filtered or not: every multi-valued filter is an existence guard (`not { not { … }; };`), never a join (Task 3 test `multi_valued_fields_give_one_row`).
3. A list row never carries body or code text, however large the body (Task 3 test `list_rows_carry_no_body_or_code`).
4. A tag, type or status value with a quote or backslash matches exactly and injects nothing (Task 3 test `filter_values_are_parameters`).
5. A `view_as` actor with no `agent` node still sees team and shared linked beliefs, and never another actor's private one (Task 5 test `linked_beliefs_follow_visibility`).

---

## File Structure

- `core/gecko-engine/src/db/required.rs`: add `defines_entity` and `type_plays` schema-text probes.
- `gecko-runtime/src/ops/knowledge/mod.rs` (new): `ConceptAttrs` (moved here from `ops/playbooks.rs`, widened), shared helpers.
- `gecko-runtime/src/ops/knowledge/bundles.rs` (new): `bundles`, `schema_text`.
- `gecko-runtime/src/ops/knowledge/concepts.rs` (new): `concept_list`.
- `gecko-runtime/src/ops/knowledge/concept.rs` (new): `concept`, linked-belief glue.
- `gecko-runtime/src/ops/playbooks.rs`, `gecko-runtime/src/ops/run.rs`: import `ConceptAttrs` from `knowledge`; `playbooks.rs`'s `given_row`, `optional_str`, `sorted_list` and `refused_read` become `pub(crate)` for reuse.
- `gecko-runtime/src/lib.rs`: re-exports; assembly pin.
- `gecko-runtime/tests/knowledge_test.rs` (new) and `gecko-runtime/tests/fixtures/core_schema_pre_o2.tql` (new).
- `core/mem-gecko/src/reads/linked.rs` (new), `core/mem-gecko/src/reads/mod.rs`: `linked_beliefs`; `core/mem-gecko/tests/writer_reader_integration/reads_linked.rs` (new) for its visibility tests.
- `gecko-server/src/routes/knowledge.rs` (new), `gecko-server/src/routes/mod.rs`, `gecko-server/src/openapi/contract_tests.rs`, `gecko-server/openapi.json`, `gecko-server/tests/knowledge_routes_test.rs` (new).
- Docs: `docs/refactor/OWED-WORK-LEDGER.md`, `docs/refactor/KNOWN-LIMITATIONS.md`, root `README.md` (its gecko-server section), `CLAUDE.md` (HTTP server paragraph, one clause).

---

### Task 1: Schema probes and the widened `ConceptAttrs`

**Files:**
- Modify: `core/gecko-engine/src/db/required.rs`
- Create: `gecko-runtime/src/ops/knowledge/mod.rs`, `gecko-runtime/tests/fixtures/core_schema_pre_o2.tql`
- Modify: `gecko-runtime/src/ops/playbooks.rs` (drop its `ConceptAttrs`, import the new one), `gecko-runtime/src/ops/run.rs:20` (import it from `knowledge`), `gecko-runtime/src/ops/mod.rs` (`pub(crate) mod knowledge;`)

**Interfaces:**
- Produces:
  - `pub fn defines_entity(schema: &str, label: &str) -> bool` (same rule as `defines_relation`).
  - `split_top_level` skips `#` comments: a `#` outside a string drops the rest of its line. The server's canonical schema text has none, but `CORE_SCHEMA` and the fixture file do, and without this a trailing comment hides the next statement (`retired-at`, `generated-by`, `timeout-ms` read as undefined).
  - `pub fn type_plays(schema: &str, type_label: &str, scoped_role: &str) -> bool`: whether a statement declares `type_label` playing `scoped_role`, in either schema form: inside its own `entity|relation <type> …, plays <role>` declaration, or a standalone `<type> plays <role>, …` statement (as `core/mem-gecko/schema/mem_types.tql:230` writes it). An `@annotation` after the role does not matter.
  - `pub(crate) struct ConceptAttrs` with `bool` fields: `retired_at`, `timeout_ms`, `okf_status`, `generated_by`, `trust_tier`, `stale_after`, `okf_version`, `okf_license`, `verification` (relation), `supersession` (relation `concept-supersession`), `citation_signals` (attribute `source-id`; O3 added all seven signal attributes together), `concept_cited` (`type_plays(schema, "concept", "citation:cited-resource")`), `belief_tier` (`defines_entity(schema, mem_gecko::BELIEF_TIER_ROOT)`, i.e. `memory-item`, the root the surface read uses), `belief_validity` (`defines_relation(schema, "belief-validity")`).
  - `impl ConceptAttrs { pub(crate) fn from_schema(schema: &str) -> ConceptAttrs; pub(crate) async fn read(inner: &RuntimeInner, db: &mut TypeDbRouter) -> Result<ConceptAttrs, RuntimeError> }`; `read` keeps today's error mapping (`"Failed to read schema"`).

- [ ] **Step 1: Create the fixture.** `git show 7448614^:core/gecko-engine/schema/core_schema.tql > gecko-runtime/tests/fixtures/core_schema_pre_o2.tql` (the core schema before O2: no O2/O7/O7b/O3 labels, and `concept` does not play `citation:cited-resource`). Prepend one `#` comment line saying it is the core schema before OKF v0.2 provenance, kept to test reads on older databases.

- [ ] **Step 2: Write the failing unit tests** (in `required.rs`'s test module and `knowledge/mod.rs`'s):

```rust
#[test]
fn a_trailing_comment_hides_no_statement() {
    let s = "define\nattribute a value string; # c ; attribute x value string;\nattribute b value string;";
    assert!(defines_attribute(s, "a") && defines_attribute(s, "b"));
    assert!(!defines_attribute(s, "x"));
    assert!(defines_attribute("attribute q @doc(\"has # inside\"), value string;", "q"));
}

#[test]
fn type_plays_reads_both_schema_forms() {
    let s = "define\n entity concept, owns title,\n  plays citation:cited-resource @card(0..);\n\
             concept plays source-link:origin,\n  plays resolves:record-a;";
    assert!(type_plays(s, "concept", "citation:cited-resource"));
    assert!(type_plays(s, "concept", "source-link:origin"));
    assert!(type_plays(s, "concept", "resolves:record-a"));
    assert!(!type_plays(s, "concept", "citation:citing-concept"));
    assert!(!type_plays(s, "external-resource", "citation:cited-resource"));
}

#[test]
fn defines_entity_matches_only_entities() {
    let s = "define entity belief sub memory-item; relation belief-validity, relates subject;";
    assert!(defines_entity(s, "belief"));
    assert!(!defines_entity(s, "belief-validity"));
}

#[test]
fn concept_attrs_of_current_and_pre_o2_schemas() {
    let now = ConceptAttrs::from_schema(gecko_engine::db::CORE_SCHEMA);
    assert!(now.okf_status && now.trust_tier && now.stale_after && now.generated_by);
    assert!(now.okf_version && now.okf_license && now.verification && now.supersession);
    assert!(now.citation_signals && now.concept_cited && now.retired_at && now.timeout_ms);
    assert!(!now.belief_tier, "CORE_SCHEMA alone holds no mem types");
    let old = ConceptAttrs::from_schema(include_str!("../../../tests/fixtures/core_schema_pre_o2.tql"));
    assert!(!old.okf_status && !old.trust_tier && !old.stale_after && !old.generated_by);
    assert!(!old.okf_version && !old.okf_license && !old.verification && !old.supersession);
    assert!(!old.citation_signals && !old.concept_cited);
    assert!(old.retired_at && old.timeout_ms);
}
```

- [ ] **Step 3: Run them, watch them fail** (`cargo test -p gecko-engine --lib --no-default-features required` and `cargo test -p gecko-runtime --lib --no-default-features knowledge`): FAIL, functions not defined.

- [ ] **Step 4: Implement** the two probes on the existing `split_top_level` / `split_words` helpers, and `ConceptAttrs` in `knowledge/mod.rs`. Point `playbooks.rs` at it; its behaviour does not change.

- [ ] **Step 5: Run** the two unit filters, `cargo test -p gecko-engine --lib --no-default-features required` (the existing `required_attributes` tests stay green), and `cargo nextest run -p gecko-runtime --no-default-features --test playbooks_test -j 1`: PASS.

- [ ] **Step 6: Gates, then commit** `core/gecko-engine/src/db/required.rs gecko-runtime/src/ops/knowledge/mod.rs gecko-runtime/src/ops/mod.rs gecko-runtime/src/ops/playbooks.rs gecko-runtime/src/ops/run.rs gecko-runtime/tests/fixtures/core_schema_pre_o2.tql` — "gecko-runtime: schema probes for the knowledge reads".

---

### Task 2: `bundles` and `schema_text`

**Files:**
- Create: `gecko-runtime/src/ops/knowledge/bundles.rs`, `gecko-runtime/tests/knowledge_test.rs`
- Modify: `gecko-runtime/src/ops/knowledge/mod.rs`, `gecko-runtime/src/lib.rs` (re-exports, assembly pin)

**Interfaces:**
- Consumes: `ConceptAttrs` (Task 1).
- Produces (re-exported from `gecko_runtime`):

```rust
pub struct BundleInfo {
    pub name: String,
    pub path: Option<String>, pub title: Option<String>, pub description: Option<String>,
    pub okf_version: Option<String>, pub okf_license: Option<String>,
    pub synced_at: Option<DateTime<Utc>>,
    pub live_concepts: u64, pub retired_concepts: u64,
}
pub struct BundleListOutcome { pub database: String, pub bundles: Vec<BundleInfo> }
pub struct SchemaOutcome { pub database: String, pub schema: String }
impl Database {
    pub async fn bundles(&self) -> Result<BundleListOutcome, RuntimeError>;
    pub async fn schema_text(&self) -> Result<SchemaOutcome, RuntimeError>;
}
```

`bundles` is sorted by `name`. It is one document query: each bundle's counts are `return count` sub-queries in the fetch, e.g. `"live": ( match $k isa containment, links (container: $b, member: $c); not { $c has retired-at $r; }; return count; )` (probed on 3.15; `reduce` inside a fetch is a syntax error), the retired one emitted only when `attrs.retired_at` (else 0). A bundle with no concepts has both counts 0.

Also produces `pub(crate) fn datetime(doc: &Json, field: &str) -> Result<Option<DateTime<Utc>>, RuntimeError>` in `knowledge/mod.rs`: absent or null is `None`; a string in the driver's naive-UTC form (`%Y-%m-%dT%H:%M:%S%.f`, fraction optional) is read as UTC; anything else is `Internal` naming the field. Unit test `datetime_reads_the_driver_form` on `2026-12-04T02:50:23.272376000`, `2026-12-04T02:50:23` and a non-string. A read failure maps like the playbook reads (`playbook_read_error`'s pattern, with its own "reading bundles" context). `schema_text` returns `TypeDbRouter::database_schema` unchanged.

`knowledge_test.rs` starts with the scaffolding `playbooks_test.rs` uses (`unique`, `shared`, `Cleanup`, `runtime`, `raw_write`, `insert_concept`, `contain`, `legacy_schema` at `:516`): copy what you need. "Older schema" tests below use two schemas: the pre-O2 fixture (no O2/O7/O7b/O3 labels, no concept-cited role) and `legacy_schema()` (current schema without `retired-at`, `timeout-ms`, `okf-status`). It will hold every runtime test of Tasks 2 to 5.

- [ ] **Step 1: Write the failing tests** in `knowledge_test.rs`:
  - `bundles_lists_metadata_and_counts`: schema-init a throwaway database, sync a tempdir bundle `kb_a` (`bundle.json` with `name`; a bundle-root `index.md` whose frontmatter has `okf_version: "0.3"`, `title`, `description`, `license`, as `core/gecko-engine/src/okf/parser.rs:579-675` reads them; three concepts), then raw-insert a `retired-at` on one of its concepts and sync a second bundle `kb_b` with one concept. Assert `bundles` is `[kb_a, kb_b]`; `kb_a` has `live_concepts == 2`, `retired_concepts == 1`, its title, description, `okf_version`, `okf_license`, a `synced_at`, and `path` equal to `dir.canonicalize()` (the stored path is canonical; on macOS a tempdir is under `/private`); `kb_b` has `1` and `0`.
  - `bundles_on_a_pre_o2_schema`: apply the fixture schema (`apply_schema`), raw-insert a bundle and one contained concept; `bundles` answers with `okf_version` and `okf_license` `None`.
  - `bundles_without_retired_at`: on `legacy_schema()`, the same rig answers with `retired_concepts == 0`.
  - `schema_text_has_the_docs`: on a schema-initialised database, `schema_text().schema` contains `entity concept` and `@doc(`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --no-default-features --test knowledge_test -j 1`: FAIL (does not compile).
- [ ] **Step 3: Implement** `bundles.rs`; re-export the types; add `bundles` and `schema_text` to `server_and_read_ops_never_assemble_extensions`.
- [ ] **Step 4: Run** the test file and `cargo test -p gecko-runtime --lib --no-default-features never_assemble`: PASS.
- [ ] **Step 5: Gates, then commit** `gecko-runtime/src/ops/knowledge/ gecko-runtime/src/lib.rs gecko-runtime/tests/knowledge_test.rs` (name the files) — "gecko-runtime: bundle list and schema text reads".

---

### Task 3: `concept_list`

**Files:**
- Create: `gecko-runtime/src/ops/knowledge/concepts.rs`
- Modify: `gecko-runtime/src/ops/knowledge/mod.rs`, `gecko-runtime/src/ops/playbooks.rs` (helper visibility), `gecko-runtime/src/lib.rs`, `gecko-runtime/tests/knowledge_test.rs`

**Interfaces:**
- Consumes: `ConceptAttrs`; N24's `NON_BLANK`, `given_row`-style binding (generalise it to bind a datetime `$now` as well as strings), `drain_limited`, `document_json`, `non_blank`, `at_most`.
- Produces:

```rust
pub const DEFAULT_CONCEPT_PAGE: usize = 50;
pub const MAX_CONCEPT_PAGE: usize = 200;
#[serde(rename_all = "kebab-case")] // schemars: the three kebab strings
pub enum TrustTierFilter { Unverified, MachineConfirmed, HumanReviewed }
#[derive(Default)]
pub struct ConceptListOpts {
    pub bundle: Option<String>, pub concept_type: Option<String>, pub tag: Option<String>,
    pub trust_tier: Option<TrustTierFilter>, pub okf_status: Option<String>,
    pub stale: Option<bool>, pub has_program: Option<bool>, pub retired: Option<bool>,
    pub limit: Option<NonZeroUsize>, pub cursor: Option<String>,
}
pub struct ConceptRow {
    pub concept_id: String,
    pub entity_type: String,               // exact schema type, from `isa!`
    pub concept_type: Option<String>,
    pub title: Option<String>, pub description: Option<String>,
    pub bundles: Vec<String>, pub tags: Vec<String>,
    pub trust_tier: Option<String>, pub okf_status: Option<String>,
    pub stale_after: Option<DateTime<Utc>>, pub is_stale: bool,
    pub has_program: bool,
    pub retired_at: Option<DateTime<Utc>>,
}
pub struct ConceptListOutcome {
    pub database: String, pub concepts: Vec<ConceptRow>,
    pub has_more: bool, pub next_cursor: Option<String>,
}
impl Database {
    pub async fn concept_list(&self, opts: ConceptListOpts) -> Result<ConceptListOutcome, RuntimeError>;
}
```

Filters per spec §5.3. `INVALID_INPUT` on a blank `bundle`, `concept_type` (field name `type`), `tag`, `okf_status` or `cursor`, and on `limit` over 200 (`at_most("limit", …)`). A filter on an attribute `ConceptAttrs` says is undefined behaves as if no concept had it: `trust_tier=unverified` and `okf_status=stable` match all, other values of those match none, `stale=true` none, `stale=false` all, `retired=true` none. Each row's `has_program` is computed in the query without fetching code text, as `"np": ( match $c has code-block $cb; $cb like "\\S"; return count; )` (probed form; `reduce` inside a fetch does not parse); `is_stale` is `stale_after <= now` with the request's single `now`.

- [ ] **Step 1: Write the failing tests** in `knowledge_test.rs`, over one rig: schema-init, then synced tempdir bundles for frontmatter-driven values (trust tiers via `verified`, `status`, `stale_after`, tags, a playbook with a runnable program, a 1 MiB body), then raw inserts for what a sync cannot produce. A synced concept stores at most one `code-block` and a bundle with `engine` but no runnable fence is refused, so the "only a blank block" concept and the second `code-block` are raw-inserted (`insert_concept`, `playbooks_test.rs:115`), as are a stored `trust-tier "unverified"`, the 1970 sentinel, `retired-at`, and the second containment. The rig holds at least: a `human-reviewed` concept, a `machine-confirmed` one, one with `trust-tier "unverified"` stored, one with none; statuses `draft`, `deprecated`, `stable` stored, absent; a `stale_after` in the past, one in the future, the 1970 sentinel, none; a concept with a runnable program and one with only a blank block; a retired concept; a concept contained in two bundles with three tags and two code blocks; a 1 MiB body.
  - `filters_follow_the_absence_rules`: `trust_tier=unverified` returns the stored-unverified and the no-tier concepts, and `trust_tier=machine-confirmed` excludes the no-tier one; `okf_status=stable` returns the stored-`stable` and the absent-status concepts; `stale=true` returns the past and sentinel ones, `stale=false` the future and none ones; `has_program` true/false split exactly; `retired` true/false/absent give retired only, live only, all.
  - `filters_combine_and_page`: `bundle` + `tag` combined; `limit=2` pages through every concept with `next_cursor`, no repeats, no gaps; `limit=201` is `InvalidInput` on `limit`.
  - `multi_valued_fields_give_one_row` (Review Focus 2): the two-bundle concept appears once unfiltered and once under each of its bundles and tags, with `bundles` and `tags` sorted.
  - `list_rows_carry_no_body_or_code` (Review Focus 3): serialize the page; no row has a `body` or `code_blocks` key, and the 1 MiB concept's row is under 4 KiB.
  - `filter_values_are_parameters` (Review Focus 4): a concept tagged `a"b\c` is found by `tag = "a\"b\\c"`; `tag = "x\" or true"` finds nothing.
  - `entity_type_names_the_exact_type`: rows read `concept` for an OKF concept (the cyber STIX subtype is covered by the HTTP test of Task 6, which runs with `--features cyber`).
  - `concept_list_on_a_pre_o2_schema`: on the fixture schema, `concept_list` with no filter and with `trust_tier=unverified`, `okf_status=stable`, `stale=false` all return the raw-inserted concept; `stale=true` returns none.
  - `concept_list_without_retired_at`: on `legacy_schema()`, `retired=true` returns none, `retired=false` and no filter return the concept, whose `retired_at` is `None`.
- [ ] **Step 2: Run** the test file: FAIL (does not compile).
- [ ] **Step 3: Implement** `concepts.rs`; add `concept_list` to the assembly pin.
- [ ] **Step 4: Run** the test file and the pin: PASS.
- [ ] **Step 5: Gates, then commit** — "gecko-runtime: concept list with OKF filters and keyset paging".

---

### Task 4: `concept` (detail, without linked beliefs)

**Files:**
- Create: `gecko-runtime/src/ops/knowledge/concept.rs`
- Modify: `gecko-runtime/src/ops/knowledge/mod.rs`, `gecko-runtime/src/lib.rs`, `gecko-runtime/tests/knowledge_test.rs`

**Interfaces:**
- Consumes: `ConceptRow` and its row-building code (Task 3); `Database::snapshot` (`ops/beliefs.rs:118`), a `TransactionReader` answering every read through `GraphReader::read`; N24's `first_program` and `playbook_timeout`.
- Produces:

```rust
pub struct Verification { pub verified_by: String, pub verified_at: DateTime<Utc> }
#[serde(rename_all = "snake_case")]
pub enum CitationTarget { Concept(String), External(String) }   // {"concept": id} | {"external": url}
pub struct Citation {
    pub target: CitationTarget,
    pub source_id: Option<String>, pub source_title: Option<String>, pub source_author: Option<String>,
    pub usage_count: Option<i64>, pub source_last_modified: Option<DateTime<Utc>>,
    pub usage_window_from: Option<DateTime<Utc>>, pub usage_window_to: Option<DateTime<Utc>>,
    pub link_text: Option<String>,
}
pub struct ConceptLink { pub concept_id: String, pub link_text: Option<String> }
pub struct ConceptDetail {
    pub database: String, pub actor: String,
    #[serde(flatten)] pub row: ConceptRow,
    pub body: Option<String>, pub code_blocks: Vec<String>, pub program: Option<String>,
    pub engine: Option<String>, pub scopes: Vec<String>, pub resource_uri: Option<String>,
    pub timestamp: Option<DateTime<Utc>>, pub synced_at: Option<DateTime<Utc>>,
    pub file_hash: Option<String>, pub generated_by: Option<String>,
    #[serde(flatten)] pub timeout: PlaybookTimeout,
    pub metadata: Option<serde_json::Map<String, serde_json::Value>>,
    pub metadata_raw: Option<String>,
    pub verifications: Vec<Verification>,
    pub superseded_by: Vec<String>, pub supersedes: Vec<String>,
    pub citations: Vec<Citation>, pub cited_by: Vec<String>,
    pub links_out: Vec<ConceptLink>, pub links_in: Vec<ConceptLink>,
    pub parents: Vec<String>, pub children: Vec<String>,
}
impl Database {
    pub async fn concept(&self, id: &str) -> Result<ConceptDetail, RuntimeError>;
}
```

`actor` is the handle's actor (`self.actor`), as the belief reads report it. Every read goes through **one** `snapshot`. A blank `id` is `InvalidInput` on `id`; an unknown one is `NotFound { resource: "concept", … }`. A retired concept is returned. `program` is `first_program` over the blocks in fetch order (what `gecko run` executes); `code_blocks` is sorted. Sort orders: `verifications` by `verified_at` then `verified_by`; `citations` by target then `source_id`; links by `concept_id` then `link_text`. Roles: `concept-link` and `citation` inherit `okf-link`'s `source`/`target` (`citation` names them `citing-concept`/`cited-resource`); `hierarchy` is `parent`/`child`; `concept-supersession` is `superseded-concept`/`replacing-concept`. Labels and roles `ConceptAttrs` marks absent are not named; their lists are empty. Citation targets cannot be projected in one fetch (`$t.concept-id` is refused with QUA9 when `$t` may be an `external-resource`): read them as two list sub-queries, `"url": [ match $t has target-url $u; fetch { "u": $u }; ]` always and `"concept": [ match $t has concept-id $x; fetch { "id": $x }; ]` emitted **only** when `attrs.concept_cited` (on a pre-O3 schema that text is refused with INF11, so it must be absent, not merely empty); `cited_by` is likewise only queried when `concept_cited`. Citation sort: concept targets first, then external, each by string, then `source_id`. A `metadata-json` that does not parse as an object goes to `metadata_raw`, never an error.

- [ ] **Step 1: Write the failing tests** in `knowledge_test.rs`, over a rig whose bundle has: a root file `kb.md` (concept `kb`; hierarchy is directory nesting, `core/gecko-engine/src/okf/parser.rs:424-459`, so it is the parent of everything under `kb/`); concept `kb/full` with `generated`, two `verified` events, `status: deprecated`, `superseded_by: /kb/new.md`, a `sources` entry carrying every signal and a footnote that cites it, a second source citing concept `kb/other`, a markdown link to `kb/other` with text, one runnable code fence, `engine`, `scopes`, `timeout_ms`; then, raw-inserted after the sync, a second, blank `code-block` on `kb/full`, and concepts `kb/badmeta` whose `metadata-json` is `not json` and `kb/arraymeta` with `[1,2]`. (`gecko-bin/tests/bundle_sync_test.rs` and `core/gecko-engine/tests/okf_v02/` show each frontmatter form.)
  - `concept_returns_every_section`: every field above, both directions (`kb/new`'s `supersedes` holds `kb/full`; `kb/other`'s `links_in` and `cited_by` hold `kb/full`; `kb/full.parents == ["kb"]` and `kb`'s `children` holds `kb/full`), `code_blocks` holds both blocks sorted, `program` is the non-blank one, `metadata` is an object.
  - `metadata_falls_back_to_raw`: `kb/badmeta` and `kb/arraymeta` have `metadata: None` and `metadata_raw` set to the stored text.
  - `a_retired_concept_is_returned` and `an_unknown_or_blank_id_is_refused`.
  - `concept_on_a_pre_o2_schema`: on the fixture schema with a raw-inserted concept citing an external resource, `concept` answers with the external citation, empty `cited_by`, `verifications`, `superseded_by`, `supersedes`.
  - `concept_without_retired_at_or_timeout`: on `legacy_schema()`, `concept` answers with `retired_at: None` and the default timeout.
- [ ] **Step 2: Run** the test file: FAIL.
- [ ] **Step 3: Implement** `concept.rs`; add `concept` to the assembly pin.
- [ ] **Step 4: Run** the test file and the pin: PASS.
- [ ] **Step 5: Gates, then commit** — "gecko-runtime: concept detail read in one snapshot".

---

### Task 5: Linked beliefs

**Files:**
- Create: `core/mem-gecko/src/reads/linked.rs`, `core/mem-gecko/tests/writer_reader_integration/reads_linked.rs` (register it where that suite registers `reads_list`), `gecko-runtime/tests/fixtures/mem_types_pre_bitemporal.tql` and `mem_functions_pre_bitemporal.tql` (`git show 98e5577^:core/mem-gecko/schema/mem_types.tql` and `…/mem_functions.tql`)
- Modify: `core/mem-gecko/src/reads/mod.rs` (re-export), `gecko-runtime/src/ops/knowledge/concept.rs`, `gecko-runtime/src/lib.rs` (re-export `LinkedBelief` beside `BeliefRow`), `gecko-runtime/tests/knowledge_test.rs`

**Interfaces:**
- Consumes: `ReadScope`, `visible_to_actor` (`core/mem-gecko/src/tql.rs:351`), `per_id` (`reads/mod.rs:112`), the row builder `belief_list` uses (`rows(scope, &ids, Contested::Read { known_at: None })`, `pub(super)` in `reads/list.rs:232`, already visible to a sibling module); `belief_tier_surface(&Transaction, mem_gecko::BELIEF_TIER_ROOT)` (`core/gecko-engine/src/db/surface.rs:149`), its `Transaction` from `self.inner.router(&self.name).graph_handle().await?.begin_read().await?` (`GraphHandle::begin_read`, `router.rs:1020`; `TransactionReader` does not expose its transaction), a `DbError` mapped by `self.inner.db_error(e, Some("reading linked beliefs"))`; `ConceptAttrs.belief_tier` / `.belief_validity`.
- Produces:

```rust
// mem-gecko::reads
pub struct LinkedBelief { #[serde(flatten)] pub belief: BeliefRow, pub relations: Vec<String> }
pub struct LinkedBeliefs { pub beliefs: Vec<LinkedBelief>, pub truncated: bool }
pub async fn linked_beliefs(
    scope: &ReadScope<'_>, concept_id: &str, relations: &BTreeSet<String>, cap: NonZeroUsize,
) -> Result<LinkedBeliefs>;
// gecko-runtime
pub const MAX_LINKED_BELIEFS: usize = 100;
// ConceptDetail gains:
pub linked_beliefs: Vec<LinkedBelief>,
pub linked_beliefs_truncated: bool,
pub linked_beliefs_note: Option<String>,
```

`linked_beliefs` reads in two bounded steps, so a heavily referenced concept never reads every pair: (1) the ids of visible `belief`s linked to the concept by a relation of exact type in `relations` (`$r isa! $rt, links ($c); $r links ($b);` with `label($rt)` checked against the set, as `played_relations` in `core/gecko-engine/src/syncer/bundle.rs:684` does; probed with `visible_to_actor`), distinct, `sort $bid desc; limit cap+1`; `truncated` is whether `cap+1` came back; (2) for the kept ids, their relation labels through `per_id`, grouped (sorted, distinct) by a pure function, and each `BeliefRow` built from the same snapshot. On core+mem+cyber the concept–belief relations are `source-link`, `technique-detection`, `alert-disposition` and `resolves`. In `concept`: when `belief_tier` is false, the list is empty and no note; when `belief_tier` is true but `belief_validity` is false, the list is empty and `linked_beliefs_note` is `"the memory schema predates belief-validity intervals; run schema-init or a sync to migrate it"`; otherwise read the surface in its own read transaction (schema, not data, so it need not share the snapshot), then call `linked_beliefs` on the concept's snapshot with `MAX_LINKED_BELIEFS`. Put the three-way choice in a pure function so it has a unit test.

- [ ] **Step 1: Write the failing tests.** The visibility, cap and episode tests live in mem-gecko's writer/reader integration suite, because only its writer makes team and shared beliefs (`gecko-runtime`'s derive always writes private ones, `core/gecko-engine/src/sandbox/mem_host.rs:764`); use that suite's `assert_as` / visibility helpers (`reads_list.rs:63`) and a raw `source-link (memory: $b, origin: $c)` (it needs no attributes, `mem_types.tql:137-140`) to a raw-inserted concept.
  - Unit (`concept.rs`): `linked_belief_mode_follows_the_schema` over the three `ConceptAttrs` combinations.
  - Unit (`linked.rs`): `pairs_group_into_one_entry_per_belief`: the pure grouping step turns `[("b2","source-link"),("b1","x"),("b2","resolves"),("b2","source-link")]` into `b2: ["resolves","source-link"]`, `b1: ["x"]`, ordered `b2`, `b1`.
  - mem-gecko integration (`reads_linked.rs`), calling `reads::linked_beliefs` directly:
    - `a_belief_linked_twice_is_one_entry`: two `source-link`s from one belief to the concept give one entry with `relations == ["source-link"]`. (Two *different* labels on one belief: `resolution sub belief` plays both `source-link:memory` and `resolves:resolution-belief`, and `concept` plays `resolves:record-a`/`record-b` (`mem_types.tql:193-199,230-232`). If the suite's writer or helpers can make a `resolution` in a few lines, add `a_resolution_linked_two_ways_lists_both_labels`; otherwise the grouping unit test covers it, and say so in the report.)
    - `an_episode_is_not_a_linked_belief`: an episode linked by `source-link` is absent.
    - `linked_beliefs_follow_visibility` (Review Focus 5): a private belief of `alice` is absent for `bob`; a team belief of `alice` is present for a fresh actor `carol` with no `agent` node; a shared one too.
    - `linked_beliefs_stop_at_the_cap`: with `cap = 3`, four linked beliefs give three entries, the newest ids, and `truncated == true`; three give `false`.
  - Live end to end (`knowledge_test.rs`):
    - `concept_lists_its_linked_belief`: on a schema-initialised database with the concept rig, a belief made by `mem_session().derive(…)` and linked by a raw `source-link` appears in `concept(…).linked_beliefs` with `relations == ["source-link"]`; for `with_actor("bob")` it is absent (derive writes private beliefs).
    - `no_belief_tier_gives_an_empty_list`: on the bare `CORE_SCHEMA`, `linked_beliefs` is empty with no note.
    - `a_pre_bitemporal_memory_schema_gives_the_note`: `CORE_SCHEMA` plus the two pre-bitemporal mem fixtures applied, a raw-inserted concept; `concept` answers with `linked_beliefs: []` and the note. (`gecko-bin/tests/schema_init_test.rs` builds such legacy mem schemas for the #111 migration; follow it if the fixtures need the functions file split differently.)
- [ ] **Step 2: Run** the unit filter and the test file: FAIL.
- [ ] **Step 3: Implement** `linked.rs` and the glue.
- [ ] **Step 4: Run**: PASS; also `cargo nextest run -p mem-gecko --no-default-features -j 1` (the new `reads_linked` tests included).
- [ ] **Step 5: Gates, then commit** — "Linked beliefs on the concept detail, by visibility, capped at 100".

---

### Task 6: The routes

**Files:**
- Create: `gecko-server/src/routes/knowledge.rs`, `gecko-server/tests/knowledge_routes_test.rs`
- Modify: `gecko-server/src/routes/mod.rs` (`let r = knowledge::routes(r);`), `gecko-server/src/openapi/contract_tests.rs` (`fixtures()`), `gecko-server/openapi.json` (regenerated with `just openapi`), `gecko-server/tests/common/mod.rs` and `gecko-server/tests/sync_jobs_test.rs` (the moved STIX helpers)

**Interfaces:**
- Consumes: the four ops and their types (Tasks 2 to 5); `PlainDb`, `ReadDb`, `ApiQuery`, `IdQuery`, `required_id`.
- Produces: routes, tag `"knowledge"`:

| Method, path | Op id | Extractor | Errors |
|---|---|---|---|
| GET `/api/v0/db/{db}/bundles` | `listBundles` | `PlainDb` | `INVALID_INPUT`, `DATABASE_NOT_FOUND`, `STORAGE_ERROR`, `TYPEDB_AUTH_FAILED`, `TYPEDB_CONNECTION_CONFIG` |
| GET `/api/v0/db/{db}/concepts` | `listConcepts` | `PlainDb` + `ApiQuery<ConceptListQuery>` | same as above |
| GET `/api/v0/db/{db}/concept` | `getConcept` | `ReadDb` + `ApiQuery<IdQuery>` | the above plus `NOT_FOUND` |
| GET `/api/v0/db/{db}/schema` | `getSchema` | `PlainDb` | same as `listBundles` |

`ConceptListQuery` fields: `bundle`, `type` (Rust field `concept_type` with `#[serde(rename = "type")]`), `tag`, `trust_tier: Option<TrustTierFilter>`, `okf_status`, `stale`, `has_program`, `retired`, `limit: Option<NonZeroUsize>`, `cursor`. Its doc comments are the OpenAPI descriptions; state each absence rule there.

- [ ] **Step 1: Write the failing tests** in `knowledge_routes_test.rs` (the `read_routes_test.rs` pattern: sync `sample-bundle` into a throwaway database through the runtime):
  - `bundles_and_schema_answer`: 200, the sample bundle listed; `schema` contains `@doc(`.
  - `concepts_filter_and_page`: `?limit=1` gives `has_more` and a working `next_cursor`; `?trust_tier=bogus` is 400 `INVALID_INPUT`; `?limit=0` is 400.
  - `concept_id_is_looked_up_verbatim` (Review Focus 1): `?id=playbooks%2Fhello_js` returns it; an id with a space or `%25` is 404 `NOT_FOUND`, not 400.
  - `concept_reads_as_view_as`: `?view_as=bob` answers with `"actor": "bob"`; an invalid `view_as` is 400.
  - `unknown_database_is_404` for each route.
  - With `#[cfg(feature = "cyber")]`, `a_stix_object_reports_its_entity_type`: move `BUNDLE`, `cyber_runtime()` and `file()` from the private `mod cyber` of `gecko-server/tests/sync_jobs_test.rs` (`:205-215`, `:334-349`) into `gecko-server/tests/common/mod.rs` behind `#[cfg(feature = "cyber")]` (with `#[allow(dead_code)]` as its other helpers have), use them from both files, sync the bundle with `sync_stix` through the runtime, and assert a listed row's `entity_type` is not `concept`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-server --no-default-features --features cyber --test knowledge_routes_test -j 1`: FAIL (404s).
- [ ] **Step 3: Implement** `knowledge.rs`; add one fixture per new response type to `fixtures()`, filling every `Option`, every `CitationTarget` variant, and both `metadata` and `metadata_raw` in separate values; run `just openapi`.
- [ ] **Step 4: Run** the new test file and `cargo nextest run -p gecko-server --no-default-features --features cyber -j 1` (drift and contract tests included): PASS, and `git diff --exit-code gecko-server/openapi.json` after a second `just openapi` is clean.
- [ ] **Step 5: Gates, then commit** — "gecko-server: bundle, concept and schema routes".

---

### Task 7: Docs and ledger

**Files:** `docs/refactor/OWED-WORK-LEDGER.md`, `docs/refactor/KNOWN-LIMITATIONS.md`, `README.md`, `CLAUDE.md`

- [ ] **Step 1:** Ledger: move N27 to "Landed since the review", naming the design doc and the pinning test files (`gecko-runtime/tests/knowledge_test.rs`, `gecko-server/tests/knowledge_routes_test.rs`); add two Deferred rows: `POST /ext/{ext}/{func}` (reopen when a second extension, or an app embedding the runtime with its own extension, needs generic HTTP dispatch) and the structured schema read (reopen when Studio's Schema Explorer, Stage 5, is designed); update the "N27–N30 remain" sentence.
- [ ] **Step 2:** `KNOWN-LIMITATIONS.md`: `GET /schema` is unparsed TypeQL text; linked beliefs are capped at 100 and list beliefs only (episodes and anomalies are not linked there); an unmigrated memory schema gives an empty list with a note.
- [ ] **Step 3:** the root `README.md`'s gecko-server section gains one sentence naming the four reads (there is no route list outside `openapi.json`; do not create a README); `CLAUDE.md`'s HTTP-server paragraph names the knowledge reads in one clause.
- [ ] **Step 4:** Full suite `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1` and `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -j 1`: PASS. Gates. Commit the four docs — "N27: ledger, limitations and route docs".
