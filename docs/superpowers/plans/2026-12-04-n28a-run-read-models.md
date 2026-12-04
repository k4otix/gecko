# N28a Run Read Models Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Record each run's actor, kind, concept and tools on its `doc-run`, and serve `GET /runs` (the Activity Log) and `GET /runs/{run_id}` (the Run Page) under `/api/v0/db/{db}/`, visibility-scoped and typed in `openapi.json`.

**Architecture:** `mem-gecko` gains four `doc-run` attributes, stamp ops appended to every batch that ensures a run, and a `reads::runs` module (beside `list`, `card`, `provenance`) that owns the visibility rule and the queries. `gecko-runtime` adds two ops on `Database` that probe the schema, open one snapshot and wrap the views in `database`/`actor`/`note` envelopes. `gecko-server` adds one route module and a two-parameter path extractor.

**Tech Stack:** Rust, TypeDB 3.15 (`typedb-driver`), axum 0.8, serde/schemars, ulid, nextest.

**Spec:** `docs/superpowers/specs/2026-12-04-run-read-models-design.md` (read it whole; § numbers below are its).

## Global Constraints

- Build and test with `--no-default-features` (plus `--features cyber` for the workspace suite). Integration tests need TypeDB on `127.0.0.1:1729` (admin/password), use throwaway databases that delete themselves, and run one at a time (`-j 1` / `--test-threads=1`). Never touch the database named `gecko`; never stop a TypeDB this session did not start.
- No live-TypeDB test in `src/`; live tests go under `tests/`.
- All TQL is parameterized; only validated integer limits are inlined.
- Visibility always goes through `crate::tql::visible_to_actor` (no `$ag isa agent` binding), so a fresh actor with no `agent` node sees team and shared items.
- Comments and `@doc`s are greenfield: what the code does now, no task numbers or changelog phrasing.
- Response types derive `schemars::JsonSchema` behind `cfg_attr(feature = "schema", …)`; optional fields `#[serde(default, skip_serializing_if = "Option::is_none")]`, except `next_cursor`, which serializes `null`. Every list in a response is sorted.
- Page sizes: runs default **25**, max **100**. Each Run Page section holds at most **100** items; list-row counts are uncapped.
- New labels: `run-actor`, `run-kind`, `run-concept`, `run-tool`. Never `tool-name` (banned by `shipped_mem_schema_declares_no_diet_labels`), never reuse `agent-id` / `origin-kind` / `concept-id` on `doc-run`.
- `kind` is carried as a `String` (open set, invariant 9), never an enum.
- Names: the playbook-run result is already `RunOutcome` and `Database::run_playbook`; the new types are `RunListOutcome` and `RunDetail`, the new ops `Database::run_list` and `Database::run_detail`.
- The single-run envelope nests the view: `RunDetail { database, actor, note, run: RunView }`. `RunView` flattens `RunFacts`, whose `actor` is the run's actor, so flattening it beside the reader's `actor` would collide. List rows sit inside `runs` and do not collide.
- Writes of one run are serialized by the writer gate within a process, and a run id never spans processes, so stamps never race; two overlapping transactions on one `@card(0..1)` would end in TypeDB's `[STC2]` isolation conflict, not a double write.
- Both reads take no `DbLocks` hold, never answer `409`, and never assemble extensions.
- Gates before each commit, each by its own exit code: `cargo fmt --all -- --check`; `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`; the same with `--features cyber`.
- Stage named paths only, never `git add -A`; never stage `docs/superpowers/specs/2026-11-28-*.md`. Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A retraction of another actor's private belief, recorded in a run, is never shown and does not make the run visible (Task 4 test `a_retraction_of_a_hidden_belief_is_not_shown`).
2. A run whose every item is hidden from the reader answers `GET /runs/{run_id}` with the same status and body as that id once deleted, and is absent from `/runs` (Task 7 test `a_hidden_run_answers_like_a_missing_one`).
3. `view_as` an actor with no `agent` node sees a run through a team belief it wrote, and its counts include only what it sees (Task 3 test `a_fresh_actor_sees_a_run_through_a_team_belief`).
4. A `{run_id}` of `a%2Fb`, a blank one, or one longer than 256 bytes is a `400` naming `run_id`, before any database lookup (Task 7 test `run_id_path_is_validated_decoded`).
5. Paging with a filter across a page boundary returns every matching run once, and a run written before N28a (no facts) is listed unfiltered but matched by no filter (Task 5 test `filtered_paging_is_complete_and_skips_unrecorded_runs`).

---

## File Structure

- `core/mem-gecko/schema/mem_types.tql`: four attributes, `doc-run` owns, new `doc-run` `@doc`.
- `core/mem-gecko/src/tql.rs`: `MEM_MIGRATIONS` entry; `run_stamp_ops`; `LinkedOps`; builders return it; `RETRACTION_LINK_OP` deleted.
- `core/mem-gecko/src/writer/beliefs.rs`: link lookups from `LinkedOps::link`.
- `core/mem-gecko/src/reads/runs/{mod.rs,sections.rs,list.rs,page.rs}` (new): visibility, sections, list, page. `reads/mod.rs` re-exports. `reads/list.rs`: `rows` becomes `pub(super)`. `reads/edges.rs`: batched `domain_edges_many`.
- `core/gecko-engine/src/db/required.rs`: `type_owns`.
- `gecko-runtime/src/ops/runs.rs` (new), `ops/mod.rs`, `ops/knowledge/mod.rs` (`ConceptAttrs::run_facts`), `lib.rs` (re-exports, assembly pin).
- `gecko-server/src/db.rs` (`DbPath`), `gecko-server/src/routes/runs.rs` (new), `routes/mod.rs`, `openapi/contract_tests.rs`, `openapi.json`.
- Tests: `core/mem-gecko/src/writer/tests.rs`; `core/mem-gecko/tests/writer_reader_integration/{run_facts.rs,reads_runs.rs}` (new); `core/mem-gecko/tests/schema_migration_test.rs`; `gecko-runtime/tests/runs_test.rs` (new) with fixtures `gecko-runtime/tests/fixtures/mem_types_pre_run_facts.tql`, `mem_functions_pre_run_facts.tql`; `gecko-server/tests/runs_routes_test.rs` (new).
- Docs: `docs/refactor/OWED-WORK-LEDGER.md`, `docs/refactor/KNOWN-LIMITATIONS.md`, `README.md` (gecko-server routes), `CLAUDE.md` (HTTP server paragraph, one clause).

---

### Task 1: Schema: run-fact attributes, `doc-run` `@doc`, `type_owns`

**Files:**
- Modify: `core/mem-gecko/schema/mem_types.tql` (attributes block near `run-id`, `doc-run` at the doc-run provenance section), `core/mem-gecko/src/tql.rs` (`MEM_MIGRATIONS`), `core/gecko-engine/src/db/required.rs`
- Create (fixtures, before editing the schema): `gecko-runtime/tests/fixtures/mem_types_pre_run_facts.tql`, `mem_functions_pre_run_facts.tql`
- Test: `core/gecko-engine/src/db/required.rs` (unit), `core/mem-gecko/tests/schema_migration_test.rs`, `gecko-bin/tests/schema_init_test.rs:1131,1140` (`CUT_LEFTOVERS` pins the upgraded `doc-run` head with its `@doc` verbatim: update both entries to the new `@doc`)

**Interfaces:**
- Produces: schema labels `run-actor`, `run-kind`, `run-concept` (`@card(0..1)` each), `run-tool` (`@card(0..)`) owned by `doc-run`; `pub fn type_owns(schema: &str, type_label: &str, attribute: &str) -> bool` in `required.rs` (same two statement forms and annotation tolerance as `type_plays`).

- [ ] **Step 1: Snapshot the fixtures** from `main`: `git show main:core/mem-gecko/schema/mem_types.tql > gecko-runtime/tests/fixtures/mem_types_pre_run_facts.tql` and the same for `mem_functions.tql`; prepend one `#` line: the memory schema before run facts, kept to test reads on older databases.
- [ ] **Step 2: Write failing tests.** Unit: `type_owns_reads_both_statement_forms` (`entity doc-run, owns run-actor @card(0..1);` → true; standalone `doc-run owns run-tool @card(0..);` → true; `doc-run owns run-id @key` asked for `run-actor` → false; `source-link … owns origin-kind` asked as `doc-run`/`origin-kind` → false). Integration (`schema_migration_test.rs`): `doc_run_doc_upgrades_from_every_vintage` — a database initialized with each historical mem schema the file already exercises, then `schema-init`, exports a schema where `type_owns(.., "doc-run", "run-actor")` holds and the old `@doc` text is absent.
- [ ] **Step 3: Run them**, expect FAIL (`type_owns` undefined; the old `@doc` still present).
- [ ] **Step 4: Implement.** Add the four attributes with one-sentence `@doc`s and the owns on `doc-run`; keep `owns event-time @card(0..1)`. New `doc-run` `@doc`: "One run that wrote memory — a playbook execution, an MCP session or a manual write — keyed by run-id, with the actor, kind, concept and tools it recorded." Add `before("mem/doc-run-doc", "<the old @doc text verbatim>", "undefine @doc from doc-run;")` at the end of `MEM_MIGRATIONS`. Implement `type_owns`.
- [ ] **Step 5: Run** the new tests, `cargo nextest run -p mem-gecko --no-default-features -j 1` (`check_migrations`, `previous_release_upgrades_to_the_shipped_schema`, `tightened_schema_applies_to_a_populated_database`, the banned-label guard), `-p gecko-engine --lib`, and `cargo nextest run -p gecko-bin --no-default-features --features cyber -E 'binary(schema_init_test)' -j 1`. Expect PASS.
- [ ] **Step 6: Commit** `mem: run-fact attributes on doc-run` (schema, tql.rs, required.rs, fixtures, tests).

### Task 2: Link indices and run stamps on every write

**Files:**
- Modify: `core/mem-gecko/src/tql.rs` (`ensure_run` unchanged; new `run_stamp_ops`; `retraction_ops`, `contest_ops`, `rests_on_ops`, `resolve_prediction_ops` return `LinkedOps`; append stamps in those four and in `observe_ops`, `insert_belief_ops`, `retrieval_event_ops`; delete `RETRACTION_LINK_OP`), `core/mem-gecko/src/writer/beliefs.rs` (lines ~79, ~496, ~518, ~561)
- Test: `core/mem-gecko/src/writer/tests.rs`, `core/mem-gecko/tests/writer_reader_integration/run_facts.rs` (new; add `mod run_facts;` to `main.rs`)

**Interfaces:**
- Consumes: Task 1 labels.
- Produces: `pub(crate) struct LinkedOps { pub(crate) ops: Vec<GraphWrite>, pub(crate) link: usize }`; `pub(crate) fn run_stamp_ops(ctx: &RunContext) -> Vec<GraphWrite>`, appended last **inside** each builder that calls `ensure_run` (for beliefs, inside `insert_belief_ops`), never after a caller's own pushes: `belief_ops`, `supersede` (`first_supersession + SUPERSESSION_LINK_OP`) and `edges.rs` compute their indices from the length after the builder returns, so they stay correct. Stamp rules (spec §5.2): `run-actor` and `run-kind` (`origin_kind(&ctx.source)`) inserted only when the run owns none; `run-concept` only for `ExecutableDoc`, when absent; `run-tool` only for `Tool`, when that value is not yet owned. Each is a `match $run isa doc-run, has run-id $rr; $rr == $rid; not { … }; insert …;` with no `expecting`.

- [ ] **Step 1: Write failing serviceless tests** in `writer/tests.rs`:
  - `link_ops_point_at_their_link_insert`: for each of the four builders, `ops[link].query` contains respectively `insert retraction`, `insert` + `contradiction`, `insert rests-on`, and the prediction-resolution insert; and `ops[link].expect_rows == Some(1)`.
  - `stamp_ops_follow_the_source`: `run_stamp_ops` for `Manual` and `Sync` names `run-actor`/`run-kind` and not `run-concept`/`run-tool`; for `ExecutableDoc` adds `run-concept`; for `Tool` adds `run-tool`; none has `expect_rows`.
  - Change `RecordingGraphStore.mismatch_at` (`tests.rs:70`) from `fn(usize) -> usize` to `fn(&[GraphWrite]) -> usize`, with a helper `link_op(ops) -> usize` returning the index of the **first** op with `expect_rows == Some(1)`: that is the link op in all four batches (in `retraction_ops` the flip op after it also expects one row, so the last would be off by one and `m.op >= link` would hide it).
  - Refusal classification, one per writer: update the existing tests at `tests.rs:597` (retract), `:628` (`resolve_prediction`), `:648` (`contest`), `:662` (`rests_on`), which use `|len| len - 1` or `RETRACTION_LINK_OP`, to `Some(link_op)`; each keeps asserting today's message text. They fail first once stamps are appended and before the writer lookups change.
  - Update the other positional tests: `id_matching_ops_require_exactly_one_row` (`tests.rs:455,483,490`, `.last()` → the link op) and `retraction_ops_expectations` (`tests.rs:1499-1526`: expectations become `[None, None, Some(1), Some(1), None]` followed by `None` per stamp op; `ops[link]` replaces the constant; the close op is found by equality, not `ops[4]`).
- [ ] **Step 2: Write failing live tests** in `run_facts.rs`:
  - `each_write_records_its_run_facts`: `observe`, `derive`, `supersede`, `contest`, `rests_on`, `retract`, `resolve_prediction` (after a raw-seeded prediction) and a semantic `recall` each in its own run (`Manual`) leave a `doc-run` with `run-actor` = the ctx actor and `run-kind` = `manual`; a retraction-only and a `rests-on`-only run included.
  - `a_playbook_run_records_its_concept`: `ExecutableDoc { concept_id: "playbooks/x" }` records `run-concept "playbooks/x"`, `run-kind "executable-doc"`, no concept entity needed.
  - `an_mcp_session_collects_its_tools`: one `run_id`, `Tool{recall}` then `Tool{derive}` then `Tool{derive}` → tools `{derive, recall}`, one actor, one kind `tool`.
- [ ] **Step 3: Run** `cargo nextest run -p mem-gecko --no-default-features -j 1 -E 'test(link_ops) | test(stamp_ops) | test(refusal) | test(run_facts::)'`; expect FAIL. Append the stamps first and run again: the four refusal tests must fail before the writer lookups change.
- [ ] **Step 4: Implement** `LinkedOps`, `run_stamp_ops`, the appends, and the writer lookups (`retract` keeps `m.op >= link`).
- [ ] **Step 5: Run** the full `-p mem-gecko` suite and `cargo nextest run -p gecko-runtime --no-default-features -j 1`; expect PASS.
- [ ] **Step 6: Commit** `mem: record run facts on every write`.

### Task 3: `reads::runs`: visibility, the run header and three sections

**Files:**
- Create: `core/mem-gecko/src/reads/runs/mod.rs`, `sections.rs`, `page.rs`
- Modify: `core/mem-gecko/src/reads/mod.rs` (`mod runs;` + re-exports), `reads/edges.rs` (`domain_edges_many`). `reads/list.rs`'s `rows` is already `pub(super)`; belief rows are read with `Contested::Read { known_at: None }`, as the list does with no time filter.
- Test: `core/mem-gecko/tests/writer_reader_integration/reads_runs.rs` (new; `mod reads_runs;`)

**Interfaces:**
- Consumes: Task 2 stamps; `BeliefRow`, `DomainEdge`, `SurfacedView`, `ReadScope`.
- Produces (all `Serialize, Deserialize, JsonSchema`, `PartialEq`):
  - `pub struct RunSchema { pub facts: bool, pub retired_at: bool }` (what the caller's probes found).
  - `pub struct RunFacts { pub run_id: String, pub started_at: Option<DateTime>, pub actor: Option<String>, pub kind: Option<String>, pub concept_id: Option<String>, pub tools: Vec<String> }`; `started_at` from `RunId::from_string(run_id)` → the ULID's ms timestamp, `None` for a non-ULID id. `run-tool` is multi-valued, so it is fetched as a list (`[ $run.run-tool ]`) and sorted in Rust.
  - `pub struct Section<T> { pub items: Vec<T>, pub has_more: bool }`.
  - `pub enum ConceptStatus { Live, Retired, Missing }` (kebab); `pub struct RunConcept { pub id: String, pub status: ConceptStatus, pub title: Option<String>, pub retired_at: Option<DateTime> }`.
  - `pub struct RunBelief { #[serde(flatten)] pub row: BeliefRow, pub domain_edges: Vec<DomainEdge> }`.
  - `pub struct RunEpisode { pub id: String, pub title: Option<String>, pub event_time: Option<DateTime>, pub ingest_time: Option<DateTime> }`.
  - `pub struct RunContradiction { pub anomaly: String, pub condition: Option<String>, pub claims: Vec<String>, pub created_at: Option<DateTime> }`.
  - `pub struct RunView { #[serde(flatten)] pub facts: RunFacts, pub concept: Option<RunConcept>, pub beliefs: Section<RunBelief>, pub episodes: Section<RunEpisode>, pub retrievals: Section<RunRetrieval>, pub superseded: Section<RunSupersession>, pub retracted: Section<RunRetraction>, pub rests_on: Section<RunRestsOn>, pub contradictions: Section<RunContradiction> }` (the four section types of Task 4 are declared here with the fields Task 4 lists, and their sections stay empty until Task 4 fills them).
  - `pub async fn run_page(scope: &ReadScope<'_>, run_id: &str, schema: RunSchema) -> Result<Option<RunView>>`: `None` when no section has an item the reader can see (spec §5.3).
  - `pub(crate) const RUN_SECTION_CAP: usize = 100`.
  - `pub(crate) async fn domain_edges_many(scope, ids: &[String]) -> Result<HashMap<String, Vec<DomainEdge>>>`: one ownership/type read for the batch.
  - In `sections.rs`, one function per section returning its capped items plus `has_more`, and one `count` per section over the same match (Task 5 reuses them).

- [ ] **Step 1: Write failing tests** in `reads_runs.rs` (seed through the real `MemWriter`, read through `TransactionReader` as `reads_linked.rs` does):
  - `a_run_page_shows_its_beliefs_episodes_and_contradictions`: rows, orders (id desc), `domain_edges` present for a belief with an edge, facts and `started_at` equal to the ULID time; a recall in the same run is not among `episodes` (a retrieval-event is an episode subtype).
  - `a_fresh_actor_sees_a_run_through_a_team_belief`: actor with no `agent` node sees the team belief, not the author's private episode.
  - `a_contradiction_needs_two_visible_claims`: one visible claim → section empty, and the run is `None` when it was the run's only item; two visible of three → only those two listed.
  - `a_run_with_only_hidden_items_is_none` and `an_unknown_run_is_none`.
  - `concept_status_is_live_retired_or_missing` (a `concept` with `retired-at`, without, and absent; with `retired_at: false` in `RunSchema` the retired one reads `live` with no `retired_at`).
  - `a_section_caps_at_100_with_has_more` (101 beliefs in one run).
- [ ] **Step 2: Run**, expect FAIL (module missing).
- [ ] **Step 3: Implement.** Facts: one fetch of the run's attributes (only when `schema.facts`). Concept: looked up by `run-concept` with `concept-id`; `retired-at` read only when `schema.retired_at`.
- [ ] **Step 4: Run** `cargo nextest run -p mem-gecko --no-default-features -j 1 -E 'test(reads_runs::)'`; expect PASS.
- [ ] **Step 5: Commit** `mem: run page reads (beliefs, episodes, contradictions)`.

### Task 4: The remaining four sections

**Files:**
- Modify: `core/mem-gecko/src/reads/runs/sections.rs`, `page.rs`
- Test: `core/mem-gecko/tests/writer_reader_integration/reads_runs.rs`

**Interfaces:**
- Fills (types declared in Task 3):
  - `pub struct RunRetrieval { pub event_time: Option<DateTime>, pub method: Option<String>, pub candidate_count: Option<i64>, pub surfaced: Vec<SurfacedView>, pub informed: Vec<String> }`: shown when the reader owns the retrieval-event or it informed a belief visible to the reader; `candidate_count` only for its owner; `surfaced` and `informed` visible ids only; ordered by retrieval-event id desc, which is never returned.
  - `pub struct RunSupersession { pub superseded: BeliefRow, pub superseded_by: String, pub reason: Option<String>, pub created_at: DateTime }`: both beliefs visible; order `created_at` desc, then superseded id.
  - `pub struct RunRetraction { pub belief: BeliefRow, pub reason: Option<String>, pub retractor: Option<String>, pub created_at: DateTime }`: `retraction` with `run: $run`, retracted belief visible; order `created_at` desc, then id.
  - `pub struct RunRestsOn { pub resting: String, pub assumptions: Vec<String>, pub declarer: Option<String>, pub created_at: DateTime }`: resting visible **and** at least one assumption visible; only visible assumptions, sorted; order `created_at` desc, then resting id.

- [ ] **Step 1: Write failing tests:**
  - `retrievals_follow_n22_trimming`: the owner sees its recall with `candidate_count`; another actor sees it only through a visible belief it informed, with no `candidate_count` and hidden surfaced items dropped; a retrieval-only run is `None` for the other actor.
  - `retrievals_sharing_an_event_time_come_newest_first`: two recalls in one `ExecutableDoc` ctx (one `occurred_at`), written at least 2 ms apart (`Ulid::generate` is not monotonic within a millisecond), list in reverse write order.
  - `a_supersession_by_a_private_belief_is_hidden_from_others`.
  - `a_retraction_only_run_shows_its_retraction` (with reason and retractor).
  - `a_retraction_of_a_hidden_belief_is_not_shown`: actor B retracts a team belief, then the belief's visibility is narrowed to its owner A by raw TQL; for a third actor C the retraction is absent and, being the run's only item, the run is `None`.
  - `a_rests_on_with_only_hidden_assumptions_is_not_shown`: a team belief resting on another actor's private episode is hidden, and if it was the run's only item the run is `None`.
- [ ] **Step 2: Run**, expect FAIL.
- [ ] **Step 3: Implement** the four sections and add them to the run-visibility gate.
- [ ] **Step 4: Run** `-E 'test(reads_runs::)'`; expect PASS.
- [ ] **Step 5: Commit** `mem: run page reads (retrievals, supersessions, retractions, rests-on)`.

### Task 5: `reads::runs`: the run list

**Files:**
- Create: `core/mem-gecko/src/reads/runs/list.rs`
- Test: `core/mem-gecko/tests/writer_reader_integration/reads_runs.rs`

**Interfaces:**
- Produces:
  - `pub struct RunQuery { pub actor: Option<ActorId>, pub kind: Option<String>, pub concept_id: Option<String>, pub limit: NonZeroUsize, pub cursor: Option<String> }`; `pub const DEFAULT_RUN_PAGE: NonZeroUsize` = 25.
  - `pub struct RunCounts { pub beliefs: u64, pub episodes: u64, pub retrievals: u64, pub superseded: u64, pub retracted: u64, pub rests_on: u64, pub contradictions: u64 }`.
  - `pub struct RunRow { #[serde(flatten)] pub facts: RunFacts, pub counts: RunCounts }`; `pub struct RunPage { pub runs: Vec<RunRow>, pub has_more: bool, pub next_cursor: Option<String> }`.
  - `pub async fn run_list(scope: &ReadScope<'_>, q: &RunQuery, schema: RunSchema) -> Result<RunPage>`: runs visible to the reader, `run-id` desc, `$rid < $cursor`, `limit + 1` rows to set `has_more`; filters match stored facts only and, when `!schema.facts`, any filter yields an empty page without querying the attribute.

- [ ] **Step 1: Write failing tests:**
  - `runs_list_newest_first_with_counts`: three runs; counts equal the lengths the page shows for the same reader.
  - `filtered_paging_is_complete_and_skips_unrecorded_runs`: 7 runs of two actors and kinds, `limit 2`, filter `actor` walks every match once; a run whose facts were deleted with raw TQL (standing in for a pre-N28a run) is listed unfiltered, and matched by no `actor`/`kind`/`concept_id` filter.
  - `a_non_ulid_run_id_lists_first_with_no_started_at` (`legacy-run` seeded raw).
  - `hidden_runs_are_not_listed` (another actor's private-only run).
- [ ] **Step 2: Run**, expect FAIL.
- [ ] **Step 3: Implement**, reusing Task 3/4's section matches for the gate and the counts; measure the list over 2,000 runs on local TypeDB and record the time in the commit message.
- [ ] **Step 4: Run** `-E 'test(reads_runs::)'`; expect PASS.
- [ ] **Step 5: Commit** `mem: run list read`.

### Task 6: Runtime ops

**Files:**
- Create: `gecko-runtime/src/ops/runs.rs`
- Modify: `gecko-runtime/src/ops/mod.rs`, `ops/knowledge/mod.rs` (`ConceptAttrs.run_facts = type_owns(schema, "doc-run", "run-actor")`), `gecko-runtime/src/lib.rs` (re-exports; add both ops to `server_and_read_ops_never_assemble_extensions`)
- Test: `gecko-runtime/tests/runs_test.rs` (new)

**Interfaces:**
- Consumes: Tasks 3–5; `ConceptAttrs::read`, `Database::snapshot`, `non_blank`, `at_most`.
- Produces:
  - `pub const MAX_RUN_PAGE: usize = 100`; `pub const MAX_RUN_ID_LEN: usize = 256`.
  - `pub struct RunListOpts { pub actor: Option<ActorName>, pub kind: Option<String>, pub concept_id: Option<String>, pub limit: Option<NonZeroUsize>, pub cursor: Option<String> }`.
  - `pub struct RunListOutcome { pub database: String, pub actor: String, #[serde(flatten)] pub page: RunPage, pub note: Option<String> }`; `pub struct RunDetail { pub database: String, pub actor: String, pub run: RunView, pub note: Option<String> }` (`run` nested, see Global Constraints).
  - `impl Database { pub async fn run_list(&self, opts: RunListOpts) -> Result<RunListOutcome, RuntimeError>; pub async fn run_detail(&self, run_id: &str) -> Result<RunDetail, RuntimeError> }`. `run_detail`'s scope uses `.with_key_hints(self.inner.key_hints())`, as `belief_card` does, so domain edges match the card's.
  - Modes (spec §5.5): no belief tier → empty page / `NotFound`; `!belief_validity` → empty page with `PRE_BITEMPORAL_NOTE` (moved from `knowledge/concept.rs:31` to `knowledge/mod.rs` as `pub(crate)`; add `run_facts` to the `ConceptAttrs` literal in the test at `concept.rs:760`) / `NotFound { resource: "run", message }` whose message names `schema-init` and is the same for every id; `!run_facts` → read with `RunSchema { facts: false, .. }` and `RUN_FACTS_NOTE` ("this database's memory schema predates run facts; run `gecko schema-init` or a sync to record and filter them").
  - Validation before I/O, `InvalidInput` naming the field: blank `kind`, `concept_id`, `cursor`; `limit` over 100; `run_id` blank, containing `/`, or over `MAX_RUN_ID_LEN`.
  - The missing-run error is the same `RuntimeError::NotFound { resource: "run", id, message: "run `{id}` not found" }` for a missing and a hidden run.

- [ ] **Step 1: Write failing tests** in `runs_test.rs` (live; rigs as `knowledge_test.rs`): `run_list_and_detail_answer_as_view_as` (a `with_actor` handle sees only its own private run); `a_hidden_run_errors_like_a_missing_one` (`RuntimeError` is not `PartialEq`: compare the serialized error envelopes of a hidden id and of the same id deleted); `a_pre_run_facts_schema_reads_with_the_note` (fixtures from Task 1; every memory write fails on that schema by design, so seed with raw TQL as `knowledge_test.rs:75-89,231-242` does: a `doc-run`, a belief with `belief-validity` and `ownership`, a `source-link`; assert the note, `null` facts, and the belief in its section); `a_pre_bitemporal_schema_gives_the_note_and_not_found` (`mem_types_pre_bitemporal.tql`); `no_memory_schema_gives_an_empty_page`; `bad_inputs_are_refused_before_io` (serviceless-equivalent against an unreachable address, as existing tests do).
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --no-default-features -j 1 -E 'binary(runs_test)'`; expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it and `-p gecko-runtime --lib`; expect PASS.
- [ ] **Step 5: Commit** `runtime: run list and run page ops`.

### Task 7: HTTP routes

**Files:**
- Modify: `gecko-server/src/db.rs` (`database_name` reads `#[derive(Deserialize)] struct DbPath { db: String }`), `gecko-server/src/routes/mod.rs`, `gecko-server/src/openapi/contract_tests.rs`, `gecko-server/openapi.json` (`just openapi`)
- Create: `gecko-server/src/routes/runs.rs`, `gecko-server/tests/runs_routes_test.rs`

**Interfaces:**
- Consumes: Task 6 ops and DTOs.
- Produces: `GET /api/v0/db/{db}/runs` (`listRuns`, query `RunListQuery { actor, kind, concept_id, limit, cursor }`, `actor` parsed with `ActorName::try_from` → `400` naming `actor`) and `GET /api/v0/db/{db}/runs/{run_id}` (`getRun`), tag `runs`, both through `ReadDb`, no hold. `RunIdPath(String)` extractor, listed **before** `ReadDb` in `get_run`'s arguments (axum runs extractors left to right, and `ReadDb` asks TypeDB whether the database exists), so a bad id is refused before any lookup: `#[derive(Deserialize)] struct { run_id: String }`, refuses blank, `/` in the decoded value, or over `MAX_RUN_ID_LEN` with `400` naming `run_id`; `DescribeInput` adds the `run_id` path parameter. Errors: list `READ_ERRORS`; single `ID_READ_ERRORS` (adds `NOT_FOUND`), neither with `CONFLICT`.

- [ ] **Step 1: Write failing tests** in `runs_routes_test.rs`: `runs_routes_serve_and_accept_view_as`; `a_hidden_run_answers_like_a_missing_one` (status and body equal for one id, read by an actor who cannot see it and after the run is deleted); `run_id_path_is_validated_decoded` (`a%2Fb`, `%20`, 257 bytes → 400 `run_id`); `blank_filters_and_bad_actor_are_400`; `existing_one_param_routes_still_extract_db` (a belief read still works after the `DbPath` change). Add both outcome types to the wire-conformance fixtures.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-server --no-default-features --features cyber -j 1`; expect FAIL.
- [ ] **Step 3: Implement**; run `just openapi`.
- [ ] **Step 4: Run** the server suite (drift test included); expect PASS.
- [ ] **Step 5: Commit** `server: run list and run page routes` (including `openapi.json`).

### Task 8: Docs and ledger

**Files:** `docs/refactor/OWED-WORK-LEDGER.md`, `docs/refactor/KNOWN-LIMITATIONS.md`, `README.md`, `CLAUDE.md`

- [ ] **Step 1:** Ledger: split N28 into N28a (moved to Landed since the review, naming the spec and the pinning tests of Tasks 2–7) and N28b (Next up, carrying the spec §7 hand-off list); update the "Next up" intro line.
- [ ] **Step 2:** `KNOWN-LIMITATIONS.md`, a "Run reads" section: memory writes, present-state recall included, fail on a pre-N28a schema until `schema-init` or a sync; runs written before N28a have `null` facts and match no filter; runs that wrote nothing have no page; outcomes (duration, args, logs, result) are not stored; `started_at` is the run id's mint time (an MCP session's open); non-ULID ids sort first; `record_prediction` records no run. In "Knowledge reads", the playbook-derived-beliefs bullet points to `/runs?concept_id=`.
- [ ] **Step 3:** `README.md` gecko-server route list and `CLAUDE.md`'s HTTP server paragraph: add the run reads in one clause each.
- [ ] **Step 4:** Full gates and the full suite: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`, `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -j 1`; expect PASS.
- [ ] **Step 5: Commit** `docs: N28a run reads`.
