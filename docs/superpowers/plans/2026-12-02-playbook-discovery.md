# Playbook Discovery over MCP (N24) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Two read-only MCP tools, `playbooks` (paged list of what `run` accepts) and `playbook` (one playbook with its body), backed by two `gecko-runtime` ops.

**Architecture:** A new `gecko-runtime/src/ops/playbooks.rs` owns the DTOs, a schema-gating helper shared with `run.rs`, and the two `Database` ops, each one parameterized read query. `gecko-mcp` adds two tools, their inputs, and result adapters (the list through `bounded`, the detail through a body-cutting `McpPlaybookResult`).

**Tech Stack:** Rust, TypeDB 3.15 (`typedb-driver`, `given` rows), `rmcp`, `serde`/`schemars`, nextest.

**Spec:** [`docs/superpowers/specs/2026-12-02-playbook-discovery-design.md`](../specs/2026-12-02-playbook-discovery-design.md)

## Global Constraints

- A concept is a playbook when it has no `retired-at` and a `code-block` that is not all whitespace by `str::trim()` (Unicode `White_Space`); no filter on `concept-type`.
- `limit`: `Option<NonZeroUsize>`, default `DEFAULT_PLAYBOOK_PAGE = 50`, max `MAX_PLAYBOOK_PAGE = 200`; over the max is `InvalidInput { field: "limit" }`, never clamped.
- Blank `cursor`, `bundle` or `concept_id` is `InvalidInput` on that field before any I/O.
- Order is `concept_id` ascending; the cursor is the last row's `concept_id`, applied as `$cid > $cursor`.
- All values go through `given` rows; only the validated `limit + 1` is inlined (as `list.rs` does). With no value bound, the query has no `given` preamble and runs through `tx.query` (as `graph_store.rs:241-250` does).
- Optional fields are fetch projections, never `try` in `match`. Executability, `bundle` and retirement are existence guards (`not { … }`, `not { not { … }; }`), never joins.
- `retired-at`, `timeout-ms`, `okf-status` are named in a query only when the schema defines them — in both ops.
- Neither op assembles extensions or touches the semantic index; errors go through `db_error`/`request_error`/`stream_error`, so a lost server is `TYPEDB_UNREACHABLE`.
- Outcomes carry `database` and no `actor`. `next_cursor` always serializes (`null` when absent), as `BeliefPage` does.
- Every new DTO derives `Debug, Clone, PartialEq, Eq, Serialize, Deserialize` (what `assert_shape` needs).
- MCP inputs are `#[serde(deny_unknown_fields)]`; both tools are always offered, annotated `read_only_hint = true, idempotent_hint = true, destructive_hint = false`.
- Each test is written and watched failing before its code; no `git stash` mid-task. Comments are greenfield (`CLAUDE.md`); every gate in the ledger's standing rules passes before each commit; the suite runs with `-j 1`.

## Review Focus

1. A concept in two bundles, or with two `code-block`s, must appear once and not shorten a page: pinned in Task 3 (`paging_with_limit_one_walks_every_playbook_once` runs over such data).
2. A cursor that names no existing concept (stale after a re-sync) must still give the rows after it, not an error: pinned in Task 3 (`a_cursor_past_a_deleted_concept_continues`).
3. A `bundle` naming no synced bundle returns an empty page, not `NOT_FOUND`: pinned in Task 3 (`an_unknown_bundle_lists_nothing`).
4. An id with regex or TypeQL metacharacters (`playbooks/.*`, `playbooks/a"b`) is matched literally by `playbook`: pinned in Task 4 (`playbook_matches_the_id_literally`).
5. A multi-byte body cut at the result cap stays valid UTF-8 and the result fits: pinned in Task 5 (`a_multibyte_body_is_cut_on_a_char_boundary`).

---

### Task 1: Live check of the query shapes

Settles the open TypeQL questions on TypeDB 3.15 before any code depends on them.

**Files:**
- Create: `gecko-runtime/src/ops/playbooks.rs` (only `NON_BLANK` in this task), `gecko-runtime/tests/playbooks_test.rs`
- Modify: `gecko-runtime/src/ops/mod.rs` (`pub mod playbooks;`), `gecko-runtime/src/lib.rs` (`#[doc(hidden)] pub use ops::playbooks::NON_BLANK;`), `docs/refactor/TYPEDB-NOTES.md`

**Interfaces:**
- Produces: `#[doc(hidden)] pub const NON_BLANK: &str` in `ops/playbooks.rs` (the `like` pattern as TypeQL source text, e.g. `r#""\\S""#`), imported by the test; the confirmed list query shape (used in Task 3); test helpers in `playbooks_test.rs`: `unique`, `Cleanup`, `runtime()` (as `playbook_logs_test.rs`), `write_bundle(dir, name, &[(file, extra_frontmatter, code)]) -> PathBuf`, `raw_write(db_name, tql, vars, values)` (wraps `run_graph_writes` + commit through `SharedConnection`, as `gecko-bin/tests/run_args_cli_test.rs:233-252`), `read_given(db_name, tql, vars, values) -> Vec<Json>` (a router read tx + `query_with_rows`, for the bound form).

- [ ] **Step 1: Write `non_blank_like_matches_what_trim_keeps`.** Sync a one-playbook bundle into a throwaway DB, then raw-insert concepts whose `code-block` is `"   \n\t "`, `"\u{000C}"`, `"\u{00A0}"`, `"\n\nx = 1\n"`, `"x"`. Run the parameterless `match $c isa concept, has concept-id $cid, has code-block $cb; $cb like <NON_BLANK>; fetch { "id": $cid };` through `Database::query(tql, QueryOpts::default())`, and assert the ids are exactly the synced playbook, the multi-line one and `"x"` (the set `trim()` keeps).
- [ ] **Step 2: Run it.** `cargo nextest run -p gecko-runtime --no-default-features --test playbooks_test non_blank -j 1`. It fails until `NON_BLANK` exists; then if `"\\S"` fails, try `"[^\\s]"`, then `"\\P{White_Space}"`. Record which held, and why, in `TYPEDB-NOTES.md`.
- [ ] **Step 3: Write `guards_yield_one_row_per_concept`.** Raw-insert a concept with two non-blank `code-block`s and a second `containment` to a second `bundle`. Run the draft list query below with `limit 10` twice: parameterless through `Database::query`, and with a bound `$after` (`given $after: string;` … `$cid > $after;`, `$after = ""`) through `read_given`. Each form: that concept's id appears once and its `bundles` list holds both names.

```
match $c isa concept, has concept-id $cid;
  not { $c has retired-at $r; };
  not { not { $c has code-block $cb; $cb like <NON_BLANK>; }; };
sort $cid asc; limit 10;
fetch { "id": $cid,
  "bundles": [ match $k isa containment, links (container: $b, member: $c);
               $b has bundle-name $bn; fetch { "n": $bn }; ] };
```

- [ ] **Step 4: Run it**, adjust the shape if 3.15 refuses it, and record the confirmed shape in `TYPEDB-NOTES.md`.
- [ ] **Step 5: Commit** `gecko-runtime/src/ops/playbooks.rs gecko-runtime/src/ops/mod.rs gecko-runtime/src/lib.rs gecko-runtime/tests/playbooks_test.rs docs/refactor/TYPEDB-NOTES.md`.

### Task 2: Shared schema gate, timeout state, first non-blank program

**Files:**
- Modify: `gecko-runtime/src/ops/playbooks.rs`, `gecko-runtime/src/ops/run.rs:288-480`
- Test: `gecko-runtime/src/ops/playbooks.rs` (unit), `gecko-runtime/tests/playbooks_test.rs`

**Interfaces:**
- Produces:
  - `pub(crate) struct ConceptAttrs { pub retired_at: bool, pub timeout_ms: bool, pub okf_status: bool }` with `pub(crate) async fn read(inner: &RuntimeInner, db: &mut TypeDbRouter) -> Result<ConceptAttrs, RuntimeError>` (one `database_schema()` call, `defines_attribute` per label, error via `db_error(e, Some("Failed to read schema"))`).
  - `pub enum PlaybookTimeout { Default, Valid(u64), Invalid(String) }` through a private `TimeoutRecord { timeout_ms: Option<u64>, timeout_error: Option<String> }` with `#[serde(try_from = "TimeoutRecord", into = "TimeoutRecord")]`; both fields `skip_serializing_if = "Option::is_none"`, `default`. `try_from` refuses both set, and `timeout_ms` outside `1..=MAX_TIMEOUT_MS`. Its doc comment says values come from `playbook_timeout`, so `Valid` holds only in-range values.
  - `stored_timeout` in `run.rs` becomes `pub(crate)`.
  - `pub(crate) fn playbook_timeout(concept_id: &str, projected: Option<&Json>) -> PlaybookTimeout`: `stored_timeout`'s result, with `Err(RuntimeError::InvalidTimeout { message, .. })` mapped to `Invalid(message)`.
  - `pub(crate) fn first_program(projected: Option<&Json>) -> Option<String>`: the first string in the list projection whose `trim()` is non-empty.

- [ ] **Step 1: Write `a_blank_first_code_block_still_runs`** in `playbooks_test.rs`: raw-insert a concept with `code-block`s `"  "` and `"({ ok: true })"` (the blank one sorts first), `run_playbook` it, assert `execution.success()`.
- [ ] **Step 2: Run it**; expect `NOT_EXECUTABLE`. If TypeDB happens to return the program first and it passes, say so in its doc comment ("regression test").
- [ ] **Step 3: Write the unit tests in `playbooks.rs`:**
  - `timeout_serializes_each_state`: `assert_shape` on a test wrapper struct (`#[serde(flatten)] t: PlaybookTimeout`, full derives) for `Default` → `{}`, `Valid(5000)` → `{"timeout_ms":5000}`, `Invalid("m")` → `{"timeout_error":"m"}`.
  - `timeout_refuses_both_fields_and_out_of_range`: deserializing `{"timeout_ms":5,"timeout_error":"m"}`, `{"timeout_ms":0}` and `{"timeout_ms": MAX_TIMEOUT_MS + 1}` each errs.
  - `playbook_timeout_maps_an_invalid_store_to_its_message`: `playbook_timeout("pb/x", Some(&json!([700000])))` is `Invalid(m)` with `m.contains("pb/x") && m.contains("timeout-ms")`; `Some(&json!([]))` and `None` are `Default`; `Some(&json!([500]))` is `Valid(500)`.
  - `first_program_skips_blank_blocks`: `json!(["  \n", "x"])` → `Some("x")`; `json!(["  "])` and `json!([])` → `None`.
- [ ] **Step 4: Run** `cargo nextest run -p gecko-runtime --no-default-features --lib playbooks -j 1`; expect compile failure.
- [ ] **Step 5: Implement** the items above. `fetch_playbook` reads `ConceptAttrs` instead of its two inline `defines_attribute` calls and takes its program from `first_program(json.get("code"))` (`NotExecutable` on `None`). Rewrite its doc comment greenfield: it runs the first non-blank stored program.
- [ ] **Step 6: Run** the unit tests, `cargo nextest run -p gecko-runtime --no-default-features --lib -j 1`, and `a_blank_first_code_block_still_runs`; all pass.
- [ ] **Step 7: Commit** `gecko-runtime/src/ops/playbooks.rs gecko-runtime/src/ops/run.rs gecko-runtime/tests/playbooks_test.rs`.

### Task 3: `Database::playbook_list`

**Files:**
- Modify: `gecko-runtime/src/ops/playbooks.rs`, `gecko-runtime/src/ops/query.rs` (open on an existing router with optional givens), `gecko-runtime/src/ops/mod.rs` + `beliefs.rs` + `memory.rs` (move `non_blank`/`at_most`), `gecko-runtime/src/lib.rs` (re-exports; extend `server_and_read_ops_never_assemble_extensions` at `lib.rs:604`)
- Test: `gecko-runtime/tests/playbooks_test.rs`, unit tests in `playbooks.rs`

**Interfaces:**
- Consumes: `ConceptAttrs`, `PlaybookTimeout`, `playbook_timeout`, `NON_BLANK`, the Task 1 query shape.
- Produces (public ones re-exported from `lib.rs`):
  - `pub(crate) async fn open_query_on(&self, db: TypeDbRouter, tql: &str, given: Option<GivenRows>) -> Result<OpenQuery, RuntimeError>` on `Database` in `query.rs` (`tx.query` when `given` is `None`, else `query_with_rows`; same error mapping and drop order as `open_query`, which delegates to it).
  - `pub(crate) fn non_blank(field, value)` and `pub(crate) fn at_most(field, value, max)` in `ops/mod.rs`; `beliefs.rs` and `memory.rs` use them (their private copies go).
  - `pub const DEFAULT_PLAYBOOK_PAGE: usize = 50; pub const MAX_PLAYBOOK_PAGE: usize = 200;`
  - `#[derive(Debug, Clone, Default)] pub struct PlaybookListOpts { pub bundle: Option<String>, pub limit: Option<NonZeroUsize>, pub cursor: Option<String> }`
  - `pub struct PlaybookSummary { pub concept_id: String, pub title: Option<String>, pub description: Option<String>, pub okf_status: Option<String>, pub bundles: Vec<String>, pub scopes: Vec<String>, #[serde(flatten)] pub timeout: PlaybookTimeout }` — the options `skip_serializing_if = "Option::is_none"`, `default`.
  - `pub struct PlaybookListOutcome { pub database: String, pub playbooks: Vec<PlaybookSummary>, pub has_more: bool, pub next_cursor: Option<String> }`
  - `impl Database { pub async fn playbook_list(&self, opts: PlaybookListOpts) -> Result<PlaybookListOutcome, RuntimeError> }`
  - `pub(crate) fn summary(doc: &Json) -> Result<PlaybookSummary, RuntimeError>` (shared with Task 4): reads `id`, the optional scalars, `bundles` (each `{"n": …}`) and `scopes` sorted + deduped, timeout via `playbook_timeout`. A missing `id` is `RuntimeError::Internal`.

- [ ] **Step 1: Write the Tier-2 tests in `playbooks_test.rs`** over a rig of two bundles: `alpha` with `playbooks/a1` (`scopes: [mem:recall]`, `timeout-ms: 500`, `status: deprecated`), `playbooks/a2`, `notes/plain` (no code fence); `beta` with `playbooks/b1`. Raw writes add: a retired executable concept `old/r`, a whitespace-only-code concept `blank/w`, an uncontained executable concept `loose/x`, a second containment of `playbooks/a2` to `beta`, a second non-blank `code-block` on `playbooks/a1`, and an over-ceiling `timeout-ms` on `playbooks/b1`. A helper `assert_listing_matches_run(db)`: enumerate every concept id (`Database::query` over `concept-id`), and for each assert *listed* ⇔ `run_playbook` is not `NotFound`/`ConceptRetired`/`NotExecutable` (`InvalidTimeout` counts as accepted).
  - `lists_exactly_what_run_accepts`: `assert_listing_matches_run` on the rig; ids are `["loose/x","playbooks/a1","playbooks/a2","playbooks/b1"]`; `a1` has `scopes ["mem:recall"]`, `Valid(500)`, `okf_status Some("deprecated")`; `a2.bundles == ["alpha","beta"]`; `loose/x.bundles` empty; `b1.timeout` is `Invalid(_)`; `has_more` false, `next_cursor` `None`.
  - `the_sample_bundle_lists_what_run_accepts`: sync `sample-bundle/` into a fresh DB and `assert_listing_matches_run`.
  - `paging_with_limit_one_walks_every_playbook_once`: follow `next_cursor` with `limit` 1; collected ids equal the full list, each page has one row, the last has `has_more` false.
  - `bundle_filters_by_containment`: `bundle: "beta"` → `["playbooks/a2","playbooks/b1"]`.
  - `an_unknown_bundle_lists_nothing`: `bundle: "nope"` → empty, `has_more` false.
  - `a_cursor_past_a_deleted_concept_continues`: `cursor: "playbooks/a15"` → `["playbooks/a2","playbooks/b1"]`.
  - `lists_on_a_schema_without_the_newer_attributes`: apply `CORE_SCHEMA` minus `retired-at`, `timeout-ms` and `okf-status` (stripping as `gecko-bin/tests/belief_tier_reconciliation_test.rs:1228-1236` does), raw-insert one executable concept, assert it lists with `Default` timeout and no `okf_status`. (Task 4 adds the `playbook` assertion here.)
- [ ] **Step 2: Write the Tier-1 tests in `playbooks.rs`:** `list_outcome_shape` (`assert_shape`: one full row, one minimal row, `has_more: true`, `next_cursor: "x"`; and `next_cursor: null` when `None`); `summary_sorts_and_dedups_bundles_and_scopes`; `playbook_list_refuses_bad_input_before_io` with `crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default())`: blank `cursor` → `InvalidInput{field:"cursor"}`, blank `bundle` → `"bundle"`, `limit` 201 → `"limit"`, and a valid call → an error whose code is `ErrorCode::TypedbUnreachable`. Extend `server_and_read_ops_never_assemble_extensions` with `db.playbook_list(Default::default())`.
- [ ] **Step 3: Run** `cargo nextest run -p gecko-runtime --no-default-features --lib -j 1` and `--test playbooks_test`; expect compile failure.
- [ ] **Step 4: Implement** `open_query_on`, the helper move, and `playbook_list`: validate; take one router; read `ConceptAttrs`; assemble the query from fixed fragments (cursor guard `$cid > $cursor;`, bundle guard `not { not { $k isa containment, links (container: $b, member: $c); $b has bundle-name $bn; $bn == $bundle; }; };`, retired guard when `retired_at`, executability guard, `sort $cid asc; limit {n+1};`, fetch with `"id": $cid, "title": $c.title, "description": $c.description, "scopes": [ $c.scope ], "bundles": [ … ]`, plus `"status": $c.okf-status` when `okf_status` and `"timeout": [ $c.timeout-ms ]` when `timeout_ms`); a `given` preamble and `GivenRows` for exactly the variables used, none when no value is bound; drain with `drain_limited` and `stream_error`; keep the first `limit` rows; set `has_more` and `next_cursor`.
- [ ] **Step 5: Run** both test sets; all pass.
- [ ] **Step 6: Commit** `gecko-runtime/src/ops/playbooks.rs gecko-runtime/src/ops/query.rs gecko-runtime/src/ops/mod.rs gecko-runtime/src/ops/beliefs.rs gecko-runtime/src/ops/memory.rs gecko-runtime/src/lib.rs gecko-runtime/tests/playbooks_test.rs`.

### Task 4: `Database::playbook`

**Files:**
- Modify: `gecko-runtime/src/ops/playbooks.rs`, `gecko-runtime/src/lib.rs`
- Test: `gecko-runtime/tests/playbooks_test.rs`, unit tests in `playbooks.rs`

**Interfaces:**
- Consumes: `ConceptAttrs`, `summary`, `first_program`, `open_query_on`.
- Produces: `pub struct PlaybookDetail { pub database: String, #[serde(flatten)] pub playbook: PlaybookSummary, #[serde(skip_serializing_if = "Option::is_none", default)] pub body: Option<String> }`; `impl Database { pub async fn playbook(&self, concept_id: &str) -> Result<PlaybookDetail, RuntimeError> }`.

- [ ] **Step 1: Write the Tier-2 tests** on Task 3's rig: `playbook_returns_the_body` (`a1`'s body contains its `# ` heading and the code fence); `playbook_refuses_what_run_refuses` (unknown id → `NotFound`, `old/r` → `ConceptRetired`, `notes/plain` and `blank/w` → `NotExecutable`); `playbook_reports_a_bad_timeout_without_failing` (`b1` opens with `Invalid(_)`); `playbook_without_a_body_opens` (`loose/x`, inserted with no `body` → `body: None`); `playbook_matches_the_id_literally` (`playbooks/.*` and `playbooks/a"b` → `NotFound`). In `lists_on_a_schema_without_the_newer_attributes`, also assert `db.playbook(id)` succeeds.
- [ ] **Step 2: Write the Tier-1 tests:** `detail_shape` (`assert_shape`, with and without `body`); `playbook_refuses_a_blank_id_before_io` (`InvalidInput{field:"concept_id"}` against port 1, and a valid id → `TypedbUnreachable`); add `db.playbook("x")` to `server_and_read_ops_never_assemble_extensions`.
- [ ] **Step 3: Run** both test sets; expect compile failure.
- [ ] **Step 4: Implement** `playbook`: one query matching the id exactly (`$cid == $id`, bound by `given`), fetching the summary fields plus `"body": $c.body` and `"code": [ $c.code-block ]`; `"status"`, `"timeout"` and `"retired": [ $c.retired-at ]` are each included only when `ConceptAttrs` says the schema defines them. No document → `NotFound { resource: "concept", .. }` with `fetch_playbook`'s message; retired → `ConceptRetired`; `first_program` `None` → `NotExecutable`. A bad timeout stays in `timeout` as `Invalid`.
- [ ] **Step 5: Run** both test sets; all pass.
- [ ] **Step 6: Commit** `gecko-runtime/src/ops/playbooks.rs gecko-runtime/src/lib.rs gecko-runtime/tests/playbooks_test.rs`.

### Task 5: MCP tools

**Files:**
- Modify: `gecko-mcp/src/server.rs` (inputs, `READ_TOOLS` and its doc comment at `:37`, tools, `instructions()`, `BASE` test list), `gecko-mcp/src/result.rs`
- Test: `gecko-mcp/tests/stdio_test.rs` (new test; `each_policy_lists_its_tools_over_stdio` at `:363-395`), `gecko-mcp/tests/server_test.rs` (`READS` at `:113`)

**Interfaces:**
- Consumes: `Database::playbook_list`, `Database::playbook`, `PlaybookListOpts`, `PlaybookListOutcome`, `PlaybookDetail`, `MAX_PLAYBOOK_PAGE`.
- Produces:
  - `PlaybooksInput { bundle: Option<String>, limit: Option<NonZeroUsize> /* schemars range 1..=MAX_PLAYBOOK_PAGE */, cursor: Option<String> }`, `PlaybookInput { concept_id: String }`, both `deny_unknown_fields`, doc comments as the field descriptions.
  - `READ_TOOLS` becomes `["playbooks", "playbook", "beliefs", "belief", "provenance", "blast_radius"]`, documented as the read tools every policy lists.
  - `pub(crate) fn playbooks_result(outcome: &PlaybookListOutcome) -> CallToolResult` = `bounded(outcome, "playbook list", "limit", "lower limit")`.
  - `pub(crate) fn playbook_result(outcome: PlaybookDetail) -> CallToolResult` over `struct McpPlaybookResult { #[serde(flatten)] outcome: PlaybookDetail, #[serde(skip_serializing_if = "Option::is_none")] body_truncated: Option<bool>, #[serde(skip_serializing_if = "Vec::is_empty")] notes: Vec<String> }`. Fits → as is. Over the cap with a non-empty body → measure with `body: Some("")`, `body_truncated: Some(true)` and the note; if that is over, `INVALID_INPUT` on `concept_id`; else `body = cut_head(body, MAX_RESULT_BYTES - used)`. Over with no or empty body → `INVALID_INPUT` on `concept_id`. Note: `"the body was cut to fit the {MAX_RESULT_BYTES}-byte result limit"`.

- [ ] **Step 1: Write the tests:**
  - `stdio_test.rs` `playbooks_then_playbook_then_run_over_stdio` (rig as `status_and_run_work_over_stdio`): `playbooks` lists `playbooks/fails`, `playbooks/first`, `playbooks/second` with `bundles ["mcp-rig"]` and no `actor`; `playbook {"concept_id":"playbooks/first"}` has a `body` containing a code fence; `playbook {"concept_id":"nope"}` is an error with code `NOT_FOUND`; `playbooks {"limit": 201}` is `INVALID_INPUT`.
  - Add `"playbooks"`, `"playbook"` to `server_test.rs` `READS` (now 6), to both literal sets in `each_policy_lists_its_tools_over_stdio`, and to `BASE` (now 9).
  - Unit tests in `result.rs`: `a_small_playbook_is_returned_whole` (no `body_truncated`, no `notes`); `an_oversized_body_is_cut_to_fit` (`MAX_RESULT_BYTES + 10` ASCII bytes → result ≤ `MAX_RESULT_BYTES`, `body_truncated: true`, one note); `a_multibyte_body_is_cut_on_a_char_boundary` (`"é"` repeated past the cap → parses, fits); `an_oversized_playbook_without_a_body_is_invalid_input` (huge `description`, `body: None` → `INVALID_INPUT` on `concept_id`, no `body_truncated`); `an_oversized_playbook_whose_cut_still_overflows_is_invalid_input` (huge `description` and a body). In `server.rs`: `playbooks_input_refuses_unknown_fields`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -j 1`; expect failures (compile, then missing tools).
- [ ] **Step 3: Implement** the inputs, the two `#[tool]`s (pattern of `beliefs`/`belief` at `server.rs:731-770`; `limit` over the max is refused by `playbook_list`'s own validation), the result adapters, and `instructions()`: replace the `run` clause with "`playbooks` lists the playbooks `run` accepts and `playbook` shows one, with the arguments it reads from `gecko.args`; `run` executes a playbook by its id (e.g. `playbooks/hello_js`) in the WebAssembly sandbox".
- [ ] **Step 4: Run** the same command; all pass.
- [ ] **Step 5: Commit** `gecko-mcp/src/server.rs gecko-mcp/src/result.rs gecko-mcp/tests/stdio_test.rs gecko-mcp/tests/server_test.rs`.

### Task 6: Docs, ledger, full gates

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/OWED-WORK-LEDGER.md`, plus any doc listing the MCP tools (grep `blast_radius` in `README.md`, `docs/`, `gecko-mcp/`; never `openwiki/`)

- [ ] **Step 1: KNOWN-LIMITATIONS.md:** add a "Playbook discovery over MCP" section: a playbook's arguments are prose in its body, with no machine-readable schema; `playbooks` filters by bundle only; a listed playbook with `timeout_error` is refused by `run` until its file is edited and re-synced.
- [ ] **Step 2: Ledger:** move N24 to "Landed since the review", naming the design doc and the pinning tests (`lists_exactly_what_run_accepts`, `paging_with_limit_one_walks_every_playbook_once`, `playbook_refuses_what_run_refuses`, `playbooks_then_playbook_then_run_over_stdio`, `an_oversized_body_is_cut_to_fit`); N25 becomes the first Next-up row; update the "Last reconciled" line.
- [ ] **Step 3: Run every gate,** each by its own exit code: `cargo fmt --all -- --check`; `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`; the same with `--features cyber`; `cargo clippy -p gecko-mcp --no-default-features --features stdio,cyber --all-targets -- -D warnings`; `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`; `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -j 1`. All green.
- [ ] **Step 4: Commit** the named doc paths.
