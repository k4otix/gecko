# N54: playbook discovery filters and lifecycle Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The playbook list filters by `prefix`, `q`, `okf_status` and `stale` as well as
`bundle`; every playbook read shows `superseded_by`, `stale_after` and `is_stale`; and a
run of a playbook that is not stable, is superseded or is stale carries a `lifecycle`
block on its `RunOutcome`, on every surface.

**Architecture:** The filter guards live in one runtime module that the concept list and
the playbook list both call. Each value binds through `given`: `prefix` is a `>=`/`<`
range on `concept_id`, and `q` is TypeQL `contains`, which ignores case, inside an
existence guard. `fetch_playbook` projects the lifecycle fields in its existing query, and
`RunOutcome` carries the result, so HTTP, MCP and CLI `--json` need no code of their own.
The CLI human output prints a `warning:` line.

**Tech Stack:** Rust workspace, `typedb-driver` (TypeDB 3.15), axum (`gecko-server`), rmcp (`gecko-mcp`), schemars.

**Spec:** `docs/superpowers/specs/2026-12-17-n54-playbook-discovery-filters-design.md`
(spec review approved at r1, `.superpowers/sdd/N54/review-spec-r1.md`).

## Global Constraints

- The filter names are `prefix`, `q`, `okf_status` and `stale`, the same on `PlaybookListOpts`, the HTTP `PlaybookListQuery` and the MCP `PlaybooksInput`.
- `okf_status` and `stale` mean exactly what they mean on the concept list: `stable` also matches a concept with no status, and `stale: true` means `stale-after <= now`.
- Every value binds through `given`, and none is written into the query text. `like` is never used for `q` or `prefix`, because it accepts only a string literal.
- `prefix` is case-sensitive. `q` ignores case, which comes from TypeDB's `contains`.
- `prefix`, `q` and `okf_status` are refused when blank, and `prefix` and `q` when longer than `MAX_PLAYBOOK_FILTER_LEN = 256` chars. All are refused before any I/O, with `RuntimeError::InvalidInput { field }`.
- Nothing is hidden or refused because of its lifecycle. The list still equals what `run` accepts.
- `PlaybookSummary` gains `superseded_by: Vec<String>` (always serialized, sorted and deduplicated), `stale_after: Option<DateTime<Utc>>` (omitted when `None`) and `is_stale: bool`.
- `RunOutcome.lifecycle: Option<PlaybookLifecycle>`, and `PlaybookLifecycle.okf_status` and `.stale_after`, are each `#[serde(default, skip_serializing_if = "Option::is_none")]`. `superseded_by` and `is_stale` are always serialized.
- `lifecycle` is `Some` exactly when the status is present and not `"stable"`, or `superseded_by` is non-empty, or `is_stale`. Each condition is checked on its own.
- Comments are greenfield, all TQL is parameterized, and no live-TypeDB test goes in `src/`.
- Suite: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`. TypeDB runs on `127.0.0.1:1729`. Never touch the `gecko` database, and never stop a TypeDB this session did not start.
- Run `just lint` before each commit. Before the final review, run `just pre-review` and `just pre-review-it`. Any route or response-type change ships with `just openapi` and the regenerated `gecko-server/openapi.json`.
- Stage named paths only.

## Review Focus

1. **A `q` holding regex or TypeQL metacharacters** (`a.b`, `(`, `"`, `\`). The user expects a literal substring match, never a query error. Pinned in Task 2 (`q_matches_metacharacters_literally`).
2. **A playbook whose id, title and description all match `q`, at a page boundary.** The user expects it once, with paging exact. Pinned in Task 2 (`a_q_match_on_three_fields_is_listed_once_across_pages`).
3. **A `stale_after` in the future on a deprecated playbook.** The user expects the run warning to name the status and not call it stale. Pinned in Task 3 (`run_warning_names_only_what_triggered`).
4. **An `okf_status` or replacement id holding terminal escapes.** The user expects the CLI warning to show them escaped, not interpreted. Pinned in Task 3 (`run_warning_is_terminal_safe`).
5. **A filter dropped while wiring HTTP or MCP.** The user expects every filter to narrow on every surface. Pinned in Task 4 (`playbook_filters_narrow_over_http` and `playbooks_filters_and_run_lifecycle_over_stdio`).

---

## File structure

| File | Change |
|---|---|
| `gecko-runtime/src/ops/list_guards.rs` (new) | shared `okf_status_guard`, `stale_guard`, `prefix_end`, `prefix_guard`, `text_guard` |
| `gecko-runtime/src/ops/mod.rs` | `mod list_guards;` |
| `gecko-runtime/src/ops/knowledge/concepts.rs` | `list_filter` calls the shared guards |
| `gecko-runtime/src/ops/playbooks.rs` | new opts, summary fields, `PlaybookLifecycle`, `MAX_PLAYBOOK_FILTER_LEN` |
| `gecko-runtime/src/ops/run.rs` | `fetch_playbook` projection, `RunOutcome.lifecycle` |
| `gecko-runtime/src/lib.rs` | re-export `PlaybookLifecycle`, `MAX_PLAYBOOK_FILTER_LEN` |
| `gecko-bin/src/render.rs` | `run_warning` and its stderr line |
| `gecko-server/src/routes/playbooks.rs`, `gecko-server/src/openapi/contract_tests.rs`, `gecko-server/openapi.json` | query params, fixtures, regenerated doc |
| `gecko-mcp/src/server.rs` | `PlaybooksInput` fields, tool descriptions |
| Tests | `gecko-runtime/tests/playbooks_test.rs`, `gecko-bin/tests/cli_json_test.rs`, `gecko-server/tests/read_routes_test.rs`, `gecko-mcp/tests/stdio_test.rs` |
| Docs | `docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/TYPEDB-NOTES.md`, `docs/refactor/OWED-WORK-LEDGER.md` |

---

### Task 1: Shared list guards

**Files:**
- Create: `gecko-runtime/src/ops/list_guards.rs`
- Modify: `gecko-runtime/src/ops/mod.rs`, `gecko-runtime/src/ops/knowledge/concepts.rs:130-200` (`list_filter`)

**Interfaces:**
- Produces (all `pub(crate)`, in `crate::ops::list_guards`):
  - `fn okf_status_guard(status: &str) -> &'static str`: the guard over `$c` that tests against the bound `$status`. It is the absent-matches form when `status == "stable"`, and otherwise the `not { not { … == $status } }` form. The text is exactly what `concepts.rs` emits today.
  - `fn stale_guard(stale: bool) -> String`: the guard over `$c` against the bound `$now`, with the same text `concepts.rs` emits today.
  - `fn prefix_end(prefix: &str) -> Option<String>`
  - `fn prefix_guard(has_end: bool) -> &'static str`: `"$cid >= $prefix;\n"`, followed by `"$cid < $prefix_end;\n"` when `has_end` is true.
  - `fn text_guard() -> &'static str`: `not { not { { $cid contains $q; } or { $c has title $qt; $qt contains $q; } or { $c has description $qd; $qd contains $q; }; }; };\n`

- [ ] **Step 1: Write the failing unit tests** in `list_guards.rs` (`#[cfg(test)] mod tests`):

```rust
#[test]
fn prefix_end_is_the_next_string_after_every_extension() {
    assert_eq!(prefix_end("playbooks/").as_deref(), Some("playbooks0"));
    assert_eq!(prefix_end("a").as_deref(), Some("b"));
    assert_eq!(prefix_end("x\u{D7FF}").as_deref(), Some("x\u{E000}"));
    assert_eq!(prefix_end("ab\u{10FFFF}").as_deref(), Some("ac"));
    assert_eq!(prefix_end("\u{10FFFF}\u{10FFFF}"), None);
}

#[test]
fn prefix_guard_omits_the_upper_bound_without_an_end() {
    assert_eq!(prefix_guard(false), "$cid >= $prefix;\n");
    assert!(prefix_guard(true).contains("$cid < $prefix_end;"));
}

#[test]
fn text_guard_binds_q_and_never_uses_like() {
    let g = text_guard();
    assert_eq!(g.matches("contains $q").count(), 3);
    assert!(!g.contains(" like "));
}
```

- [ ] **Step 2: Run them and confirm they fail.** Declare `mod list_guards;` in `ops/mod.rs`, with the three functions stubbed as `todo!()`. Run `cargo nextest run -p gecko-runtime --no-default-features list_guards`. Expected: 3 tests fail on `todo!()`.

- [ ] **Step 3: Implement `list_guards.rs`.** Move the `okf_status` and `stale` guard text out of `concepts.rs::list_filter` into `okf_status_guard`/`stale_guard`, and make `list_filter` call them. `prefix_end` drops trailing `char::MAX`, then replaces the last char with its successor (`'\u{D7FF}'` → `'\u{E000}'`). When nothing is left, it returns `None`.

- [ ] **Step 4: Run them and confirm they pass.** Run `cargo nextest run -p gecko-runtime --no-default-features list_guards concepts`. Expected: PASS. That includes the existing `filters_bind_values_and_guard_existence`, which proves the concept list's text is unchanged.

- [ ] **Step 5: Lint and commit.**

```bash
just lint
git add gecko-runtime/src/ops/list_guards.rs gecko-runtime/src/ops/mod.rs gecko-runtime/src/ops/knowledge/concepts.rs
git commit -m "refactor(n54): shared list guards for concepts and playbooks"
```

### Task 2: Playbook list filters and summary lifecycle fields

**Files:**
- Modify: `gecko-runtime/src/ops/playbooks.rs` (`PlaybookListOpts` :130, `PlaybookSummary` :144, `summary_fetch`, `summary`, `playbook_list`, `playbook`, the test literals at :522, :535, :604, :654), `gecko-runtime/src/lib.rs:120`
- Keep the workspace compiling, because `just lint` is `clippy --workspace --all-targets`. Add `..PlaybookListOpts::default()` to the handlers at `gecko-server/src/routes/playbooks.rs:70` and `gecko-mcp/src/server.rs:715`; Task 4 forwards the fields. Add the new summary fields to every `PlaybookSummary` literal: `gecko-mcp/src/result.rs:958, 1146, 2380, 2446` and `gecko-server/src/openapi/contract_tests.rs:183, 202`.
- Test: `gecko-runtime/tests/playbooks_test.rs`, the unit tests in `playbooks.rs`
- Docs: `docs/refactor/TYPEDB-NOTES.md`

**Interfaces:**
- Consumes: Task 1's guards.
- Produces:
  - `pub const MAX_PLAYBOOK_FILTER_LEN: usize = 256;`, re-exported from `gecko_runtime`.
  - The new fields of `PlaybookListOpts`: `prefix: Option<String>`, `q: Option<String>`, `okf_status: Option<String>`, `stale: Option<bool>`.
  - The new fields of `PlaybookSummary`: `superseded_by: Vec<String>`, `#[serde(default, skip_serializing_if = "Option::is_none")] stale_after: Option<DateTime<Utc>>`, `is_stale: bool`.
  - `pub(crate) fn summary(doc: &Json, now: DateTime<Utc>) -> Result<PlaybookSummary, RuntimeError>`. Task 3 does not call it.

- [ ] **Step 1: Write the failing unit test.** Extend `playbook_list_refuses_bad_input_before_io` with the new fields: `prefix: Some("")` gives field `"prefix"`, `q: Some(" ")` gives `"q"`, `okf_status: Some("")` gives `"okf_status"`, and `"x".repeat(257)` for `prefix` and for `q` gives that field. A 256-char `q` reaches I/O (`TypedbUnreachable`). Extend `detail_shape` to check that `superseded_by` is always serialized and that `stale_after` is omitted when `None`.

- [ ] **Step 2: Write the failing live tests** in `playbooks_test.rs`. `write_bundle` hard-codes `title: {file}`, so add a sibling writer, `write_titled_bundle(dir, name, &[(file, title, extra, code)])`, that takes the title explicitly. Use one new rig, `lifecycle_rig`. `superseded_by` is written as `new.md`, relative to the concept's own directory, so it does not rely on the v0.2 root fallback. The parser writes the edge only on a `deprecated` concept (`core/gecko-engine/src/okf/parser.rs:963`). The rig syncs a bundle `life` holding:
  - `old`: `status: deprecated`, `superseded_by: new.md`, `stale_after: 2000-01-01T00:00:00Z`, title `Alert TRIAGE`, description `triage alerts`;
  - `new`: no status;
  - `draft_one`: `status: draft`, `stale_after: 2999-01-01T00:00:00Z`;
  - `a.b`: title `a.b(`;
  - `été`: title `Été`;
  - `triple`: `description: triple` (the helper sets the title to the stem).

  The tests:
  - `prefix_filters_case_sensitively`: `prefix: "playbooks/a"` lists `["playbooks/a.b"]`; `prefix: "PLAYBOOKS/"` lists nothing; `prefix: "playbooks/é"` lists `["playbooks/été"]`.
  - `q_ignores_case_over_id_title_and_description`: `q: "triage"` lists `["playbooks/old"]`; `q: "ÉTÉ"` lists `["playbooks/été"]`.
  - `q_matches_metacharacters_literally`: `q: "a.b("` lists `["playbooks/a.b"]`; `q: "a\\"` and `q: "\""` list nothing and return `Ok`.
  - `a_q_match_on_three_fields_is_listed_once_across_pages`: the rig also holds `triple` (title `triple`, `description: triple`). Walk `q: "triple"` with `limit: 1`. The first page is `["playbooks/triple"]` with `has_more == false`; a duplicated row would set `has_more`.
  - `filters_combine_with_bundle_and_paging`: sync a second bundle `other` holding `old2` (`status: deprecated`). `bundle: "life"` with `okf_status: "deprecated"` lists `["playbooks/old"]`. `okf_status: "deprecated"` with `limit: 1` walks `old` then `old2`, each once.
  - `prefix_range_follows_code_point_order`: raw-insert (`insert_concept`) `z/\u{D7FF}a` and `z/\u{10000}`. `prefix: "z/\u{D7FF}"` lists only the first. UTF-16 order would also list the second, since its high surrogate U+D800 sorts below U+E000.
  - `okf_status_and_stale_filter_as_the_concept_list_does`: `okf_status: "stable"` lists `a.b`, `new`, `été` and `triple` (no status); `"deprecated"` lists `old`; `stale: Some(true)` lists `old`; `stale: Some(false)` lists every other playbook.
  - `summaries_carry_lifecycle`: `old` has `superseded_by == ["playbooks/new"]`, `stale_after == Some(2000-01-01)` and `is_stale`; `draft_one` has `!is_stale`; `playbook("playbooks/old")` carries the same three fields.
  - Extend the existing `page(...)` helper with `..PlaybookListOpts::default()`, so the existing tests compile unchanged.

- [ ] **Step 3: Run them and confirm they fail.** Run `cargo nextest run -p gecko-runtime --no-default-features --test playbooks_test -j 1`. Expected: compile errors on the new fields.

- [ ] **Step 4: Implement.**
  - `playbook_list` validates the new fields (`non_blank`, then `at_most(field, value.chars().count(), MAX_PLAYBOOK_FILTER_LEN)`).
  - It binds `prefix`/`prefix_end`/`q`/`status` as strings and `now` as a `Value::Datetime`, which `given_row` already accepts.
  - It appends Task 1's guards.
  - `summary_fetch` adds `"stale_after": $c.stale-after` and the `superseded_by` list subquery from `knowledge/concept.rs:302`.
  - `summary` reads `superseded_by` through `sorted_list` (item `|v| v.get("id")…`) and `stale_after` through `knowledge::datetime`.
  - Both `playbook_list` and `playbook` take `now = Utc::now()` once per request.

- [ ] **Step 5: Run them and confirm they pass.** Run the Step 3 command and `cargo nextest run -p gecko-runtime --no-default-features playbooks`. Expected: PASS, with `lists_exactly_what_run_accepts` and `guards_yield_one_row_per_concept` still green.

- [ ] **Step 6: Record the TypeDB facts.** In `TYPEDB-NOTES.md`, after the `like` bullet, add: `like` refuses a bound pattern (`[REP50] Expected a string literal as regex`), and `contains` takes a bound variable and ignores case, including non-ASCII (`é`/`É`). Observed on 3.15.0 on 2026-12-17 and pinned by `q_ignores_case_over_id_title_and_description`.

- [ ] **Step 7: Lint and commit.**

```bash
just lint
git add gecko-runtime/src/ops/playbooks.rs gecko-runtime/src/lib.rs gecko-runtime/tests/playbooks_test.rs docs/refactor/TYPEDB-NOTES.md gecko-server/src/routes/playbooks.rs gecko-server/src/openapi/contract_tests.rs gecko-mcp/src/server.rs gecko-mcp/src/result.rs
git commit -m "feat(n54): playbook list filters and lifecycle fields"
```

### Task 3: Run lifecycle on `RunOutcome` and the CLI warning

**Files:**
- Modify: `gecko-runtime/src/ops/playbooks.rs` (`PlaybookLifecycle`), `gecko-runtime/src/ops/run.rs` (`RunOutcome` :191, `FetchedPlaybook` :331, `fetch_playbook` :347, the outcome at :639, the `run_outcome` test helper at :835), `gecko-runtime/src/lib.rs`, `gecko-bin/src/render.rs` (and its test helper `outcome` at :443), the `RunOutcome` literals in `gecko-mcp/src/result.rs` (:1523, :2514), `gecko-server/src/openapi/contract_tests.rs` (:2580, :2710)
- Test: `gecko-runtime/tests/playbooks_test.rs`, `gecko-bin/tests/cli_json_test.rs`, `gecko-bin/src/render.rs` unit tests

**Interfaces:**
- Consumes: Task 2's `lifecycle_rig`.
- Produces:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PlaybookLifecycle {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub okf_status: Option<String>,
    pub superseded_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_after: Option<DateTime<Utc>>,
    pub is_stale: bool,
}
impl PlaybookLifecycle {
    /// The lifecycle worth reporting, or `None` for a stable, current playbook.
    pub fn of(okf_status: Option<String>, superseded_by: Vec<String>,
              stale_after: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Option<Self>;
}
```

  `RunOutcome` gains `#[serde(default, skip_serializing_if = "Option::is_none")] pub lifecycle: Option<PlaybookLifecycle>`.
  `gecko-bin/src/render.rs` gains `fn run_warning(outcome: &RunOutcome) -> Option<String>`.

- [ ] **Step 1: Write the failing unit tests.**
  - In `playbooks.rs`: `lifecycle_of_keys_on_each_condition`. `of(None, [], None, now)` and `of(Some("stable"), [], None, now)` are `None`. `of(Some("draft"), …)`, `of(Some("experimental"), …)`, `of(Some("stable"), ["x"], …)` and `of(None, [], Some(now), now)` are `Some`. `of(None, [], Some(now + 1 day), now)` is `None`.
  - In `render.rs`:
    - `run_warning_names_only_what_triggered`. For deprecated status, replacement `playbooks/new`, and a future `stale_after` with `is_stale: false`, the output is exactly `warning: playbooks/old is deprecated; replaced by playbooks/new`. A stale-only playbook gives `warning: playbooks/x is stale since 2000-01-01T00:00:00Z`. No lifecycle gives `None`.
    - `run_warning_is_terminal_safe`. With a `concept_id` of `"p\u{1b}]0;x"`, an `okf_status` of `"dep\u{1b}[31m"` and a replacement of `"a\nb"`, the line contains no `\u{1b}` and no `\n`. The exact phrasing is the builder's, but these two tests pin its clauses.

- [ ] **Step 2: Write the failing live tests.**
  - `playbooks_test.rs::a_run_reports_its_lifecycle_and_still_runs`. Running `playbooks/old` returns `execution.success()` with `lifecycle == Some(PlaybookLifecycle { okf_status: Some("deprecated"), superseded_by: vec!["playbooks/new"], stale_after: Some(2000-01-01), is_stale: true })`. Running `playbooks/new` has `lifecycle == None`. Add `broken` to the rig (`status: draft`, code `throw new Error("x")`); its failed run still carries `lifecycle.okf_status == Some("draft")`.
  - `cli_json_test.rs::run_json_carries_lifecycle`. Run `gecko run playbooks/old --json` against a synced lifecycle bundle (write it as the test's existing bundle helpers do). The JSON has `lifecycle.okf_status == "deprecated"`. Then `gecko run` on a stable playbook gives JSON with no `lifecycle` key, and the existing `RunOutcome` deserializations still parse.

- [ ] **Step 3: Run them and confirm they fail.** Run `cargo nextest run -p gecko-runtime -p gecko-bin --no-default-features --features cyber -j 1 lifecycle run_warning`. Expected: compile errors.

- [ ] **Step 4: Implement.**
  - `fetch_playbook`'s query adds `"status": $c.okf-status`, `"stale_after": $c.stale-after` and the `superseded_by` subquery.
  - `FetchedPlaybook` gains `lifecycle: Option<PlaybookLifecycle>`, built with `PlaybookLifecycle::of(…, Utc::now())`, and the outcome at :639 carries it.
  - Every other `RunOutcome` literal gets `lifecycle: None`.
  - `render::run` prints `run_warning` with `eprintln!` before the summary. The concept id, the status and every replacement id pass through `terminal_safe`.
  - Re-export `PlaybookLifecycle` from `gecko_runtime`.

- [ ] **Step 5: Run them and confirm they pass.** Run the Step 3 command, then `cargo nextest run -p gecko-mcp -p gecko-server --no-default-features --features cyber -j 1 run`. Expected: PASS.

- [ ] **Step 6: Lint and commit.**

```bash
just lint
git add gecko-runtime/src/ops/playbooks.rs gecko-runtime/src/ops/run.rs gecko-runtime/src/lib.rs gecko-runtime/tests/playbooks_test.rs gecko-bin/src/render.rs gecko-bin/tests/cli_json_test.rs gecko-mcp/src/result.rs gecko-server/src/openapi/contract_tests.rs
git commit -m "feat(n54): a run reports its playbook's lifecycle"
```

### Task 4: HTTP and MCP surfaces

**Files:**
- Modify: `gecko-server/src/routes/playbooks.rs:18-25,66-76`, `gecko-server/src/openapi/contract_tests.rs` (fixtures :1981, :2580, `required_fields_match_the_wire` :3257), `gecko-server/openapi.json`, `gecko-mcp/src/server.rs:125-136,703-724` (and the `run` tool doc)
- Test: `gecko-server/tests/read_routes_test.rs`, `gecko-mcp/tests/stdio_test.rs`

**Interfaces:**
- Consumes: Task 2's `PlaybookListOpts` fields and Task 3's `PlaybookLifecycle`.
- Produces: `PlaybookListQuery` and `PlaybooksInput` each gain `prefix: Option<String>`, `q: Option<String>`, `okf_status: Option<String>` and `stale: Option<bool>`. Their doc comments match `ConceptListQuery`'s for `okf_status`/`stale`, and say "case-sensitive id prefix" and "case-insensitive text in the id, title or description, at most 256 chars".

- [ ] **Step 1: Write the failing HTTP test** `read_routes_test.rs::playbook_filters_narrow_over_http`, on `synced()` (the sample bundle: `playbooks/hello_js` and `playbooks/mem_recall_demo`):
  - `playbooks?prefix=playbooks/hello` lists `["playbooks/hello_js"]`;
  - `playbooks?q=RECALL` lists `["playbooks/mem_recall_demo"]`;
  - `playbooks?okf_status=deprecated` and `playbooks?stale=true` each list `[]`;
  - `playbooks?okf_status=stable` lists both;
  - `prefix=`, `q=`, `okf_status=`, `stale=maybe`, and a 257-char `prefix` and a 257-char `q` each answer `400` with code `INVALID_INPUT`.

- [ ] **Step 2: Write the failing MCP test** `stdio_test.rs::playbooks_filters_and_run_lifecycle_over_stdio`. After `setup`, it syncs a second bundle written to a tempdir (`old` deprecated with `superseded_by: new.md`, and `new`) into the same database with `GeckoRuntime`, as `setup` does. Then:
  - `playbooks {"prefix": "playbooks/o"}` lists `["playbooks/old"]`;
  - `{"q": "FIRST"}` lists `playbooks/first` and not `playbooks/second`;
  - `{"okf_status": "deprecated"}` lists `["playbooks/old"]`, and that row has `superseded_by == ["playbooks/new"]`;
  - `{"stale": true}` lists `[]`;
  - `{"prefix": ""}`, `{"q": ""}`, `{"okf_status": ""}`, `{"stale": "maybe"}` and a 257-char `prefix` and `q` are each `INVALID_INPUT`;
  - `run {"concept_id": "playbooks/old"}` succeeds with `lifecycle.okf_status == "deprecated"`.

- [ ] **Step 3: Run them and confirm they fail.** Run `cargo nextest run -p gecko-server -p gecko-mcp --no-default-features --features cyber -j 1 playbook_filters playbooks_filters`. Expected: FAIL (an unknown query parameter or field is refused).

- [ ] **Step 4: Implement.**
  - Forward the four fields in both handlers.
  - Update the MCP `playbooks` doc to name the filters and lifecycle fields, and the `run` doc to name `lifecycle`.
  - Add a `PlaybookSummary` fixture with `superseded_by`/`stale_after`/`is_stale` set, and a `RunOutcome` fixture with `lifecycle: Some(..)` next to the existing `None` one.
  - Add `"PlaybookLifecycle"` (fixture from the `Some` case) to `required_fields_match_the_wire`.
  - Run `just openapi`.

- [ ] **Step 5: Run them and confirm they pass.** Run the Step 3 command, plus `cargo nextest run -p gecko-server --no-default-features --features cyber contract`. Expected: PASS. `scripts/ci-checks.sh test-openapi-contract` must also be green.

- [ ] **Step 6: Lint and commit.**

```bash
just lint
git add gecko-server/src/routes/playbooks.rs gecko-server/src/openapi/contract_tests.rs gecko-server/openapi.json gecko-server/tests/read_routes_test.rs gecko-mcp/src/server.rs gecko-mcp/tests/stdio_test.rs
git commit -m "feat(n54): playbook filters and run lifecycle over HTTP and MCP"
```

### Task 5: Docs, counts and the ledger

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (§Playbook discovery over MCP :783-798, §OKF frontmatter :233-235), `docs/refactor/OWED-WORK-LEDGER.md` (the N54 row in Next up, and the header's reconciliation line)

- [ ] **Step 1: Update `KNOWN-LIMITATIONS.md`.**
  - In §Playbook discovery, replace "The list filters by bundle only" with what the filters are: `prefix` is case-sensitive and `q` ignores case over id, title and description, both capped at 256 chars, and nothing searches the body. Replace "A deprecated or draft playbook is listed and runs" with: it is listed with its `okf_status`, `superseded_by` and `is_stale`, and `run` reports a `lifecycle` block without gating. Add: an external-URL `superseded_by` is not shown.
  - In §OKF frontmatter, replace "nothing acts on it, nor on `status`" with "the playbook reads and `run` report them; nothing gates on them".

- [ ] **Step 2: Run the final gates.** Run `just pre-review`, then `just pre-review-it`, and check each exit code. Expected: both exit 0. Then run `just test-counts -p gecko-runtime -p gecko-server -p gecko-mcp -p gecko-bin`.

- [ ] **Step 3: Close the ledger row.** Move N54 to Landed since the review. Name the design doc and the pinning tests from Tasks 1–4, with any counts taken from Step 2's output. Update the reconciliation line, and leave Next up empty.

- [ ] **Step 4: Commit.**

```bash
git add docs/refactor/KNOWN-LIMITATIONS.md docs/refactor/OWED-WORK-LEDGER.md
git commit -m "docs(n54): limitations and ledger"
```
