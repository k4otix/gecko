# N53: one SCHEMA_MISSING error Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every cyber read and write against a database without the cyber schema, and any
graph read against a stale or missing schema, answers one documented error,
`SCHEMA_MISSING` (HTTP 409), whose message names `gecko schema-init --database <db>`.

**Architecture:** The three `GraphReader` adapters in `gecko-engine` turn TypeDB's
unknown-label driver error (`INF2`/`INF3`) into a typed `EpistemicError::SchemaMismatch`.
Mem's belief-edge live check raises the same variant for a schema that doesn't match its
declaration. `gecko-runtime` maps the variant to `RuntimeError::SchemaMissing` /
`ErrorCode::SchemaMissing` (409). The server and MCP serialise it unchanged. Nothing reads
the schema on a request.

**Tech Stack:** Rust workspace, `typedb-driver` (TypeDB 3.15), axum (`gecko-server`), rmcp (`gecko-mcp`).

**Spec:** `docs/superpowers/specs/2026-12-16-n53-schema-missing-design.md` (spec review
approved at r2, `.superpowers/sdd/N53/review-spec-r2.md`).

## Global Constraints

- Wire code `SCHEMA_MISSING`, HTTP status **409**. `SCHEMA_ERROR` stays 500 and keeps its meaning.
- Variant name: `EpistemicError::SchemaMismatch { label: Option<String>, message: String }`.
- Runtime variant: `RuntimeError::SchemaMissing { database: String, label: Option<String>, message: String }`; `to_envelope().details` = `{"database": …, "label": …}`, with `label` omitted when `None`.
- The message contains `gecko schema-init --database <db>`.
- The unknown-label test runs **after** the connection-failure branch: a lost server stays `Unreachable`.
- Classification by driver code first (`e.code()` is `"INF2"` or `"INF3"`), text `[INF2]`/`[INF3]` as fallback. Label extraction is best-effort; failing to extract gives `label: None`, never `Storage`.
- No schema read on any request (N31). `DbError` paths (playbook/concept reads, sync, `schema-init`) are unchanged; `a_refused_playbook_query_is_internal` keeps `INTERNAL`.
- `check_attack` keeps answering `NO_ATTACK` for an unknown label.
- Comments are greenfield; all TQL parameterized; no live-TypeDB test in `src/`.
- Suite: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`. TypeDB on `127.0.0.1:1729`; never touch the `gecko` database.
- Gates before each commit: `just lint`. Before the final review: `just pre-review` and `just pre-review-it`.

## Review Focus

1. **The server drops mid-read on a stale schema.** The user expects `TYPEDB_UNREACHABLE`, not `SCHEMA_MISSING`. Pinned by the existing `connection_test.rs` relay-cut tests (a cut mid-read is `Unreachable`), which Task 1 Step 4 runs and must stay green; each `op_error` keeps the connection-failure branch first.
2. **The operator runs `schema-init` after the first 409 and retries.** The user expects the retry to succeed, because live-check failures aren't cached. Pinned in Task 4 (`schema_init_clears_schema_missing`).
3. **A caller's malformed input on a healthy database.** The user expects it to stay `INVALID_INPUT`, never `SCHEMA_MISSING`. Pinned by the existing `validate_edge` tests and `a_read_without_fetch_is_refused`, which Task 3 keeps green, and by Task 3's `a_caller_edge_error_stays_invalid_input`.
4. **A mem read on a database with no GECKO schema at all.** The user expects `SCHEMA_MISSING` with the database in `details`. Pinned in Task 4 (`a_graph_read_on_an_empty_database_is_schema_missing`, in `gecko-runtime/tests/beliefs_test.rs`, since `cyber_test.rs` is `#![cfg(feature = "cyber")]`).
5. **A sensor sync's post-sync notices or sensor check hitting an unknown label.** `notices_error` and `sensor_check_error` must not flatten it to storage. Pinned in Task 2 by unit tests on both classifiers. `TxReader` has no live test of its own; it shares the Task 1 helper, which the reviewer confirms by reading its `op_error`.

---

## File structure

| File | Change |
|---|---|
| `core/gecko-extension-api/src/error.rs` | `SchemaMismatch` variant |
| `core/gecko-engine/src/db/unknown_label.rs` (new) | `is_unknown_label`, `unknown_label_of`, `schema_mismatch` |
| `core/gecko-engine/src/db/{mod.rs,surface.rs,graph_store.rs}` | module, shared test, three adapters |
| `gecko-runtime/src/error.rs` | `ErrorCode::SchemaMissing`, `RuntimeError::SchemaMissing` |
| `gecko-runtime/src/lib.rs` | `epistemic_error`/`graph_error` take `database` |
| `gecko-runtime/src/ops/{beliefs,cyber,memory,mod,recall,sync}.rs` | pass the database; sync classifiers |
| `core/mem-gecko/src/writer/edges.rs` | `live_check` |
| `extensions/cyber-gecko/src/sensors.rs` | `check_attack` typed match |
| `gecko-server/src/routes/{mod,cyber,memory_read,memory_write,memory_audit,runs,knowledge,system}.rs`, `gecko-server/src/openapi/mod.rs`, `gecko-server/openapi.json` | error lists, status test, regenerated doc |
| Tests | `gecko-runtime/tests/connection_test.rs`, `gecko-runtime/tests/cyber_test.rs`, `gecko-runtime/tests/beliefs_test.rs`, `core/mem-gecko/src/writer/tests.rs`, `core/mem-gecko/tests/belief_edge_integration.rs`, `gecko-server/tests/cyber_test.rs`, `gecko-mcp/tests/cyber_stdio_test.rs` |
| Docs | `docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/TYPEDB-NOTES.md`, `docs/refactor/OWED-WORK-LEDGER.md`, `CLAUDE.md` |

---

### Task 1: Classify TypeDB's unknown-label error in the graph adapters

**Files:**
- Modify: `core/gecko-extension-api/src/error.rs:11-42`
- Create: `core/gecko-engine/src/db/unknown_label.rs`
- Modify: `core/gecko-engine/src/db/mod.rs`, `core/gecko-engine/src/db/surface.rs:113-121`, `core/gecko-engine/src/db/graph_store.rs` (`RouterGraphStore::op_error` ~117, `TransactionReader::op_error` ~383, `TxReader::op_error` ~431)
- Modify: any exhaustive `match` on `EpistemicError` the compiler names
- Test: `core/gecko-engine/src/db/unknown_label.rs` (unit), `gecko-runtime/tests/connection_test.rs` (live)

**Interfaces:**
- Produces: `EpistemicError::SchemaMismatch { label: Option<String>, message: String }`, with `Display` `"the database schema does not match {the type `<label>` | a type the operation needs}: {message}"`.
- Produces: `gecko_engine::db::unknown_label::{is_unknown_label(&typedb_driver::Error) -> bool, unknown_label_of(text: &str) -> Option<String>, schema_mismatch(&typedb_driver::Error) -> Option<EpistemicError>}`. `schema_mismatch` returns `Some(SchemaMismatch { label: unknown_label_of(&e.to_string()), message: e.to_string() })` when `is_unknown_label`.

- [ ] **Step 1: Write the failing tests**

Unit, in `unknown_label.rs` (pure, on text):
```rust
#[test]
fn a_label_is_read_from_the_driver_message() {
    // Use the exact TypeDB 3.15 INF2 text captured in Step 2's live test.
    assert_eq!(unknown_label_of(INF2_SAMPLE).as_deref(), Some("no-such-type"));
}
#[test]
fn an_unrecognised_message_gives_no_label() {
    assert_eq!(unknown_label_of("[INF2] something else entirely"), None);
    assert_eq!(unknown_label_of(""), None);
}
#[test]
fn a_driver_error_with_the_inf2_text_is_a_schema_mismatch() {
    // typedb_driver::Error::Other is constructible (playbooks.rs:719 uses it): the text fallback.
    let e = typedb_driver::Error::Other("[INF2] something else entirely".into());
    assert!(matches!(schema_mismatch(&e), Some(EpistemicError::SchemaMismatch { label: None, .. })));
    assert!(schema_mismatch(&typedb_driver::Error::Other("[QEX1] other".into())).is_none());
}
```
Live, in `gecko-runtime/tests/connection_test.rs`, following the `TransactionReader::open` pattern at line 359:
```rust
#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_type_is_a_schema_mismatch_in_every_reader() {
    // db with CORE_SCHEMA only; read "match $x isa no-such-type; fetch { \"x\": $x };"
    // through TransactionReader and through RouterGraphStore::from_handle.
    // each: matches!(err, EpistemicError::SchemaMismatch { label: Some(l), .. } if l == "no-such-type")
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo nextest run -p gecko-runtime --test connection_test an_unknown_type --no-default-features -j 1`
Expected: FAIL, because the error is `Storage("…[INF2]…")`. Copy the printed driver text into `INF2_SAMPLE`.

- [ ] **Step 3: Implement**

- Add the variant (and its doc comment) to `EpistemicError`.
- Move `is_unknown_label` from `surface.rs` into `unknown_label.rs` (`pub(crate)`), and make `closure_error` call it.
- In each of the three `op_error`s, on `GraphOpError::Driver(e)`, keep the connection-failure branch first (and `TransactionReader`'s `Some(other) => store_err(other)` arm ahead of it). Only on the arm that now ends in `store_err(e)` return `schema_mismatch(&e)` when it is `Some`. `TxReader::op_error` moves `*e` into `classify`, so compute `let mismatch = schema_mismatch(&e);` before that call and use it only when `classify` is not `Unreachable`.
- Add arms to any exhaustive match the compiler flags. An arm that only reports keeps that site's current non-specific handling.

- [ ] **Step 4: Run the tests and the touched crates**

Run: `cargo nextest run -p gecko-engine -p gecko-extension-api --no-default-features -j 1` and the Step 2 command.
Expected: PASS. Also run `cargo nextest run -p gecko-runtime --test connection_test --no-default-features -j 1`, where all the cut and lost-server tests still pass.

- [ ] **Step 5: `just lint`, then commit**

```bash
git add core/gecko-extension-api/src/error.rs core/gecko-engine/src/db/unknown_label.rs core/gecko-engine/src/db/mod.rs core/gecko-engine/src/db/surface.rs core/gecko-engine/src/db/graph_store.rs gecko-runtime/tests/connection_test.rs
git commit -m "feat(n53): graph readers classify TypeDB's unknown-label error as SchemaMismatch"
```

### Task 2: `SCHEMA_MISSING` in the runtime

**Files:**
- Modify: `gecko-runtime/src/error.rs` (`ErrorCode`, `http_status`, `RuntimeError`, `to_envelope`, `RuntimeError::context` at ~464 (wrap the message like the other message-bearing variants), the `every_error_code_has_its_http_status` table at ~1049)
- Modify: `gecko-runtime/src/lib.rs:261-315` and its tests (~981-1110)
- Modify: callers in `gecko-runtime/src/ops/{beliefs.rs:131, cyber.rs:818,861, memory.rs:341,345, mod.rs:307,313, recall.rs:179, sync.rs:441-480}`
- Modify: `gecko-runtime/tests/cyber_test.rs` `a_cyber_read_without_the_cyber_schema_is_a_storage_error` (~195), `matrix_without_the_cyber_schema_is_a_storage_error` (~1441), and the `claim` half of `writes_without_the_cyber_schema_fail_by_kind` (~633): each now expects `ErrorCode::SchemaMissing` (rename the two `*_is_a_storage_error` tests `*_is_schema_missing`)
- Regenerate: `gecko-server/openapi.json` (`just openapi`): `ErrorCode` is a component enum, so the drift test `committed_openapi_matches_the_code` fails until it is regenerated
- Test: `gecko-runtime/src/lib.rs` tests, `gecko-runtime/src/ops/sync.rs` tests, the three live tests above

**Interfaces:**
- Consumes: `EpistemicError::SchemaMismatch` (Task 1).
- Produces: `ErrorCode::SchemaMissing` (`"SCHEMA_MISSING"`, 409); `RuntimeError::SchemaMissing { database, label, message }`.
- Produces: `RuntimeInner::epistemic_error(&self, err, database: &str, context: Option<&str>) -> RuntimeError` and `RuntimeInner::graph_error(&self, err, database: &str, context: &str) -> RuntimeError`. Both map `SchemaMismatch` to `SchemaMissing`.
- Message: `"{context}: the schema of database `{db}` does not match this operation ({SchemaMismatch message}); run `gecko schema-init --database {db}` with the operation's extensions enabled"`. The context prefix is dropped when `None`. "Does not match" holds for both producers; a relation that exists but mismatches is not "lacked".
- `notices_error(inner, database: &str, err)` and `sensor_check_error(inner, database: &str, err, field, rejected, reading)` (`sync.rs:441,462`) gain the database; `database` is in scope at all five call sites.

- [ ] **Step 1: Write the failing tests**

In `lib.rs` tests:
```rust
#[test]
fn a_schema_mismatch_is_schema_missing_on_both_paths() {
    // for err in [epistemic_error(m(), "d", Some("reading x")), graph_error(m(), "d", "reading x")]:
    let env = err.to_envelope();
    assert_eq!(env.code, ErrorCode::SchemaMissing);
    assert_eq!(env.code.http_status(), 409);
    assert!(env.message.contains("gecko schema-init --database d"), "{}", env.message);
    assert_eq!(env.details, Some(json!({"database": "d", "label": "attack-pattern"})));
    // with label: None → details == {"database": "d"}
}
```
`m()` is `EpistemicError::SchemaMismatch { label: Some("attack-pattern".into()), message: "[INF2] …".into() }`.

In `sync.rs` tests, beside the `Unreachable` cases at ~877-952: `notices_error` and `sensor_check_error` given `SensorError::GraphRead(SchemaMismatch{..})` answer `ErrorCode::SchemaMissing`.

The three live tests in `cyber_test.rs` listed above are edited to expect `SchemaMissing` (they fail now with `StorageError`).

- [ ] **Step 2: Run to see them fail**

Run: `cargo nextest run -p gecko-runtime --lib --no-default-features --features cyber -j 1 schema_missing schema_mismatch`
Expected: FAIL (compile error: no `SchemaMissing`). Then `cargo nextest run -p gecko-runtime --test cyber_test --no-default-features --features cyber -j 1 without_the_cyber_schema`: FAIL with `StorageError`.

- [ ] **Step 3: Implement** the code and variant, the two new signatures, every caller passing its database name (`self.name`/`db.name`), and the `SchemaMismatch` arm in `notices_error`/`sensor_check_error` routed through `epistemic_error`.

- [ ] **Step 4: Run** `just openapi`, then `cargo nextest run -p gecko-runtime --lib --no-default-features --features cyber -j 1`, the Step 2 live command, and `scripts/ci-checks.sh test-openapi-contract`. Expected: PASS. (`disposition` in `writes_without_the_cyber_schema_fail_by_kind` still expects `InvalidInput` until Task 3.)

- [ ] **Step 5: `just lint`, then commit** (include `gecko-server/openapi.json`) — `feat(n53): SCHEMA_MISSING (409) names schema-init for a database whose schema does not match`.

### Task 3: Mem's live check and `check_attack` use the typed variant

**Files:**
- Modify: `core/mem-gecko/src/writer/edges.rs:38-69`
- Modify: `extensions/cyber-gecko/src/sensors.rs:417-435` and its test at ~954
- Modify: `docs/refactor/TYPEDB-NOTES.md:49-55` (the live check no longer reads every error as `InvalidInput`), and with Step 0's finding if it adds a code
- Test: `core/mem-gecko/src/writer/tests.rs` (~1491; extend `RecordingGraphStore` at ~65-84 to fail with a given `EpistemicError`), `core/mem-gecko/tests/belief_edge_integration.rs:653-680`, `extensions/cyber-gecko/src/sensors.rs` (extend `FakeReader` at ~864-893 the same way), `gecko-runtime/tests/cyber_test.rs` (the `disposition` half of `writes_without_the_cyber_schema_fail_by_kind` → `SchemaMissing`)

**Interfaces:**
- Consumes: `EpistemicError::SchemaMismatch` (Task 1).
- Produces: `live_check` returns `SchemaMismatch { label: Some(<rel>), message: "belief edge `<rel>` does not match the database schema: <condition>" }` on an empty check. It returns a read's `SchemaMismatch` unchanged, and any other read error unchanged.

- [ ] **Step 0: Capture the driver's code for each live-check read shape.** The checks (`core/mem-gecko/src/tql.rs:1430-1474`) name a relation, a role (`relates {role}`, `plays {rel}:{role}`) and an attribute (`owns {key}`). `TYPEDB-NOTES.md` records `INF2`/`INF3` only for an unknown *type* label. Against a throwaway database, run each shape with an unknown role, an unknown scoped role and an unknown attribute, and record each error's `code()`. If every one is `INF2`/`INF3`, carry on. If one is another code that means "unknown label", add it to `is_unknown_label` with a unit test and a line in `TYPEDB-NOTES.md`. Otherwise stop and record a `Ruling:` question for the user in the SDD progress file: that case would stay `Storage` (500).

- [ ] **Step 1: Write and change the failing tests**

- `writer/tests.rs` `live_check_runs_once_and_failures_are_not_cached`: the failing attempts now assert `matches!(e, EpistemicError::SchemaMismatch { label: Some(ref l), ref message } if l == "probe-link" && message.contains("probe-link"))`. Reads and writes are asserted as before.
- New `live_check_passes_a_read_error_through_with_its_class`: a store whose schema read fails with `Storage("x")` answers `Storage`; with `SchemaMismatch` it answers that `SchemaMismatch`.
- New `a_caller_edge_error_stays_invalid_input`: an edge with an unknown role is still `InvalidInput` and makes no schema read.
- `belief_edge_integration.rs` `live_schema_mismatch_is_refused_before_writing`: expect `SchemaMismatch` whose `message` or `label` names `probe-missing` (it comes through the driver's unknown-label error, so assert on the role, not on the "belief edge … does not match" wording); no belief is written.
- `cyber_test.rs` `writes_without_the_cyber_schema_fail_by_kind`: `disposition` now expects `ErrorCode::SchemaMissing`.
- `sensors.rs` ~954: `FakeReader` failing with `SchemaMismatch { label: Some("strategy-detects"), .. }` → `check_attack` is `Rejected(NO_ATTACK)`; failing with `Storage("[INF2] …")` → stays `GraphRead`.

- [ ] **Step 2: Run to see them fail** — `cargo nextest run -p mem-gecko -p cyber-gecko --no-default-features -j 1 live_check live_schema_mismatch check_attack caller_edge`. Expected: FAIL.

- [ ] **Step 3: Implement** the three `live_check` branches from the spec §4, and the typed `check_attack` match. Remove the `contains("[INF2]")` test.

- [ ] **Step 4: Run** `cargo nextest run -p mem-gecko -p cyber-gecko --no-default-features -j 1`. Expected: PASS.

- [ ] **Step 5: `just lint`, then commit** — `feat(n53): the belief-edge live check reports a schema mismatch, not the caller's input`.

### Task 4: Every cyber operation on a database without the cyber schema

**Files:**
- Modify: `gecko-runtime/tests/cyber_test.rs`. The table test replaces the three tests Tasks 2 and 3 edited (`a_cyber_read_without_the_cyber_schema_is_schema_missing`, `writes_without_the_cyber_schema_fail_by_kind`, `matrix_without_the_cyber_schema_is_schema_missing`); remove them.
- Modify: `gecko-runtime/tests/beliefs_test.rs` (the empty-database read; `cyber_test.rs` is `#![cfg(feature = "cyber")]`)

**Interfaces:**
- Consumes: Tasks 1-3. These tests pass on arrival, so each is watched failing by temporarily reverting Task 2's `SchemaMismatch` arms in `epistemic_error`/`graph_error`, and each doc comment labels it a regression test.

- [ ] **Step 1: Write the tests**

A fixture `core_only()`: `runtime_at(LIVE, config(&[])).schema_init(None)`, then `sync_okf` of `extensions/cyber-gecko/sample-bundle` (as `writes_without_the_cyber_schema_fail_by_kind` does), then `cyber_runtime()`.

```rust
/// Every row of the design's §6 table, on one core-only database.
#[tokio::test(flavor = "multi_thread")]
async fn every_cyber_op_without_the_cyber_schema_answers_by_the_table() {
    // 409 SchemaMissing, details.database == name, message contains "schema-init --database <name>":
    //   claim, promote_claim, revise_disposition, disposition("detections/encoded_powershell"),
    //   cyber_stix, coverage_gaps, blinded, recommend_sources, precision, cyber_sensors,
    //   cyber_matrix, cyber_navigator, cyber_detections, cyber_detection("detections/encoded_powershell"),
    //   cyber_neighborhood("detections/encoded_powershell", default opts)
    // 404 NotFound: disposition("detections/missing"), cyber_detection("detections/missing"),
    //   cyber_neighborhood("detections/missing", default)
    // 200: cyber_neighborhood("detections/encoded_powershell", edges: Some("uses")) → nodes.len() == 1, edges empty
}

#[tokio::test(flavor = "multi_thread")]
async fn schema_init_clears_schema_missing() {
    // disposition → SchemaMissing; cyber_runtime().database(name).schema_init(None); disposition → Ok
}

#[tokio::test(flavor = "multi_thread")]
async fn a_graph_read_on_an_empty_database_is_schema_missing() {
    // router(name).ensure_database() only; db.belief_list(default) → SchemaMissing, details.database == name
}
```
`promote_claim`/`revise_disposition` take a `belief_id` that passes request validation, such as `"mem/bel/x"`; their first read (`claim_edge`, `extensions/cyber-gecko/src/detect/mod.rs:1039-1051`) names `technique-detection`, so they answer 409. `cyber_test.rs` has no `router()` helper: the empty database for the beliefs test is made through a `SharedConnection`, as `cyber_test.rs:35` builds one.

- [ ] **Step 2: Run, and see them fail with Task 2's arm reverted**

Run: `cargo nextest run -p gecko-runtime --test cyber_test --no-default-features --features cyber -j 1 without_the_cyber_schema schema_init_clears empty_database`
Expected with the arm reverted: FAIL (`StorageError`). Restore it and expect PASS.

- [ ] **Step 3: Commit** — `test(n53): every cyber operation on a database without the cyber schema`.

### Task 5: Server and MCP surface

**Files:**
- Modify: `gecko-server/src/routes/mod.rs:29-46` (add `GRAPH_READ_ERRORS: [&str; 6]`, `GRAPH_ID_READ_ERRORS: [&str; 7]` = the shared lists + `"SCHEMA_MISSING"`)
- Modify: `gecko-server/src/routes/memory_read.rs:94-145` (four GETs → `GRAPH_*`; `recall`'s inline slice + `SCHEMA_MISSING`), `memory_audit.rs:67,78,89`, `runs.rs:83,93`, `knowledge.rs:79` (only `getConcept`), `system.rs:54` (`WATERMARK_ERRORS`), `memory_write.rs:28-60` (three lists), `cyber.rs:33-72` (three lists)
- Modify: `gecko-server/src/openapi/mod.rs:~416` (`error_status("SCHEMA_MISSING") == Some(409)`; `error_status` deserialises `ErrorCode`, so there is no other registry. Leave the toy-doc table at ~389 alone.)
- Regenerate: `gecko-server/openapi.json` (`just openapi`)
- Test: `gecko-server/tests/cyber_test.rs`, `gecko-mcp/tests/cyber_stdio_test.rs`

**Interfaces:**
- Consumes: `ErrorCode::SchemaMissing` (Task 2).

- [ ] **Step 1: Write the failing tests**

- `gecko-server/src/openapi/mod.rs` status test: `assert_eq!(error_status("SCHEMA_MISSING"), Some(409));`
- `gecko-server/tests/cyber_test.rs`:
```rust
#[tokio::test(flavor = "multi_thread")]
async fn a_cyber_route_without_the_cyber_schema_is_409_schema_missing() {
    // Throwaway db; runtime() (no cyber) schema_init(None); then cyber(GET, name, "coverage-gaps")
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "SCHEMA_MISSING");
    assert_eq!(body["error"]["details"]["database"], name);
    assert!(body["error"]["message"].as_str().unwrap().contains("schema-init --database"));
}
```
- `gecko-mcp/tests/cyber_stdio_test.rs`: `Rig::with` cyber; the db gets the core schema only (through a non-cyber runtime); `call(&client, "cyber_coverage_gaps", json!({}))`; then `error_code(&result) == "SCHEMA_MISSING"` and `error_body` `details.database == db.name`.

- [ ] **Step 2: See the lists' test fail.** After the route-list edits in Step 3 and before `just openapi`, `committed_openapi_matches_the_code` fails; that is the fail-first for the lists. The status, route and MCP tests pass on arrival (nothing checks a response against its route's list), so each is watched failing by temporarily reverting Task 2's `SchemaMismatch` arms, and is labelled a regression test. Run `cargo nextest run -p gecko-server -p gecko-mcp --no-default-features --features cyber -j 1 schema_missing`.

- [ ] **Step 3: Implement** the lists, run the drift test to see it fail, then run `just openapi`.

- [ ] **Step 4: Run** `scripts/ci-checks.sh test-openapi-contract` and the Step 2 command. Expected: PASS. Confirm `git diff gecko-server/openapi.json` adds `SCHEMA_MISSING` under `409` on exactly the routes in the file list, and not on `listBundles`, `listConcepts` or `getSchema`.

- [ ] **Step 5: `just lint`, then commit** — `feat(n53): SCHEMA_MISSING on every graph-read and cyber route` (include `gecko-server/openapi.json`).

### Task 6: Docs and close-out

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (~875-878 §Cyber detection over MCP; ~1144 §cyber-gecko matrix and Navigator; the D-ALPHA paragraph ~111-112 "fails with TypeDB's own error naming the unknown or changed label")
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (N53 row → Landed, naming the design doc and the pinning tests; header reconcile line)
- Modify: `docs/refactor/TYPEDB-NOTES.md` if Task 3 left anything (check it reads true)
- Modify: `CLAUDE.md`, the "Direct memory ops & single validation" sentence on typed `EpistemicError`: add `SCHEMA_MISSING` beside `TYPEDB_UNREACHABLE` and `ENTRENCHMENT_VIOLATION`

- [ ] **Step 1: Rewrite the limitation entries.** A database without the cyber schema answers `409 SCHEMA_MISSING` naming `gecko schema-init --database <db>`. A nonexistent id on `disposition`/`cyber_detection`/`cyber_neighborhood` answers 404 first. `cyber_neighborhood` on a plain concept with `edges` that leave out `technique-detection` answers 200 with only the seed. A stale schema's unknown label answers `SCHEMA_MISSING` on every graph read.
- [ ] **Step 2: Run** `just test-counts -p gecko-runtime -p gecko-server -p gecko-mcp -p mem-gecko -p cyber-gecko -p gecko-engine`. Any count quoted in the ledger row comes from it.
- [ ] **Step 3: Run** `just pre-review` (exit 0) and `just pre-review-it` (exit 0, TypeDB already up).
- [ ] **Step 4: Commit** — `docs(n53): SCHEMA_MISSING in the limitations, ledger and CLAUDE.md`.
