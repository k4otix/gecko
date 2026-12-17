# N53: one error for a database without the cyber schema

Ledger row: **N53** in `docs/refactor/OWED-WORK-LEDGER.md`. Size S.

## Intent

With cyber enabled on a database whose schema lacks the cyber types, the cyber operations
fail three ways today, and none of the errors names the remedy:

- **`cyber_claim`:** its logic-and-technique check reads a cyber type. TypeDB refuses the
  query with its unknown-label error, which `graph_store` flattens to
  `EpistemicError::Storage`, giving `500 STORAGE_ERROR`.
- **`cyber_disposition`:** its logic check reads only the core `concept` type and passes.
  Mem's belief-edge live check (`core/mem-gecko/src/writer/edges.rs:38-69`) then fails on
  `alert-disposition` and reports any failure as `EpistemicError::InvalidInput`, giving
  `400 INVALID_INPUT`. That blames the caller.
- **Every cyber read:** `detect_read_error` → `graph_error` gives `500 STORAGE_ERROR`.

The goal is one documented error code, `SCHEMA_MISSING` (HTTP 409), with a message naming
`gecko schema-init --database <db>`. It is the same on the runtime, HTTP and MCP
surfaces. Studio can attach a "run schema-init" action to that one code.

## Goals

- Every cyber read and write that touches a cyber type answers `SCHEMA_MISSING` on a
  database without the cyber schema. The message names the database, the missing label
  when the driver's text gives one, and `gecko schema-init --database <db>`.
- The classification is typed. TypeDB's unknown-label error is recognised by its error
  code where the driver error is still typed, and is carried as its own
  `EpistemicError` variant from there on.
- No cost when requests succeed: nothing reads the schema on a request (N31 cut that).

## Non-goals

- No pre-flight schema check, and no per-database cache of one (approach C, below).
- `DbError` paths the runtime drives itself (playbook and concept reads, sync and
  `schema-init`) stay as they are. For example, `a_refused_playbook_query_is_internal`
  (`gecko-runtime/tests/playbooks_test.rs:607`) keeps its `INTERNAL`. This item changes
  the `GraphReader` adapters and the errors classified from them.
- No change to `SCHEMA_ERROR` (500). It keeps meaning that a schema failed to check or
  apply.

## Anti-goals

- A refused caller input must never be reported as `SCHEMA_MISSING`, and a missing type
  must never be reported as the caller's input.
- A lost server stays `TYPEDB_UNREACHABLE`. The unknown-label test runs after the
  connection-failure test, never before it.
- No classification by message text where the driver gives a code.

## Approaches

- **A: classify the driver error (chosen by the user).** Where `graph_store` still holds
  the typed `typedb_driver::Error`, an `INF2`/`INF3` code becomes
  `EpistemicError::UnknownType`. The runtime maps that variant to `SCHEMA_MISSING`. This
  is the same pattern as `EpistemicError::Unreachable`, and costs nothing on a successful
  request. A side effect: a mem read against a stale or uninitialised schema also gets
  `SCHEMA_MISSING`, which is an improvement under D-ALPHA.
- **B: probe on failure.** When a cyber op fails, one more read checks whether the cyber
  types exist. It is limited to cyber, but adds a read to every failure, and can race with
  a concurrent `schema-init`.
- **C: probe once and cache.** This brings back the per-request schema sniffing N31 cut,
  and the cache goes stale after a `gecko drop`.

Error code (user's ruling): a new **`SCHEMA_MISSING`, HTTP 409**, like the other
database-state codes at 409 (`CONCEPT_RETIRED`, `BELIEF_TIER_WRITE`, …). `SCHEMA_ERROR`
(500) was rejected because clients couldn't tell it from a failed schema apply, and
`NOT_FOUND` (404) because it reads as a missing id.

## Design

### 1. One driver-error test, shared (`gecko-engine`)

`is_unknown_label` (`core/gecko-engine/src/db/surface.rs:113-121`) becomes a shared
helper in `gecko_engine::db`. It is code-first (`e.code()` is `INF2` or `INF3`), with the
existing `[INF2]`/`[INF3]` text fallback. A sibling helper returns
`EpistemicError::UnknownType` from the error when the test holds. `surface.rs`'s
`closure_error` calls the shared test.

All three `GraphReader` adapters in `core/gecko-engine/src/db/graph_store.rs` map a
`GraphOpError::Driver` through it, after their connection-failure branch:

- `RouterGraphStore::op_error` (around line 117);
- `TransactionReader::op_error` (around line 383), which serves `Database::snapshot`,
  so every cyber read goes through it;
- `TxReader::op_error` (around line 431).

### 2. The variant (`gecko-extension-api`)

```rust
/// The graph's schema lacks a type the operation named. `label` is the missing
/// type's label when the driver's message gives one; `message` is the driver's own.
#[error("the database schema lacks {}: {message}", label_or_a_type(label))]
UnknownType { label: Option<String>, message: String },
```

The label is extracted from the driver message on a best-effort basis. A message whose
shape changes still classifies, with `label: None`, and never falls back to `Storage`.
`EpistemicError` is not `#[non_exhaustive]`, so every exhaustive match in the workspace
gets an arm. At the sandbox boundary, where the error becomes a `String`, the guest sees
the `Display` text.

### 3. The runtime error (`gecko-runtime`)

- `ErrorCode::SchemaMissing` → `SCHEMA_MISSING`, `http_status` 409.
- `RuntimeError::SchemaMissing { database: String, label: Option<String>, message: String }`.
  The message is `<doing>: database `<db>` lacks <the type `<label>` | a type this
  operation needs>; run `gecko schema-init --database <db>` with the operation's
  extensions enabled`. `to_envelope` puts `{ "database": …, "label": … }` in `details`
  (`label` omitted when `None`).
- `RuntimeInner::epistemic_error` and `RuntimeInner::graph_error`
  (`gecko-runtime/src/lib.rs:267-315`) map `UnknownType` to `SchemaMissing`. Neither has
  the database name today, so each gains a `database: &str` parameter, and every caller
  passes it. Cyber writes reach `epistemic_error` through `detect_error`; cyber reads reach
  `graph_error` through `detect_read_error`.
- Today `notices_error` and `sensor_check_error` (`gecko-runtime/src/ops/sync.rs:441-480`)
  pass only `Unreachable` on, and report everything else as storage. They also pass
  `UnknownType` on.

### 4. Mem's belief-edge live check (`mem-gecko`)

`live_check` (`core/mem-gecko/src/writer/edges.rs:38-69`) stops reporting schema
failures as the caller's input:

- `Err(e @ UnknownType { .. })` from a check read passes through unchanged. Each check
  matches `$r label <rel>`, so a database without the relation errors here rather than
  returning no rows.
- `Ok(empty)`, a schema that defines the relation but not the declared role, player or key,
  becomes `UnknownType { label: Some(<rel>), message: "belief edge `<rel>` does not match
  the database schema: <condition>" }`. It is a mismatch between the database and the
  extension's declaration, not the caller's input.
- Any other `Err(e)` passes through with its own class (storage, and so on), no longer
  wrapped as `InvalidInput`.

`validate_edge` and `validate_dropped` still answer `InvalidInput`. Those check the
caller's edge against the registry, before the database is read.

### 5. `check_attack` (`cyber-gecko`)

`check_attack` (`extensions/cyber-gecko/src/sensors.rs:417-435`) matches the typed
`SensorError::GraphRead(EpistemicError::UnknownType { .. })` in place of
`to_string().contains("[INF2]")`, and **keeps** mapping it to `NO_ATTACK`. It runs only in
the sensor sync, before the schema is applied, so the remedy it should name is "sync the
ATT&CK bundle first", which applies the schema too. That is the NO_ATTACK message. It is
not a cyber read or write. Implementer's call.

### 6. What the user sees, by operation

On a database with the core and mem schemas and no cyber schema, with cyber enabled:

| Operation | Answer |
|---|---|
| `claim`, `promote_claim`, `revise_disposition` | `409 SCHEMA_MISSING` |
| `disposition` on an existing concept | `409 SCHEMA_MISSING` (from the live check) |
| `cyber_detection`, `cyber_neighborhood` and `disposition` on a **nonexistent** id | `404 NOT_FOUND`: these read the core `concept` first, so a missing id is found before any cyber type is touched |
| `cyber_stix`, `coverage_gaps`, `blinded`, `recommend_sources`, `precision`, `cyber_sensors`, `cyber_matrix`, `cyber_navigator`, `cyber_detections`, `cyber_detection`, `cyber_neighborhood` | `409 SCHEMA_MISSING` |

The 404-before-409 ordering is expected under approach A and is documented as such.
`KNOWN-LIMITATIONS.md` §Cyber detection over MCP and §cyber-gecko matrix and Navigator
are rewritten to this table's rule.

### 7. Wire and docs

- `gecko-server/src/routes/cyber.rs:33-72`: `SCHEMA_MISSING` joins `READ_ERRORS`,
  `JUDGED_READ_ERRORS` and `WRITE_ERRORS`. The memory routes that read or write through
  a `GraphReader` (`memory_read.rs`, `memory_write.rs`) list it too, because a stale mem
  schema now answers it. `error_status("SCHEMA_MISSING") == Some(409)` joins the openapi
  status test. `just openapi` regenerates `gecko-server/openapi.json`.
- MCP needs no code change: it serialises `to_envelope()`. Any MCP tool description that
  enumerates error codes gets the new one.
- `KNOWN-LIMITATIONS.md` (the two sections above, and the line at 1144) and the ledger row
  move to Landed in the item's PR.

## Tests (each watched failing first)

- **Unit, `gecko-engine`:** the shared helper classifies an `INF2`/`INF3` driver error as
  `UnknownType` and a connection failure as `Unreachable`, in that order of precedence;
  the label extraction returns `None` on an unrecognised message without failing the
  classification.
- **Unit, `gecko-runtime`:** `UnknownType` through `epistemic_error` and `graph_error` is
  `SCHEMA_MISSING`/409, with the database and label in `details` and
  `schema-init --database <db>` in the message.
- **Unit, `mem-gecko` `writer/tests.rs`:** the live check's empty-rows case and an
  `UnknownType` read error both surface as `UnknownType`; a storage error stays storage;
  failures are still not cached (`live_check_runs_once_and_failures_are_not_cached`).
- **Integration, `gecko-runtime/tests/cyber_test.rs`:** one test runs every operation in
  the §6 table against a core-only database and asserts its answer. It replaces
  `a_cyber_read_without_the_cyber_schema_is_a_storage_error`,
  `writes_without_the_cyber_schema_fail_by_kind` and
  `matrix_without_the_cyber_schema_is_a_storage_error`.
- **Integration, server and MCP:** one cyber route and one MCP cyber tool against a
  core-only database answer `409`/`SCHEMA_MISSING` with the same envelope.
- `core/mem-gecko/tests/belief_edge_integration.rs` and `writer/tests.rs` assertions that
  expect `InvalidInput` from a schema mismatch move to `UnknownType`.

## Left to the builder

- Where the shared helper lives in `gecko_engine::db` (a small `driver_error` module, or
  `graph_store`), and the exact label-extraction pattern.
- The wording of the `RuntimeError::SchemaMissing` message, within §3's content.
- Whether `epistemic_error`/`graph_error` take `database: &str` or the callers wrap the
  result. The message and `details` must name the database either way.
