# N26a: `gecko-server` core and OpenAPI contract — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A runnable localhost `gecko-server` that serves every synchronous runtime
operation under `/api/v0`, secured by bearer token and Host/Origin checks, with a
committed OpenAPI 3.1 `openapi.json` that is tested against the wire.

**Architecture:** New workspace crate `gecko-server` (axum 0.8, lib + bin) over
`gecko-runtime`. Routes are registered through a typed registry that builds the axum
router and the OpenAPI document from the same calls. Response DTOs in five crates gain
a feature-gated `schemars::JsonSchema` derive. A `DbLocks` table guards mutating
routes so N26b's jobs plug in without touching N26a's handlers.

**Tech Stack:** Rust 2024, axum 0.8, tower 0.5 (`util`), tower-http 0.6 (`cors`),
tokio, schemars 1 (`chrono04`), serde_urlencoded + serde_path_to_error, subtle, libc,
jsonschema (dev, `default-features = false`), ureq 3 (dev), TypeDB 3.15.

**Spec:** `docs/superpowers/specs/2026-12-03-gecko-server-design.md` (read §2–§6, §8–§10).
N26b (jobs, SSE, sync/run/up/down/model routes, `AllowedRoots`) is a separate plan:
`docs/superpowers/plans/2026-12-03-n26b-gecko-server-jobs.md`.

## Global Constraints

- Branch `n26a-gecko-server` from a fresh `main` **after N26-pre has merged**; one item per branch and PR.
- Stage named paths only; never `git add -A <dir>` (the user keeps untracked files under `docs/`).
- Commit messages end with the session's attribution line (`Co-Authored-By: …`).
- Comments are greenfield: no plan/task tags, no changelog phrasing.
- All TQL is parameterized through `Params`; schema types carry `@doc`.
- `gecko-server/src/lib.rs` has `#![deny(clippy::print_stdout, clippy::print_stderr)]`; `main.rs` has `#![deny(clippy::print_stdout)]` with `#[allow]` only on the function that prints the token for `--print-token`.
- Bind 127.0.0.1 only. Default port `7429`.
- Body limit 2 MiB (`2 * 1024 * 1024`).
- Query `limit` above `DEFAULT_QUERY_LIMIT` (1,000) is `400 INVALID_INPUT` (`field: "limit"`).
- Writes always use `[identity] actor`, `ProvenanceSource::Manual`, `WritePolicy::Unrestricted`; one fresh `MemSession` per write request.
- `view_as` is accepted only on belief list/card/provenance/blast-radius and temporal recall (`ReadDb`). Every other route refuses a `view_as` query parameter with `400 INVALID_INPUT` (`field: "view_as"`); it is never silently ignored.
- Query-string structs never use `deny_unknown_fields` (the database extractors share the query string); request **bodies** always do.
- The token is never accepted from a query string and never logged.
- `gecko-server/Cargo.toml`: `[features] default = ["cyber", "real-embedder"]`, `cyber = ["gecko-runtime/cyber"]`, `real-embedder = ["gecko-runtime/real-embedder"]`; dependency `gecko-runtime = { path = "../gecko-runtime", default-features = false, features = ["orchestrate", "schema"] }`.
- Integration tests under `gecko-server/tests/` use throwaway databases named `gecko_server_test_<uuid-simple>`, delete them, never touch `gecko`, and run with `--test-threads=1`. HTTP tests use `tower::ServiceExt::oneshot` on the router; real-socket tests use `ureq` 3.
- No live-TypeDB test in `src/`. Tests that call `run_playbook` or anything bridging sync→async use `#[tokio::test(flavor = "multi_thread")]`.
- Mutating synchronous handlers move their hold guard and work into `tokio::spawn` and await the `JoinHandle`, so a dropped connection never cancels a write half-way.
- Commits that change dependencies include `Cargo.lock` (CI builds `--locked`).
- From Task 17 on, a task that adds or changes a route, a request type or a response type runs `just openapi` and commits `gecko-server/openapi.json` with its change, so the drift test is never red between tasks.
- axum 0.8 extractor traits are native `async fn` (no `#[async_trait]`); a body extractor (`ApiJson`) is the last handler argument.
- `oneshot` tests set the `Host` header themselves (`127.0.0.1:<port>` matching the `HostAllow` under test).

## Review Focus

1. **A browser preflight to any path** — a preflight from an allowed origin gets `200` with CORS headers for that origin, whatever the path, because `CorsLayer` answers preflights before routing. An unauthenticated non-preflight request to any path, existing or not, gets `401`, so the route table's shape is not revealed. Tests in Task 9: `preflight_from_allowed_origin_to_any_path_is_200`, `unauthenticated_unknown_route_is_401_not_404`.
2. **A `{db}` with odd characters (spaces, `%2F`, unicode)** — expect `404 DATABASE_NOT_FOUND` (or `400` for blank/control chars) and no `<db>.hnsw.lock` under the cache root. Test in Task 18: `an_unknown_database_opens_no_index_lock` with names `"no such db"` and `"a%2Fb"`.
3. **`?id=` missing or blank on an id route** — expect `400 INVALID_INPUT` with `field: "id"`, never `500`. Test in Task 14: `a_missing_or_blank_id_is_invalid_input`.
4. **A JSON body with an unknown field** (e.g. `actor`, `source`) on a write route — expect `400 INVALID_JSON`, proving clients cannot smuggle identity. Test in Task 15: `a_write_body_naming_an_actor_is_refused`.
5. **The server started against an unreachable TypeDB** — routes return `503 TYPEDB_UNREACHABLE` envelopes and `/health` still answers `200`. Test in Task 12 (serviceless, address `127.0.0.1:1`): `health_answers_without_typedb`, `databases_without_typedb_is_503`.

---

## File map

| File | Responsibility |
|---|---|
| `gecko-runtime/src/error.rs` | `ErrorCode::http_status` |
| `gecko-runtime/src/policy.rs` (new) | `validate_database_name` (moved from `gecko-mcp`) |
| `gecko-runtime/src/ops/watermark.rs` (new) | `Database::watermark` |
| `gecko-runtime/src/lib.rs` | re-exports; `GeckoRuntime::evict_all_indexes` |
| `gecko-runtime/src/ops/resources.rs` | `RunResources::open_index_names` |
| `gecko-runtime/src/config.rs` | `[server]` block in `default_gecko_toml()` |
| `core/gecko-engine/src/syncer/bundle.rs` | stamp `synced-at` |
| `core/mem-gecko/src/tql.rs`, `core/mem-gecko/src/reads/watermark.rs` (new) | knowledge watermark read |
| `core/gecko-extension-api/src/kebab.rs` | `KebabX` schema types, `ALL` tables |
| five crates' `Cargo.toml` + DTO files | `schema` feature and derives |
| `gecko-server/**` (new) | the server |
| `Cargo.toml` (workspace) | member + default-member `gecko-server`; workspace deps |
| `.github/workflows/ci.yml`, `justfile`, `README.md`, `CLAUDE.md`, `docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/OWED-WORK-LEDGER.md` | CI, recipes, docs |

---

### Task 0: Branch, ledger and design doc

**Files:** Modify `docs/refactor/OWED-WORK-LEDGER.md`; add the spec and both plans.

- [ ] **Step 1:** Confirm N26-pre is merged: `git log origin/main --oneline | grep "N26-pre"` shows the N26-pre commits (`1aa2f9c`, `fd8a3d2`, `d55192e`). If not, stop and report.
- [ ] **Step 2:** `git switch main && git pull && git switch -c n26a-gecko-server`.
- [ ] **Step 3:** Replace the N26 ledger row with two rows: **N26a** (spec §5–§6, size M) and **N26b** (spec §7, size M), each naming the spec path. (N26-pre is already closed under Landed.) Leave N27–N30 alone.
- [ ] **Step 4:** Commit `docs/refactor/OWED-WORK-LEDGER.md docs/superpowers/specs/2026-12-03-gecko-server-design.md docs/superpowers/plans/2026-12-03-n26a-gecko-server-core.md docs/superpowers/plans/2026-12-03-n26b-gecko-server-jobs.md`: "Ledger: split N26 into N26a and N26b; gecko-server design and plans".

### Task 1: `ErrorCode::http_status`

**Files:** Modify `gecko-runtime/src/error.rs`.

**Interfaces:**
- Produces: `impl ErrorCode { pub fn http_status(self) -> u16 }`.

- [ ] **Step 1: Write the failing test** in `error.rs`'s test module:

```rust
#[test]
fn every_error_code_has_its_http_status() {
    use ErrorCode::*;
    let table = [
        (InvalidInput, 400), (InvalidTimeout, 400), (QueryError, 400),
        (ReservedDatabase, 403),
        (NotFound, 404), (DatabaseNotFound, 404),
        (ConceptRetired, 409), (ConceptIdCollision, 409), (BeliefTierWrite, 409),
        (EntrenchmentViolation, 409), (TypeChangeReferenced, 409), (TypeChangeShared, 409),
        (NotExecutable, 422),
        (TypedbAuthFailed, 502), (TypedbUnreachable, 503),
        (ConfigError, 500), (SchemaError, 500), (TypedbConnectionConfig, 500),
        (OrchestratorError, 500), (StorageError, 500), (IoError, 500), (Internal, 500),
    ];
    for (code, status) in table {
        assert_eq!(code.http_status(), status, "{code:?}");
    }
}
```

- [ ] **Step 2:** `cargo test -p gecko-runtime --no-default-features --lib every_error_code_has` → FAIL (no method).
- [ ] **Step 3:** Implement `http_status` as an exhaustive `match self` with **no `_` arm**, values as in the table.
- [ ] **Step 4:** Re-run → PASS.
- [ ] **Step 5:** Commit `gecko-runtime/src/error.rs`: "gecko-runtime: map each error code to its HTTP status".

### Task 2: Stamp `synced-at` on every bundle sync

**Files:** Modify `core/gecko-engine/src/syncer/bundle.rs` (`upsert_bundle`, `sync_bundle`); test in `gecko-bin/tests/bundle_sync_test.rs`.

**Interfaces:**
- Produces: after any `sync_bundle`, the bundle entity has exactly one `synced-at`, equal to a `chrono::Utc::now()` taken once at the start of `sync_bundle`.

- [ ] **Step 1: Write the failing test** `a_sync_stamps_synced_at_and_a_resync_moves_it`: sync the sample bundle, read its `synced-at` (parameterized match on `bundle-name`), assert one value; sync again unchanged; assert one value, strictly later.
- [ ] **Step 2:** `cargo test -p gecko-bin --test bundle_sync_test a_sync_stamps --no-default-features -- --test-threads=1` → FAIL.
- [ ] **Step 3:** Pass `now: DateTime<Utc>` into `upsert_bundle`; after the attribute loop, delete any stored `synced-at` and insert `$now` (two parameterized statements, same shape as `replace_bundle_attr` with a datetime param). Add one sentence to `upsert_bundle`'s doc comment.
- [ ] **Step 4:** Run the new test plus `bundle_sync_test`, `belief_tier_reconciliation_test`, `cyber_sample_test` → PASS. If any reports `BELIEF_TIER_WRITE`, stop and report (the belief-tier fingerprint must not include `bundle`).
- [ ] **Step 5:** Commit: "gecko-engine: stamp synced-at on every bundle sync".

### Task 3: Knowledge watermark

**Files:** Modify `core/mem-gecko/src/tql.rs`; create `core/mem-gecko/src/reads/watermark.rs` (+ `pub use` in `reads/mod.rs`); create `gecko-runtime/src/ops/watermark.rs` (+ `mod` in `ops/mod.rs`, re-export in `lib.rs`); make `Database::read_error` (`ops/beliefs.rs`) `pub(crate)`; test `gecko-runtime/tests/watermark_test.rs`.

**Interfaces:**
- Produces (mem-gecko): `pub struct KnowledgeWatermark { pub validity_rows: u64, pub closed_validity_rows: u64, pub last_recorded_from: Option<DateTime>, pub last_recorded_to: Option<DateTime>, pub episodes: u64, pub last_episode_ingest: Option<DateTime>, pub anomalies: u64, pub rests_on: u64, pub bundles: u64, pub last_bundle_sync: Option<DateTime> }` and `pub async fn knowledge_watermark(graph: &dyn GraphReader) -> Result<KnowledgeWatermark, EpistemicError>`.
- Produces (runtime): `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct Watermark { pub database: String, pub token: String }` and `impl Database { pub async fn watermark(&self) -> Result<Watermark, RuntimeError> }`. `token` is the lowercase hex SHA-256 of the fields in declaration order, each written as its decimal count, its RFC 3339 time, or `-` for none, joined by `|`.

- [ ] **Step 1: Write the failing test** `every_knowledge_change_moves_the_watermark_and_a_recall_does_not` (one throwaway database, schema-init with cyber enabled; cyber rows under `#[cfg(feature = "cyber")]`). Rows, each comparing the token before and after: `remember`, `derive`, `supersede`, `retract`, `contest`, `rests_on`, `sync_okf` of the sample bundle (twice; the unchanged second sync must still move it), `claim`, `disposition`. Then a present-state `recall` (`[semantic_index] enabled = true`, stub embedder) and a playbook run that writes nothing (a temp bundle with a `({ result: 1 })` playbook) each leave it **equal**.
- [ ] **Step 2:** Run → FAIL (no `watermark`).
- [ ] **Step 3:** Add `tql::knowledge_watermark_read()` in the single-document `with fun … fetch` shape of `index_watermark_read`: its six measures plus `count` of `anomaly`, `count` of `rests-on`, `count` of `bundle`, and `max` of bundle `synced-at` (`-> datetime?`). Implement `knowledge_watermark` like `MemWriter::index_watermark` (move `count_field`/`max_field` somewhere both can use). Implement `Database::watermark` over `self.snapshot("reading the watermark")` and `self.read_error`. It must not assemble extensions.
- [ ] **Step 4:** Run → PASS. Extend `server_and_read_ops_never_assemble_extensions` with a `watermark()` call → PASS.
- [ ] **Step 5:** Commit: "Database::watermark: a change token over the knowledge in a database".

### Task 4: Move the startup checks; evict every index

**Files:** Create `gecko-runtime/src/policy.rs`; modify `gecko-runtime/src/lib.rs`, `gecko-runtime/src/ops/resources.rs`, `gecko-mcp/src/config.rs`, `gecko-mcp/src/lib.rs` (keep `gecko_mcp::validate_database_name` as a re-export).

**Interfaces:**
- Produces: `gecko_runtime::policy::validate_database_name(raw: &str) -> Result<String, RuntimeError>` (body and tests moved verbatim).
- Produces: `gecko_runtime::policy::validate_absolute_paths(cfg: &GeckoConfig, env: &PathEnv) -> Result<(), RuntimeError>`: the `path_sources` + `absolute_required` loop now in `gecko-mcp`'s `validate_startup` (moved with its tests). `absolute_required` moves too, as `pub`, because `gecko-mcp`'s `ToolPolicy::new` still calls it (`gecko-mcp/src/config.rs:90`). `validate_startup` calls the new function, so `gecko-mcp`'s behaviour is unchanged.
- Produces: `impl GeckoRuntime { pub async fn evict_all_indexes(&self) -> Vec<(String, Result<bool, RuntimeError>)> }`, built on `pub(crate) fn RunResources::open_index_names(&self) -> Vec<String>` (poison-tolerant lock on `indexes`) and the existing `evict_index_off_thread`, evicting sequentially.

- [ ] **Step 1: Write the failing test** `evict_all_indexes_evicts_every_open_handle` (serviceless, beside the existing index tests in `ops/resources.rs`, reusing their in-memory handle setup): open two handles, call `evict_all_indexes`, assert both names come back `Ok(true)` and `index_reconciles(name)` is `None`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `cargo nextest run -p gecko-runtime -p gecko-mcp --no-default-features --features cyber` → PASS.
- [ ] **Step 5:** Commit: "gecko-runtime: share the startup checks; evict every open index".

### Task 5: `schema` feature and `JsonSchema` derives across five crates

**Files:** `Cargo.toml` of `core/gecko-extension-api`, `core/gecko-engine`, `core/mem-gecko`, `extensions/cyber-gecko`, `gecko-runtime`; `core/gecko-extension-api/src/kebab.rs`, `semantic.rs` (the `kebab_enum!` macro that generates `BeliefState`, `Entrenchment`, `Visibility`) and `epistemic.rs`; the DTO files listed below.

**Interfaces:**
- Produces: feature `schema` in each crate. `schemars = { workspace = true, optional = true, features = ["chrono04"] }`. `gecko-runtime`: `schema = ["dep:schemars", "gecko-engine/schema", "mem-gecko/schema", "gecko-extension-api/schema", "cyber-gecko?/schema"]`.
- Produces: `#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]` on **every response type of both N26a and N26b**, transitively:
  - N26a: `ErrorCode`, `ErrorEnvelope`, `Watermark`, `DatabasesOutcome`, `DropOutcome`, `SchemaInitOutcome`, `StatusOutcome`, `BundleStatus`, `doctor::{DoctorReport, CheckResult, Status}` (not `DoctorCheck`: `/doctor` runs every check and takes no parameter), `PlaybookListOutcome`, `PlaybookSummary`, `PlaybookDetail`, `QueryOutcome`, `QueryPayload`, `ConceptValue`, `TypeCategory`, `BeliefListOutcome`, `BeliefCard`, `ProvenanceOutcome`, `BlastRadiusPreview`, `RecallOutcome`, `RecallChunk`, `RecallRanking`, every memory and cyber `*Outcome`, and everything those contain (`mem_gecko::reads::*` views, `cyber_gecko::detect::*` reports, `SupersedeMode`, …).
  - N26b (derived here so N26b only adds server types): `UpReport`, `UpStatus`, `DownReport`, `DownStatus`, `config::TypedbMode`, `ModelFetchOutcome`, `ModelFetchStatus`, `SyncOkfOutcome`, `SyncStixOutcome`, `SyncSensorsOutcome`, `SyncResult`, `RunOutcome`, `ExecutionOutcome`, `ExecutionFailure`, `FailureKind`, `BeliefTierChange`, `BeliefTierMeasure`.
- Produces in `gecko-extension-api`: `pub const ALL: [Self; N]` on `BeliefState`, `Entrenchment` and `Visibility`, generated by `kebab_enum!` in `semantic.rs` (matching `DerivationMethod::ALL: [DerivationMethod; 7]` in `epistemic.rs`), and the schema derive added in the macro; schema-only types `pub struct KebabBeliefState; KebabEntrenchment; KebabVisibility; KebabDerivationMethod;`, each implementing `JsonSchema` as `{ "type": "string", "enum": ALL.map(as_str) }`. `gecko-runtime` re-exports `gecko_extension_api::kebab` and the four `KebabX` types (the types behind `schema`).
- Fields serialized `#[serde(with = "kebab")]` / `kebab::option` add `#[cfg_attr(feature = "schema", schemars(with = "KebabX"))]` / `Option<KebabX>`. (schemars 1 reads a field-level `serde(with = …)` as a type path, so a missed field fails to compile rather than producing a wrong schema.)
- `PlaybookTimeout` has both `try_from` and `into` `TimeoutRecord` (`ops/playbooks.rs:65`), so a plain derive on it plus a derive on `TimeoutRecord` gives the right schema for each contract; a manual impl, if one is ever needed, calls `TimeoutRecord::json_schema(generator)` inline (a `$ref` would break the flatten into `PlaybookSummary`).
- `ExecutionOutcome` has a hand-written `Serialize`: its manual `JsonSchema` delegates to a `#[cfg(feature = "schema")]` struct mirroring **every** field that `Serialize` writes (read `ops/run.rs:96-132`; at least `success`, `output`, `duration_ms`, `logs`, `logs_truncated` required, failure fields as serialized).
- Grep each crate for `serde(with`, `try_from`, `into =`, `impl Serialize for` and handle every hit.

- [ ] **Step 1: Write the failing tests** in `gecko-runtime` under `#[cfg(all(test, feature = "schema"))]`, using `SchemaSettings::draft2020_12().for_serialize()`:
  - `execution_outcome_schema_requires_success_and_logs`: `success`, `logs`, `logs_truncated` in `required`.
  - `belief_rows_spell_states_in_kebab_case`: the `BeliefRow` schema's state enum equals `BeliefState::ALL.map(as_str)`.
  - `playbook_summary_schema_has_timeout_fields`: `timeout_ms` and `timeout_error` properties.
  - `doctor_report_has_a_schema`.
- [ ] **Step 2:** `cargo test -p gecko-runtime --no-default-features --features schema,cyber --lib schema` → FAIL.
- [ ] **Step 3:** Add features and derives bottom-up (`gecko-extension-api` → `gecko-engine` → `mem-gecko` → `cyber-gecko` → `gecko-runtime`); compile errors list what is missing.
- [ ] **Step 4:** Tests → PASS. `bash scripts/check-extension-deps.sh` → PASS. `cargo build --workspace --exclude js-sandbox --no-default-features` builds, and `cargo tree -p gecko-runtime --no-default-features -e normal | grep -c schemars` → `0`.
- [ ] **Step 5:** Commit the manifests and touched files: "Feature-gated JSON Schema derives on runtime response types".

### Task 6: Crate skeleton, `[server]` config, token

**Files:** Create `gecko-server/Cargo.toml`, `src/lib.rs`, `src/config.rs`, `src/token.rs`; modify the workspace `Cargo.toml`, `Cargo.lock`, `deny.toml` (only if needed, below); `gecko-runtime/src/config/paths.rs` (make `cache_root` `pub`) and `gecko-runtime/src/config.rs` (re-export it, and add a commented `[server]` block to `default_gecko_toml()` next to `[mcp]`).

**Dependencies** (`gecko-server/Cargo.toml`): `gecko-runtime` (see Global Constraints), `axum = "0.8"`, `tower = { version = "0.5", features = ["util"] }`, `tower-http = { version = "0.6", features = ["cors"] }`, `tokio`, `serde`, `serde_json`, `toml`, `schemars` (workspace, `chrono04`), `serde_urlencoded`, `form_urlencoded = "1"` (`serde_urlencoded::Deserializer::new` takes a `form_urlencoded::Parse`), `serde_path_to_error`, `subtle = "2"`, `getrandom = "0.3"`, `uuid` (workspace, `v4`, `serde`), `chrono`, `tracing`, `futures-util`, `clap` (workspace, `derive`, `env`), `tracing-subscriber`; `[target.'cfg(unix)'.dependencies] libc = "0.2"`. Dev: `tempfile`, `jsonschema = { version = "0.30", default-features = false }`, `ureq = "3"`, `http-body-util`. Run `cargo deny check licenses bans sources` after adding them. `jsonschema` likely pulls `borrow-or-share` (MIT-0); if cargo-deny refuses MIT-0, add `"MIT-0"` to `deny.toml`'s allow list with a one-line note (as for `CDLA-Permissive-2.0`). Any other refusal: stop and report.

**Interfaces:**
- Produces: `pub struct ServerConfig { pub port: u16, pub token_file: Option<PathBuf>, pub allowed_origins: Vec<String>, pub allow_query: bool }` with `ServerConfig::parse(text: &str, path: &Path) -> Result<ServerConfig, RuntimeError>` reading only `[server]` with `deny_unknown_fields`; an absent table gives the defaults (`7429`, `[]`, `false`). `token_file` must be absolute (`field: "server.token_file"`); each origin must be `scheme://host[:port]` with no path (`field: "server.allowed_origins"`).
- Produces: `pub struct BearerToken(String)` with `Debug` printing `BearerToken(<redacted>)` and `fn matches(&self, presented: &[u8]) -> bool` via `subtle::ConstantTimeEq` (length mismatch → false).
- Produces: `pub fn resolve_token(env: Option<&str>, cfg: &ServerConfig, cache_root: Option<&Path>, configured_port: u16) -> Result<(BearerToken, TokenSource), RuntimeError>`; `pub enum TokenSource { Env, File(PathBuf), Cached(PathBuf), Ephemeral }`. The caller passes the **configured** port (from `--port` or `[server] port`), never the bound one, and `cache_root` from `gecko_runtime::config::cache_root(&cfg).ok()`. The caller runs it in `spawn_blocking` (it does file I/O). Order:
  1. `env` → trimmed; blank or containing a control char → `CONFIG_ERROR` (`field: "GECKO_SERVER_TOKEN"`).
  2. `token_file` → read, same checks (`field: "server.token_file"`).
  3. `configured_port == 0` → 32 random bytes, in memory, nothing written (`Ephemeral`).
  4. `cache_root` is `None` → `CONFIG_ERROR` telling the user to set `GECKO_SERVER_TOKEN` or `token_file`. A relative `cache_root` → `CONFIG_ERROR` (`field: "cache_dir"`); this holds even when the semantic index is off, where `validate_absolute_paths` checks nothing.
  5. `<cache_root>/server/<port>.token`. The `server/` directory is created `0o700` when missing, then must pass the guest-compile-cache rules: absolute, no `..`, `lstat` not a symlink, a directory, owned by `libc::geteuid()`, `mode & 0o022 == 0`. (The cache root itself is not checked: `cache_dir` creates it under the umask.) The token file is read if present; else the token is written to a temp file in `server/` (mode `0o600`) and moved into place with `std::fs::hard_link`, so a concurrent `--print-token` never reads a half-written file; `AlreadyExists` from the link means another process won, so read theirs.
- Every token file read (cached or `token_file`) must be a regular file, not a symlink, owned by the euid, with `mode & 0o077 == 0`; else `CONFIG_ERROR`. Every refusal message is static and names no uid or mode bits from the metadata (e.g. "it is not owned by the effective user"), as in `check_cache_dir`, so CodeQL's `rust/cleartext-logging` has nothing to flag. A configured `token_file`'s directory is the user's choice and is not checked. A generated token is 32 bytes from `getrandom::fill`, lowercase hex.

- [ ] **Step 1: Write the failing tests** (serviceless, `tempfile`): `config_defaults_when_table_absent`, `config_refuses_unknown_key`, `config_refuses_relative_token_file`, `config_refuses_origin_with_path`, `env_token_wins`, `blank_env_token_is_refused`, `control_char_env_token_is_refused`, `token_file_is_created_private_and_reused` (second call, same token; mode `0o600`; at `<root>/server/<port>.token`), `token_files_are_per_port`, `port_zero_writes_nothing`, `no_cache_root_without_env_or_file_is_refused`, `relative_cache_root_is_refused`, `a_group_writable_cache_root_is_fine` (root `0o775`, `server/` created `0o700`), `group_writable_server_dir_is_refused`, `group_readable_token_file_is_refused`, `symlinked_token_file_is_refused`, `bearer_debug_is_redacted`, `bearer_compare_rejects_prefix`.
- [ ] **Step 2:** `cargo test -p gecko-server --no-default-features --lib` → FAIL.
- [ ] **Step 3:** Implement. `lib.rs` declares the modules and the deny lint.
- [ ] **Step 4:** Re-run → PASS; `cargo deny check licenses bans sources` → PASS.
- [ ] **Step 5:** Commit (with `Cargo.lock`): "gecko-server: crate, [server] config and bearer token".

### Task 7: Error envelope and body/query extractors

**Files:** Create `gecko-server/src/error.rs`, `gecko-server/src/extract.rs`.

**Interfaces:**
- Produces: `#[derive(Serialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)] #[serde(rename_all = "SCREAMING_SNAKE_CASE")] pub enum ServerErrorCode { Unauthorized, ForbiddenHost, ForbiddenOrigin, FeatureDisabled, InvalidJson, PayloadTooLarge, Conflict, TooManyJobs, MethodNotAllowed, RouteNotFound }` with `fn http_status(self) -> u16` (401, 403, 403, 403, 400, 413, 409, 429, 405, 404), exhaustive.
- Produces: `#[derive(Serialize, JsonSchema)] #[serde(untagged)] pub enum ApiErrorCode { Runtime(ErrorCode), Server(ServerErrorCode) }`.
- Produces: `pub struct ApiError { pub code: ApiErrorCode, pub field: Option<String>, pub message: String, pub details: Option<Value> }`; `impl From<RuntimeError>` (via `to_envelope`); `IntoResponse` → status from the code, body `ApiErrorBody { error: ApiErrorDetail }` (both `Serialize + JsonSchema`), i.e. `{"error": {code, field?, message, details?}}`; helpers `ApiError::server(code, message)` and `ApiError::invalid_input(field, message)`.
- Produces: `pub type ApiResult<T> = Result<ApiJson<T>, ApiError>`; `pub struct ApiJson<T>(pub T)`:
  - `FromRequest` for `T: DeserializeOwned`: uses axum's `Json` extractor; a `JsonRejection` whose status is 413 → `PAYLOAD_TOO_LARGE`; any other rejection → `INVALID_JSON` carrying serde's message.
  - `IntoResponse` for `T: Serialize` → `200`.
- Produces: `pub struct ApiQuery<T>(pub T)`, `FromRequestParts`: deserializes `parts.uri.query().unwrap_or("")` with `serde_urlencoded::Deserializer` through `serde_path_to_error`. Errors → `400 INVALID_INPUT` with `field` = the error's path when non-empty; for a "missing field `x`" error (empty path), the backticked name parsed from the message; otherwise no field.
- Produces: `pub async fn fallback() -> ApiError` (`ROUTE_NOT_FOUND`, 404) and a method-not-allowed mapping (`Router::method_not_allowed_fallback`, 405).

- [ ] **Step 1: Write the failing tests** (serviceless, `oneshot` on a tiny router): `runtime_error_keeps_code_field_and_status` (`DatabaseNotFound` → 404, code `DATABASE_NOT_FOUND`, field `database`), `server_codes_have_their_status` (every `ServerErrorCode`), `bad_json_is_invalid_json`, `wrong_content_type_is_invalid_json`, `oversized_chunked_body_is_payload_too_large` (no `Content-Length`, 2 MiB + 1 bytes, `DefaultBodyLimit::max(2 MiB)` on the router), `missing_query_field_names_it` (`field: "id"`), `bad_query_value_names_its_field`, `unknown_route_is_an_envelope`, `wrong_method_is_an_envelope`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit: "gecko-server: one error envelope for every refusal".

### Task 8: `DbLocks`

**Files:** Create `gecko-server/src/locks.rs`.

**Interfaces:**
- Consumes: `ApiError`, `ServerErrorCode::Conflict` (Task 7).
- Produces: `pub struct DbLocks` (`Clone`, `Default`, `Arc<Mutex<…>>`) with
  - `pub fn try_exclusive(&self, db: &str, holder: Holder) -> Result<HoldGuard, Conflict>`
  - `pub fn try_shared(&self, db: &str, holder: Holder) -> Result<HoldGuard, Conflict>`
  - `pub fn try_lifecycle(&self, scope: LifecycleScope, holder: Holder) -> Result<HoldGuard, Conflict>`; `pub enum LifecycleScope { Up, Down }`
  - `pub fn try_named(&self, name: &'static str, holder: Holder) -> Result<HoldGuard, Conflict>`
  - `pub fn holders(&self, db: Option<&str>) -> Vec<Holder>`
  - `#[derive(Clone, Debug, Serialize, JsonSchema)] pub struct Holder { pub kind: HoldKind, #[serde(skip_serializing_if = "Option::is_none")] pub job_id: Option<String> }`, constructors `Holder::request(kind)` and `Holder::job(kind, id: String)`.
  - `#[serde(rename_all = "snake_case")] pub enum HoldKind { SyncOkf, SyncStix, SyncSensors, PlaybookRun, TypedbUp, TypedbDown, ModelFetch, SchemaInit, DropDatabase, MemoryWrite, CyberWrite, Recall }`
  - `pub struct Conflict { pub holders: Vec<Holder> }`, `impl From<Conflict> for ApiError`: 409 `CONFLICT`, `details: {"holders": [...]}`, message naming the first holder's kind.
- Rules (spec §5.5, made precise):
  - An exclusive hold on a db conflicts with any hold on that db and with any lifecycle hold.
  - A shared hold on a db conflicts with an exclusive hold on that db and with any lifecycle hold.
  - A lifecycle hold conflicts with any other lifecycle hold. `Down` also conflicts with any db hold anywhere. `Up` does not wait on db holds (bringing up a server that is already running is harmless and must not 409 behind a write).
  - A named hold conflicts only with a hold of the same name.
  - `HoldGuard` releases on `Drop` (poison-tolerant: `.unwrap_or_else(|e| e.into_inner())`).

- [ ] **Step 1: Write the failing tests** (serviceless): `exclusive_refuses_everything_on_its_db`, `exclusive_leaves_other_dbs_alone`, `shared_holds_coexist`, `shared_refuses_exclusive_and_lists_every_holder`, `down_refuses_any_db_hold_and_vice_versa`, `up_coexists_with_db_holds_but_blocks_new_ones`, `lifecycle_holds_exclude_each_other`, `named_holds_conflict_only_by_name`, `dropping_the_guard_releases`, `conflict_details_omit_job_id_for_requests`, `conflict_is_409_with_holders`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit: "gecko-server: per-database holds".

### Task 9: Security layers and `AppState`

**Files:** Create `gecko-server/src/security.rs`, `gecko-server/src/state.rs`.

**Interfaces:**
- Consumes: `BearerToken`, `ServerConfig` (Task 6), `ApiError` (Task 7), `DbLocks` (Task 8).
- Produces: `#[derive(Clone)] pub struct AppState { pub rt: GeckoRuntime, pub cfg: Arc<ServerConfig>, pub token: Arc<BearerToken>, pub host: HostAllow, pub locks: DbLocks, pub doctor: Arc<DoctorOpts> }` and `AppState::new(rt: GeckoRuntime, cfg: ServerConfig, token: BearerToken, bound_port: u16, doctor: DoctorOpts) -> AppState`. Every test and `main` build state through `new`, so fields N26b adds (initialized inside `new`) break no caller.
- Produces: `#[derive(Clone, Copy)] pub struct HostAllow { port: u16 }`, `HostAllow::new(bound_port)`, `fn allows(&self, host: &str) -> bool` accepting exactly `127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>` (host part ASCII case-insensitive).
- Produces: `pub fn secure(router: Router, state: &AppState) -> Router` applying, outermost first:
  1. A content-length guard: a request whose `Content-Length` exceeds 2 MiB → `413 PAYLOAD_TOO_LARGE` envelope (chunked bodies are caught by `DefaultBodyLimit` in `ApiJson`).
  2. Host → `403 FORBIDDEN_HOST`.
  3. Origin: no `Origin` passes; an `Origin` not in `allowed_origins` → `403 FORBIDDEN_ORIGIN`. An `OPTIONS` request that is not a preflight (lacks `Origin` or `Access-Control-Request-Method`) → `405 METHOD_NOT_ALLOWED` here, because `CorsLayer` would otherwise answer it 200 without auth.
  4. `tower_http::cors::CorsLayer` with `AllowOrigin::list(allowed_origins)`, methods GET/POST/DELETE/OPTIONS, headers `authorization`, `content-type`, `last-event-id`, no credentials. It answers every preflight from an allowed origin itself (200, before routing and before auth).
  5. Bearer on **every** request (including the fallback), so an unauthenticated request to any path is `401`.
  `DefaultBodyLimit::max(2 * 1024 * 1024)` is set on the router. The 413 and 403 responses from layers 1–3 carry no CORS headers, so a browser sees them as opaque failures; only a misconfigured or hostile client meets them, which is accepted.

- [ ] **Step 1: Write the failing tests** (serviceless, a dummy route wrapped by `secure`): `no_token_is_401`, `wrong_token_is_401`, `token_in_query_is_401` (`?token=<right token>`, no header), `right_token_passes`, `foreign_host_is_403`, `bound_port_host_passes_and_other_port_is_403`, `no_origin_passes`, `allowed_origin_gets_cors_headers` (`access-control-allow-origin` equals that origin, never `*`), `disallowed_origin_is_403`, `preflight_from_allowed_origin_to_any_path_is_200`, `preflight_from_disallowed_origin_is_403`, `unauthenticated_unknown_route_is_401_not_404`, `oversized_content_length_is_413_before_auth`, `options_without_preflight_headers_is_405`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement with `axum::middleware::from_fn_with_state` plus the CORS layer.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit: "gecko-server: Host, Origin and bearer checks on every request".

### Task 10: Typed route registry and OpenAPI document

**Files:** Create `gecko-server/src/openapi/mod.rs`, `openapi/document.rs`, `openapi/describe.rs`.

**Interfaces:**
- Produces: `pub struct ApiRouter { router: Router<AppState>, doc: DocBuilder, routes: Vec<(Method, &'static str)> }` with `ApiRouter::new()`, `fn get<H, T, D>(self, path: &'static str, op: Op, handler: H) -> Self where H: Handler<T, AppState> + DescribeHandler<D>` (two independent type parameters: axum's `T` is `(M, A1, …)` with a private marker; `D` is `(A1, …, An)`), likewise `post` and `delete`, and `fn finish(self) -> Finished`; `pub struct Finished { pub router: Router<AppState>, pub doc: OpenApi, pub routes: Vec<(Method, &'static str)> }` (`routes`: every method and path registered with the router, in registration order).
- Produces: `impl<F, Fut, A1, …, An> DescribeHandler<(A1, …, An)> for F where F: Fn(A1, …, An) -> Fut, Fut: Future, Fut::Output: DescribeOutput, Ai: DescribeInput` for `n` in `0..=4`, by macro.
- Produces: `pub struct Op { pub id: &'static str, pub summary: &'static str, pub tag: &'static str, pub errors: &'static [&'static str] }` — `id` is the `operationId`; `errors` are code names, each mapped to its status for the documented responses (a test asserts every name is a real `ErrorCode`/`ServerErrorCode`).
- Produces: `pub trait DescribeInput { fn describe(op: &mut Operation, schemas: &mut Schemas); }` with impls for `State<AppState>` (nothing), `ApiJson<T: JsonSchema>` (requestBody, `application/json`, required, deserialize contract), `ApiQuery<T: JsonSchema>` (generates `T::json_schema(&mut de)` inline, not `subschema_for`, then emits one `in: query` parameter per top-level property; `required` from the schema). Task 11 adds the database extractors' impls; N26b adds more.
- Produces: `pub trait DescribeOutput { fn describe(op: &mut Operation, schemas: &mut Schemas); }` for `ApiResult<T: JsonSchema>` (200 `application/json`, `$ref` to `T`, serialize contract).
- Produces: `pub struct Schemas { ser: SchemaGenerator, de: SchemaGenerator }`: two generators from `SchemaSettings::draft2020_12()` with `definitions_path = "#/components/schemas/"`, one `.for_serialize()` (responses) and one `.for_deserialize()` (requests and query parameters). On finish, their definitions merge into `components.schemas`; a name present in both must have identical schemas, else `finish` panics naming it.
- Produces: `pub struct OpenApi(serde_json::Value)` with `to_pretty_json(&self) -> String` (two-space indent, trailing newline). The document: `openapi: "3.1.0"`, `info { title: "gecko-server", version: "v0" }`, `servers: [{ url: "http://127.0.0.1:7429" }]`, `components.securitySchemes.bearer = { type: "http", scheme: "bearer" }`, global `security: [{ bearer: [] }]`, each op's error codes, plus `UNAUTHORIZED` (401), `FORBIDDEN_HOST`/`FORBIDDEN_ORIGIN` (403), `PAYLOAD_TOO_LARGE` (413), `INTERNAL` (500) and `TYPEDB_UNREACHABLE` (503) added to every operation automatically → responses keyed by status whose description lists the codes and whose schema is `$ref ApiErrorBody`. Every map is a `BTreeMap`, so the output is byte-stable.

- [ ] **Step 1: Write the failing tests** (serviceless, with a local dummy extractor implementing `DescribeInput` as a path parameter and local query/body structs): `document_lists_paths_with_operation_ids`, `query_struct_becomes_parameters`, `body_becomes_request_body_ref`, `response_refs_component_schema`, `errors_become_responses`, `error_names_are_real_codes`, `document_is_byte_stable`, `no_defs_remain`, `conflicting_schema_names_panic`, `router_serves_what_document_lists`, `finished_routes_list_every_registration`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit: "gecko-server: typed route registry that builds the OpenAPI document".

### Task 11: Database extractors

**Files:** Create `gecko-server/src/db.rs`, `gecko-server/src/routes/mod.rs` (`IdQuery`, `required_id`); test `gecko-server/tests/extract_test.rs`.

**Interfaces:**
- Consumes: `AppState` (Task 9), `validate_database_name` (Task 4), `DescribeInput` (Task 10).
- Produces four `FromRequestParts<AppState>` extractors, each with a `DescribeInput` impl documenting the `db` path parameter. All run `validate_database_name` on `{db}` (400 `field: "database"`).
  - `pub struct ReadDb { pub db: Database, pub view_as: Option<ActorName> }`: existence check (`rt.databases()` lists it, else 404 via `RuntimeError::database_not_found`) before `rt.database(name)`; reads optional `view_as` (400 `field: "view_as"` if not a valid `ActorName`) and applies `with_actor`. Also documents the `view_as` query parameter.
  - `pub struct PlainDb(pub Database)`: existence check; a `view_as` query parameter → 400 `field: "view_as"`.
  - `pub struct WriteDb(pub Database)`: existence check; `with_write_policy(WritePolicy::Unrestricted)`; `view_as` → 400.
  - `pub struct TargetDb(pub String)`: name check only; `view_as` → 400.
- Each extractor returns its 400/404 before any `rt.database(..)` call. The `view_as` lookup parses the query string into a map with `serde_urlencoded`, so it never conflicts with the route's own `ApiQuery`.
- Produces: `#[derive(Deserialize, JsonSchema)] pub struct IdQuery { pub id: String }` (no `deny_unknown_fields`) and `pub fn required_id(q: &IdQuery) -> Result<&str, ApiError>` (blank → 400 `field: "id"`).

- [ ] **Step 1: Write the failing tests** (live, a dummy route per extractor): `unknown_database_is_404_for_read_plain_and_write`, `blank_database_is_400`, `view_as_is_applied`, `view_as_must_be_a_valid_actor`, `view_as_is_refused_by_plain_write_and_target`, `id_and_view_as_share_the_query_string` (`ReadDb` + `ApiQuery<IdQuery>`; `?id=x&view_as=bob` → 200), `target_db_accepts_an_absent_database`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit: "gecko-server: database extractors".

### Task 12: System routes and `app()`

**Files:** Create `gecko-server/src/routes/system.rs`; extend `routes/mod.rs` with `pub fn api() -> ApiRouter` (later tasks add their families to it); add to `lib.rs` `pub fn app(state: AppState) -> Router` — `routes::api().finish().router` with `fallback` and the method-not-allowed fallback, `.with_state(state.clone())`, wrapped by `secure(.., &state)` — `pub fn openapi() -> OpenApi` (`routes::api().finish().doc`) and `pub fn registered_routes() -> Vec<(Method, &'static str)>` (`routes::api().finish().routes`). Tests: serviceless in `routes/system.rs`, live in `gecko-server/tests/system_test.rs`.

**Interfaces:**
- Produces: `#[derive(Serialize, JsonSchema)] pub struct Health { pub version: String, pub extensions: Vec<String>, pub cyber_compiled: bool, pub semantic_index_enabled: bool, pub embedder: String, pub actor: String, pub allow_query: bool }`.
- Produces routes (spec §6): `GET /api/v0/health` (no TypeDB), `GET /api/v0/doctor` (`doctor::run(&state.doctor)`), `GET /api/v0/databases`, `POST /api/v0/databases/{db}/schema-init` (`TargetDb`, exclusive hold `SchemaInit`, `schema_init(None)`), `DELETE /api/v0/databases/{db}` (`TargetDb`, exclusive hold `DropDatabase`, `drop_database`), `GET /api/v0/db/{db}/status` and `/watermark` (`PlainDb`).

- [ ] **Step 1: Write the failing tests.** Serviceless (runtime at `127.0.0.1:1`): `health_answers_without_typedb`, `databases_without_typedb_is_503`, `schema_init_is_refused_while_the_db_is_held` (take `try_shared(db, Holder::request(MemoryWrite))` on `state.locks` first → 409 whose holders list `memory_write`). Live: `schema_init_then_status_then_watermark_then_drop`, `deleting_gecko_is_reserved` (403 `RESERVED_DATABASE`, database untouched), `deleting_an_absent_database_is_ok`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `cargo nextest run -p gecko-server --no-default-features --features cyber --test-threads=1` → PASS.
- [ ] **Step 5:** Commit: "gecko-server: system and database routes".

### Task 13: Playbook and query routes

**Files:** Create `routes/playbooks.rs`, `routes/query.rs`; test `gecko-server/tests/read_routes_test.rs`.

**Interfaces:**
- Produces: `PlaybookListQuery { bundle: Option<String>, limit: Option<NonZeroUsize>, cursor: Option<String> }`; `GET /db/{db}/playbooks`, `GET /db/{db}/playbook?id=` (`PlainDb`).
- Produces: `#[serde(deny_unknown_fields)] QueryBody { tql: String, limit: Option<usize> }`; `POST /db/{db}/query` (`PlainDb`): `allow_query` false → 403 `FEATURE_DISABLED`; `limit > DEFAULT_QUERY_LIMIT` → 400 `field: "limit"`; else `query(tql, QueryOpts { limit })`. No hold.

- [ ] **Step 1: Write the failing tests** (live, sample bundle synced through the runtime): `lists_and_reads_a_playbook`, `a_missing_or_blank_playbook_id_is_invalid_input`, `an_unknown_playbook_is_404`, `query_is_disabled_by_default`, `query_limit_above_1000_is_refused`, `query_cannot_write` (an `insert` returns an error envelope and the data is unchanged).
- [ ] **Step 2–4:** FAIL; implement; PASS.
- [ ] **Step 5:** Commit: "gecko-server: playbook and admin query routes".

### Task 14: Memory read routes and recall

**Files:** Create `routes/memory_read.rs`; test `gecko-server/tests/memory_test.rs`.

**Interfaces:**
- Produces: `BeliefListQuery` mirroring `BeliefListOpts` (kebab values via `kebab` + `KebabX`, RFC 3339 `as_of`/`known_at`, `owner: Option<String>` converted with `ActorName` parsing → 400 `field: "owner"` (`ActorName` has no schema), `contested`, `limit`, `cursor`); `ProvenanceQuery { id, max_depth, max_nodes }`; `#[serde(deny_unknown_fields)] RecallBody { text: Option<String>, as_of, known_at, max_chunks: Option<NonZeroUsize> }`.
- Produces: `GET /db/{db}/memory/beliefs`, `/memory/belief?id=`, `/memory/provenance?id=`, `/memory/blast-radius?id=` (`ReadDb`); `POST /db/{db}/memory/recall` (`ReadDb`). A recall is present-state when `as_of` and `known_at` are both absent: then `view_as.is_some()` → 400 `field: "view_as"`, and the request takes a shared hold `Recall`. A temporal recall takes no hold. Recall `source` is `ProvenanceSource::Manual`.

- [ ] **Step 1: Write the failing tests** (live): `belief_reads_round_trip` (derive via runtime, then list/card/provenance/blast-radius over HTTP), `view_as_hides_a_private_belief`, `a_missing_or_blank_id_is_invalid_input`, `present_state_recall_refuses_view_as`, `temporal_recall_accepts_view_as`, `recall_is_refused_during_an_exclusive_hold`.
- [ ] **Step 2–4:** FAIL; implement; PASS.
- [ ] **Step 5:** Commit: "gecko-server: belief reads and recall".

### Task 15: Memory write routes

**Files:** Create `routes/memory_write.rs`; extend `gecko-server/tests/memory_test.rs`.

**Interfaces:**
- Produces bodies (`deny_unknown_fields`, no actor/source; enum fields via `kebab` + `KebabX`): `EpisodeBody { text, event_time? }` → `remember`; `BeliefBody { text, evidence: Vec<String>, method, confidence?, valid_from?, valid_to? }` → `derive`; `SupersedeBody { text, reason?, confidence?, valid_from?, valid_to?, mode: SupersedeMode, entrenchment? }` + `?id=` → `supersede`; `RetractBody { reason?, max_entrenchment? }` + `?id=` → `retract`; `AnomalyBody { claims: Vec<String> }` → `contest`; `RestsOnBody { resting, assumptions: Vec<String> }` → `rests_on`. Spellings follow the CLI flags in `gecko-bin/src/main.rs`.
- Each handler: `WriteDb`; shared hold `MemoryWrite`; `db.mem_session()` fresh; `source: ProvenanceSource::Manual`; work spawned and awaited (Global Constraints).
- Routes: `POST /db/{db}/memory/episodes`, `/memory/beliefs`, `/memory/supersede?id=`, `/memory/retract?id=`, `/memory/anomalies`, `/memory/rests-on`.

- [ ] **Step 1: Write the failing tests** (live): `writes_are_stamped_with_the_configured_actor_and_manual_source`, `each_write_gets_its_own_run_id`, `a_write_body_naming_an_actor_is_refused` (`{"text":"x","actor":"eve"}` → 400 `INVALID_JSON`), `view_as_on_a_write_is_refused`, `a_write_is_refused_during_an_exclusive_hold`, `writes_proceed_beside_a_shared_hold`, `retract_honours_max_entrenchment`, `kebab_values_round_trip` (a kebab method value is accepted; its PascalCase spelling is refused).
- [ ] **Step 2–4:** FAIL; implement; PASS.
- [ ] **Step 5:** Commit: "gecko-server: direct memory writes".

### Task 16: Cyber routes

**Files:** Create `routes/cyber.rs` (`#[cfg(feature = "cyber")]`); test `gecko-server/tests/cyber_test.rs` (`required-features = ["cyber"]`).

**Interfaces:**
- Produces: `GET /db/{db}/cyber/coverage-gaps`, `/cyber/blinded`, `/cyber/recommend-sources`, `/cyber/precision?id=&window=` (`PlainDb`; `id` is the detection's logic id, named `id` like every other single-object route; `window` is seconds, built with `PrecisionWindow::new(u64)`, its error → 400 `field: "window"`); `POST /db/{db}/cyber/claim` (`ClaimBody { logic_id, technique_id, method, confidence, evidence }`) and `/cyber/disposition` (`DispositionBody { logic_id, verdict, method, evidence }`) — `WriteDb`, shared hold `CyberWrite`, Manual, called on a fresh `db.mem_session()` (they are `MemSession` methods). `db.cyber_enabled()` (a `Database` method, `gecko-runtime/src/lib.rs:449`) false → 403 `FEATURE_DISABLED` on all six; the extractor's 404 comes first, so a database must exist to see the 403.

- [ ] **Step 1: Write the failing tests** (live, the cyber sample bundle from `cyber_sample_test`'s fixtures): `coverage_gaps_reads`, `claim_then_disposition_round_trip`, `cyber_routes_are_disabled_when_cyber_is_not_enabled` (on an existing database), `precision_refuses_a_bad_window`.
- [ ] **Step 2–4:** FAIL; implement; PASS.
- [ ] **Step 5:** Commit: "gecko-server: cyber reads and writes".

### Task 17: `openapi.json`, drift, conformance and coverage tests

**Files:** Create `gecko-server/openapi.json` (generated) and `gecko-server/src/openapi/contract_tests.rs` (`#[cfg(all(test, feature = "cyber"))]`, serviceless; CI's `--features cyber` nextest runs it, `just test` does not); modify `justfile` (`openapi: UPDATE_OPENAPI=1 cargo test -p gecko-server --no-default-features --features cyber --lib contract_tests`).

**Interfaces:**
- Consumes: `gecko_server::openapi()`, `gecko_server::registered_routes()`.

- [ ] **Step 1: Write the tests:**
  - `committed_openapi_matches_the_code`: reads `concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.json")` at run time (no `include_str!`, so the first run can create it); compares with `openapi().to_pretty_json()`; with `UPDATE_OPENAPI=1`, writes the file and passes. The failure message says to run `just openapi`.
  - Fixtures live in one table, `fn fixtures() -> Vec<(&'static str /* schema name */, serde_json::Value)>`, at least one per response schema (every `Option` filled, each enum variant where cheap), including `ApiErrorBody` for one runtime and one server code and a `Conflict` envelope with holders.
  - `every_response_type_matches_its_schema`: each fixture validates (`jsonschema`, draft 2020-12, no remote resolution) against `{"$ref": "#/components/schemas/<name>", "components": <document.components>}`.
  - `every_response_schema_has_a_fixture`: walk every `$ref` reachable from each operation's 2xx response schema; every component reached that is an object or enum schema has a fixture by name.
  - `every_request_example_validates_and_deserializes`: one JSON example per request body type validates against its schema **and** deserializes into the Rust type.
  - `required_fields_match_the_wire`: for `ExecutionOutcome`, `RunOutcome`, `BeliefRow`, `PlaybookSummary`, every key always present in the serialized fixture is in the schema's `required`.
  - `every_route_the_app_serves_is_documented`: the set of `registered_routes()` equals the set of (method, path) in the document. No handler is invoked. `operationId`s are unique.
- [ ] **Step 2:** Run once with `UPDATE_OPENAPI=1` to create the file, then without → PASS. Check `openapi.json`: kebab enums are kebab, `ExecutionOutcome` requires `success`, no `$defs`.
- [ ] **Step 3:** If conformance fails, fix the schema (never the fixture) and regenerate.
- [ ] **Step 4:** Commit `gecko-server/openapi.json`, the test module, and `justfile`: "gecko-server: committed v0 OpenAPI document with drift and wire tests".

### Task 18: Binary, graceful shutdown and live security

**Files:** Create `gecko-server/src/main.rs`; test `gecko-server/tests/server_test.rs` (spawns `env!("CARGO_BIN_EXE_gecko-server")`, talks over `ureq`, or a raw `std::net::TcpStream` request where a test needs to set `Host`; sends SIGTERM with `libc::kill(pid, libc::SIGTERM)`).

**Interfaces:**
- CLI (clap with `env`): `--config <path>` (required, as for `gecko-mcp`), `--port <u16>`, `--address`, `--username`, `--password` (`env = "GECKO_TYPEDB_PASSWORD", hide_env_values = true`), `--tls`, `--ca-cert` (same semantics as `gecko-mcp`), `--print-token`. `GECKO_SERVER_TOKEN` read through clap `env` with `hide_env_values = true`.
- `--print-token`: resolves the token for the configured port (creating the cached file if missing), prints it, exits 0; with port 0 → error.
- Startup: parse config → in `spawn_blocking`, `validate_absolute_paths(&cfg, &PathEnv::from_process())` (as `gecko-mcp` does) and then, because that checks nothing while the semantic index is off, `if let Ok(root) = cache_root(&cfg) { absolute_required("cache_dir", &root)? }` — so a relative cache root fails startup whatever the token source or port → `configured_port` → bind `TcpListener` on `127.0.0.1:<configured_port>` → `HostAllow::new(listener.local_addr()?.port())` → `resolve_token(env, &cfg, cache_root, configured_port)` in `spawn_blocking` → `GeckoRuntime::new` → log to stderr `gecko-server listening on 127.0.0.1:<bound port>` and the token source (a path or "environment", never the token) → `axum::serve(listener, app(state)).with_graceful_shutdown(signal)` where `signal` is ctrl-c or SIGTERM; once the signal fires, the rest of `serve` is bounded by a 10 s `tokio::time::timeout` → `rt.evict_all_indexes().await`, logging each failure → exit 0.
- `main` is not `#[tokio::main]`: it builds the runtime with `tokio::runtime::Builder::new_multi_thread().enable_all().build()`, `block_on`s the server, then calls `runtime.shutdown_timeout(Duration::from_secs(5))`, so blocking-pool work left behind cannot keep the process alive.

- [ ] **Step 1: Write the failing tests** (live): `serves_with_an_ephemeral_port_and_checks_host` (`--port 0` + `GECKO_SERVER_TOKEN`; read the port from stderr; `/api/v0/health` with token → 200; `Host: evil.example` → 403; nothing appears under `<temp cache root>/server/`), `an_unknown_database_opens_no_index_lock` (`[semantic_index] enabled = true`, temp cache root; `POST /db/no%20such%20db/memory/recall` and `/db/a%252Fb/memory/recall` → 404; no `*.hnsw.lock` under the cache root), `sigterm_saves_open_indexes` (remember on a throwaway db so its index opens; SIGTERM; exit 0 within 10 s; the `.hnsw` file exists and its lock is released), `print_token_prints_the_port_token` (temp cache root; output is 64 hex chars and equals the file), `a_relative_cache_dir_fails_startup` (index off, `--port 0` and `GECKO_SERVER_TOKEN` set: still exits non-zero naming `cache_dir`).
- [ ] **Step 2–4:** FAIL; implement; PASS.
- [ ] **Step 5:** Commit: "gecko-server: binary with graceful shutdown".

### Task 19: CI, docs, final verification

**Files:** `.github/workflows/ci.yml` (add `cargo clippy -p gecko-server --no-default-features --all-targets -- -D warnings`, which builds the crate alone so feature unification cannot hide a missing `orchestrate`/`schema`), `README.md` (an "HTTP server" section: start, token, `--print-token`, `allowed_origins`, link to `openapi.json`), `docs/refactor/KNOWN-LIMITATIONS.md` (replace "a host serving many databases by name should check the name first" with how `gecko-server` checks it; add: no cap on open index handles; long operations arrive as jobs in N26b), `CLAUDE.md` (one paragraph under Architecture: the registry, the `openapi.json` drift test and `just openapi`, `DbLocks`).

- [ ] **Step 1:** Run the CI set locally; each must pass:
  - `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber --test-threads=1`
  - `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber`
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`
  - `cargo clippy -p gecko-server --no-default-features --all-targets -- -D warnings`
  - `cargo clippy -p gecko-mcp --no-default-features --features stdio,cyber --all-targets -- -D warnings`
  - `cargo fmt --all -- --check`
  - `cargo deny check licenses bans sources`
  - `cargo tree --workspace --no-default-features --features cyber -e normal | grep -c candle` → `0`
- [ ] **Step 2:** Commit docs and CI: "gecko-server: docs and CI".
- [ ] **Step 3:** Request the final branch review (Fable) before opening the PR.
