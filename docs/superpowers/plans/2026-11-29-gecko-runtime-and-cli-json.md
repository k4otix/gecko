# Stage 1: `gecko-runtime` Library Extraction & CLI `--json` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extract the Assembler and operational orchestration out of `gecko-bin` into a pure-Rust library crate `gecko-runtime` with a two-level `GeckoRuntime` + `Database` API, live `Observer` event sink, split `DbError` + structured `RuntimeError`/`ErrorEnvelope`, and validated `[identity] actor`; slim `gecko-bin` into a thin CLI wrapper over `gecko-runtime` with zero human-mode behavior change and global `--json` support backed by shared DTOs.

**Architecture:** Five targeted, strictly typed additions in `core/gecko-engine` (split `DbError::Connection` by the driver's typed connection errors, redact `DbConfig::password`, `RouterGraphStore::from_handle`, serde derives on `SyncResult`/`BeliefTierChange`, and `ExecutionResult::failure_kind`) support a new root workspace crate `gecko-runtime/` (`#![deny(clippy::print_stdout, clippy::print_stderr)]`, zero `clap`, default-on `orchestrate` feature). `GeckoRuntime` holds `Arc<RuntimeInner>` (config, redacted `ConnectionOpts`, lazy `OnceCell<Arc<[Box<dyn GeckoExtension>]>>`) + `Arc<dyn Observer>` for server-level ops (`up`, `down`, `databases`, `drop_database`, `model_fetch`); `rt.database(name)` returns a `Database` handle for DB-scoped ops (`schema_init`, `sync_*`, `status`, `query`, `query_stream`, `run_playbook`). `gecko-bin` parses CLI flags, defaults `--database`, attaches `CliObserver` (human mode) or `NoopObserver` (`--json` mode), renders outcomes/errors, and exits with deterministic codes.

**Tech Stack:** Rust (edition 2024), `tokio`, `thiserror`, `serde`, `serde_json`, `toml`, `typedb-driver` 3.15, `wasmtime`, `clap` (`gecko-bin` only), `cargo nextest`.

**Spec:** `docs/superpowers/specs/2026-11-29-gecko-runtime-and-cli-json-design.md`

## Global Constraints

- **Standing gates before every commit** (each checked by its own exit code, never piped to `tail`/`head`):
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --features cyber --all-targets -- -D warnings`
  - `cargo clippy -p gecko-runtime --no-default-features --all-targets -- -D warnings` *(once `gecko-runtime` exists in Task 2+; workspace builds unify `orchestrate` on through `gecko-bin`, so this is the only gate that compiles the no-`orchestrate` configuration — Task 7 adds it to `ci.yml`)*
  - `./scripts/check-extension-deps.sh`
  - Candle-free check matching `.github/workflows/ci.yml:150`: `cargo tree --workspace --exclude js-sandbox --no-default-features` must contain zero `candle` crates.
- **Test suite:** `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1` against TypeDB 3.15 on `127.0.0.1:1729`.
- **Never touch the TypeDB database named `gecko`**, and never stop a TypeDB server this session did not start. Every live-DB test creates and cleans up its own throwaway database.
- **A test that names the `gecko` database never points at a live server.** Any test exercising the reserved-database guard (`delete_database("gecko")`, `gecko drop gecko`) uses the unreachable address `127.0.0.1:1`: the guard runs before connecting, so a passing test never opens a socket, and a regressed guard fails on connect instead of deleting the real database.
- **Error text rule:** a `RuntimeError`'s `Display` carries the full human message the CLI prints today (the text `{:#}` renders for the equivalent `anyhow` chain); `#[source]` exists for programmatic classification only. `gecko-bin` prints `{err}` and never walks `.source()`, so no cause is lost and none is printed twice. The one deliberate exception is `ConceptIdCollision` from `sync-stix`, whose `Display` is the STIX guidance alone.
- **Cut over as you go:** each task that adds a runtime op switches the matching `gecko-bin` command arm to it in the same commit and deletes the superseded `gecko-bin` code, so the existing live-TypeDB integration tests exercise every runtime op the moment it lands. No runtime op waits for a later task to get live coverage.
- **Stage named paths only; never run `git add -A docs/`.** Do not stage the user's untracked spec docs unless explicitly requested when preparing the PR.
- **Never edit** ratified docs, `LEDGER-HISTORY.md`, landed design docs, frozen fixtures under `*/tests/fixtures/`, `CLAUDE.md`, or `openwiki/` pages by hand. Never loosen the belief-edge registry.
- **Comments are greenfield:** no stage/epic tags or changelog phrasing.
- **TDD:** Every new test is watched failing before its implementation is written. A test that verifies moved/existing behavior is explicitly labeled a regression test in its doc comment.
- **Print guard:** `#![deny(clippy::print_stdout, clippy::print_stderr)]` at the top of `gecko-runtime/src/lib.rs` (zero stdout/stderr prints anywhere in non-test `gecko-runtime` code).

## Review Focus

1. **Zero deadlock in `Database::run_playbook`:** `pipeline::execute_playbook` holds `&mut TypeDbRouter` across `sandbox_pool.execute(...).await`. `run_playbook` MUST construct `RouterGraphStore::from_handle(db.graph_handle().await?)` (Task 1 & Task 5) rather than wrapping the same router in `Arc<Mutex<TypeDbRouter>>`, which would deadlock when `semantic_index.enabled = false`.
2. **Connection error classification:** only a server that cannot be reached is `TYPEDB_UNREACHABLE` and earns the `gecko up` hint. `DbError::ReservedDatabase` maps to `ErrorCode::ReservedDatabase` (`field: Some("database")`); rejected credentials map to `ErrorCode::TypedbAuthFailed`; a malformed address, unreadable CA certificate or TLS mismatch maps to `ErrorCode::TypedbConnectionConfig`. None of those three carries the hint (Task 1, Task 2, Task 7).
3. **Human-mode compatibility & existing CLI integration tests:** `gecko-bin` preserves incremental progress lines, `BundleWarning` on **stdout** before a failing sync, `IndexWarning` on **stderr** on `drop`, idempotent `drop` on absent databases, unbounded `gecko query` output when `--limit` is absent, and error text per the Global Constraints' error text rule (`tracing::error!("{err}")`, never walking `.source()`; `gecko-bin/tests/multi_bundle_test.rs:681` pins the STIX collision case).
4. **Feature matrix compilation:** `gecko-runtime` with `--no-default-features` (no `orchestrate`, no `cyber`, no `real-embedder`) compiles cleanly (`PINNED_TYPEDB` is unconditional, `libc` is optional under `[dependencies]`), while `gecko-bin` keeps `cyber-gecko` optional in `[dependencies]` so `gecko-bin/tests/*` compiles under `--features cyber`.
5. **CI `model-bump-gate` on the Stage 1 move PR:** `.github/workflows/ci.yml:50` uses `git diff -M -U10 "$BASE_SHA" "$HEAD_SHA" -- gecko-bin/src/config.rs gecko-runtime/src/config.rs` so moving `config.rs` does not false-positive on unchanged `DEFAULT_MODEL_ID` lines (Task 7).
6. **JSON contract cleanliness:** `RunOutcome` has no top-level `"error"` key (execution failure lives under `execution.failure: { kind, message }`), `doctor --json` wraps results as `{ "ok": bool, "checks": [...] }` while `--quiet` still wins over `--json`, and `ConceptValue` handles all 8 `Concept` variants and all 10 `Value` variants (including non-finite `Double` and recursive `Struct`) without panicking.

---

### Task 1: Core engine prerequisites (split `DbError`, redact `DbConfig`, `RouterGraphStore::from_handle`, serde derives, `FailureKind`)

**Files:**
- Modify: `core/gecko-engine/src/db/router.rs` (`DbError` at `:22-72`, `DbConfig` at `:157-169`, `connect`/`driver`/`ensure_database`/`delete_database`/`list_databases`/`server_version` at `:214-465`)
- Modify: `core/gecko-engine/src/db/graph_store.rs` (`RouterGraphStore` at `:34-56`)
- Modify: `core/gecko-engine/src/db/surface.rs` (`BeliefTierMeasure` at `:36-44`, `BeliefTierChange` at `:57-65`)
- Modify: `core/gecko-engine/src/syncer/bundle.rs` (`SyncResult` at `:60-76`)
- Modify: `core/gecko-engine/src/sandbox/engine.rs` (`FailureKind`, `ExecutionResult` at `:21-34`)
- Modify: `core/gecko-engine/src/sandbox/wasm_executor.rs` (`GuestOutput` at `:140-183`, `evaluate` failure sites at `:345,355,360,400,471,489,495,499,503,507,509,517-524`)
- Modify: `core/gecko-engine/src/sandbox/wasm_pool.rs` (`ExecutionResult` literal at `:54-60`)

**Interfaces:**
- `DbError` replaces `Connection(String)` with:
  - `Unreachable(String)` — the server could not be reached. Emitted by `connect()` only for the driver's reachability errors (`ConnectionError::ServerConnectionFailed`, `ServerConnectionFailedWithError`, `ServerConnectionFailedNetworking`, `ConnectionRefusedNetworking`, `BrokenPipe`, `ServerConnectionIsClosed`, `ServerConnectionIsClosedUnexpectedly`, `UnexpectedConnectionClose`, `NoPrimaryServer`),
  - `Auth(String)` — the server refused the credentials (`ConnectionError::TokenCredentialInvalid`),
  - `ConnectionConfig(String)` — the connection settings are unusable: `Addresses::try_from_address_str` failure, `DriverTlsConfig::enabled_with_root_ca` failure, and the driver's `MissingPort`, `EncryptionSettingsMismatch`, `SslCertificateNotValidated`, `AbsentTlsConfigForTlsConnection`, `SchemeTlsSettingsMismatch`,
  - `ReservedDatabase { name: String }` (emitted by `delete_database("gecko")`, preserving exact `Display`: `"refusing to delete the reserved '{name}' database"`),
  - `Admin(String)` (emitted by post-connect admin RPCs: `ensure_database`, `delete_database`, `list_databases`, `server_version`; also the fallback for any other error `TypeDBDriver::new` returns, so an unrecognised failure never earns the `gecko up` hint).
  - `connect()` classifies with one private `fn classify_connect_error(e: typedb_driver::Error) -> DbError` that matches on `typedb_driver::Error::Connection(..)` — never on message text. Before writing it, confirm against `~/Documents/repos/typedb-driver/rust/src/common/error.rs` (the checkout matching the pinned `~3.15` driver) which `ConnectionError` variant `TypeDBDriver::new` returns for a wrong password and for a refused port, and adjust the lists above to what the source shows.
- `DbConfig` implements manual `fmt::Debug` printing `password: "[REDACTED]"`.
- `RouterGraphStore::from_handle(handle: GraphHandle) -> Self`. The store's connection source becomes a private two-variant enum — `Lazy { router: Arc<Mutex<TypeDbRouter>>, handle: OnceCell<GraphHandle> }` (what `new` builds) or `Ready(GraphHandle)` (what `from_handle` builds) — so `handle()` is a total `match` with no unreachable error path.
- `BeliefTierMeasure` (`#[serde(rename_all = "snake_case")]`), `BeliefTierChange`, and `SyncResult` derive `Serialize, Deserialize` (and `SyncResult` also derives `Clone`).
- `pub enum FailureKind { Script, Timeout, OutputLimit, Trap, InvalidOutput, Setup }` (`#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]`, `#[serde(rename_all = "snake_case")]`) and `#[serde(default)] pub failure_kind: Option<FailureKind>` on `ExecutionResult`. `success`, `error` and `failure_kind` must agree (`success` ⇔ `error.is_none()` ⇔ `failure_kind.is_none()`), so every engine site builds the value through two constructors — `ExecutionResult::succeeded(output, duration_ms)` and `ExecutionResult::failed(kind, message, output, duration_ms)` — replacing the three struct literals (`wasm_executor.rs:334,517`, `wasm_pool.rs:54`).

- [ ] **Step 1: Write failing unit tests** across `core/gecko-engine`:
  - In `router.rs` tests:
    - `db_config_debug_redacts_password`: formats a `DbConfig` with a sentinel password (`"super-secret-pw"`) and asserts the `Debug` string contains `"[REDACTED]"` and does NOT contain `"super-secret-pw"`.
    - `delete_reserved_database_returns_reserved_database_variant`: builds the router from a `DbConfig` whose `address` is `"127.0.0.1:1"` (never `DbConfig::default()`, which is `localhost:1729` — see Global Constraints), calls `delete_database("gecko").await` and asserts `Err(DbError::ReservedDatabase { name })` with `name == "gecko"` and display containing `"refusing to delete the reserved 'gecko' database"`.
    - `connect_errors_are_classified_by_driver_variant`: unit-tests `classify_connect_error` on constructed driver errors — a refused connection is `Unreachable`, `TokenCredentialInvalid` is `Auth`, `EncryptionSettingsMismatch` is `ConnectionConfig`, and a non-connection driver error is `Admin`.
    - `a_malformed_address_is_a_connection_config_error`: `connect()` on a `DbConfig` with `address: "not a host"` returns `DbError::ConnectionConfig`, not `Unreachable`.
    - `connect_to_a_closed_port_is_unreachable`: `connect()` on `127.0.0.1:1` returns `DbError::Unreachable`.
    - `the_graph_store_from_a_handle_never_locks_a_router` (in `graph_store.rs`; regression-style, serviceless): `RouterGraphStore::from_handle` compiles and its connection source is the `Ready` variant.
  - In `engine.rs` tests:
    - `execution_result_constructors_keep_success_error_and_kind_in_step`: `succeeded(..)` has `success == true`, `error == None`, `failure_kind == None`; `failed(FailureKind::Timeout, "m", ..)` has `success == false`, `error == Some("m")`, `failure_kind == Some(Timeout)`; a JSON document without `failure_kind` deserializes with `failure_kind == None`.
  - In `surface.rs` and `bundle.rs` tests:
    - `belief_tier_change_serde_roundtrip` and `sync_result_serde_roundtrip`.
  - In `wasm_executor.rs` tests:
    - `failure_kind_distinguishes_script_invalid_output_and_timeout`: runs a guest returning `{"success": false, "error": "boom"}` (`FailureKind::Script`), a guest writing non-JSON/empty stdout (`FailureKind::InvalidOutput`), and a tight loop with `timeout_ms: Some(30)` (`FailureKind::Timeout`), asserting `failure_kind` on each `ExecutionResult` and `None` on success.
- [ ] **Step 2: Run the new tests.**
  `cargo nextest run -p gecko-engine --no-default-features -j 1 db_config_debug_redacts_password delete_reserved_database_returns_reserved_database_variant connect_errors_are_classified a_malformed_address_is connect_to_a_closed_port the_graph_store_from_a_handle belief_tier_change_serde_roundtrip sync_result_serde_roundtrip failure_kind_distinguishes execution_result_constructors`
  Expected: FAIL (compile error — new variants/fields/impls do not exist yet).
- [ ] **Step 3: Implement the five core engine changes:**
  - Split `DbError::Connection` in `router.rs` into `Unreachable`, `Auth`, `ConnectionConfig`, `ReservedDatabase { name }`, `Admin`, updating all 11 call sites in `router.rs`. `connect()` stops stringifying through `to_db_err` and routes the `TypeDBDriver::new` error through `classify_connect_error`; the `"Driver not available after connect"` site becomes `Admin`.
  - Implement custom `fmt::Debug` on `DbConfig` redacting `password`.
  - Replace `RouterGraphStore`'s `router` + `handle` fields with the private `Lazy`/`Ready` connection-source enum, add `pub fn from_handle(handle: GraphHandle) -> Self`, and make `handle()` a `match` over the two variants.
  - Add `Serialize, Deserialize` to `BeliefTierMeasure`, `BeliefTierChange`, and `Clone, Serialize, Deserialize` to `SyncResult`.
  - Add `FailureKind`, `#[serde(default)] ExecutionResult.failure_kind`, and the `succeeded`/`failed` constructors; update `GuestOutput` (`read_guest_output` sets `Some(FailureKind::InvalidOutput)` on empty/non-JSON and `Some(FailureKind::Script)` on `"success": false`), give the `wasm_executor.rs` `fail` helper a `kind` argument for every failure branch, and build the `wasm_pool.rs:54-60` result with `ExecutionResult::failed(FailureKind::Setup, ..)`. No `ExecutionResult { .. }` struct literal remains outside `engine.rs`.
- [ ] **Step 4: Run engine + workspace tests.**
  `cargo nextest run -p gecko-engine --no-default-features -j 1`
  Expected: PASS.
- [ ] **Step 5: Run standing gates & commit.**
  Run `cargo fmt --all -- --check`, both `cargo clippy` gates, `./scripts/check-extension-deps.sh`, and the candle-free `cargo tree` check. Then stage named paths:
  `git add core/gecko-engine/src/db/router.rs core/gecko-engine/src/db/graph_store.rs core/gecko-engine/src/db/surface.rs core/gecko-engine/src/syncer/bundle.rs core/gecko-engine/src/sandbox/engine.rs core/gecko-engine/src/sandbox/wasm_executor.rs core/gecko-engine/src/sandbox/wasm_pool.rs`
  Commit message: `"Split DbError, redact DbConfig password, add RouterGraphStore::from_handle and FailureKind"`.

---

### Task 2: Scaffold `gecko-runtime` crate (`observer`, `error`, `config`, `config/paths`, `ActorName`, `apply_all_schemas`) and wire `gecko-bin` to it

**Files:**
- Modify: `Cargo.toml` (add `"gecko-runtime"` to `workspace.members` and `workspace.default-members`)
- Create: `gecko-runtime/Cargo.toml`
- Create: `gecko-runtime/src/lib.rs` (`#![deny(clippy::print_stdout, clippy::print_stderr)]`, `ConnectionOpts` with redacted `Debug`, re-exports)
- Create: `gecko-runtime/src/observer.rs` (`Observer`, `NoopObserver`, `RuntimeEvent`)
- Create: `gecko-runtime/src/error.rs` (`RuntimeError`, `ErrorCode`, `ErrorEnvelope`)
- Move: `gecko-bin/src/config.rs` → `gecko-runtime/src/config.rs` (adding `IdentityConfig` + `ActorName` + `# [identity]` block in `default_gecko_toml()` with `visible-to` private-belief note)
- Move: `gecko-bin/src/config/paths.rs` → `gecko-runtime/src/config/paths.rs`
- Create: `gecko-runtime/src/ops/mod.rs` (`apply_all_schemas`, moved from `gecko-bin/src/main.rs:735-774` with its `apply_all_schemas_*` unit tests)
- Modify: `gecko-bin/Cargo.toml` (add `gecko-runtime` dependency; feature table below)
- Modify: `gecko-bin/src/main.rs` and `gecko-bin/src/doctor.rs` (switch `crate::config` imports to `gecko_runtime::config`; call `gecko_runtime::ops::apply_all_schemas`; delete the local `apply_all_schemas`, its tests, and the `use crate::config::BadExt` import)

**Why `apply_all_schemas` moves here:** `BadExt` is a `#[cfg(test)]` item of `config.rs` (`gecko-bin/src/config.rs:343-347`), and a `#[cfg(test)]` item is invisible across crates. The one `gecko-bin` test that uses it (`gecko-bin/src/main.rs:1553`) tests `apply_all_schemas`, so that function and its tests move with `config.rs` in this task; otherwise `gecko-bin`'s test build breaks the moment `config.rs` leaves.

**Interfaces:**
- `gecko-bin/Cargo.toml` features (names and default unchanged):
  - `default = ["cyber", "real-embedder"]`
  - `cyber = ["gecko-runtime/cyber", "dep:cyber-gecko"]`
  - `real-embedder = ["gecko-runtime/real-embedder", "gecko-semantic-index/real-embedder"]`
  - `integration-model = ["gecko-semantic-index/integration-model", "real-embedder"]` — kept: `justfile:52` and `.github/workflows/model-integration.yml:158` pass `--features integration-model` at the workspace root.
  - `gecko-runtime = { path = "../gecko-runtime", default-features = false, features = ["orchestrate"] }`.
- `gecko_runtime::ops::apply_all_schemas(db: &mut TypeDbRouter, extensions: &[Box<dyn GeckoExtension>], custom_schema: Option<&Path>) -> Result<(), RuntimeError>`, with `Display` text unchanged from today's `anyhow` chain.
- `gecko-runtime/Cargo.toml`:
  - `default = ["orchestrate"]`
  - `orchestrate = ["dep:ureq", "dep:tar", "dep:flate2", "dep:zip", "dep:libc"]` (`libc = { version = "0.2", optional = true }` under `[dependencies]`)
  - `cyber = ["dep:cyber-gecko"]`
  - `real-embedder = ["gecko-semantic-index/real-embedder"]`
  - Zero `clap` dependency.
- `ActorName` (in `config.rs`): newtype over `String` implementing `Default` (`"system"`), `AsRef<str>`, `as_str(&self) -> &str`, `TryFrom<String>`, `Display`, `Serialize`, `Deserialize`. Validates trimmed, non-empty, `!c.is_control()`, `chars().count() <= 128`. `GeckoConfig::load` maps config parse/validation failures (identifying `identity.actor` when that field fails) into `RuntimeError::Config { field, message, source }`.
- `ConnectionOpts`: `{ address: Option<String>, username: String, password: String, tls: TlsMode }` with manual `fmt::Debug` redacting `password: "[REDACTED]"`.
- `Observer` trait (`Send + Sync`, `fn event(&self, event: RuntimeEvent)`), `NoopObserver`, and `RuntimeEvent` covering every incremental CLI line/warning (`BringingUpTypeDb`, `DownloadingTypeDb`, `ParsingBundle`, `BundleConceptsFound`, `BundleWarning`, `SyncCompleted`, `SensorNotice`, `FetchingModel`, `IndexRemoved`, `IndexWarning`).
- `ErrorCode` (`#[non_exhaustive]`, `#[serde(rename_all = "SCREAMING_SNAKE_CASE")]`), `ErrorEnvelope { code, field, message, details }`, and `RuntimeError` with all 21 variants from spec §8 — including `TypeDbAuthFailed { address, source }` (`TYPEDB_AUTH_FAILED`, from `DbError::Auth`) and `TypeDbConnectionConfig { message, source }` (`TYPEDB_CONNECTION_CONFIG`, from `DbError::ConnectionConfig`), neither carrying the `gecko up` hint — preserving `#[source]` and mapping deterministically via `RuntimeError::to_envelope(&self) -> ErrorEnvelope` with zero substring heuristics. `Display` follows the Global Constraints' error text rule.

- [ ] **Step 1: Create `gecko-runtime/Cargo.toml`, register it in `Cargo.toml`, and write failing unit tests** in `gecko-runtime/src/{lib,error,config}.rs`:
  - `connection_opts_debug_redacts_password`
  - `actor_name_validation`: default is `"system"`, accepts `"human:eddie"` / `"agent:ci"`, trims `" human:eddie "` → `"human:eddie"`, rejects `""`, `"   "`, `"bad\nactor"`, `"bad\x00actor"`, and 129-char string; `GeckoConfig::load` with `[identity]\nactor = "   "` returns `RuntimeError::Config { field: Some("identity.actor"), .. }`.
  - `error_envelope_maps_every_runtime_error_variant`: tests every `RuntimeError` variant's `ErrorCode`, `field`, `details` structure (`ConceptIdCollision`, `BeliefTierWrite`, `TypeChangeReferenced`, `TypeChangeShared`, `InvalidTimeout`, `ConceptRetired`, `TypeDbUnreachable`), JSON round-trip of `ErrorEnvelope`, and explicitly asserts that `ReservedDatabase`, `TypeDbAuthFailed` and `TypeDbConnectionConfig` each produce their own `ErrorCode` with NO `gecko up` hint, while `TypeDbUnreachable` carries it only in `TypedbMode::Orchestrated`.
  - `runtime_error_display_is_the_full_human_message` (regression test): for a `Storage`, a `Schema` and an `Io` error built from a source, `to_string()` contains both the context and the cause text, and for `ConceptIdCollision` built by `stix_collision_guidance` it is the guidance alone.
  - The moved `apply_all_schemas_*` tests (regression tests; they compile against `BadExt` inside `gecko-runtime`).
- [ ] **Step 2: Run the new tests.**
  `cargo nextest run -p gecko-runtime --no-default-features -j 1`
  Expected: FAIL (stubs/unimplemented `ActorName` and `to_envelope()`).
- [ ] **Step 3: Implement `observer.rs`, `error.rs`, `lib.rs`, move `config.rs` + `config/paths.rs` (including all existing unit tests), and switch `gecko-bin` imports to `gecko_runtime::config`.**
  - Ensure `gecko-runtime/src/lib.rs` opens with `#![deny(clippy::print_stdout, clippy::print_stderr)]`.
  - Add `# [identity]` / `# actor = "system"` comment block (with `visible-to` private-belief caveat) to `default_gecko_toml()` so `documented_config_snippets_are_accepted` continues passing.
  - Ensure `GeckoConfig::load` returns `Result<GeckoConfig, RuntimeError>` (mapping TOML/IO/validation errors to `RuntimeError::Config` or `RuntimeError::Io` cleanly).
- [ ] **Step 4: Run tests.**
  `cargo nextest run -p gecko-runtime --no-default-features -j 1`
  `cargo nextest run -p gecko-runtime --no-default-features --features cyber -j 1`
  `cargo nextest run -p gecko-bin --no-default-features --features cyber -j 1`
  Expected: PASS (including moved `config`, `paths` and `apply_all_schemas` unit tests, and every existing `gecko-bin` integration test — `schema-init` and every sync now reach `gecko_runtime::ops::apply_all_schemas`).
- [ ] **Step 5: Run all standing gates (including `cargo clippy -p gecko-runtime --no-default-features --all-targets -- -D warnings`) & commit.**
  Stage named paths (`Cargo.toml`, `Cargo.lock`, each new file under `gecko-runtime/` by name, `gecko-bin/Cargo.toml`, `gecko-bin/src/main.rs`, `gecko-bin/src/doctor.rs`, and the `git rm` of `gecko-bin/src/config.rs` + `gecko-bin/src/config/paths.rs`).
  Commit message: `"Scaffold gecko-runtime with Observer, typed RuntimeError, and config/ActorName"`.

---

### Task 3: Move `orchestrator.rs` and `doctor.rs` into `gecko-runtime`

**Files:**
- Move: `gecko-bin/src/orchestrator.rs` → `gecko-runtime/src/orchestrator.rs`
- Move: `gecko-bin/src/doctor.rs` → `gecko-runtime/src/doctor.rs`
- Modify: `gecko-runtime/src/lib.rs` (expose `pub mod orchestrator;` and `pub mod doctor;`)
- Modify: `gecko-bin/src/main.rs` (add `DoctorCheckArg` `#[derive(clap::ValueEnum)]` mapping 1-to-1 to `gecko_runtime::doctor::DoctorCheck`; render `DoctorReport` in text or wrapped JSON `{ "ok", "checks" }`; switch `orchestrator` calls to `gecko_runtime::orchestrator`)

**Interfaces:**
- `gecko_runtime::orchestrator`:
  - `pub const PINNED_TYPEDB: &str = "3.15.0";` — **unconditionally compiled** (available even under `--no-default-features`).
  - `#[cfg(feature = "orchestrate")]`: `UpOutcome`, `DownOutcome`, `up(cache_root, address, username, password, tls, observer) -> Result<UpOutcome, RuntimeError>`, `down(cache_root) -> Result<DownOutcome, RuntimeError>`.
  - `ensure_present` runs inside `tokio::task::spawn_blocking` and emits `RuntimeEvent::DownloadingTypeDb { version, archive, source_url }` via `observer` instead of `println!`.
- `gecko_runtime::doctor`:
  - `DoctorCheck` (no `clap::ValueEnum`), `Status` (`Serialize, Deserialize`), `CheckResult { name: String, status: Status, detail: String, fix: Option<String> }` (`Serialize, Deserialize`), `DoctorOpts { config_path, address_override, username, password, tls, only }`, `DoctorReport { ok: bool, checks: Vec<CheckResult> }` (`Serialize, Deserialize`), `pub async fn run(opts: &DoctorOpts) -> DoctorReport`.

- [ ] **Step 1: Write failing unit tests** in `gecko-runtime/src/{doctor,orchestrator}.rs`:
  - `doctor_report_serde_roundtrip_and_ok_flag`: verifies `DoctorReport { ok: true, checks }` and `DoctorReport { ok: false, checks }` (with `Fail` vs `Warn`) round-trip through `serde_json` and match `{ "ok": bool, "checks": [...] }`.
  - `orchestrator_pinned_version_available_without_orchestrate_feature`: verifies `PINNED_TYPEDB` compiles and is non-empty even under `--no-default-features`.
- [ ] **Step 2: Run the new tests** (`cargo nextest run -p gecko-runtime --no-default-features -j 1`).
  Expected: FAIL (`orchestrator` / `doctor` modules not yet in `gecko-runtime`).
- [ ] **Step 3: Move `orchestrator.rs` and `doctor.rs` into `gecko-runtime`:**
  - In `orchestrator.rs`: keep `PINNED_TYPEDB` outside `#[cfg(feature = "orchestrate")]`; gate the rest (and `ureq`/`tar`/`flate2`/`zip`/`libc` imports) under `#[cfg(feature = "orchestrate")]`; replace the two `println!` calls at lines 201–205 with `observer.event(RuntimeEvent::DownloadingTypeDb { .. })`; wrap `ensure_present` in `spawn_blocking` inside `up()`; map failures to `RuntimeError::Orchestrator`.
  - In `doctor.rs`: drop `clap::ValueEnum` and `crate::Cli`; introduce `DoctorOpts` and `DoctorReport { ok, checks }`; change `CheckResult.name` to `String`; derive `Deserialize` on `Status`, `CheckResult`, `DoctorReport`; move all `doctor` unit tests alongside it.
  - Update `gecko-bin/src/main.rs` to use `gecko_runtime::doctor::run` and `gecko_runtime::orchestrator`, rendering human `✓/⚠/✗` lines identically, `--quiet` silently, and `--json` as `DoctorReport` (`{ "ok", "checks" }`).
- [ ] **Step 4: Run tests across feature flags.**
  `cargo nextest run -p gecko-runtime --no-default-features -j 1`
  `cargo nextest run -p gecko-runtime -j 1`
  `cargo nextest run -p gecko-bin --no-default-features --features cyber -j 1 doctor`
  Expected: PASS.
- [ ] **Step 5: Run all standing gates & commit.**
  Stage named paths (`gecko-runtime/src/{lib,orchestrator,doctor}.rs`, `gecko-bin/src/main.rs`, and `git rm` of `gecko-bin/src/{orchestrator,doctor}.rs`).
  Commit message: `"Move orchestrator and doctor into gecko-runtime with feature-gated orchestration"`.

---

### Task 4: Implement `GeckoRuntime`, `Database`, and `ops/{mod,lifecycle,sync}.rs`; cut the lifecycle and sync commands over

**Files:**
- Modify: `gecko-runtime/src/lib.rs` (`GeckoRuntime`, `Database`, `RuntimeInner` with `OnceCell<Arc<[Box<dyn GeckoExtension>]>>`)
- Modify: `gecko-runtime/src/ops/mod.rs` (add `sync_manifest(&mut TypeDbRouter, ...)` beside `apply_all_schemas`)
- Create: `gecko-runtime/src/ops/lifecycle.rs` (`init_config`, `bundle_name`, `up`, `down`, `databases`, `drop_database`, `schema_init`, `model_fetch` + co-located DTOs)
- Create: `gecko-runtime/src/ops/sync.rs` (`sync_okf`, `sync_stix` `#[cfg(cyber)]`, `sync_sensors` `#[cfg(cyber)]`, `stix_collision_guidance` + co-located DTOs)
- Create: `gecko-bin/src/render.rs` (`CliObserver` implementing `gecko_runtime::Observer`, plus the human-text renderers for this task's outcomes, matching today's exact stdout/stderr output)
- Modify: `gecko-bin/src/main.rs` (the `Init`, `Up`, `Down`, `SchemaInit`, `Sync`, `SyncStix`, `SyncSensors`, `Drop`, `Databases` and `Model` arms build a `GeckoRuntime` with `CliObserver` and call it; delete `cmd_up`, `cmd_down`, `cmd_model_fetch`, `cmd_init_config`, `cmd_drop`, `remove_index_file`, `cmd_databases`, `cmd_schema_init`, `sync_manifest`, `print_sync_result`, `cmd_sync`, `cmd_sync_sensors`, `apply_stix_naming`, `stix_collision_guidance` and their unit tests. `Query`, `Status` and `Run` keep their existing code until Task 5.)

**Interfaces:**
- Standalone async functions:
  - `pub async fn init_config(path: &Path) -> Result<InitOutcome, RuntimeError>` (atomic `OpenOptions::new().write(true).create_new(true)` inside `spawn_blocking`; `AlreadyExists` → `created: false`).
  - `pub async fn bundle_name(path: &Path) -> Result<String, RuntimeError>` (`spawn_blocking` wrapper around `gecko_engine::okf::parser::bundle_name`).
- `GeckoRuntime` methods:
  - `new(cfg, conn)`, `with_observer(Arc<dyn Observer>) -> Self`, `config()`, `effective_address()`, `database(name: impl Into<String>) -> Database`
  - `up() -> Result<UpReport, RuntimeError>`, `down() -> Result<DownReport, RuntimeError>`, `databases() -> Result<DatabasesOutcome, RuntimeError>`, `drop_database(database: &str) -> Result<DropOutcome, RuntimeError>`, `model_fetch(model: Option<&str>, path: Option<&Path>) -> Result<ModelFetchOutcome, RuntimeError>`.
- `Database` methods (this task):
  - `name()`, `with_observer(Arc<dyn Observer>) -> Self`
  - `schema_init(custom_schema: Option<&Path>) -> Result<SchemaInitOutcome, RuntimeError>`
  - `sync_okf(bundle_path: &Path) -> Result<SyncOkfOutcome, RuntimeError>`
  - `#[cfg(feature = "cyber")] sync_stix(bundle_path: &Path, bundle_name: Option<&str>) -> Result<SyncStixOutcome, RuntimeError>`
  - `#[cfg(feature = "cyber")] sync_sensors(file: &Path, bundle_name: Option<&str>) -> Result<SyncSensorsOutcome, RuntimeError>`.
- Every DTO derives `Debug, Clone, PartialEq, Eq, Serialize, Deserialize` (co-located in `lifecycle.rs` / `sync.rs`).

- [ ] **Step 1: Write failing unit tests** in `gecko-runtime/src/ops/{lifecycle,sync,mod}.rs`:
  - `init_config_is_atomic_and_idempotent`: creates file on first call (`created: true`), leaves modified content untouched on second call (`created: false`).
  - `lazy_extensions_not_built_at_new_and_cached_in_once_cell`: constructs `GeckoRuntime::new` with an invalid extension name (succeeds — lazy invariant), and with valid extensions verifies `extensions()` builds once and returns identical `Arc::ptr_eq` across repeated calls.
  - `observer_receives_pre_sync_warnings_before_error`: parses a temp OKF bundle containing a warning and runs `sync_okf` against an unreachable port (`127.0.0.1:1`), asserting the `Observer` recorded `ParsingBundle`, `BundleConceptsFound`, and `BundleWarning` BEFORE `Err(RuntimeError::TypeDbUnreachable { .. })` returned.
  - `lifecycle_and_sync_dtos_serde_roundtrip_and_shape_snapshots`: verifies JSON shape & round-trip for `InitOutcome`, `UpReport`, `DownReport`, `DatabasesOutcome`, `DropOutcome`, `ModelFetchOutcome`, `SchemaInitOutcome`, `SyncOkfOutcome`, `SyncStixOutcome`, `SyncSensorsOutcome`.
  - Move the `stix_collision_guidance_*` tests from `gecko-bin/src/main.rs` into `gecko-runtime/src/ops/sync.rs` (regression tests; `apply_all_schemas_*` already moved in Task 2).
- [ ] **Step 2: Run the new tests** (`cargo nextest run -p gecko-runtime --no-default-features --features cyber -j 1`).
  Expected: FAIL (`ops` modules not yet implemented).
- [ ] **Step 3: Implement `GeckoRuntime`, `Database`, `ops/mod.rs`, `ops/lifecycle.rs`, and `ops/sync.rs`, then cut `gecko-bin` over:**
  - Write `gecko-bin/src/render.rs` with `CliObserver` (routing per Task 6's `CliObserver` table) and the human renderers for this task's outcomes; switch the ten `gecko-bin` arms listed under Files to the runtime and delete the superseded functions. Error printing in `main()` moves to `tracing::error!("{err}")` for `RuntimeError` (error text rule). The interim `Query`/`Status`/`Run` arms still return `anyhow`; `main()` handles both until Task 5.
  - Wrap all blocking I/O (`fetch::fetch_model`, `parse_bundle`, `std::fs::canonicalize`, `std::fs::read_to_string`, `remove_index_file`, `OpenOptions::create_new`) in `tokio::task::spawn_blocking`, mapping `JoinError` to `RuntimeError::Internal`.
  - In `up()`/`down()` when `#[cfg(not(feature = "orchestrate"))]` and `TypedbMode::Orchestrated`, return `RuntimeError::Config { field: Some("typedb.mode"), .. }`.
  - In `drop_database`: keep absent-DB drop idempotent; run `remove_index_file` in `spawn_blocking`, returning warnings in `DropOutcome.warnings` AND emitting `RuntimeEvent::IndexRemoved` / `RuntimeEvent::IndexWarning`.
  - In `sync_sensors`: open one `TypeDbRouter`, check `database_exists` (returning `RuntimeError::DatabaseNotFound { database }` if absent), reuse `&mut db` for `sync_manifest` and `RouterGraphStore::from_handle(db.graph_handle().await?)` for `sensors::notices`, emitting `RuntimeEvent::SensorNotice` for each notice.
  - Preserve `stix_collision_guidance` wording on `RuntimeError::ConceptIdCollision` in `sync_stix`.
- [ ] **Step 4: Run tests.**
  `cargo nextest run -p gecko-runtime --no-default-features --features cyber -j 1`
  `cargo nextest run -p gecko-runtime --no-default-features -j 1`
  `cargo nextest run -p gecko-bin --no-default-features --features cyber -j 1`
  Expected: PASS. The last command is this task's live-TypeDB proof: every existing integration test that drives `init`, `up`/`down`, `schema-init`, `sync`, `sync-stix`, `sync-sensors`, `drop`, `databases` (`bundle_sync_test`, `multi_bundle_test`, `cyber_stix_sync_test`, `cyber_sensors_sync_test`, `index_per_database_cli_test`, `config_init_test`, `orchestrator_test`, `schema_init_test`, `cyber_sample_test`) now runs through `gecko-runtime`, unchanged.
- [ ] **Step 5: Run all standing gates & commit.**
  Stage named paths (`gecko-runtime/src/{lib.rs,ops/mod.rs,ops/lifecycle.rs,ops/sync.rs}`, `gecko-bin/src/main.rs`, `gecko-bin/src/render.rs`).
  Commit message: `"Add GeckoRuntime, Database, and lifecycle/sync ops; route the CLI through them"`.

---

### Task 5: Implement `ops/exec.rs` (`status`, `query`, `query_stream`, `ConceptValue`, `run_playbook`); cut `status`, `query` and `run` over

**Files:**
- Create: `gecko-runtime/src/ops/exec.rs`
- Modify: `gecko-runtime/src/ops/mod.rs` and `gecko-runtime/src/lib.rs` (add `build_epistemic_writer` and `build_host_bridge` to `ops/mod.rs`; wire and re-export exec ops + DTOs)
- Modify: `gecko-bin/src/render.rs` (human renderers for `StatusOutcome`, streamed query items and `RunOutcome`)
- Modify: `gecko-bin/src/main.rs` (the `Query`, `Status` and `Run` arms call the runtime; delete `cmd_query`, `cmd_status`, `build_epistemic_writer`, `FetchedPlaybook`, `fetch_playbook`, `stored_timeout`, `build_host_bridge`, `cyber_bridge_handles`, `PlaybookFailed`, `render_execution_result`, `parse_run_args`, `cmd_run`, `looks_like_connection_failure`, `make_config` and their unit tests; `main()` handles `RuntimeError` only)

**Interfaces:**
- `StatusOutcome { database: String, bundles: Vec<BundleStatus> }`, `BundleStatus { name: String, path: Option<String> }` (`@card(0..1)` in schema).
- `pub const DEFAULT_QUERY_LIMIT: usize = 1_000;`
- `QueryOpts { pub limit: Option<usize> }` (`Default` → `limit: Some(DEFAULT_QUERY_LIMIT)`). The default bounds the buffered `query()` only. `query_stream` takes its limit explicitly, and `None` there means unbounded: human-mode `gecko query` without `--limit` passes `None` and prints every row, exactly as today.
- `ConceptValue` (`#[serde(tag = "kind", rename_all = "snake_case")]`):
  - `Entity { #[serde(rename = "type")] type_label: String, iid: String }`
  - `Relation { #[serde(rename = "type")] type_label: String, iid: String }`
  - `Attribute { #[serde(rename = "type")] type_label: String, value: serde_json::Value }`
  - `Value { value: serde_json::Value }`
  - `Type { category: TypeCategory, label: String }` (`TypeCategory`: `Entity | Relation | Attribute | Role`, `snake_case`)
  - Helper `encode_value(&typedb_driver::concept::Value) -> serde_json::Value`: `Boolean` → bool, `Integer` → i64, `Double` → finite JSON number or `"NaN"`/`"Infinity"`/`"-Infinity"` string (never `.unwrap()`), `String`/`Decimal`/`Date`/`Datetime`/`DatetimeTZ`/`Duration` → string, `Struct` → recursive JSON object (`BTreeMap<String, serde_json::Value>`).
- `QueryOutcome` (`Serialize, Deserialize`): `{ database: String, truncated: bool, #[serde(flatten)] payload: QueryPayload }` where `QueryPayload` is internally tagged `#[serde(tag = "kind", rename_all = "snake_case")]`:
  - `Documents { documents: Vec<serde_json::Value> }`
  - `Rows { rows: Vec<BTreeMap<String, ConceptValue>> }` (unbound optional columns omitted)
  - `Ok`
- `QueryStreamItem`: `Row(Vec<(String, String)>)` | `Document(serde_json::Value)` | `Ok(String)`, plus `QueryStreamSummary { count: usize, truncated: bool }`.
- `Database::query(&self, tql: &str, opts: QueryOpts) -> Result<QueryOutcome, RuntimeError>`
- `Database::query_stream<F>(&self, tql: &str, limit: Option<usize>, on_item: F) -> Result<QueryStreamSummary, RuntimeError>`
- `RunOutcome { database: String, run_id: String, actor: String, concept_id: String, extensions: Vec<String>, execution: ExecutionOutcome }`
- `ExecutionOutcome { success: bool, output: serde_json::Value, duration_ms: u64, #[serde(skip_serializing_if = "Option::is_none")] failure: Option<ExecutionFailure> }`
- `ExecutionFailure { kind: FailureKind, message: String }`
- `pub fn parse_run_args(raw: &str) -> Result<serde_json::Map<String, serde_json::Value>, RuntimeError>`
- `Database::run_playbook(&self, concept_id: &str, args: Option<&serde_json::Map<String, serde_json::Value>>) -> Result<RunOutcome, RuntimeError>`

- [ ] **Step 1: Write failing unit tests** in `gecko-runtime/src/ops/exec.rs`:
  - `parse_run_args_returns_typed_invalid_input_on_bad_json_non_object_and_oversize`: verifies `RuntimeError::InvalidInput { field: Some("args"), .. }`.
  - `concept_value_encodes_all_value_variants_including_non_finite_double_and_struct`: unit-tests `encode_value` for `Boolean`, `Integer`, finite `Double`, `f64::NAN`, `f64::INFINITY`, `f64::NEG_INFINITY`, `String`, `Decimal`, `Date`, `Datetime`, `DatetimeTZ`, `Duration`, and nested `Struct`.
  - `run_outcome_has_no_top_level_error_key_and_roundtrips`: serializes both a passing and failing `RunOutcome`, asserts `value.get("error").is_none()`, `value.get("handle_id").is_none()`, `value.get("engine").is_none()`, `value["execution"]["failure"]["kind"] == "script"`, and round-trip deserializes cleanly.
  - `status_and_query_outcomes_serde_roundtrip_and_shape_snapshots`: verifies `StatusOutcome` (with `path: None` and `Some`), `QueryOutcome` (`documents`, `rows`, `ok`, `truncated: true`).
  - Move `stored_timeout_*`, `run_args_*`, and `cyber_bridge_*` unit tests from `gecko-bin/src/main.rs` into `gecko-runtime/src/ops/exec.rs`.
- [ ] **Step 2: Run the new tests** (`cargo nextest run -p gecko-runtime --no-default-features --features cyber -j 1 exec`).
  Expected: FAIL (`ops/exec.rs` not yet implemented).
- [ ] **Step 3: Implement `gecko-runtime/src/ops/exec.rs`:**
  - `status()`: reads `bundle` documents (`name` + optional `path`), returns `StatusOutcome`.
  - `query()` and `query_stream()`: handle row streams, document streams, and unit `Ok` answers; propagate stream errors without truncating; enforce `limit` (reading one extra item to determine `truncated` accurately!).
  - `run_playbook()`:
    1. Open a single `TypeDbRouter`, call `fetch_playbook(&mut db, concept_id)` (preserving exact error messages for missing DB `"Failed to read schema"`, missing playbook `"Playbook '{concept_id}' not found."`, retired concept `ConceptRetired` `"concept `{concept_id}` is retired (since {since})"`, non-executable `NotExecutable`, and invalid stored `timeout-ms` `"edit the playbook"`).
    2. Mint `RunContext` here with `ActorId::new(self.inner.cfg.identity.actor.as_str())`, `ConceptId::new(concept_id)`, and `ProvenanceSource::ExecutableDoc { concept_id: ConceptId::new(concept_id) }`.
    3. Grab `let handle = db.graph_handle().await?;` and construct `Arc::new(RouterGraphStore::from_handle(handle))` — **never** locking a shared `Mutex<TypeDbRouter>` across `execute_playbook`!
    4. Pass `&run_ctx` into `build_host_bridge`, execute `pipeline::execute_playbook(&playbook_run, &mut db, ...)`, and map `PipelineResult` into `RunOutcome` (returning `Ok(RunOutcome)` even when `!execution.success`, and mapping `PipelineError::ExecutionFailed` to `RuntimeError::Internal`).
  - Cut `gecko-bin` over: the `Query` arm calls `query_stream` with `limit: None` and prints each item in today's format (`${col}: {concept}` lines, a `---` after each row, one JSON document per line, or the unit answer's debug text); `Status` and `Run` render their outcomes in today's text; `Run` exits non-zero when `!outcome.execution.success` without logging a second error. Delete the superseded functions listed under Files.
- [ ] **Step 4: Run tests.**
  `cargo nextest run -p gecko-runtime --no-default-features --features cyber -j 1`
  `cargo nextest run -p gecko-bin --no-default-features --features cyber -j 1`
  Expected: PASS. The second command is this task's live-TypeDB proof: `run_args_cli_test`, `run_missing_database_test`, `mem_recall_e2e_test`, `belief_tier_reconciliation_test`, `cyber_detect_test` and `cyber_sample_test::the_readme_walkthrough_runs` now run `status`, `query` and `run` through `gecko-runtime`, unchanged.
- [ ] **Step 5: Run all standing gates & commit.**
  Stage named paths (`gecko-runtime/src/ops/exec.rs`, `gecko-runtime/src/ops/mod.rs`, `gecko-runtime/src/lib.rs`, `gecko-bin/src/main.rs`, `gecko-bin/src/render.rs`).
  Commit message: `"Add status, bounded/streaming query, ConceptValue, and run_playbook; route the CLI through them"`.

---

### Task 6: Add global `--json` and `query --limit` to the thin CLI; slim `gecko-bin`'s dependencies

After Tasks 2–5, `gecko-bin/src/main.rs` already holds no business logic. This task is additive: the `--json` output path, `query --limit`, and the dependency cleanup.

**Files:**
- Modify: `gecko-bin/Cargo.toml` (drop moved runtime-only deps `ureq`, `flate2`, `tar`, `zip`, `libc`, and misplaced `proptest` from `[dependencies]`; keep `gecko-runtime`, `cyber-gecko = { optional = true }` in `[dependencies]` for `gecko-bin/tests/*`, `gecko-semantic-index` for the `real-embedder`/`integration-model` feature forwards, and engine/driver test crates in `[dev-dependencies]`; features stay as Task 2 set them)
- Modify: `gecko-bin/src/render.rs` (`--json` serialization of each outcome and of the error envelope)
- Modify: `gecko-bin/src/main.rs` (global `--json`, `query --limit`, observer selection, tracing floor)

**Interfaces:**
- `Cli` gains `#[arg(long, global = true)] json: bool` (removed from `Commands::Doctor`).
- `Commands::Query` gains `#[arg(long)] limit: Option<usize>`:
  - human mode: `query_stream` with the flag's value as given — absent means unbounded (today's behaviour); with `--limit N`, at most N items print and a truncation prints one `warning:` line on stderr;
  - `--json`: `query()` with `QueryOpts { limit: Some(N) }`, or `QueryOpts::default()` (1,000) when the flag is absent, reporting `truncated`.
- Default tracing stderr filter:
  - `Commands::Doctor { quiet: true, .. }` → `"error"`
  - `cli.json` → `"warn"`
  - otherwise → `"info"`
  - (`RUST_LOG` always overrides.)
- Error handling in `main()`:
  - When `cli.json` is `true`: write `serde_json::to_string_pretty(&serde_json::json!({ "error": err.to_envelope() }))` to **stdout**, do NOT emit a duplicate `tracing::error!` on stderr, return `ExitCode::FAILURE`.
  - When `cli.json` is `false`: `tracing::error!("{err}")` on stderr (do NOT walk `.source()` onto `ConceptIdCollision` so `multi_bundle_test.rs:681` stays green), return `ExitCode::FAILURE`.
- `CliObserver` routes:
  - `BundleWarning` → `println!("  warning: {w}")` (stdout, matching existing `main.rs:846`)
  - `IndexWarning` → `eprintln!("warning: {w}")` (stderr, matching existing `main.rs:684,691,708` and `index_per_database_cli_test.rs`)
  - `DownloadingTypeDb` → stdout lines matching existing `orchestrator.rs:201-205`
  - `FetchingModel`, `ParsingBundle`, `BundleConceptsFound`, `SensorNotice`, `IndexRemoved`, `BringingUpTypeDb` → stdout lines matching existing `main.rs`.

- [ ] **Step 1: Write the failing serviceless `--json` tests** in a new `gecko-bin/tests/cli_json_test.rs` — all six Tier-1 (serviceless) tests specified in Task 7 Step 1 — and run them:
  `cargo nextest run -p gecko-bin --no-default-features --features cyber -j 1 --test cli_json_test`
  Expected: FAIL (`--json` is not a global flag yet).
- [ ] **Step 2: Slim `gecko-bin/Cargo.toml` and add the `--json` path to `gecko-bin/src/render.rs` + `gecko-bin/src/main.rs`.**
  - Verify `gecko-bin/src/main.rs` contains no business logic (`apply_all_schemas`, `sync_manifest`, `build_epistemic_writer`, `fetch_playbook`, `stored_timeout`, `build_host_bridge`, `parse_run_args`, `stix_collision_guidance`, `remove_index_file`, `looks_like_connection_failure` all went in Tasks 2–5).
  - Keep database defaulting (`resolve_db`, calling `gecko_runtime::bundle_name(path)` when needed) strictly in `gecko-bin`.
  - Under `--json`, `gecko run` prints `RunOutcome` JSON to stdout and returns `ExitCode::FAILURE` when `!outcome.execution.success` (with no `tracing::error!` on stderr).
  - Under `--json`, `gecko doctor` prints `DoctorReport` (`{ "ok", "checks" }`) unless `--quiet` is set (`--quiet` wins over `--json`), returning `ExitCode::FAILURE` iff `!report.ok`.
- [ ] **Step 3: Run the new tests and ALL existing `gecko-bin` integration tests unchanged against live TypeDB (regression check).**
  `cargo nextest run -p gecko-bin --no-default-features --features cyber -j 1`
  Expected: PASS (the Step 1 tests, and every existing integration test — `multi_bundle_test`, `run_missing_database_test`, `belief_tier_reconciliation_test`, `index_per_database_cli_test`, `run_args_cli_test`, `cyber_sample_test::the_readme_walkthrough_runs`, etc. — with zero regressions).
- [ ] **Step 4: Run all standing gates & commit.**
  Stage named paths (`gecko-bin/Cargo.toml`, `Cargo.lock`, `gecko-bin/src/main.rs`, `gecko-bin/src/render.rs`, `gecko-bin/tests/cli_json_test.rs`).
  Commit message: `"Add global --json and query --limit to the CLI; slim gecko-bin dependencies"`.

---

### Task 7: Add CLI `--json` integration tests, update CI `model-bump-gate`, update docs & ledger, and run full verification

**Files:**
- Modify: `gecko-bin/tests/cli_json_test.rs` (created in Task 6 with the serviceless tests; this task adds the live-TypeDB tests)
- Modify: `.github/workflows/ci.yml` (`model-bump-gate` comment at `:27` and diff command at `:50`; a no-`orchestrate` clippy step after the existing clippy steps at `:136-140`)
- Modify: `extensions/README.md` (its references to `gecko-bin/src/main.rs` / `build_host_bridge` and `gecko-bin/src/config.rs` point at their `gecko-runtime` locations)
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (document `[identity] actor` + `visible-to` private-belief visibility behavior)
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (add single Stage 1 row per ledger rule)
- **Not modified, needs the user's decision:** `CLAUDE.md` names `build_host_bridge` in `gecko-bin/src/main.rs` and `default_model_id()` in `gecko-bin/src/config.rs`, and this move makes both stale. The Global Constraints forbid editing it by hand, so list the exact stale lines and their proposed replacements in the PR description and ask the user before touching the file. Ratified and landed docs that cite the old paths (`INVARIANTS.md`, `SPEC-W5.md`, `CONFLICT-REPORT.md`, `REVIEW-2026-11.md`, `LEDGER-HISTORY.md`) stay as written.

- [ ] **Step 1: Complete `gecko-bin/tests/cli_json_test.rs`** so it covers both Tier-1 (serviceless, written in Task 6 Step 1) and Tier-2 (live TypeDB throwaway DB, added here) end-to-end CLI `--json` round trips:
  - **Tier 1 (serviceless; written and watched failing in Task 6 Step 1):**
    - `cli_json_drop_reserved_database_is_refused_without_a_server`: `gecko --json --address 127.0.0.1:1 --config <orchestrated-mode.toml> drop gecko` exits `1` and stdout parses as `{"error": ErrorEnvelope}` with `code == ErrorCode::ReservedDatabase`, `field == Some("database")`, and no `gecko up` text in `message`. The unreachable address is the safety: the guard refuses before connecting, and a regressed guard fails on connect rather than deleting the real database (Global Constraints).
    - `cli_json_unreachable_server_carries_the_up_hint_only_when_orchestrated`: `gecko --json --address 127.0.0.1:1 databases` yields `ErrorCode::TypedbUnreachable`; `message` names `gecko up` under an orchestrated-mode config and does not under `mode = "external"`.
    - `cli_json_init_creates_then_idempotent`: `gecko init --json` → `{ "path": ..., "created": true }`, second run → `{ "created": false }`, deserializes into `gecko_runtime::InitOutcome`.
    - `cli_json_doctor_both_flag_positions_and_quiet_precedence`: `gecko doctor --json` and `gecko --json doctor` both emit valid `DoctorReport` (`{ "ok": ..., "checks": [...] }`); `gecko doctor --quiet --json` produces empty stdout.
    - `cli_json_invalid_run_args_emits_error_envelope`: `gecko --json run playbooks/x --args '[]'` exits `1` and stdout parses as `{"error": ErrorEnvelope}` with `code == ErrorCode::InvalidInput`, `field == Some("args")`.
    - `cli_json_blank_actor_in_config_emits_config_error`: `gecko --json --config <bad.toml> status` with `[identity]\nactor = "   "` exits `1` and stdout parses as `ErrorCode::ConfigError`, `field == Some("identity.actor")`.
  - **Tier 2 (live TypeDB, throwaway DB — never touches `gecko`):**
    - `cli_json_full_lifecycle_roundtrip`:
      1. `gecko --json schema-init --database <tmp>` → `SchemaInitOutcome`
      2. `gecko --json sync sample-bundle --database <tmp>` → `SyncOkfOutcome` (with `SyncResult` counters)
      3. `gecko --json status --database <tmp>` → `StatusOutcome`
      4. `gecko --json databases` → `DatabasesOutcome` containing `<tmp>`
      5. `gecko --json query --database <tmp> 'match $c isa concept; fetch { "id": $c.concept-id };' --limit 1` → `QueryOutcome` (`documents`, `truncated: true`)
      6. `gecko --json query --database <tmp> 'match $c isa concept, has concept-id $id; select $c, $id;' --limit 2` → `QueryOutcome` (`rows` with structured `ConceptValue` `entity` + `attribute`)
      7. `gecko --json run playbooks/hello_js --database <tmp>` → `RunOutcome` (`actor == "system"`, `execution.success == true`, NO top-level `"error"` key)
      8. Custom `[identity] actor = "human:eddie"` config + `gecko --json run playbooks/mem_recall_demo --database <tmp>` (the sample bundle's belief-writing playbook; `hello_js` writes nothing, so it would leave no `agent` row to check) → `RunOutcome.actor == "human:eddie"`, and a TypeDB query confirms the `agent` entity written for that run carries `"human:eddie"`.
      9. Failing playbook `gecko --json run ...` → exits `1`, stdout parses as `RunOutcome` with `execution.success == false`, `execution.failure.kind == FailureKind::Script`, NO top-level `"error"` key.
      10. `gecko --json --password <wrong> databases` → exits `1`, stdout parses as `{"error": ErrorEnvelope}` with `code == ErrorCode::TypedbAuthFailed` and no `gecko up` text in `message` (read-only; touches no database).
      11. `gecko --json drop <tmp>` → `DropOutcome`.
      12. Human mode, same throwaway DB before the drop: `gecko query` with no `--limit` over more rows than `--limit 1` returns prints every row (regression test for unbounded human output).
    - The reserved-database refusal is deliberately NOT in this live tier — it is the serviceless `cli_json_drop_reserved_database_is_refused_without_a_server` above.
    - `#[cfg(feature = "cyber")] cli_json_sync_stix_and_sensors_roundtrip`: syncs a small STIX fixture + sensor YAML into a throwaway DB under `--json`, verifying `SyncStixOutcome` and `SyncSensorsOutcome` (and `DatabaseNotFound` on `sync-sensors` targeting an absent DB), then drops the throwaway DB.
- [ ] **Step 2: Run the new integration tests.**
  `cargo nextest run -p gecko-bin --no-default-features --features cyber -j 1 --test cli_json_test`
  Expected: PASS.
- [ ] **Step 3: Update `.github/workflows/ci.yml`, `extensions/README.md`, `docs/refactor/KNOWN-LIMITATIONS.md`, and `docs/refactor/OWED-WORK-LEDGER.md`:**
  - `.github/workflows/ci.yml`: add a step `Clippy (gecko-runtime, no orchestrate)` running `cargo clippy -p gecko-runtime --no-default-features --all-targets --locked -- -D warnings` after the two existing clippy steps, so the no-`orchestrate` configuration cannot rot unnoticed.
  - `extensions/README.md`: repoint every `gecko-bin/src/main.rs` / `gecko-bin/src/config.rs` reference at the item's `gecko-runtime` path (`grep -n 'gecko-bin/src' extensions/README.md` must come back empty afterwards). Collect the equivalent stale lines of `CLAUDE.md` for the PR description; do not edit `CLAUDE.md` without the user's go-ahead.
  - `.github/workflows/ci.yml:27` & `:50`: update comment and change diff to `git diff -M -U10 "$BASE_SHA" "$HEAD_SHA" -- gecko-bin/src/config.rs gecko-runtime/src/config.rs`.
  - Verify the rename-aware `git diff -M` command locally against `main` to confirm `model-bump-gate` does NOT false-positive on this branch!
  - `docs/refactor/KNOWN-LIMITATIONS.md`: add concise note that changing `[identity] actor` hides `private` beliefs previously written under the prior actor (`visible-to` ownership semantics).
  - `docs/refactor/OWED-WORK-LEDGER.md`: record the Stage 1 row (status In-Progress / Ready for PR; Stages 2–3 stay out of the ledger until triggered).
- [ ] **Step 4: Run the full verification matrix (every command checked by its own exit code):**
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --features cyber --all-targets -- -D warnings`
  - `cargo clippy -p gecko-runtime --no-default-features --all-targets -- -D warnings`
  - `./scripts/check-extension-deps.sh`
  - `cargo tree --workspace --exclude js-sandbox --no-default-features` (verify zero `candle`)
  - `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`
- [ ] **Step 5: Commit.**
  Stage named paths (`gecko-bin/tests/cli_json_test.rs`, `.github/workflows/ci.yml`, `extensions/README.md`, `docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/OWED-WORK-LEDGER.md`).
  Commit message: `"Add CLI --json integration tests, update model-bump-gate, and document actor visibility"`.
