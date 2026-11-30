# GECKO Runtime Architecture & Stage 1 (`gecko-runtime` + CLI `--json`) — Design

**Status:** Builder-Checked & Ready for Approval  
**Date:** 2026-11-29  
**Baseline:** `main` @ `7869046` (after PR #107 — O2, O4, O7, O7b, and O3 all landed; `OWED-WORK-LEDGER.md` Next-up queue is empty)  
**Companion UI Docs:**  
- `docs/superpowers/specs/2026-11-28-gecko-ui-architecture-and-ux-design.md` (umbrella UI/API direction + locked-in palette)  
- `docs/superpowers/specs/2026-11-28-gecko-studio-cyber-wireframe-spec.md` (Cyber Walkthrough + Graph Explorer wireframes)

This document has two parts:
- **Part I** summarizes the **overarching 4-stage architecture** connecting `gecko` (pure Rust engine + CLI + MCP + `v0` HTTP API) to a future sibling UI repo (`gecko-studio`), plus the cross-cutting decisions already locked in.
- **Part II** is the concrete, build-ready design for **Stage 1 (`gecko-runtime` + CLI `--json` + `[identity] actor` + `ErrorEnvelope`)**, incorporating every code-verified finding from Fable’s review.

---

# Part I — Overarching Architecture & Sequencing

## 1. System Topology (Two-Repository Split)

GECKO remains **100% pure Rust** (`core/*`, `extensions/*`, and the Assembler layer). The web UI (and deferred Tauri v2 desktop wrapper) will live in a separate sibling repository (`gecko-studio`), created only after `gecko-server` `v0` commits a versioned `openapi.json` contract.

```text
gecko/ (pure Rust workspace)
├── core/                        # Domain-agnostic engine + mem-gecko + semantic-index + js-sandbox
├── extensions/                  # cyber-gecko (depends ONLY on gecko-extension-api)
│
├── gecko-runtime/   (Stage 1)   # Assembler library: config, optional orchestrator, doctor,
│                                # lazy extension wiring, Observer events, two-level
│                                # GeckoRuntime + Database API, typed DTOs & ErrorEnvelope,
│                                # and (Stage 2) read models + .hnsw lock
├── gecko-bin/       (Stage 1)   # Thin CLI (`clap` + Observer terminal rendering + `--json`)
├── gecko-mcp/       (Stage 2)   # Thin stdio MCP server over gecko-runtime (2nd consumer)
└── gecko-server/    (Stage 3)   # Thin axum HTTP/SSE server (`v0`) + committed `openapi.json`

gecko-studio/ (Stage 4 — separate repo, created once `openapi.json` v0 exists)
├── web/                         # React + TS + Vite SPA generated from `openapi.json`
└── desktop/         (Deferred)  # Optional Tauri v2 sidecar spawning `gecko-server`
```

## 2. Four-Stage Delivery Plan (One Ledger Row & PR per Stage)

Only **Stage 1** enters `OWED-WORK-LEDGER.md` when Stage 1 begins (following the ledger’s rule that rows are added only when their trigger ships). Stages 2–4 are recorded here as roadmap context and enter the ledger when each stage starts.

| Stage | Crate / Repo | Core Scope | Proving Consumer / Gate |
| --- | --- | --- | --- |
| **Stage 1 (This Spec)** | `gecko-runtime` + `gecko-bin` + minimal `gecko-engine` touches (`gecko`) | Extract Assembler orchestration out of `gecko-bin` into `gecko-runtime`; two-level `GeckoRuntime` + `Database` API with `Observer` event sink; split `DbError` + structured `RuntimeError` → `ErrorEnvelope`; validated `[identity] actor`; global CLI `--json` with shared DTOs. | `gecko --json <cmd>` round-trip & DTO snapshot tests + all existing CLI/integration tests green + CI `model-bump-gate` updated + candle-free CI guard. |
| **Stage 2** | `gecko-runtime` + `gecko-engine` + `gecko-mcp` (`gecko`) | New TypeDB read-model layer attached to `Database` (ATT&CK matrix, detections, STIX neighborhood, visible-and-current `blast_radius`, belief list/cards/provenance, discrete as-of timeline, run audit page, O3/O7 concept read model, per-DB watermark); `<db>.hnsw.lock` + lazy watermark-triggered `reconcile_index()`; shared `SandboxPool` on `GeckoRuntime` + host stderr pipe in `wasm_executor.rs` for playbook `console.log`; thin stdio `gecko-mcp` server. | Live AI agent (MCP) recalls, derives, and runs cyber detection analysis; concurrent CLI + MCP test proves zero `.hnsw` clobbering. |
| **Stage 3** | `gecko-server` (`gecko`) | Thin `axum` HTTP + SSE server (`v0`, reusing `Observer` for SSE and Stage 1 DTOs with a feature-gated schema derive for OpenAPI): mandatory localhost bearer token, `Host`/`Origin` checks, `allowed_roots` for disk sync, TypeDB read-transaction TypeQL (marked admin), generic `POST /api/v0/db/{db}/ext/{ext}/{func}`, slash-safe `?id=...` routes, committed `openapi.json` with CI drift test. | HTTP integration + security tests + `openapi.json` drift test. |
| **Stage 4** | `gecko-studio` (new repo) | Cyber Walkthrough vertical slice (ATT&CK Matrix with Human-Verified vs. AI-Proposed distinction & non-color channels, Interactive Graph Explorer with vector node icons + node/edge tooltips, Missing Logs ROI planner, Detection Rules Workbench, Evidence & Impact Trace drawer, Impact Preview withdraw modal, Activity Log, History Snapshot read-only mode). | Reproduces `the_readme_walkthrough_runs` end-to-end in the browser against `gecko-server`. |

## 3. Locked-In Cross-Cutting Decisions

1. **Actor Identity:** Default `"system"` + optional `[identity] actor` in `gecko.toml`, parsed into a validated `ActorName` newtype (trimmed, non-empty, no control characters, length cap). Both CLI and future servers read the same host config so private beliefs stay visible across CLI and UI. Never accept a write actor from an HTTP header; any future UI actor switcher is strictly a read-only `"View as"` visibility debugger.
2. **Provenance for Direct Writes (UI / MCP):** Call shared runtime/extension validation and write functions directly with existing `ProvenanceSource::Manual` (`core/gecko-extension-api/src/provenance.rs:38`) for UI clicks (and `ProvenanceSource::Tool { name }` for MCP). Never synthesize fake playbooks. Playbook execution keeps `ProvenanceSource::ExecutableDoc { concept_id }`.
3. **`.hnsw` Ownership Across Concurrent Processes (Stage 2):** Long-lived servers (`gecko-mcp` / `gecko-server`) hold an exclusive non-blocking persist lock (`<db>.hnsw.lock`). Concurrent CLI runs still commit authoritatively to TypeDB and skip `.hnsw` persist when the lock is held (Invariant 8); the server checks a cheap per-DB watermark before `recall` and runs `MemWriter::reconcile_index()` only on delta.
4. **Security on Localhost (Stage 3):** Mandatory bearer token even on `127.0.0.1`, `Host` + `Origin` checks, configured `allowed_roots` for disk sync, read-only TypeQL enforced strictly by opening a TypeDB read transaction (marked admin because it bypasses `visible-to`), and visible-and-current filtering (`tql::visible_blast_radius_read`) on blast-radius previews.
5. **Deferrals:** Tauri v2 desktop sidecar and multi-tenant SaaS are explicitly deferred until `gecko-server` `v0` and Stage 4 are proven. Deferred memory types (`M1` `pivot`, `M2` `prediction-resolution`, `M3-r` `resolution`) remain out of scope. Files on disk stay authoritative in alpha (no in-app editing of `sensors.yaml` or OKF Markdown).
6. **UX & Brand Direction:** Practitioner-first copy with progressive disclosure of GECKO primitives; Chromatic Gecko 3-stop logo palette (Core Verdigris Teal, Cyber Tactical Ice-Cyan, Mem Archival Slate-Indigo, plus Finance/Governance/Intel/Bio); system-following Light (*Field Notes*) / Dark (*Instrument Night*) with per-view density.

---

# Part II — Stage 1 Detailed Design: `gecko-runtime` + CLI `--json`

## 4. Intent

Extract the Assembler and operational orchestration out of `gecko-bin` (~1,640 lines in `main.rs`, plus `config.rs`, `doctor.rs`, `orchestrator.rs`) into a pure-Rust library crate **`gecko-runtime`** built cleanly for both the CLI today and long-lived servers (MCP, HTTP/SSE) next, and prove the extraction immediately with a global `--json` flag on `gecko-bin` backed by shared DTOs and a typed `ErrorEnvelope`.

Done when:
- `gecko-runtime` compiles cleanly as a workspace library crate with **zero `clap` dependency** and `#![deny(clippy::print_stdout, clippy::print_stderr)]` enforced by CI;
- `GeckoRuntime` (server-level ops) and `Database` (DB-scoped ops via `rt.database(name)`) keep database defaulting strictly in `gecko-bin`, cache assembled extensions lazily behind a `OnceCell`, and emit live progress/warnings via `Observer`;
- `DbError::Connection` is split into `Unreachable`, `Auth`, `ConnectionConfig`, `ReservedDatabase`, and `Admin`, `looks_like_connection_failure` is removed, and `RuntimeError` classifies strictly by `#[from]`/typed match with preserved `#[source]` chains and structured `ErrorEnvelope { code, field, message, details }`;
- `gecko-bin` is a thin CLI wrapper over `gecko-runtime` with zero behavior change in default human-text mode (preserving incremental output, pre-sync warnings on failure, and orchestrator stdout lines);
- every CLI command supports `--json` returning a single JSON object on stdout (including wrapped `doctor --json` `{ "ok", "checks" }` and nested `execution` on `run --json` with no top-level `"error"` key collision), and structured `{"error": ...}` on failure;
- `[identity] actor` is validated via `ActorName` in `gecko.toml`, stamped into `RunContext` in `run_playbook`, and its `visible-to` visibility effect is documented;
- `.github/workflows/ci.yml`’s `model-bump-gate` is updated to diff `gecko-runtime/src/config.rs`, and all existing Tier 1 + Tier 2 tests, clippy gates, `scripts/check-extension-deps.sh`, and CI’s candle-free guard remain green.

## 5. Goals, Non-Goals, Anti-Goals

- **Goals:**
  - Single Assembler library shared by `gecko-bin` today and `gecko-mcp` / `gecko-server` next, with outcome DTOs designed as the canonical MCP and HTTP payload shapes.
  - Zero behavior change for default (human-text) CLI output, ordering, warnings, and exit codes across every existing command.
  - Machine-readable `--json` output for every CLI command (every success and error response is a single JSON object on stdout with no key collisions).
  - Structured, typed `RuntimeError` → `ErrorEnvelope { code, field, message, details }` with preserved Rust `#[source]` chains and zero substring heuristics.
- **Non-goals (explicitly Stage 2+):**
  - New TypeDB read-model queries (ATT&CK matrix, belief listing, provenance DAG, run audit page, visible blast-radius preview, watermark).
  - `.hnsw` cross-process persist lock (`<db>.hnsw.lock`).
  - Long-lived `SandboxPool` caching across calls or host stderr pipe in `wasm_executor.rs` for playbook `console.log`.
  - Any MCP or HTTP server crate.
  - Any schema changes or TypeDB migrations.
- **Anti-goals:**
  - Pulling `candle` into `--no-default-features` workspace builds.
  - Forcing `ureq`/`tar`/`zip`/`libc` (orchestrator dependencies) onto slim library consumers that disable the `orchestrate` feature.
  - Eagerly assembling extensions or connecting to TypeDB at `GeckoRuntime::new` time (a typo in `[extensions] enabled` must still never break `up`, `down`, `databases`, `drop`, `query`, `status`, or `model fetch`, per `CLAUDE.md`).
  - Silently defaulting a database to `"gecko"` inside `gecko-runtime` (defaulting belongs only in `gecko-bin`).
  - Breaking `gecko doctor --quiet` or `scripts/setup.sh`.

## 6. Design Choices & Approaches Weighed

### Choice 1 — Crate Layout & Features: Sibling `gecko-runtime/` Crate *(vs. `lib.rs` inside `gecko-bin`)*
- **Chosen (1A):** Add a sibling workspace crate `gecko-runtime/` at the workspace root, listed in both `workspace.members` and `workspace.default-members` in `Cargo.toml`.
  - `gecko-runtime` has **no `clap` dependency** and enforces `#![deny(clippy::print_stdout, clippy::print_stderr)]` in `src/lib.rs` (enforced by CI’s `-D warnings`, replacing any brittle source-grep test).
  - Features on `gecko-runtime`:
    - `default = ["orchestrate"]` (so default workspace checks compile the orchestrator, while slim consumers can pass `default-features = false` to drop `ureq`, `tar`, `flate2`, `zip`, and `libc`)
    - `orchestrate = ["dep:ureq", "dep:tar", "dep:flate2", "dep:zip", "dep:libc"]` *(note: `libc = { version = "0.2", optional = true }` lives under `[dependencies]` rather than `[target.'cfg(unix)'.dependencies]`, since Cargo forbids `optional = true` on target-specific dependencies; its usage remains `#[cfg(unix)]`)*
    - `cyber = ["dep:cyber-gecko"]`
    - `real-embedder = ["gecko-semantic-index/real-embedder"]`
    - *(No `integration-model` feature on `gecko-runtime` — Tier-3 model tests stay in `gecko-bin` / `gecko-semantic-index`.)*
  - `gecko-bin/Cargo.toml` keeps its exact existing feature names and defaults (`default = ["cyber", "real-embedder"]`), depends on `gecko-runtime` (with `orchestrate` enabled), keeps `cyber-gecko = { optional = true }` in `[dependencies]` (`cyber = ["gecko-runtime/cyber", "dep:cyber-gecko"]`, because Cargo forbids optional `[dev-dependencies]` and `gecko-bin/tests/*` imports `cyber-gecko` directly under `#[cfg(feature = "cyber")]`), and keeps the engine/driver crates needed by `gecko-bin/tests/*` in `[dev-dependencies]`.
  - **CI impact verified:**
    - `scripts/check-extension-deps.sh` checks only crates under `extensions/`.
    - `.github/workflows/ci.yml:150` runs `cargo tree --workspace --exclude js-sandbox --no-default-features | grep -qi candle`; because `gecko-runtime` does not include `real-embedder` in `default`, `--no-default-features` stays 100% candle-free.
    - `.github/workflows/ci.yml:50` (`model-bump-gate`) currently diffs `gecko-bin/src/config.rs`; Stage 1 updates it (and its comment on line 27) to a rename-aware diff (`git diff -M -U10 "$BASE_SHA" "$HEAD_SHA" -- gecko-bin/src/config.rs gecko-runtime/src/config.rs`) so the Stage 1 move PR does not false-positive on the unchanged `DEFAULT_MODEL_ID` lines while future bumps in `gecko-runtime/src/config.rs` remain gated.
- **Rejected (1B — `gecko-bin/src/lib.rs`):** Forces future `gecko-mcp` and `gecko-server` to depend on `gecko-bin` (pulling in `clap` and CLI-only dependencies) and creates later rename churn.

### Choice 2 — Two-Level Service API + `Observer` Event Sink *(vs. flat `GeckoRuntime` with `Option<&str>` database)*
- **Chosen (2A):**
  - **Server level (`GeckoRuntime`):** Holds `Arc<RuntimeInner>` (config, `ConnectionOpts`, lazy `OnceCell<Arc<[Box<dyn GeckoExtension>]>>` initialized only when an op needs extensions — derefs directly to `&[Box<dyn GeckoExtension>]` for `BeliefEdgeRegistry::from_extensions` with zero `mem-gecko` changes) plus `observer: Arc<dyn Observer>` (defaults to `NoopObserver`). Construction (`GeckoRuntime::new(cfg, conn)`) does **no I/O, no DB connection, and no extension assembly**.
    - Server-level methods: `up()`, `down()`, `databases()`, `drop_database(name)`, `model_fetch(...)`.
    - Scoping methods: `rt.with_observer(obs: Arc<dyn Observer>) -> Self` (cheap `Arc::clone`, safe for concurrent SSE streams in Stage 3) and `rt.database(name: impl Into<String>) -> Database`.
  - **Database level (`Database`):** Holds `Arc<RuntimeInner>`, explicit `name: String`, and `observer: Arc<dyn Observer>`.
    - DB-scoped methods: `schema_init(...)`, `sync_okf(...)`, `sync_stix(...)`, `sync_sensors(...)`, `status()`, `query(...)`, `query_stream(...)`, `run_playbook(...)`.
    - Each operation shares a single driver/router connection (`sync_sensors` passes `&mut TypeDbRouter` into `sync_manifest`; `run_playbook` grabs `GraphHandle` via `RouterGraphStore::from_handle(db.graph_handle().await?)` so `pipeline::execute_playbook` and the host bridge share one `Arc<TypeDBDriver>` with zero mutex deadlock).
    - Defaulting `--database` to `"gecko"` (or deriving it from a bundle path via `gecko_runtime::bundle_name(path)`) stays strictly in `gecko-bin`; library/server callers always name a database explicitly.
    - Stage 2 attaches per-DB index handles, watermarks, read models, and a shared `SandboxPool` on `RuntimeInner`/`Database` with zero signature churn.
  - **Live Progress & Warnings (`Observer`):**
    ```rust
    pub trait Observer: Send + Sync {
        fn event(&self, event: RuntimeEvent);
    }
    ```
    - `RuntimeEvent` emits structured milestones and warnings as they happen (e.g., `BringingUpTypeDb`, `DownloadingTypeDb`, `ParsingBundle`, `BundleConceptsFound`, `BundleWarning`, `SyncCompleted`, `SensorNotice`, `FetchingModel`, `IndexRemoved`, `IndexWarning`).
    - In default human-text mode, `gecko-bin` attaches `CliObserver` and prints today’s exact lines to their exact streams in today’s exact order — including `BundleWarning` to **stdout** before a failing sync, `IndexWarning` to **stderr** on `drop`, `Fetching model…` before a 1.3 GB download, and orchestrator download progress on stdout.
    - In `--json` mode, `gecko-bin` keeps `NoopObserver` so stdout carries only the final JSON object (while warnings/notices are still returned inside the outcome DTO).
    - In Stage 3, `gecko-server` attaches an SSE `Observer` per request using `with_observer`.
  - **Config-less standalone operations:**
    - `init_config(path: &Path) -> Result<InitOutcome, RuntimeError>` (async via `spawn_blocking`, atomic `OpenOptions::create_new` so it has no `exists()`-then-`write()` race).
    - `bundle_name(path: &Path) -> Result<String, RuntimeError>` (async via `spawn_blocking`, so `gecko-bin` can derive default DB names for `schema-init [bundle]` and `sync <bundle>` while mapping bad paths to `RuntimeError` / `ErrorEnvelope`).
    - `doctor::run(opts: &DoctorOpts) -> DoctorReport` (leniently loads broken/missing `gecko.toml`, never fails to report).
- **Rejected (2B — flat `GeckoRuntime` taking `database: Option<&str>`):** Silently defaults to the reserved `"gecko"` database in servers, loses incremental progress/warning ordering on long or failing operations, and rebuilds extensions/routers on every call.

### Choice 3 — Typed Error Model: Split `DbError` + `RuntimeError` with `#[source]` + `ErrorCode` Enum *(vs. stringly typed variants & substring heuristics)*
- **Chosen (3A):**
  - **Fix the root cause in `core/gecko-engine/src/db/router.rs`:** Split `DbError::Connection(String)` into:
    - `DbError::Unreachable(String)` — the server could not be reached (the driver's connection-refused / connection-failed errors in `connect()`)
    - `DbError::Auth(String)` — the server was reached and refused the credentials
    - `DbError::ConnectionConfig(String)` — unusable connection settings: malformed address, unreadable CA certificate, TLS/encryption mismatch
    - `DbError::ReservedDatabase { name: String }` — `delete_database("gecko")` (`router.rs:309`)
    - `DbError::Admin(String)` — other database management errors (`list_databases`, `create`, `delete`), and the fallback for any other connect-time driver error
    - `connect()` classifies by matching the driver's typed `typedb_driver::Error::Connection(..)` variants, never message text, so only `Unreachable` can earn the `gecko up` hint.
    - *(Eliminates the current bug where `gecko drop gecko` in orchestrated mode matches `"connection"` in `looks_like_connection_failure` and suggests `gecko up`.)*
  - **`RuntimeError` in `gecko-runtime/src/error.rs`:** Preserves `#[source]` chains (`DbError`, `PipelineError`, `RegistryError`, `std::io::Error`, etc.) and classifies strictly by `#[from]` / typed match — **zero substring matching**. `looks_like_connection_failure` is deleted.
  - **`ErrorEnvelope`:**
    ```rust
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
    #[non_exhaustive]
    pub enum ErrorCode {
        InvalidInput,
        ConfigError,
        NotFound,
        DatabaseNotFound,
        ReservedDatabase,
        ConceptRetired,
        NotExecutable,
        ConceptIdCollision,
        BeliefTierWrite,
        TypeChangeReferenced,
        TypeChangeShared,
        InvalidTimeout,
        SchemaError,
        TypedbUnreachable,
        TypedbAuthFailed,
        TypedbConnectionConfig,
        OrchestratorError,
        QueryError,
        StorageError,
        IoError,
        Internal,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct ErrorEnvelope {
        pub code: ErrorCode,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub field: Option<String>,
        pub message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub details: Option<serde_json::Value>,
    }
    ```
    - `code` is a `#[non_exhaustive]` serde enum (round-trip deserializable, exhaustively mappable to CLI exit codes and Stage 3 HTTP status codes).
    - `RuntimeError::Config { field: Option<String>, .. }` owns all `gecko.toml` / config validation errors (including `field: Some("identity.actor")`); `RuntimeError::InvalidInput` is reserved strictly for per-call inputs (`--args`, `--bundle-name`, `sensors.yaml`, etc.).
    - `details` carries structured payloads that callers otherwise lose (`BeliefTierWrite.changes`, `ConceptIdCollision.ids`, `TypeChangeReferenced`/`TypeChangeShared` triples, `InvalidTimeout` bounds, `ConceptRetired.since`, `TypeDbUnreachable.orchestrated_hint`).
- **Rejected (3B — `{ message: String }` variants + `&'static str` code + substring heuristics):** Drops source chains and structured error payloads, cannot deserialize `ErrorEnvelope`, and freezes the `drop gecko` false-hint bug into a public error code.

### Choice 4 — CLI `--json` Contract, Shared DTOs & Validated `ActorName`
- **Chosen (4A):**
  - Promote `--json` from `Commands::Doctor` (`gecko-bin/src/main.rs:187`) to a `global = true` flag on `Cli`. Both `gecko doctor --json` and `gecko --json doctor` parse identically.
  - **Consistent JSON object envelope on every command (including `doctor`):**
    - Wrap `gecko doctor --json` as `{ "ok": bool, "checks": [...] }`. Verified nothing in the repo parses the raw array (`scripts/setup.sh` uses `doctor --quiet`), and `0.1.0` is the cheapest point to align it with every other `--json` command.
    - Fix the `"error"` key collision on `RunOutcome` by nesting sandbox execution under `"execution": { "success", "output", "duration_ms", "failure" }` (where `failure` is `{ "kind", "message" }`, omitted on success) and dropping dead `handle_id` and historical `engine: "quickjs"`. A consumer checking `.error` now unambiguously identifies an `ErrorEnvelope`.
    - Error JSON goes to **stdout** (`{"error": { ... }}`) so `gecko --json ... | jq` always reads exactly one JSON object from stdout. Document explicitly that `clap` argument-parsing errors (exit code `2`) and panics sit outside this single-JSON-document guarantee.
    - Every outcome DTO derives `Serialize, Deserialize`, is co-located with its operation in `ops/*.rs` (not a monolithic `types.rs`), is snapshot-tested, and is the canonical DTO reused by Stage 2 MCP and Stage 3 HTTP (Stage 3 will add a feature-gated schema derive for OpenAPI generation).
  - **Validated `ActorName` newtype for `[identity] actor`:**
    ```toml
    [identity]
    actor = "system"
    ```
    - Open-ended naming (so `"system"`, `"human:eddie"`, `"agent:ci"` all work) validated at config deserialization via `ActorName`: trimmed, non-empty, no control characters (`!c.is_control()`), max 128 chars. Invalid config returns `RuntimeError::Config { field: Some("identity.actor"), .. }`.
    - **Documented visibility caveat (verified in `core/mem-gecko/schema/mem_functions.tql:83-100`):** `private` (and unset-visibility) beliefs are visible *only* to their owning `agent`. Changing `[identity] actor` from `"system"` to another actor hides private beliefs previously written as `"system"`. Document this in `default_gecko_toml()`, CLI/config docs, and `docs/refactor/KNOWN-LIMITATIONS.md`.

---

## 7. Detailed Crate & Module Design

### 7.1 `gecko-runtime` Module Layout

```text
gecko-runtime/
├── Cargo.toml            # default = ["orchestrate"]; optional cyber, real-embedder; zero clap
└── src/
    ├── lib.rs            # #![deny(clippy::print_stdout, clippy::print_stderr)]
    │                     # ConnectionOpts (redacted Debug), GeckoRuntime, Database, re-exports
    ├── observer.rs       # Observer trait, NoopObserver, RuntimeEvent enum
    ├── error.rs          # RuntimeError (with #[source]), ErrorCode, ErrorEnvelope
    ├── config.rs         # GeckoConfig, IdentityConfig, ActorName, build_extensions, check_extension_schemas
    ├── config/
    │   └── paths.rs      # cache_dir, model_path, index_dir, index_file (moved from gecko-bin)
    ├── orchestrator.rs   # PINNED_TYPEDB (always compiled); up(), down() gated behind #[cfg(feature = "orchestrate")]
    ├── doctor.rs         # DoctorCheck (no clap), Status, CheckResult (owned name: String), DoctorReport, run()
    └── ops/
        ├── mod.rs        # apply_all_schemas, sync_manifest, build_epistemic_writer, build_host_bridge
        ├── lifecycle.rs  # init_config, up, down, databases, drop_database, schema_init, model_fetch + DTOs
        ├── sync.rs       # sync_okf, sync_stix (#[cfg(cyber)]), sync_sensors (#[cfg(cyber)]),
        │                 # stix_collision_guidance + DTOs
        └── exec.rs       # fetch_playbook, stored_timeout, parse_run_args, run_playbook,
                          # status, query, query_stream, ConceptValue + DTOs
```

### 7.2 Minimal Core Engine Touches (`core/gecko-engine`)

All five touches in `core/gecko-engine` are small, strictly typed improvements that avoid lossy workarounds or mutex deadlocks in `gecko-runtime`:

1. **`core/gecko-engine/src/db/router.rs`:**
   - Split `DbError::Connection(String)` into `DbError::Unreachable(String)`, `DbError::Auth(String)`, `DbError::ConnectionConfig(String)`, `DbError::ReservedDatabase { name: String }`, and `DbError::Admin(String)`. Update internal call sites and unit tests in `gecko-engine` / `gecko-bin`.
   - Replace `#[derive(Debug)]` on `DbConfig` (`router.rs:157`) with a manual `fmt::Debug` that prints `password: "[REDACTED]"`.
2. **`core/gecko-engine/src/db/graph_store.rs`:**
   - Add `pub fn from_handle(handle: GraphHandle) -> Self` to `RouterGraphStore` (pre-populating its internal `OnceCell<GraphHandle>`). This lets `Database::run_playbook` grab `let handle = db.graph_handle().await?;` after `fetch_playbook` and share the single `Arc<TypeDBDriver>` between `pipeline::execute_playbook` (`&mut TypeDbRouter`) and the host bridge (`RouterGraphStore`) without ever locking a shared `Mutex<TypeDbRouter>` across `.await`.
3. **`core/gecko-engine/src/db/surface.rs`:**
   - Add `Serialize, Deserialize` to `BeliefTierMeasure` (`#[serde(rename_all = "snake_case")]`) and `BeliefTierChange` so `ErrorEnvelope.details` carries them directly.
4. **`core/gecko-engine/src/syncer/bundle.rs:60`:**
   - Add `Clone, Serialize, Deserialize` to `SyncResult` (reused directly in sync outcome DTOs without duplicating all 9 counters).
5. **`core/gecko-engine/src/sandbox/{engine,wasm_executor,wasm_pool}.rs`:**
   - Add `#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")] pub enum FailureKind { Script, Timeout, OutputLimit, Trap, InvalidOutput, Setup }` and `pub failure_kind: Option<FailureKind>` on `ExecutionResult`.
   - Populate `failure_kind` at every failure branch: `wasm_pool.rs:54-60` (`Setup`), `wasm_executor.rs` (`Setup` at lines 345, 355, 360, 400, 471, 489, 495, 499; `Timeout` at 503; `OutputLimit` at 507; `Trap` at 509), and inside `GuestOutput` (`wasm_executor.rs:149-183`) distinguishing `InvalidOutput` (lines 151–172) from `Script` (lines 174–181).
   - *(Note: scope denials inside `host_call_extension` are returned to the JS guest where the script may catch or rethrow them; we intentionally do not guess `scope_denied` by parsing JS error text.)*

### 7.3 `GeckoRuntime`, `Database`, and `Observer` Signatures

```rust
/// Connection settings with redacted `Debug` output for `password`.
#[derive(Clone)]
pub struct ConnectionOpts {
    pub address: Option<String>,
    pub username: String,
    pub password: String,
    pub tls: TlsMode,
}
// Manual fmt::Debug renders `password: "[REDACTED]"`.

pub trait Observer: Send + Sync {
    fn event(&self, event: RuntimeEvent);
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopObserver;
impl Observer for NoopObserver {
    fn event(&self, _event: RuntimeEvent) {}
}

#[derive(Clone)]
pub struct GeckoRuntime {
    inner: Arc<RuntimeInner>, // cfg, conn, OnceCell<Arc<[Box<dyn GeckoExtension>]>>
    observer: Arc<dyn Observer>,
}

impl GeckoRuntime {
    pub fn new(cfg: GeckoConfig, conn: ConnectionOpts) -> Self;
    pub fn with_observer(&self, observer: Arc<dyn Observer>) -> Self;
    pub fn config(&self) -> &GeckoConfig;
    pub fn effective_address(&self) -> &str;
    pub fn database(&self, name: impl Into<String>) -> Database;

    pub async fn up(&self) -> Result<UpReport, RuntimeError>;
    pub async fn down(&self) -> Result<DownReport, RuntimeError>;
    pub async fn databases(&self) -> Result<DatabasesOutcome, RuntimeError>;
    pub async fn drop_database(&self, database: &str) -> Result<DropOutcome, RuntimeError>;
    pub async fn model_fetch(
        &self,
        model: Option<&str>,
        path: Option<&Path>,
    ) -> Result<ModelFetchOutcome, RuntimeError>;
}

#[derive(Clone)]
pub struct Database {
    inner: Arc<RuntimeInner>,
    name: String,
    observer: Arc<dyn Observer>,
}

impl Database {
    pub fn name(&self) -> &str;
    pub fn with_observer(&self, observer: Arc<dyn Observer>) -> Self;

    pub async fn schema_init(
        &self,
        custom_schema: Option<&Path>,
    ) -> Result<SchemaInitOutcome, RuntimeError>;

    pub async fn sync_okf(&self, bundle_path: &Path) -> Result<SyncOkfOutcome, RuntimeError>;

    #[cfg(feature = "cyber")]
    pub async fn sync_stix(
        &self,
        bundle_path: &Path,
        bundle_name: Option<&str>,
    ) -> Result<SyncStixOutcome, RuntimeError>;

    #[cfg(feature = "cyber")]
    pub async fn sync_sensors(
        &self,
        file: &Path,
        bundle_name: Option<&str>,
    ) -> Result<SyncSensorsOutcome, RuntimeError>;

    pub async fn status(&self) -> Result<StatusOutcome, RuntimeError>;

    /// Bounded query for JSON / MCP / HTTP callers (default cap: 1,000 items; sets `truncated`).
    pub async fn query(&self, tql: &str, opts: QueryOpts) -> Result<QueryOutcome, RuntimeError>;

    /// Streaming query for human CLI output: invokes `on_item` per row/document without buffering.
    /// `limit: None` streams all rows (existing CLI behavior); `Some(n)` stops after `n` items.
    pub async fn query_stream<F>(
        &self,
        tql: &str,
        limit: Option<usize>,
        on_item: F,
    ) -> Result<QueryStreamSummary, RuntimeError>
    where
        F: FnMut(QueryStreamItem) -> Result<(), RuntimeError>;

    pub async fn run_playbook(
        &self,
        concept_id: &str,
        args: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Result<RunOutcome, RuntimeError>;
}
```

### 7.4 Async Hygiene & Engineering Fixes While Moving

- **No blocking calls on the Tokio reactor:** Wrap `fetch::fetch_model` (`ureq` download), `parse_bundle`, `std::fs::canonicalize`, `std::fs::read_to_string` (including STIX/sensors reads), `remove_index_file`, `init_config` file creation, and `orchestrator::ensure_present` (download + tar/zip extraction) in `tokio::task::spawn_blocking`.
- **Atomic `init_config`:** Use `OpenOptions::new().write(true).create_new(true).open(path)` and treat `ErrorKind::AlreadyExists` as `InitOutcome { path, created: false }` instead of `exists()` followed by `write()`.
- **Clean `RunContext` ownership:** Mint `RunContext` (with `ActorId::new(self.inner.cfg.identity.actor.as_str())`) inside `Database::run_playbook` and pass `&RunContext` into `build_host_bridge`, rather than returning a `(callback, run_id, actor)` tuple.
- **No `#[cfg(feature = "orchestrate")]` surprise in `up`/`down`:** When `orchestrate` is disabled and `cfg.typedb.mode == TypedbMode::Orchestrated`, `up()`/`down()` return `RuntimeError::Config { field: Some("typedb.mode"), .. }` explaining that this build was compiled without the `orchestrate` feature.
- **Single driver/router per operation:** `sync_sensors` reuses one `&mut TypeDbRouter` across its database-exists check, `sync_manifest`, and post-sync notices (instead of 3); `run_playbook` grabs `GraphHandle` via `db.graph_handle().await?` after `fetch_playbook` and builds `RouterGraphStore::from_handle(handle)` so `pipeline::execute_playbook` and the host bridge share one `Arc<TypeDBDriver>` with zero mutex deadlock (instead of 2 routers).
- **Lossless `ConceptValue` JSON encoding for `query`:**
  In `Database::query`, each `ConceptRow` is encoded as a `BTreeMap<String, ConceptValue>` (deterministic key order for snapshots; unbound optional columns where `row.get(col) == Ok(None)` are omitted), mapping `typedb_driver::concept::Concept` structurally rather than via lossy `Display`:
  - Entity → `{ "kind": "entity", "type": "<label>", "iid": "<0x hex>" }` (`type` uses `e.type_.map(|t| t.label)` falling back to `"unknown"`)
  - Relation → `{ "kind": "relation", "type": "<label>", "iid": "<0x hex>" }`
  - Attribute → `{ "kind": "attribute", "type": "<label>", "value": <JsonValue> }`
  - Value → `{ "kind": "value", "value": <JsonValue> }`
  - Type → `{ "kind": "type", "category": "entity"|"relation"|"attribute"|"role", "label": "<label>" }`
  - Typed `Value` mapping: `Boolean` → JSON bool; `Integer` → JSON integer; `Double` → JSON number when finite (`serde_json::Number::from_f64`), or string (`"NaN"`/`"Infinity"`/`"-Infinity"`) when non-finite (never `.unwrap()`); `String` / `Decimal` / `Date` / `Datetime` / `DatetimeTZ` / `Duration` → JSON string (preserving exact precision & ISO representation); `Struct` → recursive JSON object (`BTreeMap<String, serde_json::Value>`).
  Meanwhile `query_stream` passes the formatted display strings (`QueryStreamItem`) so human CLI output remains byte-for-byte identical and constant-memory. `QueryOpts { limit: Option<usize> }` defaults to `1_000` rows/documents (`None` = default cap; CLI gains optional `--limit <N>`, honored in both `--json` and streaming human modes).

---

## 8. Typed `RuntimeError` & `ErrorEnvelope` Mapping

Every `RuntimeError` variant preserves its `#[source]` where an underlying error exists and maps deterministically via `.to_envelope()` without substring inspection:

| `RuntimeError` Variant | `ErrorCode` | `field` | `details` Payload | Trigger Examples |
| --- | --- | --- | --- | --- |
| `InvalidInput { field, message }` | `INVALID_INPUT` | `Some(field)` | `None` | Bad `--args` JSON / non-object / >1 MiB; empty `--bundle-name`; invalid `sensors.yaml` or `--bundle-name` regex; `sync-sensors` missing `--database` |
| `Config { field, message, source }` | `CONFIG_ERROR` | `field` | `None` | Unparseable `gecko.toml`; invalid `[identity] actor` (`field: Some("identity.actor")`); unknown/uncompiled extension (`"extensions.enabled"`); unsupported `semantic_index.backend`/`embedder`; `orchestrated` mode without `orchestrate` feature |
| `NotFound { resource, id, message }` | `NOT_FOUND` | `None` | `Some({ resource, id })` | Missing playbook concept; missing bundle/file path |
| `DatabaseNotFound { database }` | `DATABASE_NOT_FOUND` | `Some("database")` | `Some({ database })` | `sync-sensors` targeting a non-existent database *(note: `drop` remains idempotent on absent databases, matching `TypeDbRouter::delete_database` and zero-behavior-change)* |
| `ReservedDatabase { database, source }` | `RESERVED_DATABASE` | `Some("database")` | `Some({ database })` | `DbError::ReservedDatabase` (`gecko drop gecko`) |
| `ConceptRetired { concept_id, since }` | `CONCEPT_RETIRED` | `Some("concept_id")` | `Some({ concept_id, since })` | `gecko run` targeting a concept carrying `retired-at` |
| `NotExecutable { concept_id, message }` | `NOT_EXECUTABLE` | `Some("concept_id")` | `Some({ concept_id })` | `gecko run` targeting a concept with no code block |
| `ConceptIdCollision { bundle, ids, message, source }` | `CONCEPT_ID_COLLISION` | `None` | `Some({ bundle, collisions })` | `DbError::ConceptIdCollision` (preserves `stix_collision_guidance` wording in `message`) |
| `BeliefTierWrite { changes, source }` | `BELIEF_TIER_WRITE` | `None` | `Some({ changes })` | `DbError::BeliefTierWrite` |
| `TypeChangeReferenced { ids, source }` | `TYPE_CHANGE_REFERENCED` | `None` | `Some({ concepts })` | `DbError::TypeChangeReferenced` |
| `TypeChangeShared { ids, source }` | `TYPE_CHANGE_SHARED` | `None` | `Some({ concepts })` | `DbError::TypeChangeShared` |
| `InvalidTimeout { concept_id, value, max, source }` | `INVALID_TIMEOUT` | `Some("timeout_ms")` | `Some({ concept_id, value, max })` | `DbError::InvalidTimeout` |
| `Schema { message, source }` | `SCHEMA_ERROR` | `None` | `None` | `RegistryError`, `DbError::Schema`, migration failure |
| `TypeDbUnreachable { address, orchestrated_hint, source }` | `TYPEDB_UNREACHABLE` | `None` | `Some({ address, orchestrated_hint })` | `DbError::Unreachable`; appends `gecko up` hint iff `TypedbMode::Orchestrated` |
| `TypeDbAuthFailed { address, source }` | `TYPEDB_AUTH_FAILED` | `None` | `Some({ address })` | `DbError::Auth`: the server was reached and refused the credentials (driver `ConnectionError::TokenCredentialInvalid`); never carries the `gecko up` hint |
| `TypeDbConnectionConfig { message, source }` | `TYPEDB_CONNECTION_CONFIG` | `None` | `None` | `DbError::ConnectionConfig`: malformed address, unreadable CA certificate, or a TLS/encryption mismatch with the server; never carries the `gecko up` hint |
| `Orchestrator { message, source }` | `ORCHESTRATOR_ERROR` | `None` | `None` | Managed TypeDB download, extraction, spawn, readiness timeout, or shutdown failure |
| `Query { message, source }` | `QUERY_ERROR` | `None` | `None` | `DbError::Query` |
| `Storage { message, source }` | `STORAGE_ERROR` | `None` | `None` | `DbError::Transaction`, `DbError::Admin`, `EpistemicError` |
| `Io { message, source }` | `IO_ERROR` | `None` | `None` | Filesystem read/write/canonicalize failures, model download failures |
| `Internal { message, source }` | `INTERNAL` | `None` | `None` | `JoinError` from `spawn_blocking`, JSON serialization error, extension `on_init`, `PipelineError::ExecutionFailed` |

---

## 9. CLI `--json` Output Contract & Shared DTOs

### 9.1 Stdout, Stderr, Logging & Exit Codes

| Condition | `--json` OFF (Existing Behavior) | `--json` ON | Exit Code |
| --- | --- | --- | --- |
| Command succeeds | Unchanged human text on stdout (driven by `CliObserver` + final summary) | Single JSON object on stdout; `NoopObserver`; tracing stderr default floor set to `warn` (overridable via `RUST_LOG`) | `0` |
| `gecko run` script fails (`execution.success: false`) | Unchanged (`Execution failed!`, `Error: ...`) | Full `RunOutcome` JSON object on stdout (`execution.success: false`, `execution.failure: { kind, message }`) | `1` |
| `gecko doctor` has a `Fail` check | Unchanged aligned `✓/⚠/✗` lines | `{ "ok": false, "checks": [...] }` on stdout | `1` |
| `gecko doctor --quiet` | Unchanged (no output) | No output (`--quiet` wins over `--json`, preserving `setup.sh`) | `0` or `1` |
| Any `RuntimeError` | Unchanged `tracing::error!("{err}")` on stderr *(prints `RuntimeError`'s formatted message without walking `.source()` onto STIX collision guidance, preserving `multi_bundle_test.rs:681` and all existing CLI error substrings)* | `{"error": {"code": "...", "field": ..., "message": "...", "details": ...}}` on **stdout** (no duplicate error log on stderr) | `1` |
| `clap` CLI usage/parse error or Rust panic | Standard `clap`/panic message on stderr | Outside the single-JSON-document guarantee (standard `clap` stderr + exit `2`, or panic) | `2` / `101` |

*Why error JSON goes to stdout under `--json`:* `gecko` routes all `tracing` logs to stderr (`gecko-bin/src/main.rs:233`). Keeping both success and error JSON objects on stdout (with zero key collision now that `RunOutcome` nests `execution.failure`) guarantees `gecko --json ... | jq` always receives one valid JSON object on stdout. Tests do not assert empty stderr under `--json` because legitimate runtime warnings may still log to stderr at `warn` level.

### 9.2 Per-Command JSON Shapes (Shared with Stage 2 MCP & Stage 3 HTTP)

Every DTO derives `Serialize, Deserialize` and lives alongside its operation in `gecko-runtime/src/ops/*.rs` (or `doctor.rs`).

| Command | DTO & JSON Shape (all fields `snake_case`) |
| --- | --- |
| `init` | `InitOutcome`: `{ "path": "gecko.toml", "created": true \| false }` |
| `up` | `UpReport`: `{ "mode": "orchestrated" \| "compose" \| "external", "address": "...", "pinned_version": "3.15.0", "outcome": "already_running" \| "started" \| "external_managed", "pid": 12345?, "guidance": "..."? }` |
| `down` | `DownReport`: `{ "mode": "...", "address": "...", "outcome": "not_running" \| "stopped" \| "external_managed", "pid": 12345?, "graceful": true?, "guidance": "..."? }` |
| `schema-init` | `SchemaInitOutcome`: `{ "database": "...", "extensions": ["mem-gecko", "cyber-gecko"] }` |
| `sync <bundle>` | `SyncOkfOutcome`: `{ "database": "...", "bundle_name": "...", "concepts_found": N, "warnings": [...], "result": { /* SyncResult */ } }` |
| `sync-stix <file>` | `SyncStixOutcome`: `{ "database": "...", "bundle_name": "...", "concepts_found": N, "typed_relations": N, "analytic_requirements": N, "result": { /* SyncResult */ } }` |
| `sync-sensors <file>` | `SyncSensorsOutcome`: `{ "database": "...", "bundle_name": "...", "sensors_found": N, "result": { /* SyncResult */ }, "notices": [...] }` |
| `status` | `StatusOutcome`: `{ "database": "...", "bundles": [{ "name": "...", "path": "..."? }] }` *(schema `bundle owns bundle-path @card(0..1)` → `path: Option<String>`)* |
| `query <tql> [--limit N]` | `QueryOutcome`: `{ "database": "...", "kind": "documents", "documents": [...], "truncated": false }` or `{ "database": "...", "kind": "rows", "rows": [{ "col": /* ConceptValue */ }], "truncated": false }` or `{ "database": "...", "kind": "ok", "truncated": false }` |
| `run <id> [--args]` | `RunOutcome`: `{ "database": "...", "run_id": "...", "actor": "...", "concept_id": "...", "extensions": [...], "execution": { "success": true \| false, "output": ..., "duration_ms": N, "failure": { "kind": "script" \| "timeout" \| "output_limit" \| "trap" \| "invalid_output" \| "setup", "message": "..." }? } }` |
| `databases` | `DatabasesOutcome`: `{ "databases": ["..."] }` |
| `drop <db>` | `DropOutcome`: `{ "database": "...", "index_removed": true \| false, "warnings": [...] }` |
| `model fetch` | `ModelFetchOutcome`: `{ "model_id": "...", "dest": "...", "source": "...", "outcome": "cache_hit" \| "downloaded", "files": [...] }` |
| `doctor` | `DoctorReport`: `{ "ok": true \| false, "checks": [{ "name": "...", "status": "ok" \| "warn" \| "fail", "detail": "...", "fix": "..."? }] }` |

---

## 10. File Anchors & Migration Notes

- **Moved from `gecko-bin/src/` → `gecko-runtime/src/`:**
  - `gecko-bin/src/config.rs` + `gecko-bin/src/config/paths.rs` → `gecko-runtime/src/config.rs` + `gecko-runtime/src/config/paths.rs` (adding `IdentityConfig` + `ActorName`).
  - `gecko-bin/src/orchestrator.rs` → `gecko-runtime/src/orchestrator.rs` (`PINNED_TYPEDB` always compiled; `up()`/`down()` gated behind `#[cfg(feature = "orchestrate")]`; download prints converted to `RuntimeEvent::DownloadingTypeDb` via `Observer`; blocking download/extract run inside `spawn_blocking`).
  - `gecko-bin/src/doctor.rs` → `gecko-runtime/src/doctor.rs` (dropping `clap::ValueEnum` from `gecko_runtime::doctor::DoctorCheck`; `CheckResult.name` changed from `&'static str` to `String` + `Deserialize` derived on `Status`/`CheckResult`; `DoctorReport` gains `ok: bool`; `gecko-bin` maps its CLI `DoctorCheckArg` cleanly).
  - Business logic in `gecko-bin/src/main.rs` (`apply_all_schemas`, `sync_manifest`, `build_epistemic_writer`, `fetch_playbook`, `stored_timeout`, `build_host_bridge`, `parse_run_args`, `stix_collision_guidance`, `remove_index_file`, and command handlers) → `gecko-runtime/src/ops/*`.
- **Core engine edits (`core/gecko-engine`):**
  - `src/db/router.rs`: split `DbError::Connection` into `Unreachable` / `Auth` / `ConnectionConfig` / `ReservedDatabase` / `Admin`; redact `DbConfig::password` in `Debug`.
  - `src/db/graph_store.rs`: add `RouterGraphStore::from_handle(handle: GraphHandle) -> Self` to avoid mutex deadlock in `run_playbook`.
  - `src/db/surface.rs`: derive `Serialize, Deserialize` on `BeliefTierMeasure` & `BeliefTierChange`.
  - `src/syncer/bundle.rs`: derive `Clone, Serialize, Deserialize` on `SyncResult`.
  - `src/sandbox/{engine,wasm_executor,wasm_pool}.rs`: add `FailureKind` + `ExecutionResult::failure_kind` (and `GuestOutput::failure_kind`).
- **CI & Docs updates:**
  - `.github/workflows/ci.yml`: update `model-bump-gate` (lines 27 & 50) to `git diff -M -U10 "$BASE_SHA" "$HEAD_SHA" -- gecko-bin/src/config.rs gecko-runtime/src/config.rs` so the Stage 1 rename PR doesn't false-positive while future bumps in `gecko-runtime/src/config.rs` remain gated.
  - `default_gecko_toml()`: add the documented `# [identity]` / `# actor = "system"` block with the `visible-to` private-belief visibility note (keeping `documented_config_snippets_are_accepted` green).
  - `docs/refactor/KNOWN-LIMITATIONS.md`: note that changing `[identity] actor` hides previously written `private` beliefs owned by the prior actor.
  - `docs/refactor/OWED-WORK-LEDGER.md`: add a single row for Stage 1 when execution begins.
- **Moved unit tests & unchanged integration tests:**
  - Unit tests inside `config.rs`, `config/paths.rs`, `doctor.rs`, `orchestrator.rs`, and `main.rs` (`stored_timeout_*`, `run_args_*`, `apply_all_schemas_*`, `stix_collision_guidance_*`, `cyber_bridge_*`) move alongside their code into `gecko-runtime`.
  - All existing `gecko-bin/tests/` integration tests continue invoking the `gecko` binary with identical default human-text output and exit codes.

---

## 11. Test Plan (TDD)

1. **Core engine unit tests (`gecko-engine` — Tier 1):**
   - `db_config_debug_redacts_password` (asserts plaintext password never appears in `format!("{cfg:?}")`).
   - `delete_reserved_database_returns_reserved_database_variant` (verifies `DbError::ReservedDatabase`, not `Unreachable`).
   - `wasm_executor_populates_failure_kind` (script failure, timeout, invalid output).
2. **Runtime unit & snapshot tests (`gecko-runtime` — serviceless, Tier 1):**
   - `actor_name_validation` (defaults to `"system"`; accepts `"human:eddie"`, `"agent:ci"`; trims whitespace; rejects empty, whitespace-only, control characters, and >128 chars with `RuntimeError::Config { field: Some("identity.actor"), .. }`).
   - `connection_opts_debug_redacts_password`.
   - `error_envelope_maps_every_runtime_error_variant` (verifies `ErrorCode` round-trip serde, `field`, `details` structure for `ConceptIdCollision`/`BeliefTierWrite`/`TypeChangeReferenced`/`TypeChangeShared`/`InvalidTimeout`/`TypeDbUnreachable`, and that `ReservedDatabase` never gets the `gecko up` hint).
   - `parse_run_args` returns `RuntimeError::InvalidInput { field: Some("args"), .. }` on non-object, bad JSON, and >1 MiB.
   - `init_config_is_atomic_and_idempotent` (`created: true` then `created: false`, never clobbers).
   - `observer_receives_pre_sync_warnings_before_error` (proves `Observer` delivers warnings even when a subsequent step fails).
   - `lazy_extensions_cached_in_once_cell` (server-level ops never assemble extensions; repeated DB ops assemble once).
   - `dto_serde_roundtrip_and_shape_snapshots` (every outcome DTO + `ErrorEnvelope` serializes, deserializes, and matches pinned JSON shape — explicitly asserting `RunOutcome` has no top-level `"error"` key).
   - `concept_value_json_encoding` (lossless structured JSON for entity/relation/attribute/value/type).
   - All existing unit tests moved from `gecko-bin`.
   - Print guard enforced at compile time by `#![deny(clippy::print_stdout, clippy::print_stderr)]` in `gecko-runtime/src/lib.rs`.
3. **CLI `--json` tests (`gecko-bin/tests/cli_json_test.rs` — Tier 1 + Tier 2):**
   - Serviceless: `gecko init --json` (`created: true` then `false`), `gecko doctor --json` and `gecko --json doctor` both emit `{ "ok": ..., "checks": [...] }`, `gecko doctor --quiet --json` stays silent, `gecko --json run x --args '[]'` emits `{"error":{"code":"INVALID_INPUT","field":"args",...}}` on stdout with exit code `1`.
   - Live TypeDB (throwaway DB): `schema-init --json`, `sync sample-bundle --json` (verifying `SyncResult` fields and `warnings`), `status --json`, `databases --json`, `query --json` (both `documents` and structured `rows` + `--limit` truncation), `run playbooks/hello_js --json` (verifying `run_id`, `actor`, `execution.success: true`, `execution.output`, no top-level `"error"`), failed playbook `run --json` (verifying `execution.success: false`, `execution.failure.kind`, non-zero exit), `[identity] actor = "human:eddie"` stamped into `run --json` and persisted on the `agent` node in TypeDB, `drop gecko --json` returning `RESERVED_DATABASE` (not `TYPEDB_UNREACHABLE`), `drop <throwaway> --json`, and (`#[cfg(feature = "cyber")]`) `sync-stix --json` + `sync-sensors --json`.
4. **Gates (each checked by its own exit code, never piped to `tail`/`head`):**
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`
   - `cargo clippy --workspace --exclude js-sandbox --no-default-features --features cyber --all-targets -- -D warnings`
   - `cargo clippy -p gecko-runtime --no-default-features --all-targets -- -D warnings` *(verifies `--no-default-features` without `orchestrate` compiles cleanly)*
   - `./scripts/check-extension-deps.sh`
   - `cargo tree --workspace --exclude js-sandbox --no-default-features` checked for zero `candle` *(matches `.github/workflows/ci.yml:150`)*
   - `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`
