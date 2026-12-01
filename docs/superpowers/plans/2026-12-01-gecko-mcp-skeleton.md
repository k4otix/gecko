# N19 `gecko-mcp` Skeleton Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A stdio MCP server, `gecko-mcp`, bound at startup to one database, exposing `status`, `run`, and the opt-in `query` and `sync` over `gecko-runtime`, plus a test proving a CLI run and an MCP session never overwrite one `.hnsw` file.

**Architecture:** A new workspace crate `gecko-mcp`. Its transport-free `lib.rs` holds a `GeckoMcp` handler over a `gecko_runtime::Database` (never a `GeckoRuntime`), an `rmcp` tool router filtered by a `ToolPolicy`, one result/error adapter, and startup validation. A thin `main.rs` (feature `stdio`) parses flags, validates config and serves over stdio. The one runtime change is a pure resolver that reports which source decides each configured path.

**Tech Stack:** Rust 2024, `rmcp` 3.12 (Apache-2.0; features `server`, `macros`, `schemars`, plus `transport-io` under `stdio` and `client` for tests), Tokio multi-thread, clap 4 (`derive`, `env`), `tracing-subscriber` to stderr.

**Spec:** `docs/superpowers/specs/2026-12-01-gecko-mcp-skeleton-design.md` (approved). Read it before any task; this plan does not repeat its rationale.

## Global Constraints

- Branch `n19-gecko-mcp` (already created from `main`; the spec is committed there).
- `gecko-mcp/src/lib.rs`: `#![deny(clippy::print_stdout, clippy::print_stderr)]`. `gecko-mcp/src/main.rs`: `#![deny(clippy::print_stdout)]`. Nothing but JSON-RPC on stdout.
- `gecko-mcp` depends on `gecko-runtime` with `default-features = false` (no `orchestrate`). Features: `default = ["stdio", "cyber", "real-embedder"]`; `stdio = ["dep:clap", "dep:tracing-subscriber", "rmcp/transport-io"]`; `cyber = ["gecko-runtime/cyber"]`; `real-embedder = ["gecko-runtime/real-embedder"]`. `[[bin]] name = "gecko-mcp"` and the subprocess `[[test]]` both carry `required-features = ["stdio"]`.
- `--no-default-features` must stay candle-free across the workspace, including via `gecko-bin`'s dev-dependency on `gecko-mcp` (`default-features = false`).
- Never fabricate success over bad input. Every tool input struct is `#[serde(deny_unknown_fields)]`. A bad tool argument is a tool result with `isError: true` carrying an `INVALID_INPUT` envelope (see Task 4), never a default; only an unknown or disabled tool is a JSON-RPC error.
- Constants: `MAX_MCP_QUERY_LIMIT = gecko_runtime::DEFAULT_QUERY_LIMIT` (1,000); `MAX_RESULT_LOG_LINES = 200`; `MAX_RESULT_LOG_BYTES = 32 * 1024`; `[mcp] max_concurrent_runs` default 4.
- Every configured path must be absolute (spec "Startup"); empty string = unset; `~` is not expanded.
- Comments are greenfield (CLAUDE.md): no `N19`/plan tags in code comments. `@doc`/schema untouched (no schema change).
- Integration tests: live TypeDB `localhost:1729` (admin/password), throwaway databases that self-delete, never the `gecko` database, `--test-threads=1`.
- Stage commits by named path; never `git add -A <dir>`. End commit messages with the executing session's attribution line.

## Review Focus

1. **TypeDB unreachable mid-session** — a call returns `isError` with code `TYPEDB_UNREACHABLE`, and the server keeps serving: a later call succeeds once TypeDB is back. (Task 5 test `an_unreachable_server_is_a_tool_error_and_the_session_survives`.)
2. **A bad `[extensions] enabled`** — the server still starts and `status` works; `run` returns the config error as a tool result, not a crash or a protocol error. (Task 5 test `a_bad_extension_fails_run_but_not_status`.)
3. **The client closes stdin** — the process exits 0 promptly and the lock is released, so a later CLI run saves the file. (Task 5 test `closing_stdin_exits_and_releases_the_lock`.)
4. **An unknown concept** — `run` on a concept that doesn't exist is `isError` with `NOT_FOUND`, not a JSON-RPC error. (Task 5 test `running_an_unknown_concept_is_a_not_found_tool_error`.)
5. **More concurrent runs than permits** — with `max_concurrent_runs = 1`, two simultaneous `run` calls both complete and both beliefs commit. (Task 6 test `runs_beyond_the_permit_count_wait_and_all_complete`.)

---

### Task 1: Configured-path sources in `gecko-runtime`

A pure resolver that says which source decides each path the runtime will use, under the runtime's own precedence, so `gecko-mcp` can refuse relative ones without disagreeing with `paths.rs`.

**Files:**
- Modify: `gecko-runtime/src/config/paths.rs` (add the resolver beside `resolve_cache_dir`; reuse `non_empty`)
- Modify: `gecko-runtime/src/config.rs:336` (add `path_sources, PathEnv, PathSource` to the `pub use paths::{…}` list; `mod paths` is private) and `gecko-runtime/src/config.rs:298` (make `GeckoConfig::parse(text: &str, path: &Path) -> Result<GeckoConfig, RuntimeError>` `pub`: `gecko-mcp` must parse a file it has read itself, because `load` falls back to defaults on a missing file)
- Test: the `#[cfg(test)]` module of `gecko-runtime/src/config/paths.rs`

**Interfaces:**
- Produces:
  ```rust
  pub struct PathEnv { pub gecko_cache_dir: Option<String>, pub xdg_cache_home: Option<String>, pub home: Option<String> }
  impl PathEnv { pub fn from_process() -> PathEnv }
  pub struct PathSource { pub source: &'static str, pub path: PathBuf }
  pub fn path_sources(cfg: &GeckoConfig, env: &PathEnv) -> Result<Vec<PathSource>, RuntimeError>
  ```
  `source` is one of `"GECKO_CACHE_DIR"`, `"cache_dir"`, `"XDG_CACHE_HOME"`, `"HOME"`, `"semantic_index.dir"`, `"semantic_index.model_path"`. For `XDG_CACHE_HOME`/`HOME`, `path` is the raw variable value (that is what must be absolute).
- Rules: with `semantic_index.enabled == false` → empty vec. Otherwise: include `semantic_index.dir` when non-empty; include `semantic_index.model_path` when non-empty **and** `embedder != "stub"`; include the cache root's single winning source (precedence `GECKO_CACHE_DIR` > `cache_dir` > `XDG_CACHE_HOME` > `HOME`, each via `non_empty`) only when `dir` is unset, or when `embedder != "stub"` and `model_path` is unset. If the cache root is needed and no source resolves, return the same `config_message(Some("cache_dir"), …)` error `resolve_cache_dir` returns. Pure: no I/O, no env reads except in `PathEnv::from_process`.

- [ ] **Step 1: Write the failing tests**

  - `an_index_that_is_off_needs_no_paths`: `enabled = false`, all env `None` → `Ok(vec![])`.
  - `the_winning_cache_source_is_the_one_reported`: `enabled`, `embedder = "stub"`, no `dir`, env `gecko_cache_dir = Some("rel/cache")`, cfg `cache_dir = Some("/abs")` → exactly `[PathSource { source: "GECKO_CACHE_DIR", path: "rel/cache" }]`.
  - `an_empty_value_falls_through`: `gecko_cache_dir = Some("")`, `cache_dir = Some("")`, `xdg_cache_home = Some("/x")` → source `"XDG_CACHE_HOME"`, path `/x`.
  - `an_explicit_dir_with_the_stub_needs_no_cache_root`: `dir = Some("/idx")`, `embedder = "stub"`, every env `None` → `Ok([semantic_index.dir → /idx])` (no error despite no `HOME`).
  - `a_real_embedder_without_model_path_needs_the_cache_root`: `dir = Some("/idx")`, `embedder = "candle"`, `home = Some("/h")` → sources `semantic_index.dir` and `HOME`.
  - `a_needed_cache_root_that_cannot_resolve_is_a_config_error`: no `dir`, every env `None`, no `cache_dir` → `Err(RuntimeError::Config { field: Some(f), .. })` with `f == "cache_dir"`.
  - `model_path_is_reported_only_for_a_real_embedder`: `model_path = Some("m")`, `dir = Some("/idx")`: with `"stub"` it is absent; with `"candle"` it is present as `semantic_index.model_path → m`.

- [ ] **Step 2: Run them and see them fail**

  Run: `cargo test -p gecko-runtime --no-default-features --lib paths::`
  Expected: FAIL (compile error: `path_sources` not found).

- [ ] **Step 3: Implement `PathEnv`, `PathSource`, `path_sources` in `gecko-runtime/src/config/paths.rs`**

- [ ] **Step 4: Run the tests and see them pass**

  Run: `cargo test -p gecko-runtime --no-default-features --lib paths::` → PASS. Then `cargo clippy -p gecko-runtime --no-default-features --all-targets -- -D warnings` → clean.

- [ ] **Step 5: Commit**

  `git add gecko-runtime/src/config/paths.rs` `gecko-runtime/src/config.rs`; message `The runtime reports which source decides each configured path`.

---

### Task 2: The `gecko-mcp` crate, its config, and startup validation

**Files:**
- Create: `gecko-mcp/Cargo.toml`, `gecko-mcp/src/lib.rs`, `gecko-mcp/src/config.rs`
- Modify: root `Cargo.toml` (`members` and `default-members` gain `"gecko-mcp"`; `[workspace.dependencies]` gains `rmcp = { version = "3.12", default-features = false }` and `schemars` at the version `rmcp` 3.12 uses), `Cargo.lock`
- Test: `#[cfg(test)]` module in `gecko-mcp/src/config.rs`

**Interfaces:**
- Consumes: Task 1's `path_sources`, `PathEnv`.
- Produces (in `gecko_mcp::config`, re-exported from the crate root):
  ```rust
  #[derive(Debug, Clone, Deserialize)] #[serde(deny_unknown_fields)]
  pub struct McpConfig { #[serde(default)] pub allow_query: bool, #[serde(default)] pub sync_roots: Vec<PathBuf>, #[serde(default = "four")] pub max_concurrent_runs: NonZeroUsize }
  impl Default for McpConfig
  impl McpConfig { pub fn parse(toml_text: &str, path: &Path) -> Result<McpConfig, RuntimeError> }   // reads only the [mcp] table; absent ⇒ default
  pub struct ToolPolicy { pub allow_query: bool, pub sync_roots: Vec<PathBuf> /* canonical */, pub max_concurrent_runs: NonZeroUsize }
  pub fn validate_startup(cfg: &GeckoConfig, mcp: &McpConfig, env: &PathEnv) -> Result<ToolPolicy, RuntimeError>
  pub fn validate_database_name(raw: &str) -> Result<String, RuntimeError>
  ```
  `validate_startup`: every `path_sources` entry and every `sync_roots` entry must be absolute, else `RuntimeError::Config { field: Some(<source or "mcp.sync_roots">), .. }` whose message asks for an absolute path; then each root is `std::fs::canonicalize`d (startup is synchronous, before the runtime starts) and must be a directory, else a `Config` error on `mcp.sync_roots`. `validate_database_name`: trimmed, non-empty, no control characters, else `InvalidInput { field: "database", .. }`; returns the trimmed name.
- Dependencies (`gecko-mcp/Cargo.toml`): `gecko-runtime = { path = "../gecko-runtime", default-features = false }`, `rmcp = { workspace = true, features = ["server", "macros", "schemars"] }`, `schemars`, `serde`, `serde_json`, `toml`, `tokio`, `tracing`; optional `clap = { workspace = true, features = ["env"], optional = true }`, `tracing-subscriber = { workspace = true, optional = true }`; dev: `rmcp` with `client` and `transport-child-process` (the latter gates `TokioChildProcess`), `gecko-semantic-index = { path = "../core/gecko-semantic-index", default-features = false }` (for `IndexLock`, `LockAttempt`, `index_lock_path`), `tempfile`, `tokio`. All of them are added here, so Step 1's gates see the full tree. Features exactly as in Global Constraints.

- [ ] **Step 1: Check the dependency gates before writing handlers**

  Create the crate with an empty `lib.rs` (crate doc plus the deny lint), wire it into the workspace, then run:
  `cargo deny check licenses bans sources`, `cargo audit`, and `cargo tree --workspace --exclude js-sandbox --no-default-features | grep -i candle` (expect no output).
  Expected: all clean. If `deny` rejects a license in `rmcp`'s tree, stop and report it; don't edit `deny.toml` silently.

- [ ] **Step 2: Write the failing tests** (in `config.rs`)

  - `an_absent_mcp_table_is_the_safe_default`: `McpConfig::parse("[typedb]\n", p)` → `allow_query == false`, `sync_roots` empty, `max_concurrent_runs == 4`.
  - `a_misspelled_mcp_key_is_refused`: `"[mcp]\nallow_qurey = true\n"` → `Err(RuntimeError::Config { .. })` whose message names `allow_qurey`.
  - `zero_concurrent_runs_is_refused`: `max_concurrent_runs = 0` → `Err(Config)`.
  - `a_relative_index_dir_is_refused_by_name`: `GeckoConfig` with `enabled`, `dir = "idx"` → `validate_startup` gives `Config { field: Some("semantic_index.dir"), .. }`.
  - `a_relative_winning_cache_variable_is_refused`: no `dir`, `PathEnv { gecko_cache_dir: Some("rel") , .. }`, cfg `cache_dir = "/abs"` → field `GECKO_CACHE_DIR`.
  - `a_tilde_path_is_relative`: `dir = "~/idx"` → refused.
  - `a_relative_sync_root_is_refused`: `sync_roots = ["bundles"]` → field `mcp.sync_roots`.
  - `a_missing_sync_root_is_refused`: an absolute path that doesn't exist → field `mcp.sync_roots`.
  - `sync_roots_are_canonicalized`: a tempdir root given via a symlink → `ToolPolicy.sync_roots[0] == canonicalize(target)`.
  - `database_names_are_trimmed_and_checked`: `" db "` → `"db"`; `""`, `"   "`, `"a\nb"` → `InvalidInput { field: "database" }`.

- [ ] **Step 3: Run them and see them fail**

  Run: `cargo test -p gecko-mcp --no-default-features --lib config::` → FAIL (items missing).

- [ ] **Step 4: Implement `gecko-mcp/src/config.rs`**

- [ ] **Step 5: Run the tests and see them pass**

  Run: `cargo test -p gecko-mcp --no-default-features --lib` → PASS; `cargo clippy -p gecko-mcp --no-default-features --all-targets -- -D warnings` → clean.

- [ ] **Step 6: Commit**

  `git add Cargo.toml Cargo.lock gecko-mcp/Cargo.toml gecko-mcp/src/lib.rs gecko-mcp/src/config.rs`; message `gecko-mcp crate: the [mcp] table and startup validation`.

---

### Task 3: Results, errors, notes and the log cap

Pure adapters; no `rmcp` server yet beyond its `CallToolResult` type.

**Files:**
- Create: `gecko-mcp/src/result.rs`
- Modify: `gecko-mcp/src/lib.rs` (`mod result;`)
- Test: `#[cfg(test)]` module in `gecko-mcp/src/result.rs`

**Interfaces:**
- Produces (crate-internal unless noted):
  ```rust
  pub(crate) struct CollectingObserver { /* Mutex<Vec<RuntimeEvent>> */ }
  impl Observer for CollectingObserver     // wants_events() == true
  impl CollectingObserver { pub(crate) fn new() -> Arc<Self>; pub(crate) fn notes(&self, kind: NoteKind) -> Vec<String> }
  pub(crate) enum NoteKind { Run, Sync }   // Run: IndexNotSaved; Sync: BundleWarning
  pub(crate) fn ok_result<T: Serialize>(value: &T) -> CallToolResult           // structured + text, isError false
  pub(crate) fn err_result(err: &RuntimeError, notes: Vec<String>) -> CallToolResult  // {"error": envelope, "notes"?}, isError true, no structured
  pub(crate) fn run_result(outcome: RunOutcome, notes: Vec<String>) -> CallToolResult // caps logs; isError = !success; structured only on success
  pub(crate) fn cap_logs(logs: Vec<String>, already_truncated: bool) -> (Vec<String>, bool)
  #[derive(Serialize)] pub(crate) struct McpRunResult { #[serde(flatten)] outcome: RunOutcome, #[serde(skip_serializing_if = "Vec::is_empty")] notes: Vec<String> }
  ```
  Note text: `IndexNotSaved` → `index changes for '<db>' were kept in memory only: <reason>` (the CLI wording without the `note: ` prefix); `BundleWarning` → its message verbatim. A serialization failure in any adapter becomes `err_result` of an `INTERNAL` envelope (`RuntimeError::internal(context, cause)`, `gecko-runtime/src/error.rs:331`), never a panic.
- `cap_logs` algorithm (keep the **last** lines): walk from the end, keeping lines while count < 200 and total bytes (sum of `line.len()`) ≤ 32 KiB. If the most recent line alone exceeds 32 KiB, keep only its last ≤ 32 KiB, cut forward to a UTF-8 char boundary (`str::is_char_boundary`). Returned flag = `already_truncated || anything_dropped_or_cut`.

- [ ] **Step 1: Write the failing tests**

  - `few_logs_pass_through_with_the_flag_kept`: 3 short lines, `already_truncated = true` → same 3 lines, `true`.
  - `the_last_200_lines_are_kept`: 250 lines `"l{i}"` → 200 lines, first is `"l50"`, flag `true`.
  - `the_byte_budget_keeps_the_newest_lines`: 10 lines of 5,000 bytes → the last 6 (30,000 B), flag `true`.
  - `an_oversized_multibyte_line_is_cut_on_a_char_boundary`: one line of 20,000 × `"€"` (60,000 B; a naive cut at 60,000 − 32,768 = 27,232 lands mid-character) → one line, `len() <= 32768`, `len() % 3 == 0`, valid UTF-8, a suffix of the original, flag `true`.
  - `an_error_without_notes_is_just_the_envelope`: `err_result(&RuntimeError::InvalidInput{field:"x",message:"m"}, vec![])` → `is_error == Some(true)`, `structured_content == None`, the text parses to exactly `{"error": {...}}` with `code == "INVALID_INPUT"` and no `notes` key.
  - `an_error_keeps_its_notes`: with `vec!["n"]` → text has `"notes": ["n"]`.
  - `a_failed_run_is_an_error_with_its_full_outcome`: `RunOutcome` with `ExecutionOutcome::failed(..)` → `is_error == Some(true)`, no structured content, text has `run_id`, `execution.failure.kind`, `execution.logs`.
  - `a_successful_run_is_structured`: success outcome plus `notes = vec!["index changes …"]` → `is_error == Some(false)`, `structured_content` equals the text's JSON, and it has `notes`.
  - `the_observer_keeps_only_the_notes_for_its_kind`: send `ExecutingPlaybook`, `IndexNotSaved{database:"d",reason:"r"}`, `BundleWarning{message:"w"}` → `notes(Run) == ["index changes for 'd' were kept in memory only: r"]`, `notes(Sync) == ["w"]`.

- [ ] **Step 2: Run them and see them fail**

  Run: `cargo test -p gecko-mcp --no-default-features --lib result::` → FAIL.

- [ ] **Step 3: Implement `gecko-mcp/src/result.rs`**

- [ ] **Step 4: Run them and see them pass**

  Same command → PASS; clippy as in Task 2 → clean.

- [ ] **Step 5: Commit**

  `git add gecko-mcp/src/result.rs gecko-mcp/src/lib.rs`; message `gecko-mcp results: the error envelope, failed runs, notes and a log cap`.

---

### Task 4: The `GeckoMcp` server and its tools

**Files:**
- Create: `gecko-mcp/src/server.rs`
- Modify: `gecko-mcp/src/lib.rs` (`mod server; pub use server::GeckoMcp;` plus the crate doc, which states the multi-thread Tokio requirement)
- Test: `gecko-mcp/tests/server_test.rs` (in-process over `tokio::io::duplex`, **no TypeDB**: it only lists tools and makes calls that fail before touching the database)

**Interfaces:**
- Consumes: `ToolPolicy` (Task 2), the Task 3 adapters.
- Produces:
  ```rust
  #[derive(Clone)] pub struct GeckoMcp { db: Database, policy: Arc<ToolPolicy>, runs: Arc<Semaphore>, tool_router: ToolRouter<Self> }
  impl GeckoMcp { pub fn new(db: Database, policy: ToolPolicy) -> GeckoMcp }
  impl ServerHandler for GeckoMcp   // get_info -> ServerConfig: tools capability; server_info Implementation { name: "gecko-mcp", version: env!("CARGO_PKG_VERSION") } set explicitly (from_build_env() would say "rmcp"); instructions naming the database
  ```
  Build the router with `#[tool_router]` and, in `new`, `remove_route("query")` unless `policy.allow_query` and `remove_route("sync")` when `policy.sync_roots` is empty. `ServerHandler::call_tool` (returns `CallToolResponse`) and `list_tools` delegate to `self.tool_router` (pattern: `rmcp` 3.12 `tests/test_tool_disable_notification.rs`). A removed tool is then an unknown tool: a JSON-RPC error.
- Argument parsing: `rmcp`'s `Parameters<T>` turns a deserialization failure into a plain-text `isError` result with no envelope (`rmcp-3.12.0/src/handler/server/router/tool.rs:146`). So each tool declares its schema from its typed struct (`#[tool(input_schema = rmcp::handler::server::common::schema_for_type::<RunInput>())]`, or the equivalent 3.12 helper) and takes `Parameters<JsonObject>`. It then calls `pub(crate) fn parse_input<T: DeserializeOwned>(args: JsonObject) -> Result<T, RuntimeError>`, which maps a serde error to `InvalidInput { field: "arguments".to_string(), message: <serde's message> }` and so to `err_result`. Every tool error then carries the envelope.
- Tool inputs (all `#[derive(Deserialize, JsonSchema)] #[serde(deny_unknown_fields)]`):
  - `StatusInput {}`
  - `RunInput { concept_id: String, #[serde(default)] args: Option<serde_json::Map<String, Value>> }`
  - `QueryInput { tql: String, #[serde(default)] limit: Option<NonZeroUsize> }`
  - `SyncInput { bundle_path: String }`
- Tool bodies (each makes a fresh `CollectingObserver` and calls `self.db.with_observer(obs.clone())`):
  - `status` → `ok_result(&db.status().await?)`; annotations `read_only_hint = true, idempotent_hint = true, destructive_hint = false`.
  - `run` → acquire `self.runs` permit, then `run_playbook(&concept_id, args.as_ref())`; `Ok(o)` → `run_result(o, notes(Run))`, `Err(e)` → `err_result(&e, notes(Run))`; annotations `read_only_hint = false, idempotent_hint = false, destructive_hint = true`.
  - `query` → `limit > MAX_MCP_QUERY_LIMIT` → `err_result(InvalidInput { field: "limit", message naming 1000 })`; else `db.query(&tql, QueryOpts { limit: Some(limit.unwrap_or(MAX).get()) })`; description states it reads every actor's beliefs, bypassing `visible-to`; annotations read-only, idempotent.
  - `sync` → `check_bundle_path(&policy.sync_roots, &bundle_path).await` then `db.sync_okf(&canonical)`; success → `ok_result(&outcome)` (unwrapped); error → `err_result(&e, notes(Sync))`; annotations `read_only_hint = false, idempotent_hint = true, destructive_hint = true`.
  - `pub(crate) async fn check_bundle_path(roots: &[PathBuf], raw: &str) -> Result<PathBuf, RuntimeError>`: `tokio::fs::canonicalize(raw)`, must be a directory, must `starts_with` some root; **every** failure is `InvalidInput { field: "bundle_path", message: "bundle_path must be an existing bundle directory inside one of the configured sync roots" }` (one message, no oracle).
  - All `RuntimeError`s map through `err_result`; handlers return `Result<CallToolResult, rmcp::ErrorData>` and only produce `Err` for protocol faults.

- [ ] **Step 1: Write the failing tests** (`gecko-mcp/tests/server_test.rs`)

  Helper: `serve(policy) -> RunningService<RoleClient, ()>` — build a `GeckoRuntime::new(GeckoConfig::default(), ConnectionOpts { address: Some("127.0.0.1:1".into()), username: "admin".into(), password: "password".into(), tls: TlsMode::Disabled })` (`ConnectionOpts` has no `Default`) (nothing listens; no call here reaches it), `rt.database("mcp_unit")`, `GeckoMcp::new`, serve the server half of `tokio::io::duplex(1 << 20)` in a task, connect `().serve(client_half)`. Use `#[tokio::test(flavor = "multi_thread")]`.
  - `the_default_policy_lists_status_and_run`: names == `{"status","run"}`.
  - `allow_query_lists_query`, `sync_roots_list_sync`: each adds exactly its tool.
  - `a_disabled_tool_is_refused_at_dispatch`: default policy, `call_tool("query", {"tql":"match $x isa thing;"})` → `Err` (JSON-RPC error), not a tool result.
  - `unknown_fields_are_refused`: `call_tool("run", {"concept_id":"p","actor":"mallory"})` → `Ok`, `is_error == Some(true)`, envelope `code == "INVALID_INPUT"`, `field == "arguments"`, message contains `actor`.
  - `non_object_args_are_refused`: `call_tool("run", {"concept_id":"p","args":[1]})` → the same shape (`INVALID_INPUT`, `arguments`).
  - `a_zero_limit_is_refused`: `allow_query`, `{"tql":"…","limit":0}` → the same shape.
  - `a_missing_required_field_is_refused`: `call_tool("run", {})` → the same shape, message contains `concept_id`.
  - `the_listed_schema_is_the_typed_one`: `run`'s listed `input_schema` has `required` containing `concept_id` and `additionalProperties == false`.
  - `a_run_waits_for_a_permit` (semaphore proof): policy with `max_concurrent_runs = 1`; build the server, take its only permit from the test through a `#[doc(hidden)] pub fn run_permits(&self) -> Arc<Semaphore>` accessor (`#[cfg(test)]` is not visible to `tests/`); start `call_tool("run", {"concept_id":"p"})`; after 200 ms assert it is still pending; release the permit; assert it resolves within 10 s to `is_error == Some(true)` with `code == "TYPEDB_UNREACHABLE"`.
  - `a_limit_over_the_ceiling_is_a_tool_error`: `limit: 1001` → `Ok` with `is_error == Some(true)`, envelope `code == "INVALID_INPUT"`, `field == "limit"`, message contains `1000`.
  - `sync_paths_outside_the_roots_all_fail_alike`: roots `[tmp/root]`; calls with `tmp/root2/b` (exists), `tmp/root/../outside` (exists), `tmp/root/missing`, and a symlink inside the root pointing outside → each `is_error == Some(true)`, envelope `field == "bundle_path"`, and all four messages identical.
  - `the_tools_carry_their_hints`: `status` read-only; `run` destructive and not idempotent; `sync` destructive and idempotent.
  - `the_server_names_its_database`: `peer_info()` is `Some`, its `server_info.name == "gecko-mcp"`, and its instructions contain `mcp_unit`.

- [ ] **Step 2: Run them and see them fail**

  Run: `cargo test -p gecko-mcp --no-default-features --test server_test` → FAIL (no `GeckoMcp`).

- [ ] **Step 3: Implement `gecko-mcp/src/server.rs`**

- [ ] **Step 4: Run them and see them pass**

  Same command → PASS; `cargo clippy -p gecko-mcp --no-default-features --all-targets -- -D warnings` → clean.

- [ ] **Step 5: Commit**

  `git add gecko-mcp/src/server.rs gecko-mcp/src/lib.rs gecko-mcp/tests/server_test.rs`; message `gecko-mcp server: status, run, opt-in query and sync behind a tool policy`.

---

### Task 5: The stdio binary, its live tests, and CI

**Files:**
- Create: `gecko-mcp/src/main.rs`, `gecko-mcp/tests/stdio_test.rs`, `gecko-mcp/tests/common/mod.rs`
- Modify: `gecko-mcp/Cargo.toml` (`[[bin]]` and `[[test]] name = "stdio_test"`, both `required-features = ["stdio"]`), `.github/workflows/ci.yml`, `justfile` (if `test-it` must name `gecko-mcp`'s features to reach `stdio_test`)

**Interfaces:**
- Consumes: `McpConfig::parse`, `validate_startup`, `validate_database_name`, `GeckoMcp::new`, `PathEnv::from_process`, `GeckoConfig::parse`, `GeckoRuntime::new`.
- `main.rs` flags (clap derive): `--config <PATH>` (required), `--database <NAME>` (required), `--address <ADDR>` (optional; `None` defers to `[typedb] endpoint`), `--username` (default `admin`), `--password` (`env = "GECKO_TYPEDB_PASSWORD"`, default `password`), `--tls` (bool), `--ca-cert <PATH>`. Copy the CLI's `tls_mode` mapping (`gecko-bin/src/main.rs:334`).
- Startup order: subscriber to `std::io::stderr` with ANSI off and `EnvFilter` from `RUST_LOG` (default `info`); read `--config` (missing or unreadable → exit non-zero with the error on stderr; no fallback); `GeckoConfig::parse` + `McpConfig::parse` on the same text; `validate_database_name`; `validate_startup`; build runtime and `GeckoMcp`; one `info!` line naming config, database, actor and tool names; `serve(rmcp::transport::stdio()).await?.waiting().await`; then drop the server, and `tokio::task::spawn_blocking(move || rt.evict_index(&db_name)).await`. `#[tokio::main]` (multi-thread).
- `tests/common/mod.rs`: a `Rig` modelled on `gecko-bin/tests/index_per_database_cli_test.rs` (temp `gecko.toml` with `mode = "external"`, absolute `[semantic_index] dir`, `embedder = "stub"`, an OKF bundle of derive playbooks), a self-deleting database guard (in `Drop`, a fresh thread with its own runtime calls `GeckoRuntime::drop_database`; this follows the shape of `Cleanup` in `gecko-runtime/tests/index_lock_test.rs:28`, but goes through the runtime so no `gecko-engine` dev-dependency is needed), and `spawn_mcp(rig, db, extra_env) -> RunningService<RoleClient, ()>` using `rmcp::transport::TokioChildProcess` on `env!("CARGO_BIN_EXE_gecko-mcp")` with `GECKO_CACHE_DIR` set to the rig's absolute cache. Schema-init and sync for setup go through `GeckoRuntime` in-process.

- [ ] **Step 1: Write the failing tests** (`stdio_test.rs`, live TypeDB, multi-thread)

  - `status_and_run_work_over_stdio`: setup db; `status` → `is_error == Some(false)`, `structured_content.database == db`; `run {"concept_id":"playbooks/first"}` → success, `execution.success == true`, `actor == "system"`.
  - `a_failing_playbook_is_an_error_with_its_outcome`: a playbook that `throw`s → `is_error == Some(true)`, text JSON has `run_id` and `execution.failure.kind`.
  - `running_an_unknown_concept_is_a_not_found_tool_error` (Review Focus 4): `is_error == Some(true)`, `error.code == "NOT_FOUND"`.
  - `the_actor_comes_from_the_config`: `[identity] actor = "agent-a"` → `run` result `actor == "agent-a"`.
  - `a_missing_config_exits_with_an_error`: spawn the binary directly (`tokio::process::Command`) with `--config /nonexistent/gecko.toml --database x`, stdin closed → non-zero exit, stderr names the path, stdout empty.
  - `an_invalid_database_exits_with_an_error`: `--database "  "` → non-zero, stdout empty.
  - `a_relative_index_dir_exits_with_an_error`: `dir = "idx"` → non-zero, stderr contains `semantic_index.dir`.
  - `the_password_is_read_from_the_environment`: `GECKO_TYPEDB_PASSWORD=wrong`, no `--password` → `status` is `is_error == Some(true)` with `code == "TYPEDB_AUTH_FAILED"`; with `GECKO_TYPEDB_PASSWORD=password` → success.
  - `an_unreachable_server_is_a_tool_error_and_the_session_survives` (Review Focus 1): reserve a free local port (bind `127.0.0.1:0`, read the port, drop the listener) and spawn with `--address 127.0.0.1:<port>` → `status` is `is_error == Some(true)`, `code == "TYPEDB_UNREACHABLE"`. Then start a TCP relay on that port to `localhost:1729` (copy the `Relay` pattern in `gecko-runtime/tests/connection_test.rs:53`) and call `status` again in the same session → success.
  - `each_policy_lists_its_tools_over_stdio`: spawned with `allow_query = true` and one `sync_roots` entry → `tools/list` names are `{"status","run","query","sync"}`; with neither → `{"status","run"}`.
  - `a_bad_extension_fails_run_but_not_status` (Review Focus 2): `[extensions] enabled = ["nobody"]` → `status` succeeds; `run` is `is_error == Some(true)` with a config-class code.
  - `closing_stdin_exits_and_releases_the_lock` (Review Focus 3): spawn the binary with `tokio::process::Command` (stdin and stdout piped, `kill_on_drop(true)`) and serve the client over `(child_stdout, child_stdin)` (rmcp's `(R, W)` async-rw transport), **not** `TokioChildProcess`, whose `cancel` SIGTERMs after 3 s and would hide a hang. Run a derive over MCP (takes the lock); record the `.hnsw` bytes; drop the client so the child's stdin closes; `tokio::time::timeout(10 s, child.wait())` → `Ok(status)` with `status.success()`. Then `IndexLock::try_acquire(index_lock_path(index_file))` is `Acquired` (drop it), and a fresh in-process `GeckoRuntime` run of `playbooks/second` changes the `.hnsw` bytes.

- [ ] **Step 2: Run them and see them fail**

  Run: `cargo test -p gecko-mcp --no-default-features --features stdio,cyber --test stdio_test -- --test-threads=1` → FAIL (no binary).

- [ ] **Step 3: Implement `gecko-mcp/src/main.rs` and `tests/common/mod.rs`**

- [ ] **Step 4: Run them and see them pass**

  Same command → PASS.

- [ ] **Step 5: Add the CI steps to `.github/workflows/ci.yml`**, after "Test (gecko-runtime, no orchestrate)", mirroring its comment style:
  - `Clippy (gecko-mcp, stdio)`: `cargo clippy -p gecko-mcp --no-default-features --features stdio,cyber --all-targets --locked -- -D warnings`
  - `Clippy (gecko-mcp, library only)`: `cargo clippy -p gecko-mcp --no-default-features --all-targets --locked -- -D warnings`
  - `Test (gecko-mcp, stdio)`: `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber --locked` (this step needs the TypeDB service, so place it where the workspace test step can reach the service).
  If `just test-it` would not build `stdio_test`, add `gecko-mcp`'s stdio run to it.

- [ ] **Step 6: Verify the gates locally**

  Run each new CI command, plus `cargo clippy --workspace --exclude js-sandbox --no-default-features --features cyber --all-targets -- -D warnings`, `cargo fmt --all -- --check`, and the candle guard. Expected: all clean, guard prints nothing.

- [ ] **Step 7: Commit**

  `git add gecko-mcp/src/main.rs gecko-mcp/Cargo.toml Cargo.lock gecko-mcp/tests/stdio_test.rs gecko-mcp/tests/common/mod.rs .github/workflows/ci.yml` (+ `justfile` if changed); message `gecko-mcp over stdio: required config and database, password from the environment, CI steps`.

---

### Task 6: The concurrent CLI + MCP test

**Files:**
- Create: `gecko-bin/tests/mcp_cli_concurrent_test.rs` (every test `#[tokio::test(flavor = "multi_thread")]`: `run_playbook` refuses any other flavour)
- Modify: `gecko-bin/Cargo.toml` (`[dev-dependencies]` gains `gecko-mcp = { path = "../gecko-mcp", default-features = false }` and `rmcp` with `client`)

**Interfaces:**
- Consumes: `GeckoMcp::new`, `McpConfig`/`validate_startup` (or a `ToolPolicy` built through them), the `gecko` CLI binary (`env!("CARGO_BIN_EXE_gecko")`), the rig pattern of `gecko-bin/tests/index_per_database_cli_test.rs` (reuse its playbook and `toml_str` helpers by copying the few lines, as that file does).

- [ ] **Step 1: Write the tests**

  - `a_cli_run_beside_an_mcp_session_never_overwrites_the_index`: rig with an absolute index dir and `GECKO_CACHE_DIR` set for both sides (set it on the CLI child; build the in-process runtime's `GeckoConfig` with an absolute `cache_dir`). Setup (schema-init + sync) via the CLI. Build `GeckoMcp` in process over a duplex; `run playbooks/first` over MCP → success (the MCP runtime now holds the lock); record the `.hnsw` bytes. Spawn `gecko run playbooks/second` → exit 0, stderr contains `note: index changes for '<db>' were kept in memory only: another runtime holds its lock`; the `.hnsw` bytes are unchanged (compare bytes, not mtime: coarse mtime resolution can hide a rewrite). Then a `query` through the CLI (`gecko --json query`) finds both beliefs' texts (`first claim`, `second claim`) in TypeDB. Then `run playbooks/first` over MCP again → the file **does** change (the holder still saves).
  - `runs_beyond_the_permit_count_wait_and_all_complete` (Review Focus 5; the liveness half — Task 4's `a_run_waits_for_a_permit` proves the gating): `max_concurrent_runs = 1`; issue two `run` calls concurrently (`tokio::join!`) on the in-process client → both `is_error == Some(false)`, distinct `run_id`s, and both beliefs are in TypeDB.

- [ ] **Step 2: Run them**

  Run: `cargo test -p gecko-bin --no-default-features --features cyber --test mcp_cli_concurrent_test -- --test-threads=1` → PASS. (Expected to pass on first run: this task proves behaviour Tasks 4–5 and N18 built. If it fails, debug it as a real defect; don't loosen the assertions.)

- [ ] **Step 3: Check the candle guard with the new dev-dependency**

  Run: `cargo tree --workspace --exclude js-sandbox --no-default-features | grep -i candle` → no output.

- [ ] **Step 4: Commit**

  `git add gecko-bin/Cargo.toml Cargo.lock gecko-bin/tests/mcp_cli_concurrent_test.rs`; message `A CLI run beside an MCP session never overwrites the index file`.

---

### Task 7: Docs and the ledger

**Files:**
- Modify: `README.md`, `docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/OWED-WORK-LEDGER.md`, the `gecko init` template in `gecko-runtime/src/config.rs` (near line 355) to document the commented-out `[mcp]` table, `CLAUDE.md` (one line under Build listing `gecko-mcp`'s CI commands, only if the build section lists per-crate commands)

- [ ] **Step 1: README** — a "Use GECKO from an MCP client" section:
  - a client config example (`command`, `args: ["--config", "/abs/gecko.toml", "--database", "<db>"]`, `env: { "GECKO_TYPEDB_PASSWORD": "…" }`);
  - the `[mcp]` table (`allow_query`, `sync_roots`, `max_concurrent_runs`) and its defaults;
  - the absolute-path rule;
  - the `typedb-mcp` warning: its writes bypass host-stamped identity, `belief-validity` and supersede/retract rules, the belief-edge registry and the index, and can leave rows a later `schema-init` upgrade refuses; even its reads bypass `visible-to` and mint no `retrieval-event`.
- [ ] **Step 2: KNOWN-LIMITATIONS** — beside the existing lock paragraph (around line 344): `gecko-mcp` takes the lock on first index use, not at startup, and holds it for the session; while it runs, CLI runs on that database leave index changes unsaved and the server's recall misses their beliefs until it restarts (until the per-database watermark lands); one database per server; no live MCP notifications.
- [ ] **Step 3: Ledger** — move N19 from "Next up" to Done in the format of N18's row: one-paragraph summary, design doc link, and every test name from Tasks 1–6.
- [ ] **Step 4: Verify**

  Run: `cargo fmt --all -- --check` and the full CI test command `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber` against live TypeDB → green.
- [ ] **Step 5: Commit**

  `git add README.md docs/refactor/KNOWN-LIMITATIONS.md docs/refactor/OWED-WORK-LEDGER.md` (+ the sample config and `CLAUDE.md` if changed); message `Docs: using GECKO from an MCP client; N19 done`.
