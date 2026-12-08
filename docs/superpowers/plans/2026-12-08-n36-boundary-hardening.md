# N36 Boundary Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close five boundary gaps:

- unknown query keys;
- duplicate SSE terminal frames;
- path races and unbounded reads;
- `up()`/`down()` races;
- split agent write-policy checks.

**Architecture:**

- **Write policy:** one `WritePolicy::check_method` serves every agent-write path. It runs early in `MemSession` and again in the writer.
- **Reads:** the server reads STIX and sensor files from an openat-proven handle through one `read_bounded` helper.
- **Orchestrator:** `up()` and `down()` serialize on `typedb.lock`, and a cancelled `up()` is cleaned up by a guard that never blocks.
- **SSE:** `JobStore::subscribe` says when a client already has everything, and the route answers `204`.
- **Query keys:** the route registry wraps each handler in a check that runs the route's feature gates, then refuses undocumented query keys.

**Tech Stack:** Rust 1.97 workspace, axum, tokio, schemars, `libc` (Unix), TypeDB 3.15 for Tier-2 tests.

**Spec:** `docs/superpowers/specs/2026-12-08-n36-boundary-hardening-design.md`. Read it first; this plan does not repeat its reasoning.

## Global Constraints

- **Gates before every commit, each checked by its own exit code:**
  - `cargo fmt --all -- --check`;
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`;
  - the same with `--features cyber`;
  - `cargo clippy -p gecko-mcp --no-default-features --features stdio,cyber --all-targets -- -D warnings`.
- **Suite:** `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`, with TypeDB on `127.0.0.1:1729`. Never touch the database `gecko`.
- **Staging:** stage named paths only, never `git add -A <dir>`.
- **Commit trailer:** every commit message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- **Comments are greenfield:** no plan tags (`N36`, `Task 3`) in code or comments.
- **No live-TypeDB test in `src/`.**
- **Error order:** security → `405` → `403 FEATURE_DISABLED` → `400 INVALID_INPUT` → extractors → handler.
- **Caps** (named constants in `gecko-runtime`):
  - `MAX_STIX_BYTES = 128 MiB`;
  - `MAX_SENSOR_BYTES = 4 MiB`;
  - `MAX_SCHEMA_BYTES = 4 MiB`;
  - `MAX_MANIFEST_BYTES = 1 MiB` (in `gecko-engine`).
- **`Drop` never blocks,** and no thread waits in `flock(2)`. Lock waits poll `try_lock` every 100 ms.
- **`openapi.json`** is regenerated with `just openapi` and committed with any route or response change.

## Review Focus

1. **`ReadDb` plus `ApiQuery` together.** `GET …/memory/beliefs?view_as=bob&limit=5` must be accepted. Pinned in Task 9.
2. **Percent-encoded keys.** `?vi%65w_as=bob` is the key `view_as` after decoding. The check must decode keys exactly as the extractors do, so it neither refuses a valid key nor admits an encoded unknown one. Pinned in Task 9.
3. **Files at the cap.** A file of exactly `max` bytes is accepted. `max + 1` is refused. A multi-byte character that straddles the cap reports size, not UTF-8. Pinned in Task 3.
4. **A file directly under a root,** so the relative path has no parent components, opens. `check_file` canonicalizes first, so a path written through an in-root symlink is stored as its resolved path and opens. A parent swapped for any symlink *after* the check, even one pointing inside the root, is refused at `open()`. Pinned in Task 4.
5. **A running job resumed at `after == last_seq`** stays `200` with a live stream, never `204`. Pinned in Task 8.

---

### Task 1: One method check in the write policy and the writer

**Files:**
- Modify: `core/gecko-extension-api/src/write_policy.rs`; `core/gecko-extension-api/src/epistemic.rs` (trait `EpistemicWriter::supersede`, new `SupersedeTier`); `core/gecko-extension-api/src/lib.rs` (re-export)
- Modify: `core/mem-gecko/src/writer/beliefs.rs` (`precheck_assert`; its `impl EpistemicWriter` around line 345); `core/mem-gecko/src/writer/tests.rs`
- Modify: `core/gecko-engine/src/sandbox/mem_host.rs` (`SupersedeRequest`, `parse_supersede`, `execute_supersede`, and the implementors around lines 1568 and 1950); `core/gecko-engine/tests/wasm_tests.rs` (`UnreachableWriter`, around line 617)

**Interfaces:**
- Produces:
  - `WritePolicy::check_method(self, method: DerivationMethod) -> Result<(), EpistemicError>`. On refusal it returns `EpistemicError::EntrenchmentViolation` with exactly today's `precheck_assert` text: `"an agent's belief cannot be derived by '{m}'; it may claim llm-synthesis, external-tool"`.
  - `pub enum SupersedeTier { Inherit, Entrenchment(Entrenchment), Method(DerivationMethod) }` in `epistemic.rs`, `Default = Inherit`.
  - A new required trait method, `EpistemicWriter::supersede_with(&self, ctx, old, new: BeliefDraft, reason: &str, mode: SupersedeMode, method: Option<DerivationMethod>)`. A `Some(m)` is checked by the writer's policy before any I/O.
  - The existing `supersede(ctx, old, new, reason, mode)` becomes a provided method that calls `supersede_with(.., None)`. No call site moves; only the four implementors change, each turning its `supersede` into `supersede_with`.
  - `SupersedeRequest::new(.., mode, tier: SupersedeTier)` replaces the trailing `Option<Entrenchment>`. `execute_supersede` maps:
    - `Method(m)` → `draft.entrenchment = Some(Entrenchment::for_method(m))`, `method = Some(m)`;
    - `Entrenchment(e)` → `Some(e)`, `None`;
    - `Inherit` → `None`, `None`.

  `WritePolicy` lives in `gecko-extension-api`, and `EpistemicError` is already there, so no new dependency edge is needed.

- [ ] **Step 1: Write the failing tests**
  - In `write_policy.rs` tests, add `check_method_refuses_only_non_agent_methods_for_agents`. For every `DerivationMethod`:
    - `Unrestricted.check_method(m).is_ok()`;
    - `Agent.check_method(m).is_ok() == AGENT_METHODS.contains(&m)`;
    - a refusal matches `EpistemicError::EntrenchmentViolation(msg)` with `msg.contains(m.as_str())`.
  - In `mem-gecko/src/writer/tests.rs` (serviceless, `RecordingGraphStore`), add `agent_supersede_refuses_a_non_agent_method`:
    - An `Agent`-policy writer calling `supersede_with(.., Some(DerivationMethod::TypeJoin))` returns `EntrenchmentViolation`, and `untouched(&store)` holds.
    - The same call with `Some(ExternalTool)` succeeds.
- [ ] **Step 2: Run them and watch them fail.**
  - `cargo test -p gecko-extension-api check_method` → compile error, no `check_method`.
  - `cargo test -p mem-gecko --lib agent_supersede_refuses` → compile error, no `supersede_with`.
- [ ] **Step 3: Implement.**
  - Add `check_method`.
  - `precheck_assert` calls it, replacing the inline block.
  - Add `SupersedeTier` and `supersede_with`. `MemWriter::supersede_with` calls `self.write_policy.check_method(m)?` first. `execute_supersede` calls `supersede_with`.
  - Change `SupersedeRequest` to carry `tier`. `parse_supersede` builds `Method(m)` when `method` is present, else `Inherit`. Its confidence rule reads `Llm` from the tier's entrenchment.
- [ ] **Step 4: Run.** The two new tests pass. Then run `cargo nextest run -p mem-gecko -p gecko-engine -p gecko-extension-api --no-default-features -j 1` and the workspace clippy gate; both pass.
- [ ] **Step 5: Commit** `extension-api: one agent method check; supersede keeps its method`.

### Task 2: Agent method checked before connecting; MCP only parses

**Files:**
- Modify: `gecko-runtime/src/ops/memory.rs` (`SupersedeOpts.entrenchment` → `tier: SupersedeTier`; `derive`, `supersede`); `gecko-runtime/src/ops/cyber.rs` (`claim`, `disposition`); `gecko-runtime/src/lib.rs` (re-export `SupersedeTier`, and its own `SupersedeOpts` users)
- Modify (users of `SupersedeOpts.entrenchment`): `gecko-runtime/tests/{audit,cyber,memory,watermark}_test.rs`; `gecko-server/tests/audit_routes_test.rs`
- Modify: `gecko-server/src/routes/memory_write.rs:271` (passes `SupersedeTier::Entrenchment(e)`, or `Inherit` when `None`)
- Modify: `gecko-mcp/src/server.rs` (`mcp_method` → parse only; delete `MCP_METHODS`; `supersede` passes `SupersedeTier::Method(method)`); `gecko-mcp/src/server/cyber.rs`
- Test: `gecko-mcp/tests/server_test.rs` (around lines 625–648 and 758–772); `gecko-mcp/tests/writes_test.rs` (Tier 2); `gecko-mcp/src/server.rs` unit tests
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md`, *MCP memory writes*

**Interfaces:**
- Consumes: `WritePolicy::check_method` and `SupersedeTier` from Task 1.
- Produces:
  - `MemSession::{derive, supersede, claim, disposition}` call `self.database().write_policy().check_method(method).map_err(|e| self.database().inner.epistemic_error(e, None))?` as their first statement, before `non_empty_ids` or any connection. Supersede checks only when its tier is `Method(m)`.
  - The context is `None`, not `epistemic(e, "deriving")`, so the message is the bare policy text, identical to what the sandbox path returns. There is no `From<EpistemicError>` for `RuntimeError`.
  - `fn mcp_method(raw: Option<String>) -> Result<DerivationMethod, RuntimeError>` keeps its `None → LlmSynthesis` default. An unknown name is `InvalidInput { field: "method" }`, with the message listing every `DerivationMethod`.

- [ ] **Step 1: Write the failing tests.**
  - Split `derive_refuses_human_assertion_and_provable_methods` (`server_test.rs:625`), which loops over `derive` and `supersede`:
    - every real non-agent method (`human-assertion`, `type-join`, …) on both tools expects `ENTRENCHMENT_VIOLATION`, no `field`, and a message equal to `WritePolicy::Agent.check_method(m)`'s text;
    - `"nonsense"` stays `INVALID_INPUT` with `field == "method"`, as `unknown_method_name_is_invalid_input`.
  - Rewrite `the_cyber_writes_refuse_human_assertion` (around line 758) to expect `ENTRENCHMENT_VIOLATION`.
  - All of these run with no TypeDB, so the check must come first.
  - Add `mem_supersede_in_an_mcp_run_refuses_a_non_agent_method` to `writes_test.rs` (Tier 2): sync a playbook that calls `mem.supersede(old, "t", "r", {method: "type-join"})` and run it through the MCP `run` tool. The run reports the call's error, whose message equals the MCP tool's message for `type-join`.
  - In `server.rs` unit tests, add `method_enums_match_agent_methods`. It walks every tool input schema that has a `method` property and asserts its `enum`, minus `null`, equals `WritePolicy::AGENT_METHODS` as strings.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -j 1 -E 'binary(server_test) | binary(writes_test) | test(method_enums)'`. Expect FAIL: today the codes are `INVALID_INPUT`, and `mem.supersede` accepts `type-join`.
- [ ] **Step 3: Implement** the interfaces above. Then edit `KNOWN-LIMITATIONS.md`:
  - delete the bullet *`mem.supersede` in an MCP run checks the tier, not the method*;
  - change the text that says MCP refuses a method with `INVALID_INPUT` to `ENTRENCHMENT_VIOLATION`.
- [ ] **Step 4: Run** the step-2 command, then `cargo nextest run -p gecko-runtime -p gecko-server --no-default-features --features cyber -j 1`. Expect PASS.
- [ ] **Step 5: Commit** `runtime, mcp: agent method refused before connecting, one code`.

### Task 3: Bounded reads for STIX, sensors and the custom schema

**Files:**
- Create: `gecko-runtime/src/bounded.rs` (declared in `lib.rs`)
- Modify: `gecko-runtime/src/ops/sync.rs` (`sync_stix`, `sync_sensors`); `gecko-runtime/src/ops/mod.rs:184` (custom schema)

**Interfaces:**
- Produces, in `bounded.rs`:
  - `pub const MAX_STIX_BYTES: u64 = 128 * 1024 * 1024;`
  - `pub const MAX_SENSOR_BYTES: u64 = 4 * 1024 * 1024;`
  - `pub const MAX_SCHEMA_BYTES: u64 = 4 * 1024 * 1024;`
  - `fn read_capped(reader: impl Read, max: u64, field: &str) -> Result<String, RuntimeError>` (no metadata):
    1. read through `take(max + 1)` into a `Vec<u8>`;
    2. refuse when `len > max`;
    3. call `String::from_utf8`.
  - `pub(crate) async fn read_bounded(file: std::fs::File, max: u64, field: &str) -> Result<String, RuntimeError>` runs on `blocking(…)`: it refuses at once when `metadata().len() > max`, then calls `read_capped`.

    Both refusals are `InvalidInput { field }`:
    - over the cap: `"{field} is larger than the {max_mib} MiB limit"`;
    - invalid UTF-8: `"{field} is not valid UTF-8"`.

    An I/O failure is `Io`.
  - `pub enum InputFile { Path(PathBuf), Opened(OpenedFile) }`. `Opened` comes from Task 4; until then the enum has only `Path`, and Task 4 adds the variant.
  - `impl From<&Path> for InputFile` and `impl From<&PathBuf> for InputFile`.
  - `impl InputFile`:
    - `pub fn path(&self) -> &Path`, for the `ParsingBundle` event emitted before the read (`sync.rs:225`, `:319`);
    - `pub(crate) async fn read(self, max: u64, field: &str) -> Result<(String, PathBuf), RuntimeError>`, which returns the text and the canonical path. `Path` opens and canonicalizes once, mapping an open failure through the existing `read_error(..)` so a missing file stays `NotFound`; `Opened` uses its own path.
  - `Database::sync_stix(&self, source: impl Into<InputFile>, bundle_name: Option<&str>)` and `sync_sensors(&self, source: impl Into<InputFile>, …)` record `manifest.bundle_path` from the returned path and never call `canonicalize` again. The fields keep today's names, `"bundle_path"` (STIX) and `"file"` (sensors). Existing callers passing `&path` compile unchanged, including `gecko-bin/src/main.rs` and the tests.

- [ ] **Step 1: Write the failing unit tests in `bounded.rs`.**
  - On `read_capped` over a `std::io::Cursor` with a small `max` (for example 8):
    - `exactly_max_bytes_is_read`;
    - `one_byte_over_is_invalid_input_naming_the_field`;
    - `multibyte_char_straddling_the_cap_reports_size`: the input is `"a".repeat(max - 1) + "é"`, so `max + 1` bytes, and the error message contains `"larger than"`;
    - `invalid_utf8_under_the_cap_is_invalid_input`.
  - `read_bounded_refuses_by_metadata_first` (`tempfile`): a file over `max` is refused before any read.
- [ ] **Step 2: Run** `cargo test -p gecko-runtime --no-default-features --lib bounded`. Expect FAIL: the module does not exist.
- [ ] **Step 3: Implement** `bounded.rs` and `InputFile`. Switch `sync_stix`, `sync_sensors` and the custom-schema read (`MAX_SCHEMA_BYTES`, field `"schema"`) to them. The server keeps passing `checked.path()` for now.
- [ ] **Step 4: Run** the step-2 command and `cargo nextest run -p gecko-runtime --no-default-features --features cyber -j 1 sync`. Expect PASS.
- [ ] **Step 5: Commit** `runtime: size-capped reads for STIX, sensors and the custom schema`.

### Task 4: An openat-proven open for checked files

**Files:**
- Modify: `gecko-runtime/Cargo.toml`: move `libc` out of the `orchestrate` feature into `[target.'cfg(unix)'.dependencies]`, drop `"dep:libc"` from `orchestrate`, and fix the feature's comment at line 13, which says turning it off drops this crate's use of `libc`
- Modify: `gecko-runtime/src/policy.rs` (`CheckedFile`, `AllowedRoots::check_file`, tests near lines 470–500)
- Modify: `gecko-runtime/src/bounded.rs` (`InputFile::Opened`)
- Modify: `gecko-server/src/routes/sync.rs` (`stix_sync_work`, `sensors_sync_work`)

**Interfaces:**
- Produces:
  - `CheckedFile { root: PathBuf, rel: PathBuf, path: PathBuf }`, where `rel` is `path` stripped of the matched `root`.
  - `pub async fn open(&self) -> Result<OpenedFile, RuntimeError>` replaces `CheckedFile::recheck`, which is deleted. It runs on a blocking thread. Any failure is `path_refused()`.
  - `pub struct OpenedFile { file: std::fs::File, path: PathBuf }` with `pub fn path(&self) -> &Path` and `pub(crate) fn into_file(self) -> std::fs::File`.
  - `#[cfg(unix)] fn open_beneath(root: &Path, rel: &Path) -> std::io::Result<std::fs::File>`. It opens:
    1. the root with `O_RDONLY | O_DIRECTORY | O_CLOEXEC`;
    2. each parent component with `openat(dirfd, c, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`;
    3. the leaf with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`;
    4. then `File::from(owned_fd).metadata()?.is_file()`. libc has no `S_ISREG`, and `mode_t` differs in width between macOS and Linux.

    Wrap each fd in `OwnedFd` immediately. `#[cfg(not(unix))]` opens `root.join(rel)` after `recheck_leaf`.

- [ ] **Step 1: Write the failing tests (Unix-only, in `policy.rs`):**
  - `open_reads_a_file_directly_under_the_root`;
  - `open_reads_a_nested_file`;
  - `open_refuses_a_parent_swapped_for_a_symlink`: `check_file(root/a/f)`, then rename `a` away and symlink `a` → a directory outside the root containing `f`; `open()` is `PATH_REFUSED`;
  - `open_refuses_a_parent_swapped_for_an_in_root_symlink`: `check_file(root/a/f)`, then replace `a` with a symlink to `root/b`, which also holds `f`; `open()` is `PATH_REFUSED`;
  - `a_path_through_an_in_root_symlink_opens_its_canonical_file`: `check_file(root/link/f)`, with `link` → `root/b`, opens `root/b/f`, and `path()` is the canonical path;
  - `open_refuses_a_leaf_swapped_for_a_fifo`: `mkfifo` via `libc::mkfifo`; the open returns promptly with `PATH_REFUSED`;
  - the existing removed-file and leaf-symlink tests move from `recheck()` to `open()`.
- [ ] **Step 2: Run** `cargo test -p gecko-runtime --no-default-features --lib policy`. Expect FAIL: no `open`.
- [ ] **Step 3: Implement.** Add `InputFile::Opened`. The server's STIX and sensor work call `let opened = checked.open().await?;` and pass `InputFile::Opened(opened)`.
- [ ] **Step 4: Run** the step-2 command, `cargo nextest run -p gecko-server --no-default-features --features cyber -j 1 sync`, and `cargo build -p gecko-mcp --no-default-features --features stdio,cyber`. All pass; the last proves the `libc` move.
- [ ] **Step 5: Commit** `runtime: checked files open by an openat walk under their root`.

### Task 5: The bundle directory checked against its recorded identity; `bundle.json` capped

**Files:**
- Modify: `gecko-runtime/src/policy.rs` (`CheckedDir`); `gecko-runtime/src/ops/sync.rs` (new `Database::sync_okf_checked`)
- Modify: `gecko-server/src/routes/sync.rs` (`okf_sync_work`); `gecko-mcp/src/server.rs` (around lines 934–937; delete `recheck_bundle_dir` and its tests around lines 1351–1386)
- Modify: `core/gecko-engine/src/okf/parser.rs` (`read_bundle_manifest`, `bundle_name`, `parse_bundle`)
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (sync-guard passage, around line 357)

**Interfaces:**
- Produces:
  - `CheckedDir { path: PathBuf, root: PathBuf, id: (u64, u64) }` holds `(dev, ino)` from the metadata at check time (Unix; `(0, 0)` and no identity comparison elsewhere).
  - `recheck()` refuses unless the leaf is a non-symlink directory, `canonicalize(path) == path`, the path still starts with `root`, and the current `(dev, ino) == id`.
  - `Database::sync_okf_checked(&self, checked: &CheckedDir) -> Result<SyncOkfOutcome, RuntimeError>` runs `recheck` → `prepare_okf` → `recheck` → `sync_prepared`. It calls a `#[doc(hidden)] pub fn sync_okf_checked_with(&self, checked, after_parse: impl FnOnce())`, which runs the hook between the parse and the second recheck.
  - The server and MCP both call `sync_okf_checked`, and neither calls `recheck` itself any more. MCP maps a `PathRefused` from it to its own `refused()` text, as `recheck_bundle_dir` did, and passes every other error through.
  - `fn read_bundle_manifest(bundle_root: &Path, warnings: &mut Vec<String>) -> (String, Option<String>)`. A symlinked `bundle.json`, or one over `MAX_MANIFEST_BYTES = 1024 * 1024`, pushes a warning (`"bundle.json is a symlink; it is not read"` / `"bundle.json has {n} bytes, more than the {MAX_MANIFEST_BYTES} read"`). The read goes through `take(MAX_MANIFEST_BYTES + 1)`, not a metadata length alone. Either refusal falls back to the directory name. `bundle_name()` passes a scratch `Vec` and discards it.

- [ ] **Step 1: Write the failing tests:**
  - `policy.rs`: `recheck_refuses_a_directory_replaced_by_another` (rename the checked dir away and `mkdir` a new one at the same path → `PATH_REFUSED`);
  - `parser.rs`: `symlinked_manifest_is_not_read_and_warns`, `oversized_manifest_is_not_read_and_warns`, and `bundle_name_falls_back_to_the_directory_for_a_symlinked_manifest`;
  - `gecko-server` sync tests (serviceless, like `sync.rs:526`): `okf_sync_refuses_a_bundle_dir_swapped_after_the_check`, where the job fails `PATH_REFUSED`;
  - `gecko-runtime` (serviceless): `a_dir_swapped_during_the_parse_is_refused_before_connecting`. Use `sync_okf_checked_with` with a hook that renames the directory away and creates a new one at its path. Assert `PATH_REFUSED`, and that no connection was attempted (point the runtime at a dead port and assert the error is not `TYPEDB_UNREACHABLE`);
  - `gecko-mcp`: a swapped directory still returns MCP's `refused()` text.
- [ ] **Step 2: Run** `cargo test -p gecko-engine --no-default-features --lib manifest` and `cargo test -p gecko-runtime --no-default-features --lib recheck`. Expect FAIL.
- [ ] **Step 3: Implement.** Rewrite the sync-guard passage in `KNOWN-LIMITATIONS`:
  - a single file is read race-free on Unix;
  - a directory is checked against its recorded identity before and after the parse, and before the write;
  - a swap during the walk is still not caught;
  - on non-Unix targets a file keeps the check-then-open behaviour.
- [ ] **Step 4: Run** the step-2 commands and `cargo nextest run -p gecko-server -p gecko-mcp --no-default-features --features cyber,stdio -j 1 sync`. Expect PASS.
- [ ] **Step 5: Commit** `runtime, engine: bundle dir checked by identity around the parse; bundle.json capped`.

### Task 6: `up()` and `down()` serialize on `typedb.lock`

**Files:**
- Modify: `gecko-runtime/src/orchestrator.rs` (`up`, `down`, `down_with_grace`; new lock helpers; tests module)
- Modify: `gecko-runtime/src/ops/lifecycle.rs` if `down`'s signature changes. It should not; the internal deadline is a private parameter.

**Interfaces:**
- Produces:
  - `fn lockfile_path(cache_root: &Path, version: &str) -> PathBuf` returns `version_dir(..).join("typedb.lock")`.
  - `struct UpLock(std::fs::File)`, whose lock releases on drop. The file is never deleted.
  - `const LOCK_POLL: Duration = Duration::from_millis(100);`
  - `const LOCK_DEADLINE: Duration = Duration::from_secs(READY_TIMEOUT.as_secs() + GRACEFUL_STOP_TIMEOUT.as_secs() + KILL_WAIT.as_secs() + 10);` (90 s). `Add` is not const-stable, and `KILL_WAIT` is declared below the other two (line 844); move it up beside them.
  - `async fn lock_async(path: &Path, deadline: Duration) -> Result<UpLock>` creates the file and polls `try_lock` with `tokio::time::sleep(LOCK_POLL)`.
  - `fn lock_blocking(path: &Path, deadline: Duration) -> Result<UpLock>` does the same with `std::thread::sleep`.
  - Either one past its deadline: `fail(format!("another gecko up or down holds {}; gave up after {}s", path.display(), deadline.as_secs()))`.
  - `up()` becomes a thin wrapper over `async fn up_with<P, F>(cache_root, endpoint, port, probe: P, ready_timeout: Duration, lock_deadline: Duration, observer) -> Result<UpOutcome>`, where `P: Fn() -> F` and `F: Future<Output = Probe>`. `up()` passes a closure over `probe_once`, `READY_TIMEOUT` and `LOCK_DEADLINE`. `wait_ready` takes the same probe.
  - Order: probe → `ensure_present` → `lock_async(.., lock_deadline)` → **probe again** (`Ready` → `AlreadyRunning`) → start → `wait_ready` → cleanup, all under the lock.
  - New test helper: `install_fake_server(cache: &Path)` writes the fake server script where `ensure_present` finds it, under `dist_dir(cache, PINNED_TYPEDB)`, at the server entry path. The existing `start_fake_server` writes at `cache_root` (around line 1257), and `fake_dist` builds an archive (around line 1064); neither serves.
  - `fn down_with(cache_root: &Path, grace: Duration, lock_deadline: Duration) -> Result<DownOutcome>` takes `lock_blocking` first. `down()` calls it with `LOCK_DEADLINE`.

- [ ] **Step 1: Write the failing tests (serviceless, in the orchestrator `tests` module, with its fake-dist helpers):**
  - `down_waits_for_the_lock_then_proceeds`: hold `lock_blocking` on a thread for 300 ms; `down_with(.., lock_deadline = 2s)` returns `NotRunning` after at least 250 ms.
  - `down_gives_up_naming_the_lock_file`: hold the lock; `down_with(.., 200ms)` errors, and the message contains `typedb.lock`.
  - `lock_async_is_cancellable`: drop a `lock_async` future while it waits; the lock can then be taken immediately. This one is a regression guard, since it passes for any implementation.
  - `concurrent_ups_spawn_once`: two `up_with` calls run concurrently on one cache, with `install_fake_server` and a fake probe that returns `Ready` once the pidfile exists. Assert one spawn (one pid ever written), one `Started` and one `AlreadyRunning`.
- [ ] **Step 2: Run** `cargo test -p gecko-runtime --lib orchestrator -- --test-threads=1`. Expect FAIL.
- [ ] **Step 3: Implement** the interfaces.
- [ ] **Step 4: Run** the step-2 command. Expect PASS.
- [ ] **Step 5: Commit** `orchestrator: up and down serialize on typedb.lock and re-probe`.

### Task 7: `PendingChild`: no orphan from a cancelled `up()`

**Files:**
- Modify: `gecko-runtime/src/orchestrator.rs` (`start_server`, `up`, `cleanup_failed_start`; new guard)

**Interfaces:**
- Consumes: `UpLock` from Task 6.
- Produces:
  - `struct PendingChild { child: Option<Child>, pidfile: PathBuf, lock: Option<UpLock> }`.
  - `fn start_server(server_bin, port, data, log, pidfile, lock: UpLock) -> Result<PendingChild>` writes the pidfile, then returns the armed guard. The existing pidfile-write failure path still stops the child.
  - `fn child_mut(&mut self) -> &mut Child`, for `wait_ready`.
  - `fn disarm(mut self) -> (Child, UpLock)`. `up()` calls it only after `wait_ready` returns `Ok`, then calls `reap_in_background(child)` and drops the lock.
  - `fn cleanup_failed_start(guard: PendingChild, log: &Path) -> String` replaces today's `(cache_root, child, log)`. It takes the child, pidfile and lock out of the guard privately, runs under `spawn_blocking` as now, and returns the same context strings.
  - `impl Drop for PendingChild`, when armed: `std::thread::Builder::new().spawn(move || { if stop_child(&mut child, GRACEFUL_STOP_TIMEOUT).is_ok() { remove_pidfile_if(&pidfile, pid) } else { let _ = child.wait(); } drop(lock) })`. This keeps the existing rule that the pidfile goes only once the process is gone. If the spawn fails: `let _ = child.kill(); let _ = child.try_wait();`. It never blocks the dropping thread.
  - `fn remove_pidfile_if(path: &Path, pid: u32)` unlinks only if the file's raw contents parse to `pid`. `cleanup_failed_start` uses it too.

- [ ] **Step 1: Write the failing tests:**
  - `dropping_an_armed_guard_stops_the_child_and_its_pidfile`: spawn `sleep 30` as the child, build the guard by hand, and drop it. Within 20 s the pid is gone, the pidfile is gone, and the lock can be taken again.
  - `drop_returns_immediately`: the drop itself takes under 100 ms.
  - `a_pidfile_naming_another_pid_is_kept`: `remove_pidfile_if(path, 1234)` on a file holding `999` leaves it in place.
  - `cancelling_up_during_readiness_leaves_no_child`: `tokio::spawn` an `up_with(..)` over `install_fake_server` with a probe that never returns `Ready`. Poll for the pidfile to learn the pid, then `abort()` the task. The pid must be dead within 20 s, and the pidfile must be gone.
- [ ] **Step 2: Run** `cargo test -p gecko-runtime --lib orchestrator -- --test-threads=1`. Expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the step-2 command. Expect PASS.
- [ ] **Step 5: Commit** `orchestrator: an armed PendingChild is stopped off-thread when dropped`.

### Task 8: SSE resume after the terminal frame is `204`

**Files:**
- Modify: `gecko-server/src/jobs/store.rs` (`subscribe`; the `follow` helper around lines 539–570; tests around lines 597–1053)
- Modify (callers of `subscribe`): `gecko-server/src/jobs/runner.rs` (around lines 234, 386, 442, 475); `gecko-server/tests/{run_jobs,sync_jobs,lifecycle_jobs}_test.rs`
- Modify: `gecko-server/src/routes/jobs.rs` (`events`, `job_events`, `Cursor::resubscribe`, `close_at_shutdown`, the `Last-Event-ID` description)
- Modify: `gecko-server/src/openapi/document.rs` (new `Operation::set_empty_response`)
- Modify: `gecko-server/tests/jobs_test.rs` (around line 322); `gecko-server/src/jobs/runner.rs` (`Finisher` doc comment)
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (the "Aborting abandoned work is asynchronous" bullet); `gecko-server/openapi.json`

**Interfaces:**
- Produces:
  - `pub enum SubscribeOutcome { Stream(Subscription), Finished }`, with `pub fn into_stream(self) -> Option<Subscription>` for callers that only want a stream (the test helpers and `runner.rs`).
  - `JobStore::subscribe(&self, id: &JobId, after: Option<u64>) -> Option<SubscribeOutcome>` returns `Finished` iff the job is finished and `after == Some(last_seq)`. `after > last_seq` still replays from 0.
  - `pub enum JobEvents { Stream(BoxStream<'static, JobEvent>), Finished }`, and `job_events(..) -> Option<JobEvents>`.
  - `pub enum JobEventsResponse { Stream(JobEventStream), NoContent }`, implementing `IntoResponse` (`NoContent` → `StatusCode::NO_CONTENT`, empty body) and `DescribeOutput` for `Result<JobEventsResponse, ApiError>` (`200 text/event-stream` plus `set_empty_response(204, "The client already has every frame, including the terminal one")`).
  - `Operation::set_empty_response(&mut self, status: u16, description: &str)` emits a response with no `content` key.
  - `Cursor::resubscribe` and `close_at_shutdown` treat `Finished` as the end of the stream.
  - The `Last-Event-ID` description becomes: *"Resume after the event with this seq. When the job has finished and this is its last seq, the answer is 204. A value beyond the job's last seq, or an unparsable one, replays from the start."*

- [ ] **Step 1: Write the failing tests.**
  - Rewrite `store.rs` `Some(3)` (around line 682; take it out of the loop at line 689) and `Some(1_502)` (around line 812) so that `after == last_seq` on a finished job is `Finished`.
  - Keep the `Some(999)` replay test.
  - Add `a_running_job_caught_up_is_still_a_stream`: running job, `after = last_seq`, the result is `Stream` with an empty backlog and `live.is_some()`.
  - Rewrite `jobs_test.rs` `Last-Event-ID: 3` (around line 322) to expect status `204` with an empty body.
  - The routes tests around `routes/jobs.rs:388–464` move to `into_stream()` or `JobEvents`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-server --no-default-features --features cyber -j 1 jobs`. Expect FAIL.
- [ ] **Step 3: Implement.**
  - Fix the `Finisher` doc comment: its drop path runs only when the runtime shuts down, since `start_job` drops the `JoinHandle` and nothing aborts `run_job`.
  - Make the matching `KNOWN-LIMITATIONS` edit.
  - Run `just openapi`.
- [ ] **Step 4: Run** the step-2 command and `cargo nextest run -p gecko-server --no-default-features --features cyber -j 1 openapi`. Expect PASS, including the drift test.
- [ ] **Step 5: Commit** `server: a resume after the terminal frame is 204`, staging `openapi.json`.

### Task 9: The registry refuses undocumented query keys, after the feature gates

**Files:**
- Create: `gecko-server/src/openapi/checked.rs` (the wrapping handler)
- Modify: `gecko-server/src/openapi/mod.rs` (`register`; test `router_serves_what_document_lists` around lines 378–405 and 573)
- Modify: `gecko-server/src/openapi/document.rs` (`Operation`: `query_names()`, `gates`; `EVERY_OPERATION_ERRORS` gains `"INVALID_INPUT"`)
- Modify: `gecko-server/src/routes/sync.rs` (`SyncEnabled` `DescribeInput`; delete the `NoViewAs` use; update `view_as_without_roots_is_feature_disabled_first`'s assertion message); `gecko-server/src/routes/cyber.rs` (`CyberEnabled`); `gecko-server/src/routes/query.rs` (`QueryEnabled`)
- Modify: `gecko-server/src/db.rs` (delete `NoViewAs` and `refuse_view_as`, including the `refuse_view_as` calls in `PlainDb`, `WriteDb` and `TargetDb` around lines 129, 153 and 201, and the tests that pin "this route does not accept view_as")
- Modify: `gecko-server/tests/extract_test.rs` (`view_as_is_refused_by_plain_write_and_target`, around line 148, uses a bare axum `Router` with no registry, so it moves to a registry-level test). Tests through the real router keep passing, because `field` stays `"view_as"`: `cyber_test.rs:409,664`, `memory_test.rs:549`, `sync.rs:480`.
- Modify: `gecko-server/openapi.json`; `CLAUDE.md` (the HTTP server paragraph: one sentence on the registry's query-key check)

**Interfaces:**
- Produces:
  - `pub type Gate = fn(&AppState) -> Result<(), ApiError>;`
  - `Operation::add_gate(&mut self, gate: Gate)` pushes onto a `Vec<Gate>` in describe (= handler-argument) order. The gates are not serialized into the document.
  - `Operation::query_names(&self) -> Vec<String>` lists the `name`s of the parameters `in: query`.
  - Each gate extractor's `DescribeInput::describe` calls `op.add_gate(Self::check)`, where `fn check(state: &AppState) -> Result<(), ApiError>` holds the body its `from_request_parts` already uses. The extractor calls `check` too.
  - `pub(crate) struct Checked<H> { inner: H, allowed: Arc<[String]>, gates: Arc<[Gate]> }` with `impl<H, T> Handler<T, AppState> for Checked<H> where H: Handler<T, AppState>`. Its `call` works as follows:
    1. Run each gate in order; the first `Err` becomes the response.
    2. Walk `form_urlencoded::parse(query)`, which decodes the keys. The first key not in `allowed` becomes `ApiError::invalid_input_at(field, msg).into_response()`, where `field` is `None` for an empty key, else `Some(key)`. `msg` is ``"unknown query parameter `{key}`; this route accepts: {list}"`` or ``"…; this route accepts none"``.
    3. Otherwise call `inner.call(req, state)`.
  - `register` builds the `Operation`, reads `query_names()` and takes the gates **before** `self.doc.add(..)`, which consumes it, then routes `on(filter, Checked { inner: handler, allowed, gates })`. It wraps the handler, never the `MethodRouter`.

- [ ] **Step 1: Write the failing tests (in `openapi/mod.rs` tests or a new `gecko-server/tests/query_keys_test.rs`):**
  - `unknown_key_is_400_naming_it`: `GET /api/v0/db/{db}/bundles?bogus=1` → `400`, `error.field == "bogus"`;
  - `parameterless_route_refuses_a_key`: `GET /api/v0/db/{db}/cyber/coverage-gaps?platform=windows` → `400`;
  - `renamed_field_uses_its_wire_name`: `/concepts?type=x` is not `400`, and `/concepts?concept_type=x` is `400`;
  - `view_as_with_a_query_struct_is_accepted`: `GET /api/v0/db/{db}/memory/beliefs?view_as=bob&limit=5` is not `400`;
  - `percent_encoded_key_decodes`: `?vi%65w_as=bob` on that route is not `400`, and `?bo%67us=1` is `400` with `field == "bogus"`;
  - `view_as_refused_where_undocumented`: `POST /api/v0/sync/okf?view_as=bob` with roots configured → `400`;
  - `empty_key_has_no_field`: `?=1` → `400`, no `field`;
  - `disabled_feature_with_a_stray_key_is_403`: the existing `view_as_without_roots_is_feature_disabled_first` keeps `403`; add the same check for a cyber route with cyber disabled;
  - `sync_stix_runs_both_gates_in_order`: with cyber disabled **and** no roots configured → `403` with the cyber message, since `CyberEnabled` is the first argument (`routes/sync.rs:281-282`);
  - `view_as_refused_by_plain_write_and_target`: the registry-level replacement for the `extract_test.rs` test;
  - `post_with_id_query_refuses_a_stray_key`: `POST /api/v0/db/{db}/memory/retract?id=x&bogus=1`, `…/memory/supersede?id=x&bogus=1` and the run route with `?id=x&bogus=1` each → `400`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-server --no-default-features --features cyber -j 1 query_keys`. Expect FAIL.
- [ ] **Step 3: Implement.**
  - Fix `router_serves_what_document_lists` so it sends only keys each route documents.
  - Add `INVALID_INPUT` to `EVERY_OPERATION_ERRORS`.
  - Run `just openapi`.
  - Confirm the diff shows `INVALID_INPUT` added to the six formerly error-free routes and nothing else unexpected.
- [ ] **Step 4: Run** the full `gecko-server` suite with `--features cyber -j 1`. Expect PASS, including the drift and wire-conformance tests.
- [ ] **Step 5: Commit** `server: the route registry refuses undocumented query keys after feature gates`, staging `openapi.json` and `CLAUDE.md`.

### Task 10: Close the item

**Files:** `docs/refactor/OWED-WORK-LEDGER.md`, `docs/refactor/KNOWN-LIMITATIONS.md`

- [ ] **Step 1: Ledger.**
  - Move the N36 row to *Landed since the review*, naming the design doc and the pinning tests from Tasks 1–9.
  - Edit *Next up*: N36 has landed, and N37 is next.
  - Record the rulings: the caps; no `DbLocks` on reads; 2(b) is a documentation fix.
- [ ] **Step 2: Check** that every `KNOWN-LIMITATIONS` edit from Tasks 2, 5 and 8 is in place, and that no other passage still describes the old behaviour. Grep for `INVALID_INPUT`, `recheck`, `this route does not accept view_as` and `checks the tier`.
- [ ] **Step 3: Run** the full gates and suite from Global Constraints, each by its own exit code.
- [ ] **Step 4: Commit** `docs: close N36 in the ledger`.
