# Server, runtime and MCP boundary hardening — design (N36)

Closes owed-work ledger item **N36**, the last bug-fix item before N37–N39. It was listed as S
and is now M: keeping the derivation method through `supersede`, walking file opens with
`openat`, and locking the orchestrator each reach past one file. Two outside reviews were folded
in, and each of their findings was checked against `main` @`3520536` before it was taken in.

## Intent

Five gaps sit at the outer layers, where a caller or the filesystem can make the system do
something other than what its documentation says:

1. A misspelled query parameter is ignored, so a filtered read silently returns everything.
2. An SSE client that resumes after a job's terminal frame gets that frame a second time.
3. A path that passes `AllowedRoots` can be redirected outside the roots before it is read,
   and the STIX, sensor and schema files are read whole, with no size limit.
4. Two concurrent `gecko up` calls can leave a TypeDB running with no pidfile, and a cancelled
   `up()` leaves its child running.
5. An MCP agent's `supersede` tool and a playbook's `mem.supersede` call apply different
   method rules and return different error codes.

Each fix closes a gap that ships today. None of them adds a feature.

**Done when:**

- every route refuses a query key it does not document with `400 INVALID_INPUT`, and
  `openapi.json` is regenerated and lists `INVALID_INPUT` for every operation;
- an SSE resume never sends a frame the client already has, and a resume after the terminal
  frame is `204 No Content`;
- STIX, sensor, custom-schema and `bundle.json` reads are size-capped; the server's STIX and
  sensor reads come from a handle that the openat walk proved lies under a root (the custom
  schema is CLI-only and has no root; `bundle.json` gets a symlink refusal and the cap, §3);
- concurrent `up()` calls start one TypeDB and both report success, `down()` never races a
  half-started `up()`, and a cancelled `up()` leaves no orphan process and no stale pidfile;
- an agent's write is refused by one `WritePolicy` check, with one code and one message, on
  every path (MCP tools, `mem.*` in an MCP-started run), before any TypeDB I/O where the path
  allows it.

## Goals, non-goals, anti-goals

**Goals:** the five fixes above, plus the two helpers the ledger names: one `WritePolicy` check
and one `read_bounded` helper.

**Non-goals:**

- Read routes do not take a `DbLocks` hold against `DELETE`/`schema-init`. A hold would turn
  reads into `409` during every sync, including the ~155 s STIX sync. **Ruled; closes the
  ledger's open question.**
- The bundle-directory walk stays path-based. Rewriting the OKF parser on directory handles
  (`cap-std`) is out of scope. The directory race is narrowed, not closed (§3).
- No change to job cancellation. `Finisher`'s drop path runs only when the runtime is torn
  down (`start_job` drops the `JoinHandle`, and nothing aborts `run_job`), so the holds it
  releases can't be taken by anyone. **Ruled: a comment and documentation fix only (§2).**
- No backward compatibility for stored data or old clients (D-ALPHA).

**Anti-goals:**

- Breaking `?view_as=` on the routes that accept it.
- Reordering the documented error order: security, then `405`, then the feature gate (`403`),
  then input (`400`).
- Blocking a Tokio worker in `Drop`, or holding a blocking thread in `flock(2)`.
- Widening what an agent can write anywhere, even for a moment between commits. For example,
  dropping MCP's method check before the writer checks the method itself.

## 1. Unknown query parameters

### Approaches

- **A1, chosen: one check in the route registry.** `ApiRouter::register` already builds
  each operation's query-parameter list for OpenAPI. `ApiQuery<T>` contributes its fields
  under their wire names (schemars applies `#[serde(rename)]`), and `ReadDb` contributes
  `view_as`. `register` captures that set of names and wraps the handler in a layer that
  refuses any query key outside it.
  - It covers routes with no query struct (`/cyber/coverage-gaps`, `/schema`, `/runs/{id}`,
    …).
  - It needs no `view_as` special case.
  - What the server enforces is, by construction, what `openapi.json` documents.
- **A2, considered: `serde_ignored` inside `ApiQuery`.** It adds a dependency, and it misses
  every route with no query struct. It also rejects `view_as` on `ReadDb` routes unless a
  marker is passed through the request extensions.
- **A3, considered: `#[serde(deny_unknown_fields)]` on every struct.** The next new route
  can forget it, and it has the same `view_as` and parameterless-route gaps as A2.

### Design

- **The layer goes on the handler, not the route.** Wrap with `Handler::layer` before
  `on(filter, …)`, never `MethodRouter::layer` or `route_layer`. Each `(method, path)` then
  enforces its own set, and `405` still answers first for a method the path does not serve.
- **Error order.** The feature gates `SyncEnabled`, `CyberEnabled` and `QueryEnabled` are
  extractors today. They run before input validation, and
  `view_as_without_roots_is_feature_disabled_first` pins `403` before `400`. A layer runs
  before every extractor, so the registry also runs the route's feature gates:
  - a gate extractor's `DescribeInput` appends its check to a list on the `Operation`, in
    handler-argument order. A route can carry more than one: `sync/stix` and `sync/sensors`
    take both `CyberEnabled` and `SyncEnabled`;
  - the layer runs every recorded gate in that order, then the key check;
  - the order stays security → `405` → `403` → `400` → extractors → handler.

  *Builder's call:* whether the gate extractors stay in handler signatures (a harmless second
  check) or are removed.
- **`NoViewAs` and `refuse_view_as` are deleted.** A route that does not document `view_as`
  now refuses it through the key check. `NoViewAs` only refuses `view_as` (its one user is
  `POST /sync/okf`, which has no `{db}` segment), so nothing moves elsewhere. The refusal
  message changes from "this route does not
  accept view_as" to the generic unknown-parameter message; update the tests that pin it.
- **The error.** `ApiError::invalid_input_at(Some(key), "unknown query parameter `key`; this
  route accepts: a, b")`, or "accepts none".
  - An empty key (`?=1`) gets `field: None`.
  - Only the first unknown key is reported.
  - Repeated keys are not checked here: `ReadDb` still refuses a second `view_as`, and
    `serde_urlencoded` still refuses a repeated struct field.
- **OpenAPI.** Add `INVALID_INPUT` to `EVERY_OPERATION_ERRORS`. That fixes the six routes
  that list no `400` today: `/health`, `/doctor`, `/databases`, `/typedb/up`, `/typedb/down`
  and `/model/fetch`. Run `just openapi` and commit the regenerated `openapi.json`. Update the
  registry test that sends `?kind=k` to every route (`openapi/mod.rs`,
  `router_serves_what_document_lists`).
- **Tests to pin:**
  - an unknown key is `400`, with `field` naming the key;
  - `?type=…` is accepted on `/concepts` and `/cyber/stix`, and `?concept_type=…` is
    refused;
  - `?view_as=` is accepted on a `ReadDb` route and refused elsewhere;
  - a disabled feature with a stray key is still `403`;
  - a parameterless route refuses a key;
  - `POST` routes that use `ApiQuery<IdQuery>` (supersede, retract, run) refuse a stray key.

## 2. SSE resume after the terminal frame

### Approaches

- **B1, chosen: `204 No Content`.** The SSE spec defines it as "stop reconnecting".
- **B2, considered: an empty `200` stream.** `EventSource` reads it as a dropped connection
  and reconnects forever.
- **B3, considered: keep re-sending the terminal frame** (today's behaviour). A client gets
  a frame it already has and has to dedupe by seq.

### Design

- `JobStore::subscribe` returns `Option<SubscribeOutcome>`, where
  `SubscribeOutcome::{Stream(Subscription), Finished}`. `Finished` means the job is over and
  `after == last_seq` (the terminal frame reuses `last_seq`), so the client has everything.
  - A running job whose cursor has caught up still gets `Stream` with an empty backlog and
    its live channel.
  - `after > last_seq` still replays from the start, finished or not, as documented: such an
    id is not one this job sent (for example, one from before a server restart). The test
    pinning the `Some(999)` replay stays as it is.

  The type rules out both a `204` for an active job and an empty finished subscription.
- The route returns `JobEventsResponse::{Stream(JobEventStream), NoContent}`, which
  implements `IntoResponse` and `DescribeOutput`. `Operation` gains a helper for a response
  with no body, because an OpenAPI 3.1 `204` must omit `content`. Update the `Last-Event-ID`
  parameter description.
- The stream's own resubscribe (`Cursor::resubscribe`, `close_at_shutdown`) treats
  `Finished` as the end of the stream.
- **Tests:** three pin the duplicate today and are rewritten to the new contract:
  - `store.rs` around line 682 (`Some(3)`);
  - `store.rs` around line 812 (`Some(1_502)`);
  - `tests/jobs_test.rs` around line 322 (`Some("3")`).

  Add one for the running-and-caught-up case, which must stay `200`.
- **2(b) ruling:**
  - Fix the `Finisher` doc comment in `runner.rs` to say its drop path runs only when the
    runtime shuts down.
  - Fix the "Aborting abandoned work is asynchronous" bullet in `KNOWN-LIMITATIONS.md`
    (*`gecko-server` jobs are in memory…*) to match.

## 3. Path checks and bounded reads

### Approaches

- **C1, chosen:**
  - **Files:** walk each component with `openat` from the canonical root, which closes the
    race.
  - **Bundle directory:** compare the directory's identity before and after the walk, which
    narrows the race.
- **C2, considered: no-follow on the leaf plus a `(dev, ino)` comparison.** This doesn't
  close the race. `check()` calls `canonicalize` and then `metadata` as two separate calls,
  and an intermediate directory swapped between them yields the target's `(dev, ino)`, which
  the later `open(canonical)` follows and matches.
- **C3, considered: `cap-std` for files and the parser walk.** It is a new dependency and
  rewrites the parser, which is out of scope.

### Design

- **`libc` moves** from the `orchestrate` feature to `[target.'cfg(unix)'.dependencies]`
  in `gecko-runtime`, as `gecko-server` already declares it. Otherwise
  `--no-default-features` and `gecko-mcp`'s build break.
- **The file open (Unix):**
  - `CheckedFile` keeps the root it matched and the path relative to that root.
  - `CheckedFile::open()` replaces `recheck()` for files. It opens the root with
    `O_DIRECTORY | O_CLOEXEC`, then each parent with
    `openat(…, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, so no directory descriptor leaks into
    a concurrently spawned child (`typedb_server_bin`, `ps`), then the leaf
    with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`. `O_NONBLOCK` stops a FIFO swapped
    in from hanging the open; regular files ignore it.
  - It then `fstat`s the handle, requires a regular file, and returns an `OpenedFile`: the
    `std::fs::File` plus the canonical path.
  - Any failure is `PATH_REFUSED`.
  - The roots are trusted, because the operator configures them. On non-Unix targets
    `open()` keeps today's check-then-open behaviour, and `KNOWN-LIMITATIONS` says so.
- **Using the opened handle.** `Database::sync_stix` and `sync_sensors` take a source that
  is either a path (the CLI) or an `OpenedFile` (the server).
  - Both go through the same bounded read.
  - The recorded `bundle_path` is the `OpenedFile`'s canonical path, not a second
    `canonicalize`.
  - The exact type is the builder's call; an `enum` or `impl Into<FileSource>` both fit.

  The server's sync routes call `checked.open()` in place of `recheck()`. Existing tests that
  remove or swap the file between the check and the recheck move to `open()`.
- **`read_bounded(file, max_bytes, field) -> Result<String, RuntimeError>`.** It follows
  `load_snapshot` in `gecko-semantic-index/src/index.rs`:
  - check `metadata().len()` first;
  - read bytes through `take(max + 1)`;
  - refuse when the bytes read exceed `max`;
  - only then call `String::from_utf8`. A multi-byte character that straddles the cap is
    reported as too large, not as invalid UTF-8.
  - Over the cap is `InvalidInput` (`400`), naming the field and the cap. Invalid UTF-8 is
    `InvalidInput` too. An I/O failure stays `Io`.
  - It runs on a blocking thread.
- **Caps:** STIX `128 MiB` (Enterprise ATT&CK is ~45 MiB), sensor YAML `4 MiB`, custom core
  schema `4 MiB`. **Ruled; closes the ledger's open question.** They are named constants.
- **The bundle directory:**
  - `check_dir` records the directory's `(dev, ino)`.
  - `CheckedDir::recheck()` (just before the parse) and a new check after the parse compare
    the directory's identity, and its canonical containment under the root, against what was
    recorded at check time, not against each other.
  - The order is fixed: `recheck` → `GeckoRuntime::prepare_okf_sync` (the parse) →
    `recheck` → `Database::sync_prepared` (the write). A mismatch refuses the sync before
    anything is written, so no committed write is ever reported as an error.
  - `gecko-mcp`'s `CheckedDir` caller gets the same checks.
- **`bundle.json` (`read_bundle_manifest` in `okf/parser.rs`)** refuses a symlinked manifest
  (`symlink_metadata`) and caps its size at `1 MiB` (*builder's call on the exact value*).
  `read_bundle_manifest` gains a `&mut Vec<String>` warnings parameter, as `read_root_index`
  has, and reports the refusal there the way the parser reports a skipped symlink. Both
  callers treat a refused manifest as an absent one and fall back to the directory name:
  `parse_bundle`, and `bundle_name()`, which `POST /sync/okf` uses to pick the default
  database. *My call:* this matches how a missing or unparsable manifest is already
  handled. `bundle_name()` discards the warnings; the sync's own parse reports them.
- **`KNOWN-LIMITATIONS`:** rewrite the sync-guard passage (around line 357) to say:
  - single-file reads are race-free on Unix;
  - the directory walk is checked before and after, and a swap during the walk is still not
    caught.

## 4. Orchestrator `up()` and `down()`

- **One lock file**, `typedb.lock` beside `typedb.pid` and `typedb.log` in
  `<cache>/typedb/<version>/` (a `lockfile_path` next to `pidfile_path`), taken with
  `File::try_lock`.
  - `up()` polls `try_lock` with a short `tokio::time::sleep` (about 100 ms), so the wait
    stays async and cancellable and never holds a blocking thread in `flock`.
  - The wait has a deadline. *Builder's call:* `READY_TIMEOUT` plus a margin. When it
    passes, the error names the lock file.
  - The lock file is never deleted; `IndexLock` follows the same rule.
- **Ordering inside `up()`:**
  1. Probe. If something is serving, return `AlreadyRunning` with no lock.
  2. Run `ensure_present`, which is already safe under concurrency through `scratch_tag`.
  3. Take the lock.
  4. **Probe again.** A waiter whose peer finished starting returns `AlreadyRunning`.
  5. Start the server, wait for it to be ready, and clean up on failure, all under the lock.
- **`down()` takes the same lock.** It stays synchronous: it already runs on a blocking
  thread (`down_orchestrated`), so it polls `try_lock` with a short `std::thread::sleep`,
  never a blocking `File::lock`. It can then never kill a half-started child or unlink its
  pidfile in the middle of an `up()`.
  - The deadline is `READY_TIMEOUT` plus the cleanup path's grace and kill waits (about
    90 s), because a cancelled `up()`'s cleanup thread can keep the lock that long.
  - When the deadline passes, `down()` returns an error naming the lock file, never
    `NotRunning`, since a server may be starting.
  - The deadline is a parameter internally, so the "`down()` waits for an in-flight `up()`"
    test runs serviceless with a short deadline.
- **`PendingChild`.** `start_server` returns a guard that owns the `Child`, the pidfile path
  and the lock guard. The guard's `disarm(self) -> Child` is called only after `wait_ready`
  returns `Ok`.
  - **Dropping it armed** (cancellation while waiting for readiness, or while `start_server`
    is still running on its blocking thread) hands everything to a detached cleanup thread,
    the same pattern as `reap_in_background`. That thread stops the child (SIGTERM, wait,
    SIGKILL), reaps it, removes the pidfile, and releases the lock when it finishes.
  - `Drop` itself never blocks. If the thread cannot be spawned, it falls back to
    `child.kill()` and `try_wait()`, without blocking.
  - An unguarded spawned `Child` can't be expressed.
- **The pidfile.** `cleanup_failed_start` and the guard's cleanup remove the pidfile only if
  its contents still equal `child.id()`. That is defence in depth.
- **Tests (serviceless, with fake server binaries in the style of the existing orchestrator
  tests):**
  - two concurrent `up()` calls spawn once;
  - dropping the `up()` future during readiness leaves no live child and no pidfile;
  - `down()` waits for an in-flight `up()`;
  - a mismatched pidfile is not unlinked.

## 5. One write-policy check for agents

### The gap

- `derive`, `cyber_claim` and `cyber_disposition` already refuse by the same method list,
  but with different codes:
  - MCP's `mcp_method` returns `INVALID_INPUT`, with `field: "method"`;
  - `MemWriter::precheck_assert` returns `ENTRENCHMENT_VIOLATION`.
- **`supersede` drops the method.** `parse_supersede` and MCP's `supersede` tool both map it
  to `Entrenchment::for_method`. The result:
  - inside an MCP-started run, `mem.supersede` accepts `type-join`, `cardinality`,
    `functional-dependency` and `type-db-function` (`KNOWN-LIMITATIONS`, *MCP memory
    writes*);
  - MCP's own tool refuses them only by name.
- Dropping MCP's pre-check without fixing this would widen MCP's `supersede`.

### Design

- **`WritePolicy::check_method(self, method) -> Result<(), EpistemicError>`** goes in
  `gecko-extension-api/src/write_policy.rs`. It returns the single `EntrenchmentViolation`
  message that `precheck_assert` builds today, and `precheck_assert` calls it.
- **Supersede keeps the method.**
  - `SupersedeRequest` and `SupersedeOpts` carry `SupersedeTier::{Inherit,
    Entrenchment(Entrenchment), Method(DerivationMethod)}`:
    - the HTTP supersede route passes `Entrenchment` (it runs `Unrestricted`);
    - MCP and `mem.supersede` pass `Method` when a method is given, otherwise `Inherit`.
  - The writer's supersede path calls `write_policy.check_method(m)` for `Method(m)` before
    anything else, then maps the method to its tier as today.
  - *Builder's call:* whether the method reaches `MemWriter::supersede` itself or is checked
    in `execute_supersede` through an `EpistemicWriter::write_policy()` accessor. Prefer
    whichever keeps the check inside the writer, so a future caller can't skip it.
- **Checked before connecting.** `MemSession::{derive, supersede, claim, disposition}` call
  `self.db.write_policy().check_method(method)` first, before opening a writer, connecting
  to TypeDB, or resolving a `logic_id` or `technique_id`. An agent's disallowed method is
  then refused identically when TypeDB is down, and `cyber_claim` never answers `NOT_FOUND`
  before the policy check.
- **MCP parses only.** `mcp_method` becomes a plain parse, `DerivationMethod::from_str`,
  with its default of `llm-synthesis` kept:
  - a name that is not a method stays `INVALID_INPUT` with `field: "method"`;
  - a real method that policy forbids is `ENTRENCHMENT_VIOLATION`, with `field: None`, from
    `MemSession`.

  `MCP_METHODS` is deleted. The input schemas' static
  `#[schemars(extend("enum" = ["llm-synthesis", "external-tool", null]))]` literals and the
  doc comments cannot read a constant, so a unit test pins each listed enum against
  `WritePolicy::AGENT_METHODS`.
- **Tests:**
  - an MCP `supersede` with `type-join` is `ENTRENCHMENT_VIOLATION`;
  - `mem.supersede(…, {method: "type-join"})` in an MCP-started run is refused with the same
    message;
  - the existing MCP derive and claim refusals (`gecko-mcp/tests/server_test.rs` around lines
    625 and 758) change to the new code and `field: None`, and stay serviceless;
  - an unknown method name is still `INVALID_INPUT`.
- **`KNOWN-LIMITATIONS`:** delete the *`mem.supersede` in an MCP run checks the tier, not
  the method* bullet, and update the paragraph that names `INVALID_INPUT` for MCP's method
  refusal.

## Closing the item

- Move the N36 row to *Landed since the review* in `OWED-WORK-LEDGER.md`, naming this doc and
  the pinning tests. Update the *Next up* paragraph, since N36 no longer remains.
- Update `KNOWN-LIMITATIONS.md` as listed in §§2, 3 and 5.
- Update `CLAUDE.md` only where this changes what it says: the HTTP server paragraph should
  mention the registry's query-key check.

## Left to the builder

- Task order and commit boundaries.
- The calls marked *builder's call* above.
- The exact names of new types, as long as they make the illegal states named above
  unrepresentable.
