# `gecko-server` v0 (N26a + N26b): Design

Ledger row: N26 in `docs/refactor/OWED-WORK-LEDGER.md`. It ships as two rows and two
PRs: **N26a** (the synchronous server and the OpenAPI contract) and **N26b** (jobs and
SSE). Background: runtime spec `2026-11-29-gecko-runtime-and-cli-json-design.md` §2
Stage 3 and §3, and UI design `2026-11-28-gecko-ui-architecture-and-ux-design.md` §4.

## 1. Intent

`gecko-server` is a localhost HTTP API over `gecko-runtime`. It is for **Stage 4's
`gecko-studio`**, a browser app a security practitioner uses to onboard (start TypeDB,
fetch the model, import ATT&CK, sync bundles), read and correct epistemic memory, and
run playbooks. It is a thin layer: every operation is an existing `GeckoRuntime` /
`Database` / `MemSession` call, and the server adds only transport, security and job
tracking.

Three things make it more than a router:

- **Any web page in the user's browser can reach `127.0.0.1`.** The server exposes
  destructive and filesystem-reading operations, so it authenticates every call and
  refuses foreign `Host` and `Origin` headers even on loopback.
- **The OpenAPI document is the contract with a separate repository.** `gecko-studio`
  generates its TypeScript types from the committed `openapi.json`, so the document must
  match the wire format exactly, and must not drift silently.
- **Onboarding operations take minutes.** A full Enterprise ATT&CK `sync-stix` takes
  ~155 s, a model fetch moves 1.3 GB, and a playbook may run up to 600 s. They run as
  server-side **jobs** that survive a page reload and can be watched from a second tab.

## 2. Goals, non-goals, anti-goals

**Goals**

- Every existing runtime operation that makes sense over HTTP has a typed route (§6).
- Every route, request, response, query parameter and job event is in a committed
  OpenAPI 3.1 `openapi.json`, with a CI test that fails on drift and a test that
  checks real serialized responses against their schemas.
- Every failure, including the server's own refusals (auth, Host/Origin, body size,
  bad JSON), is the shared `{"error": {code, field?, message, details?}}` envelope with
  a mapped HTTP status.
- A reloaded tab can find running jobs and reattach to their progress without missing
  or repeating an event.
- `Database::watermark()` gives the UI a cheap change token for its "Data changed —
  Refresh" banner.

**Non-goals (v0)**

- Cancelling a running job. Syncs and model fetches are single transactions or
  blocking work that cannot stop cleanly mid-flight. `POST /jobs/{id}/cancel` is
  deferred.
- Live tailing of playbook `console.log`. The runtime emits `PlaybookLog` events in a
  burst after the run ends (`gecko-runtime/src/observer.rs`); a run's job shows
  `ExecutingPlaybook`, then silence, then the logs and result. Changing that is a
  `wasm_executor.rs` change outside N26.
- Jobs surviving a server restart. The job table is in memory.
- The N27–N29 read models (bundles, concepts, schema, timeline, runs, matrix,
  detections), generic `/ext/{ext}/{func}` dispatch, and `?dry_run` sync previews.
- Linking a `recall` in one HTTP request to a `derive` in another (one run per request).
- `init_config` over HTTP (the server has already loaded its `gecko.toml`).
- Release packaging (Homebrew formula, Dockerfile, release workflow) for the
  `gecko-server` binary. It ships as its own binary in the workspace; packaging comes
  with Stage 4. *(My call.)*

**Anti-goals** (failures even if everything technically works)

- Listening on a non-loopback address. v0 refuses to bind one.
- A bearer token in a query string. The token travels only in `Authorization`. Browser
  `EventSource` cannot send that header, so Studio reads SSE through `fetch()` and a
  `ReadableStream`; the server never accepts `?token=`.
- A client choosing the actor or provenance a write is stamped with. Writes always use
  `[identity] actor` and `ProvenanceSource::Manual`; `view_as` is read-only (runtime
  spec §3.1–3.2).
- An HTTP client writing to an arbitrary path: no client-chosen model path, no
  `custom_schema` path on `schema-init`.
- An `openapi.json` that says one thing while the wire says another.

## 3. Constraints

- Edition 2024 workspace crate `gecko-server` (lib + bin `gecko-server`), a default
  member. It depends on `gecko-runtime`, never on `gecko-engine` directly beyond what
  `gecko-runtime` re-exports.
- **axum 0.8.** Its `{db}` path syntax is the OpenAPI syntax, so paths need no
  translation. typedb-driver already pulls axum 0.7.9 through tonic 0.12; the second
  version is accepted (`deny.toml` warns on duplicates, never fails).
- Candle-free CI: `real-embedder` is a default feature only, and the CI guard still
  passes with `--no-default-features --features cyber`.
- `#![deny(clippy::print_stdout, clippy::print_stderr)]` in `lib.rs`; logging goes
  through `tracing`.
- Existing rules hold: parameterized TQL, greenfield comments, `@doc` on any new schema
  type, no blocking on async threads, poison-tolerant locks on best-effort paths,
  integration tests on throwaway databases with `--test-threads=1`, never the `gecko`
  database.
- Ledger rule: one item per branch and PR, each from a fresh `main`. N26-pre (already
  on `n26-gecko-server`) lands first, then N26a, then N26b.

## 4. Approaches considered

**OpenAPI generation.** (a) A small builder over the workspace's `schemars = "1"`
(**chosen**): no new macro system, no alpha dependency, ~300 lines of our own code.
(b) `aide` 0.16: nicer ergonomics, but an alpha release underneath the public contract.
(c) `utoipa`: a second schema-macro ecosystem next to the `JsonSchema` derives that
`gecko-mcp` already uses. Rejected.

**Long operations.** (A) The same route answers JSON or, on `Accept:
text/event-stream`, an SSE stream; no server state. (B) **Jobs (chosen):** the route
returns `202` and a job, and progress streams from the job. B wins because onboarding
must survive a reload and a second tab without blind double-clicks. Within B, **pure
202** (chosen) over a hybrid `?wait=true`: one response shape per route keeps the
generated TypeScript clean, and synchronous scripting already exists as `gecko --json`.

**Split.** One PR would exceed ~5k lines across six crates. **Two PRs (chosen)**: N26a
is a working server that N26b extends.

## 5. Architecture

### 5.1 Crate layout

```
gecko-server/
  Cargo.toml            # features: default = ["real-embedder", "cyber"]; cyber, real-embedder pass through
  openapi.json          # committed, generated with --features cyber
  src/
    lib.rs              # pub fn app(state) -> Router; pub fn openapi() -> OpenApi
    main.rs             # args, config, token, bind, graceful shutdown
    config.rs           # the [server] table
    security.rs         # Host, Origin/CORS, bearer middleware
    error.rs            # ApiError, ApiErrorCode, status mapping
    extract.rs          # ApiJson, ApiQuery, ReadDb, WriteDb, TargetDb
    openapi/            # the typed route registry and document builder
    routes/             # system.rs, playbooks.rs, query.rs, memory.rs, cyber.rs (+ jobs.rs, N26b)
    jobs/               # JobStore, JobObserver (N26b)
```

The server parses its own `[server]` table from the same `gecko.toml`, the way
`gecko-mcp` parses `[mcp]` (`gecko-mcp/src/config.rs`): an unknown key is a config
error, and the other tables belong to `GeckoConfig`.

### 5.2 Configuration

```toml
[server]
port = 7429                     # bound on 127.0.0.1 only
token_file = "/abs/path"        # optional; see §5.3
allowed_origins = ["http://localhost:5173"]   # browser origins that may call; none by default
allow_query = false             # the admin TypeQL route
# N26b, additive:
allowed_roots = ["/abs/dir"]    # where sync routes may read
max_concurrent_runs = 4
```

CLI: `gecko-server --config <gecko.toml> [--port N] [--allow-root DIR]...`, with the
usual `[typedb]` connection overrides from `gecko-bin`. `--allow-root` appends to
`allowed_roots` (N26b). A non-loopback bind is not configurable in v0.

### 5.3 Security

Middleware order, outermost first:

1. **Body limit:** `DefaultBodyLimit` of 2 MiB → `413 PAYLOAD_TOO_LARGE` envelope.
2. **Host:** the `Host` header must equal `127.0.0.1:<port>`, `localhost:<port>` or
   `[::1]:<port>` exactly; anything else (DNS rebinding) → `403 FORBIDDEN_HOST`.
3. **Origin + CORS:** no `Origin` (curl, scripts) passes. An `Origin` listed in
   `allowed_origins` passes and gets CORS headers for exactly that origin (never `*`).
   An `OPTIONS` preflight from an allowed origin is answered here, before auth (a
   preflight carries no `Authorization`). Any other `Origin` → `403 FORBIDDEN_ORIGIN`.
4. **Bearer:** `Authorization: Bearer <token>`, compared in constant time
   (`subtle`) → otherwise `401 UNAUTHORIZED`. Applies to every `/api/v0/*` route,
   including `/health`.

**The token.** In order: `GECKO_SERVER_TOKEN` (env), else the contents of `token_file`,
else `<cache root>/server/<port>.token`. That file is reused across restarts, so a
restart does not sign Studio out, and it is keyed by port, so two servers never
overwrite each other's token. When it is missing, the server generates 32 random bytes
(hex), writes them to a temp file (mode `0o600` from the first byte) and links it into
place, so a concurrent reader never sees a half-written token. The `server/` directory
is created `0o700` and must pass the checks `wasm_executor.rs` uses for the compile
cache (absolute, no `..`, not a symlink, owned by the effective user, not group- or
other-writable); the cache root above it is not checked, since it is created under the
umask. A relative cache root is refused, even when the semantic index is off. Every
token file read must be a regular file owned by the effective user and readable by no
one else. A blank `GECKO_SERVER_TOKEN`, or one with control characters, is refused at
startup. With `--port 0` (an ephemeral port, as tests use) nothing is written and the
token is generated in memory, so parallel test servers never share a file. A file or
directory that fails a check is refused at startup. The server logs the file's path,
never the token.
The server binds its listener first and builds the Host check from
`listener.local_addr()`, so an ephemeral port is checked against the real port, not 0.
`gecko-server --print-token` prints the token for the configured port and exits,
creating the file the same way if it is missing (and refusing `--port 0`); in v0
the user pastes it into Studio once. *(My call.)* A launch URL that carries the token
in its `#fragment` is left to Stage 4. `allowed_origins` is empty by default on
purpose: Studio's dev origin is configured explicitly. The token is a `BearerToken` newtype with a redacted `Debug`; the clap env flag
uses `hide_env_values`.

### 5.4 Errors

The server's `ApiError` serializes to the same envelope as `ErrorEnvelope`. Its code
enum is `ErrorCode`'s variants plus the server's own:

| Code | Status |
|---|---|
| `INVALID_INPUT`, `INVALID_TIMEOUT`, `QUERY_ERROR`, `INVALID_JSON` (server) | 400 |
| `UNAUTHORIZED` (server) | 401 |
| `FORBIDDEN_HOST`, `FORBIDDEN_ORIGIN`, `FEATURE_DISABLED`, `RESERVED_DATABASE` | 403 |
| `NOT_FOUND`, `DATABASE_NOT_FOUND`, `ROUTE_NOT_FOUND` (server) | 404 |
| `METHOD_NOT_ALLOWED` (server) | 405 |
| `CONCEPT_RETIRED`, `CONCEPT_ID_COLLISION`, `BELIEF_TIER_WRITE`, `ENTRENCHMENT_VIOLATION`, `TYPE_CHANGE_REFERENCED`, `TYPE_CHANGE_SHARED`, `CONFLICT` (server, N26b) | 409 |
| `PAYLOAD_TOO_LARGE` (server) | 413 |
| `NOT_EXECUTABLE` | 422 |
| `TOO_MANY_JOBS` (server, N26b) | 429 |
| `TYPEDB_AUTH_FAILED` | 502 |
| `TYPEDB_UNREACHABLE`, `SHUTTING_DOWN` (server, N26b) | 503 |
| `CONFIG_ERROR`, `SCHEMA_ERROR`, `TYPEDB_CONNECTION_CONFIG`, `ORCHESTRATOR_ERROR`, `STORAGE_ERROR`, `IO_ERROR`, `INTERNAL` | 500 |

`ErrorCode` is `#[non_exhaustive]`, so a `match` on it outside `gecko-runtime` needs
a wildcard arm. The runtime half of the mapping therefore lives in `gecko-runtime` as
`ErrorCode::http_status(&self) -> u16` (a plain number, so `gecko-runtime` takes no
`http` dependency), an exhaustive `match` with no `_` arm, so a new code cannot
ship without a status. The server's own codes are a separate enum, matched
exhaustively in `gecko-server`. A test walks every variant of both.
Custom `ApiJson<T>` / `ApiQuery<T>` extractors turn axum's text/plain rejections into
`400 INVALID_JSON` / `400 INVALID_INPUT` envelopes. A playbook run whose program failed
is a successful job whose `RunOutcome.execution.success` is `false` (as with `gecko
--json`), not an error.

### 5.5 Databases, actors and write policy

Three extractors make the rules structural:

- **`ReadDb`**: the database must exist (one `databases()` check per request) and the
  name must pass the database-name check. It accepts an optional `?view_as=<actor>`,
  validated as an `ActorName`, and applies it with `Database::with_actor`.
- **`WriteDb`**: existence check as above; always `[identity] actor`; has no `view_as`
  field at all, so a write route cannot accept one.
- **`TargetDb`**: name check only, no existence check, for routes that create the
  database (`schema-init`, and in N26b `cyber/sync-stix`; `/sync/okf` checks the resolved name the same way).

The existence check runs before any `rt.database(name)` call, so a bad `{db}` never
opens `<db>.hnsw.lock` (`KNOWN-LIMITATIONS.md`), never adds a permanent entry to
`SharedConnection`'s per-database write lanes, and returns `404 DATABASE_NOT_FOUND`
instead of a `500 STORAGE_ERROR`. `DELETE /databases/{db}` is idempotent on an absent
database and refuses `gecko` (the engine already does).

**`view_as` is accepted only where it is honest:** belief list, card, provenance,
blast-radius, and **temporal** recall (`as_of` or `known_at` set). A present-state
recall records a retrieval event, `surfaced` edges, a run and possibly an `agent` node,
so with `view_as` it would mint records stamped as another actor: `view_as` on a
present-state recall is `400 INVALID_INPUT` (`field: "view_as"`). Cyber reads do not
consult the actor and take no `view_as`.

**Write policy:** `WritePolicy::Unrestricted` (unlike `gecko-mcp`'s `Agent`), because a
human practitioner records human assertions and retracts them. So the request types do
expose the tier controls (`retract`'s `max_entrenchment`, `supersede`'s
`entrenchment`), as the CLI does: the server serves the same human as the CLI, and a
stolen token is already a full write credential, so a server-side cap would not shrink
that threat. Every direct write
stamps `ProvenanceSource::Manual`.

**Database locks.** Server state holds a `DbLocks` table that every mutating request
consults before touching TypeDB; a conflict is `409 CONFLICT` whose `details` list the
current holders, each `{ "kind", "job_id"? }`. `kind` names the operation (`sync_okf`,
`playbook_run`, `schema_init`, `memory_write`, …), and `job_id` is present only when
the holder is a job; a synchronous request has none, and shared run holds list every
run. There are three kinds of hold:

| Hold | Taken by | Refuses (409) |
|---|---|---|
| **Exclusive on `{db}`** | `sync_okf`, `sync_stix`, `sync_sensors` jobs | any other sync, `playbooks/run`, memory and cyber writes, present-state recall, `schema-init` and `DELETE` on that database; `typedb/down` |
| **Shared run on `{db}`** (counted) | `playbooks/run` jobs | syncs, `schema-init` and `DELETE` on that database; `typedb/down`. Other runs (up to `max_concurrent_runs`), writes and recalls proceed. |
| **Global lifecycle** | `typedb/up`, `typedb/down` jobs | any other up/down, any new database hold (job or write). `down` is also refused while any database hold exists; `up` is not. |
| **Named** (`model`) | `model/fetch` jobs | another model fetch only |

Runs share rather than exclude, because each run's belief commits are short and
already serialized by `GraphHandle::write_gate`; an exclusive hold would let a
one-database user run only one playbook at a time and make `max_concurrent_runs`
meaningless. Reads never consult `DbLocks`: status, watermark, playbooks, belief reads,
provenance, blast radius, cyber reads, `query` and temporal recall run during syncs and
runs.

N26a ships `DbLocks` with its write guard, and its synchronous mutating routes
(`schema-init`, `DELETE`, memory and cyber writes, present-state recall) take a
short-lived hold for the length of the request: `DELETE` and `schema-init` take the
exclusive hold; writes and present-state recall take a shared hold. N26b's jobs take
holds through the same table, so N26a's handlers do not change.

**Memory sessions:** each write request mints a fresh `db.mem_session()`. A shared
session would stamp every UI click with one `run_id` (breaking N28's Run page) and
share retrieval scratch across unrelated actions.

**Request bodies** are server-owned DTOs (with `JsonSchema` directly), converted into
the runtime's `*Opts`. They carry no actor and no provenance source, so neither can be
forged.

### 5.6 OpenAPI

**Typed registry.** Routes are registered through a small API whose generic parameters
are inferred from the handler's signature, e.g.

```rust
api.get("/api/v0/db/{db}/memory/belief", belief_card);   // fn(ReadDb, ApiQuery<IdQuery>) -> ApiResult<BeliefCard>
```

A trait over handler function types extracts the query type, body type and response
type, so the compiler guarantees that what lands in `openapi.json` is what the handler
uses; the same call adds the axum route. There is no parallel metadata table. Each
registration also names its summary, tag, and the error codes it can return (which
become documented responses with the envelope schema).

**The document.** OpenAPI 3.1 (JSON Schema 2020-12), `info.version = "v0"`. A
`schemars::SchemaGenerator` with `definitions_path = "#/components/schemas/"` collects
every type into `components.schemas`; paths and schemas are held in `BTreeMap`s so the
output is byte-stable. Query-parameter structs are reflected into `parameters` (one per
property, with `required` from the schema). The bearer scheme is a `securitySchemes`
entry applied globally. **N26b** adds the job event types (`JobEvent`,
`JobProgress`, `JobResult`, …) to `components.schemas` even though SSE frames have no
OpenAPI transport, so Studio can import exact types for parsing them.

**Schema derives in other crates.** Response DTOs live in five crates: `gecko-runtime`,
`mem-gecko` (reads), `gecko-engine` (`SyncResult`, `FailureKind`,
`BeliefTierChange`/`Measure`), `gecko-extension-api` (`BeliefState`, `Visibility`,
`DerivationMethod`, `Entrenchment`, `SupersedeMode`) and `cyber-gecko` (`detect::*`).
Each gets an optional `schemars` dependency behind a `schema` feature, and its DTOs get
`#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]`. `gecko-server` turns
the features on. Optional dependencies forward the feature weakly
(`"cyber-gecko?/schema"` in `gecko-runtime`), so a build without `cyber` (CI's
`--no-default-features` clippy pass) still compiles `gecko-server` without turning
cyber on. (`scripts/check-extension-deps.sh` bans only `gecko-engine` and
`typedb-driver` under `extensions/`, so `cyber-gecko` may depend on schemars.)

Known places where a naive derive would lie, each needing an explicit schema:

- **Kebab-case enums.** `BeliefState`, `Entrenchment`, `Visibility`, `DerivationMethod`
  serialize PascalCase by default (HNSW snapshot compatibility) and are written
  kebab-case in read DTOs through `#[serde(with = "kebab")]`
  (`core/gecko-extension-api/src/kebab.rs`), which needs an explicit schema. Those fields take
  `#[schemars(with = …)]` pointing at a kebab-case schema type.
- **`ExecutionOutcome`** has a hand-written `Serialize` that adds `success` and
  deserializes through `ExecutionOutcomeRecord`; its schema is
  `ExecutionOutcomeRecord`'s.
- **`PlaybookTimeout`** serializes through `TimeoutRecord` and is flattened into
  `PlaybookSummary`; its schema is `TimeoutRecord`'s.

**Tests.**

- **Drift:** a test regenerates the document and compares it with the committed
  `gecko-server/openapi.json`; `UPDATE_OPENAPI=1` rewrites the file. It runs under
  `#[cfg(feature = "cyber")]`, matching CI's `--features cyber`, so the committed file
  always includes the cyber routes.
- **Wire conformance:** a test serializes fixture values of every response DTO (and,
  in N26b, every job event variant) and validates each against its component schema
  with the `jsonschema` crate (dev-dependency, MIT). This is what catches serde and
  schemars disagreeing, including any case not listed above.
- **Coverage:** a test asserts that every route the router serves appears in the
  document (they come from one registration, so this guards the registry itself).

### 5.7 Watermark

`Database::watermark() -> Watermark { token: String }`: one read transaction whose
result is hashed into an opaque token. It is separate from the HNSW `IndexWatermark`,
which deliberately tracks only what index reconciliation needs
(`core/mem-gecko/src/tql.rs`, `index_watermark_read`). The rule: **the token changes
exactly when knowledge changes**, whoever changes it: a route, the CLI, MCP, or a
playbook's writes. Knowledge here is belief-validity rows, episodes,
contradictions/anomalies (`contest`), `rests-on` edges, cyber claims and dispositions,
and bundle syncs. Audit records are not knowledge: run records, retrieval events,
`surfaced` edges and `agent` nodes do not move the token. So a recall does not move it,
and neither does a playbook run that wrote no knowledge. *(My call.)* N28's Activity
Log can carry its own token for runs. A database that is dropped and recreated may get
a token it had before; Studio sees the drop through `GET /databases`. Cyber claims and
dispositions are beliefs, so they move the belief-validity part of the token; the
watermark read needs no cyber-specific query and never assembles extensions
(`server_and_read_ops_never_assemble_extensions` still holds).

Bundle syncs need a change in the engine: `bundle` already owns `synced-at
@card(0..1)` (`core/gecko-engine/schema/core_schema.tql`), but `upsert_bundle` never
writes it. `sync_bundle` stamps it on every sync, including one that changed nothing.
(N27's `GET /bundles` needs the same field.) The token's components are the builder's
choice (maxima of time attributes and counts), as long as the rule above holds; the
test is a table of one mutation per kind, each asserting the token moved, plus a recall
asserting it did not.

`GET /api/v0/db/{db}/watermark` returns it.

### 5.8 Graceful shutdown (N26a)

SIGINT/SIGTERM stop accepting connections (axum graceful shutdown), let in-flight
requests finish, then evict every open index handle off the async threads, saving each
(as `gecko-mcp/src/main.rs` does for its one database). `GeckoRuntime` gains an async
"evict all open indexes" (wrapping the existing `evict_index_off_thread`). N26b extends
the hook to drain jobs first (§7.6).

The number of open index handles is bounded by the number of existing databases,
because of the existence guard; v0 adds no LRU cap.

## 6. N26a routes (synchronous)

All under `/api/v0`. `{db}` is a path segment; concept and belief ids, which contain
`/`, travel as `?id=`.

| Method | Path | Runtime call | Notes |
|---|---|---|---|
| GET | `/health` | — | version, enabled extensions, embedder mode, configured actor, whether `allow_query` is on |
| GET | `/doctor` | `doctor::run` | |
| GET | `/databases` | `databases()` | |
| POST | `/databases/{db}/schema-init` | `schema_init` | `TargetDb`; no custom-schema path |
| DELETE | `/databases/{db}` | `drop_database` | idempotent; refuses `gecko` |
| GET | `/db/{db}/status` | `status()` | |
| GET | `/db/{db}/watermark` | `watermark()` | |
| GET | `/db/{db}/playbooks` | `playbook_list` | paged |
| GET | `/db/{db}/playbook?id=` | `playbook` | |
| POST | `/db/{db}/query` | `query` | `403 FEATURE_DISABLED` unless `allow_query`; read transaction; `limit` above `DEFAULT_QUERY_LIMIT` (1,000) is `400` |
| GET | `/db/{db}/memory/beliefs` | `belief_list` | `view_as` |
| GET | `/db/{db}/memory/belief?id=` | `belief_card` | `view_as` |
| GET | `/db/{db}/memory/provenance?id=` | `provenance` | `view_as` |
| GET | `/db/{db}/memory/blast-radius?id=` | `blast_radius_preview` | `view_as` |
| POST | `/db/{db}/memory/recall` | `recall` | `view_as` only when temporal |
| POST | `/db/{db}/memory/episodes` | `remember` | `WriteDb`, Manual |
| POST | `/db/{db}/memory/beliefs` | `derive` | |
| POST | `/db/{db}/memory/supersede?id=` | `supersede` | |
| POST | `/db/{db}/memory/retract?id=` | `retract` | |
| POST | `/db/{db}/memory/anomalies` | `contest` | |
| POST | `/db/{db}/memory/rests-on` | `rests_on` | |
| GET | `/db/{db}/cyber/coverage-gaps` | `coverage_gaps` | `cyber` feature, and cyber enabled |
| GET | `/db/{db}/cyber/blinded` | `blinded` | |
| GET | `/db/{db}/cyber/recommend-sources` | `recommend_sources` | |
| GET | `/db/{db}/cyber/precision?id=&window=` | `precision` | `id` is the logic id; `window` in seconds |
| POST | `/db/{db}/cyber/claim` | `claim` | `WriteDb`, Manual |
| POST | `/db/{db}/cyber/disposition` | `disposition` | |

Cyber routes compile only with the `cyber` feature; on a build with it but a config that
does not enable cyber, they return `403 FEATURE_DISABLED`.

`recall` stays synchronous: a present-state recall is normally milliseconds, but a
cold embedder load (or `auto_fetch = true`) can take seconds. The doc for the route
says to stage the model with `POST /model/fetch` (N26b) first.

## 7. N26b: jobs and SSE

### 7.1 Job routes

| Method | Path | Runtime call | Holds (§5.5) |
|---|---|---|---|
| POST | `/typedb/up` | `up` | one TypeDB lifecycle lock shared by up and down |
| POST | `/typedb/down` | `down` | same lock |
| POST | `/model/fetch` | `model_fetch` | one model lock; configured model and path only |
| POST | `/sync/okf` | `sync_okf` | exclusive hold on the resolved database |
| POST | `/db/{db}/cyber/sync-stix` | `sync_stix` | exclusive hold on `{db}`; `TargetDb` |
| POST | `/db/{db}/cyber/sync-sensors` | `sync_sensors` | exclusive hold on `{db}` |
| POST | `/db/{db}/playbooks/run?id=` | `run_playbook` | shared run hold on `{db}`, then a `max_concurrent_runs` permit |

**Allowed roots.** With `allowed_roots` empty, every sync route is `403
FEATURE_DISABLED` (disk sync is not configured), saying nothing about the path. Once
roots are configured, a path outside them, or one that does not exist or is the wrong
kind, gets the one uniform `400 INVALID_INPUT` refusal.

**Choosing the database for an OKF sync.** The body is `{ path, database? }`. Before
the job exists the server checks `path` with `AllowedRoots::check_dir`; when `database`
is absent it reads the name with `gecko_runtime::bundle_name` (only `bundle.json`, off
the async threads), not `prepare_okf_sync`, which would parse the whole bundle and
emit progress before there is a job to carry it. It then validates the name (400),
takes the exclusive hold (409), and records the resolved name on the job, so `GET
/jobs?database=` finds OKF syncs the same way as STIX and sensor syncs. This mirrors the
CLI: the bundle's own name by default, an explicit `database` to share one.
`sync-stix` and `sync-sensors` keep `{db}` in the path, because their files carry no
name to default to.

Each returns `202` with the job's `JobRecord`. Everything that can be checked before
the work starts is checked before a job exists: auth, Host/Origin, the database guard,
`allowed_roots`, the body, and the `DbLocks` holds (§5.5), which the job then keeps
until it finishes. A held lock is `409 CONFLICT` whose
`details` names the running job's id, so Studio can attach to it instead.

Job routes:

- `GET /jobs?database=&status=`: a `JobSummary` (id, kind, database, status and timestamps, without the result or error) per job the store holds, newest first.
- `GET /jobs/{id}`: one `JobRecord`.
- `GET /jobs/{id}/events`: SSE (§7.3).

### 7.2 Job model

```rust
pub struct JobId(Uuid);                       // distinct from RunId and concept ids
pub struct JobRecord { id: JobId, kind: JobKind, database: Option<String>, state: JobState }
pub enum JobState {
    Queued    { created_at },
    Running   { created_at, started_at },
    Succeeded { created_at, started_at, finished_at, result: JobResult },
    Failed    { created_at, started_at, finished_at, error: ErrorEnvelope },
}
pub enum JobResult { TypedbUp(UpReport), TypedbDown(DownReport), ModelFetch(ModelFetchOutcome),
                     SyncOkf(SyncOkfOutcome), SyncStix(SyncStixOutcome),
                     SyncSensors(SyncSensorsOutcome), PlaybookRun(RunOutcome) }
```

`JobState` and `JobResult` are tagged enums in the schema, never `serde_json::Value`. A
playbook run is `Queued` until it holds a run permit, so the client gets `202` at once
and can see why the run is waiting.

The work runs on its own `tokio::spawn`ed task, holding a runtime handle built with
`with_observer(JobObserver)`, so closing a tab never cancels it.

### 7.3 Events and replay

Every event a job emits gets a per-job monotonic `seq: u64`, sent as the SSE `id:`.
Frames are typed: `event: progress` (a serializable view of `RuntimeEvent`), `event:
state` (Queued → Running), and exactly one terminal `event: result` or `event: error`,
after which the stream closes. Keep-alive comments are on.

`JobObserver::event` is called synchronously from async workers and from
`spawn_blocking` threads, so it never blocks: it locks the job briefly, appends to the
job's buffer, and does a non-blocking `broadcast::send`.

**Subscribe without gaps or repeats.** A subscriber, under the job's lock, subscribes
to the broadcast first and then copies the buffered events, noting the last `seq`
copied; it sends the copy (starting after `Last-Event-ID` if the client sent one), then
forwards live events, skipping any with `seq` at or below the last one copied.

**A slow subscriber never loses the outcome.** The terminal outcome is written into the
job record before it is broadcast. On `RecvError::Lagged` the stream re-reads the
buffer from its last sent `seq`; if the job has finished, it sends the terminal frame
from the record and closes. Requesting `/events` on a finished job replays what is
buffered and the terminal frame, then closes.

### 7.4 Bounds

- The buffer keeps at most 1,000 events per job; model-file progress is not appended
  but kept in one overwritten "latest progress" slot, so a 1.3 GB fetch does not fill it.
- At most 16 jobs `Queued` or `Running` (`TOO_MANY_JOBS`, 429, beyond that).
- Finished jobs are kept for 1 hour, and at most 128 of them; eviction removes the
  oldest finished ones. A queued or running job is never evicted.

These numbers are the builder's call to tune; the rules (bounded, never evicting active
jobs) are not.

### 7.5 Shared pieces moved out of `gecko-mcp`

`gecko-runtime` gains a small module with `AllowedRoots` (canonicalizes its roots at
startup; `check_dir` and `check_file` return `CheckedDir` / `CheckedFile` newtypes
whose `recheck()` re-validates the leaf just before use; one uniform refusal message
that does not reveal whether a path exists), the database-name check, and absolute-path
validation. `gecko-mcp`'s `check_bundle_path` / `recheck_bundle_dir` move onto it;
`sync_okf` uses `check_dir`, `sync_stix` and `sync_sensors` use `check_file`.
`McpConfig`/`ToolPolicy` and the server's config stay separate. `max_concurrent_runs`
is an `Arc<Semaphore>` in each server.

The database-name check and the absolute-path validation (`gecko-server` checks its
config's paths at startup as `gecko-mcp` does, so a relative `cache_dir` is refused
before the token file or the compile cache is touched) are needed in N26a, so they land
there; `AllowedRoots` lands in N26b with the routes that use it.

### 7.6 Shutdown with jobs

On a signal: refuse new jobs, stop accepting connections while open event streams stay
alive, wait up to 10 s for running jobs to finish, then close the remaining streams,
evict index handles and exit. A job still running at the deadline is
abandoned: a sync's transaction rolls back, and what a playbook run already committed
stays committed (as in `gecko-mcp`).

## 8. Testing

- **Serviceless (`just test`):** status mapping exhaustiveness; extractor refusals;
  Host/Origin/CORS/bearer matrix (missing, wrong, other origin, preflight from allowed
  and disallowed origins, token never in a query string); config parsing; OpenAPI drift,
  wire conformance and coverage; `JobStore` (subscribe-vs-replay ordering,
  `Last-Event-ID` resume, lagged subscriber still gets the terminal frame, active jobs
  never evicted, bounds).
- **Live TypeDB (`tests/`, throwaway databases, `--test-threads=1`):** one round trip
  per route family through a real socket; database guard (an unknown `{db}` returns 404
  and creates no `<db>.hnsw.lock`); `view_as` on read vs. its refusal on present-state
  recall and absence on writes; writes stamped with `[identity] actor` and `Manual`;
  watermark table (§5.7); `DbLocks` (each row of §5.5's table, serviceless); N26b: a sync job end to end with its SSE stream, a reload
  mid-job (reattach with `Last-Event-ID`), a write refused with `409` naming a
  running sync, two runs on one database proceeding together, run permits queueing, an
  OKF sync defaulting its database to the bundle's name.
- CI: the existing nextest and clippy commands cover the new crate as a default member;
  the drift test runs because CI passes `--features cyber`.

## 9. Ledger and branches

- N26-pre opens its PR from `n26-gecko-server` and merges first.
- N26a branches from fresh `main`, replaces the N26 ledger row with N26a and N26b rows,
  and carries this design doc.
- N26b branches from `main` after N26a merges.

## 10. Left to the builder

- How `DbLocks` is built (a mutex-guarded map of per-database hold counts is enough),
  within §5.5's table.
- The exact shape of the handler-signature trait in the registry, and how summaries
  and error lists are attached.
- The watermark's components and hash, within §5.7's rule.
- The shape of the serializable view of `RuntimeEvent`. It lives in `gecko-runtime`
  (an exhaustive conversion next to the enum, with a `schema`-gated derive), because
  `RuntimeEvent` is `#[non_exhaustive]`: a conversion in `gecko-server` would need a
  wildcard arm and would silently drop new events. Path fields become UTF-8 strings
(`display().to_string()`) in the view, so it derives `Serialize` and `JsonSchema`
cleanly.
- Request DTO field names, following the CLI flags and MCP tool arguments where they
  exist.
- Job bounds and timeouts (§7.4, §7.6).
- Whether `GET /health` reports TypeDB reachability or leaves that to `/doctor`.
