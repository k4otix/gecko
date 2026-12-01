# N19 — `gecko-mcp` skeleton — Design

**Status:** Approved 2026-12-01
**Ledger:** N19 (`docs/refactor/OWED-WORK-LEDGER.md`)
**Implements:** the `gecko-mcp` crate of Stage 2 of `2026-11-29-gecko-runtime-and-cli-json-design.md`
(the "runtime spec"), with Decisions 1 (actor from config) and 3 (the server is a long-lived
holder of N18's `<db>.hnsw.lock`). Recall (N20), direct memory writes (N21), belief reads (N22)
and cyber tools (N23) add tools to this crate later.

## Intent

An AI agent should be able to drive GECKO over MCP with every guarantee the CLI has: the
actor stamped by the host from `gecko.toml`, beliefs written only through the epistemic
write path, the index file saved by one process. N19 builds the server those later tools
plug into. It is `gecko-runtime`'s second consumer, after the CLI, so it also shows the
runtime API is enough on its own. The Stage 2 gate (a live agent recalls, derives and runs
cyber analysis) closes at N23. N19's own proof is the concurrent CLI + MCP test.

TypeDB ships its own MCP server (`typedb/typedb-mcp`: raw TypeQL read/write/schema queries,
database and user management). It is not a substitute. Raw writes skip host-stamped
identity, the `belief-validity` rows and supersede/retract rules, the belief-edge registry,
and the index. Raw reads skip `visible-to` and mint no `retrieval-event`. `gecko-mcp` stays
the GECKO-shaped surface and never becomes a second raw-write tool.

## Goals, non-goals, anti-goals

- **Goals:**
  - a stdio MCP server, `gecko-mcp`, bound at startup to one database, with tools `status`,
    `run`, `query` (opt-in) and `sync` (opt-in);
  - a transport-free library (`gecko_mcp`) that holds the tool router and handlers, which
    Stage 3 can mount over Streamable HTTP without duplicating them;
  - failures that carry the runtime's `ErrorEnvelope`, and failed playbooks that are
    reported as errors without losing their diagnostics;
  - safe by default: an agent cannot read other actors' private beliefs or ingest
    arbitrary paths unless `gecko.toml` says so;
  - a test proving a CLI run and a `gecko-mcp` session on one database never overwrite
    the `.hnsw` file.
- **Non-goals:**
  - recall, memory writes, belief reads and cyber tools (N20–N23);
  - live MCP notifications (logging or progress). N17's logs arrive only when the run
    closes, so streaming them adds nothing yet;
  - Streamable HTTP, auth and `Host`/`Origin` checks (Stage 3);
  - STIX and sensors sync (they stay CLI setup steps);
  - several databases per server.
- **Anti-goals:**
  - an agent that can choose or spoof the actor, switch database, drop a database, or
    start and stop TypeDB;
  - anything other than JSON-RPC on stdout;
  - success fabricated over bad input: an unknown field, a non-object `args`, or an
    out-of-range `limit` is an error, never a default;
  - a server that silently falls back to the default config because the MCP host started
    it in another directory;
  - pulling `candle` into `--no-default-features` builds, directly or through a
    dev-dependency.

## Approaches

**The MCP library.**
1. **The official `rmcp` SDK (chosen).** It is maintained by the MCP project, tracks
   protocol revisions, and generates tool input schemas from Rust types. It is a crates.io
   source, and it needs no `candle`.
2. *Hand-rolled JSON-RPC.* No new dependency tree, but GECKO would then own protocol
   negotiation, capability flags, and schema generation across MCP revisions. That is a
   maintenance cost with no matching benefit.

**Database scope.**
1. **Fixed at startup (chosen):** `gecko-mcp --database <name>`, required. The handler holds
   a `Database`, not a `GeckoRuntime`, so the type system rules out cross-database
   operations, drop, up/down and `with_actor`. An LLM typo cannot create an orphan
   database (`sync` creates one that doesn't exist). N21's session-scoped run stays within
   one database. Stage 3 can mount one router per database (`/mcp/{db}`).
2. *Named per call:* more flexible, but every tool takes a `database` argument, the server
   holds a lock for each database the agent touches, and a typo creates a database.

**Tool policy.**
1. **Safe by default (chosen):** `query` is off unless `[mcp] allow_query = true`. `sync` is
   off unless `[mcp] sync_roots` lists folders, and then only bundles inside them. This
   matches the rest of GECKO's posture (S3 default-deny scopes, `auto_fetch = false`,
   `semantic_index.enabled = false`). It closes the write-a-playbook → sync → run path for
   an agent that can write files, and keeps raw reads of other actors' private beliefs
   opt-in.
2. *Open by default:* easier on a single-user laptop, but unsafe as the default for a
   library that Stage 3 will mount over HTTP.

**Relative paths in config.**
1. **`gecko-mcp` refuses them at startup (chosen).** Only the new crate changes, the CLI
   behaves exactly as today, and a misconfigured server fails with a clear error naming
   the key.
2. *The runtime resolves them against the config file's folder.* Arguably right long-term,
   but it is a user-visible CLI change folded into N19.
3. *`gecko-mcp` changes into the config's folder.* `set_current_dir` is process-global (it
   breaks parallel tests and Stage 3 hosts) and silently changes how `bundle_path`
   resolves.

**Run events (the `Observer`).**
1. **Collect per call, return in the result (chosen).** Each `run` and `sync` call uses
   its own collecting observer (synchronous, no channel) that keeps only its kind's events
   as note strings in a `Mutex<Vec<String>>`: `IndexNotSaved` for `run`, `BundleWarning`
   for `sync`. Those go into the result as `notes`; `status` and `query` take no observer.
2. *Forward as MCP log notifications* through a bounded channel and an ordered forwarder
   that flushes before the response. That only pays off once something actually streams.

## Design

### Crate layout

`gecko-mcp/` at the workspace root, in `members` and `default-members`.

- `src/lib.rs`: the server type, the tool router and handlers, input structs, `McpConfig`,
  and the result/error adapters. It has no clap, no stdio transport and no subscriber
  setup. `#![deny(clippy::print_stdout, clippy::print_stderr)]`.
- `src/main.rs`: argument parsing, config loading, the stderr `tracing` subscriber (ANSI
  off), a multi-thread Tokio runtime, and `rmcp`'s stdio transport. `#![deny(clippy::print_stdout)]`.
- Features:
  - `default = ["stdio", "cyber", "real-embedder"]`;
  - `stdio = ["dep:clap", "dep:tracing-subscriber", "rmcp/transport-io"]`, with
    `[[bin]] name = "gecko-mcp" required-features = ["stdio"]`. The subprocess test's
    `[[test]]` entry carries the same `required-features`, or it would not compile under
    `--no-default-features`;
  - `cyber = ["gecko-runtime/cyber"]`;
  - `real-embedder = ["gecko-runtime/real-embedder"]`.
- Depends on `gecko-runtime` with `default-features = false`, so it drops `orchestrate`
  (`tar`/`zip`/`libc`). `gecko-mcp` never brings TypeDB up or down.

### Startup (`main.rs`)

- `--config <path>` is **required and must exist**; a missing file is a startup error. MCP
  hosts often start servers from `/` or `$HOME`, so the CLI's default-path fallback would
  silently run with the mem substrate only, the `system` actor and no index.
- `--database <name>` is required, validated (trimmed, non-empty, no control characters)
  and never defaulted.
- Connection: `--address`, `--username`, `--tls` and `--ca-cert` as on the CLI;
  `--ca-cert` requires `--tls` and must be an absolute path, or startup fails. The
  password follows standard precedence: `--password`, else `GECKO_TYPEDB_PASSWORD`, else
  the CLI's default (`#[arg(long, env = "GECKO_TYPEDB_PASSWORD", default_value = "password")]`),
  so an MCP client config can put it in its `env` block instead of the process arguments.
- `[mcp]` is parsed from the same file into `McpConfig` (`#[serde(deny_unknown_fields)]`),
  so a typo such as `allow_qurey` fails at startup. `GeckoConfig` ignores unknown tables,
  so `gecko-runtime` stays consumer-agnostic. Fields:
  - `allow_query: bool` (default `false`);
  - `sync_roots: Vec<PathBuf>` (default empty). Each root must be absolute, and is
    canonicalized at startup; one that is relative, does not exist or is not a directory
    is a startup error;
  - `max_concurrent_runs: NonZeroUsize` (default 4).
- **Every configured path must be absolute.** The runtime resolves relative paths against
  the process cwd (`config/paths.rs`), and MCP hosts start servers from `/` or `$HOME`, so
  a relative index directory would make `gecko-mcp` and the CLI lock different `.hnsw`
  files and never contend. At startup `gecko-mcp` refuses, as a config error naming the
  key or variable and asking for an absolute path, any relative value among the sources
  that actually decide a path, under the runtime's own precedence:
  - the cache root: `GECKO_CACHE_DIR` > `cache_dir` > `XDG_CACHE_HOME` > `HOME`. Only the
    winning source is checked, and only when the cache root decides a path the server
    uses (the index directory or the model path falls back to it). A cache root that
    does not resolve at all (no `HOME` in a minimal container) is not a startup error
    when nothing needs it;
  - `[semantic_index] dir` and `[semantic_index] model_path`, when set;
  - `[mcp] sync_roots`.
  An empty string is unset, as in `paths.rs` (`non_empty`), and falls through to the next
  source rather than being refused. `~` is not expanded (`paths.rs` never expands it), so
  `~/x` is relative and refused. The check is pure: no directory is created. The cleanest
  form is a side-effect-free resolver in `gecko-runtime` that returns each path with its
  source, so the check and the runtime cannot disagree on precedence. The CLI's behaviour
  does not change.
- One line on stderr names the config file, the database, the actor and the tools exposed.
- The runtime is built lazily as today: no TypeDB connection, extension assembly or index
  open at startup, so a bad `[extensions]` or `[semantic_index]` surfaces on the first
  call that needs it, as a tool error.
- Shutdown: when the transport closes, `main` drops the server and the runtime. Any index
  eviction goes through `spawn_blocking`, never an async worker, because `evict_index` may
  wait on a save in progress.

### The server (`lib.rs`)

`GeckoMcp { db: Database, policy: ToolPolicy, runs: Arc<Semaphore> }`, built by
`GeckoMcp::new(db, ToolPolicy)`. Its documentation states that `run` needs a multi-thread
Tokio runtime (`run_playbook` refuses any other), which binds Stage 3's host too.

`tools/list` returns only the tools the policy enables. A call to a disabled tool is
refused at dispatch the same way as an unknown tool, so the policy holds even against a
client that ignores the list.

| Tool | Input | Calls | Annotations |
|---|---|---|---|
| `status` | `{}` | `Database::status`, answered as `{ database, bundles: [{ name }] }` without the host paths bundles were synced from | read-only, idempotent |
| `run` | `{ concept_id: String, args?: Map<String, Value> }` | `Database::run_playbook`, inside the run semaphore | not read-only, not idempotent, destructive |
| `query` (if `allow_query`) | `{ tql: String, limit?: NonZeroUsize }` | `Database::query` (a read transaction) | read-only, idempotent |
| `sync` (if `sync_roots`) | `{ bundle_path: String }` | `Database::sync_okf` | not read-only, idempotent, destructive (it retires concepts removed from disk) |

- Every input struct is `#[serde(deny_unknown_fields)]`, so its schema says
  `additionalProperties: false` and a hallucinated `actor` or `database` fails loudly.
- `run.args` is typed as a JSON object, so a non-object is a deserialization error. The
  runtime's `MAX_RUN_ARGS_LEN` check applies unchanged.
- `query.limit`: `0` is unrepresentable, and a value above `MAX_MCP_QUERY_LIMIT` (= the
  runtime's `DEFAULT_QUERY_LIMIT`, 1,000) is refused as `INVALID_INPUT` naming the ceiling.
  It is never clamped silently. Absent means the ceiling.
- `query`'s description says it reads every actor's beliefs, bypassing `visible-to`. That
  is why it is opt-in; the description informs, it does not enforce.
- `sync.bundle_path`: both the path and the roots are canonicalized with
  `tokio::fs::canonicalize`, and the bundle must sit under a root, checked by path
  component (`Path::starts_with`). Every failure, whether the path is missing, unreadable
  or outside the roots, is the same `INVALID_INPUT` on `bundle_path`, so the tool is no
  oracle for what exists on disk. OKF parsing already refuses symlinks inside a bundle, so
  checking the bundle root closes symlink escapes.

### Results and errors

One adapter pair in `lib.rs` (cf. `gecko-bin/src/render.rs`):

- **Success:** the outcome DTO serialized as JSON text in `content`, the same object in
  `structuredContent`, and `isError: false`.
- **`RuntimeError`:** `{"error": <ErrorEnvelope>, "notes": [...]}` as JSON text, with
  `isError: true` and no `structuredContent`. This is the CLI `--json` shape. `notes` is
  omitted when empty, so the common case is exactly `{"error": …}`. It is kept otherwise
  because a run can commit a belief, emit `IndexNotSaved`, and then fail, and a sync can
  raise parser warnings and then fail.
- **Playbook ran and failed** (`!execution.success()`): the full run result, with
  `isError: true`, so the agent gets both the error signal and `run_id`, `failure.kind`,
  output and logs. No `structuredContent`.
- **Arguments that don't match the schema** (unknown field, wrong type, missing field):
  an `INVALID_INPUT` envelope on field `arguments`, with `isError: true`. A tool result,
  not a JSON-RPC error, so the agent sees it and can correct the call. `rmcp`'s own
  extractor would return plain text without the envelope, so each tool parses its
  arguments itself, while still listing its typed schema.
- **Protocol errors** (an unknown or disabled tool): JSON-RPC errors from `rmcp`.
- A DTO that fails to serialize becomes an `INTERNAL` envelope, never a panic.

The run result is a `gecko-mcp`-local wrapper, so `RunOutcome`'s CLI contract is
unchanged:

```rust
#[derive(Serialize)]
struct McpRunResult {
    #[serde(flatten)]
    outcome: RunOutcome,        // execution.logs capped, see below
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
}
```

**Log cap.** N17 hands per-consumer capping to N19 (1 MiB is a lot of an LLM's context).
`gecko-mcp` keeps the **last** 200 lines and at most 32 KiB of them. A single line over the
budget is cut on a UTF-8 character boundary. `logs_truncated` becomes
`execution.logs_truncated || capped_here`, so N17's own cut is never cleared.

**Result cap.** Every tool result's serialized JSON text is at most `MAX_RESULT_BYTES`
(1 MiB); `structuredContent` repeats it, so a result stays well under `rmcp`'s 16 MiB line
limit. A run result over the cap with a non-null `execution.output` sets it to `null` and
adds a note naming the size and the limit (and, for a successful run, that its writes
are committed); `isError` is unchanged. A failed run still over the cap keeps the head
of its failure message whose JSON-escaped text fits, cut on a char boundary, with a note
naming the message's original size and the limit; `run_id` and `failure.kind` stay. A
query answer over the cap is refused as `INVALID_INPUT` on `tql`, asking for a narrower
query or a lower `limit`. A successful sync over the cap keeps the leading `warnings`
that fit and ends them with one saying `<N> more warnings were left out to fit the
1048576-byte result limit`. An error result over the cap first leaves out
`error.details` when the body is over the cap even without notes, with a first note
naming the details' size; then it keeps the leading notes that fit, ending with one
saying `<N> more notes were left out to fit the 1048576-byte result limit`. If that is
still over the cap with `error.details` kept, it is tried once more with them left out. Any result
still over the cap, success or error, becomes an `INTERNAL` error naming its size and
the limit. Nothing is cut silently.

**Notes** are the collected events the agent should act on, rendered as one line each:
`IndexNotSaved` (database and reason) on `run`, and `BundleWarning`s on a `sync` that fails.
A successful `sync` returns `SyncOkfOutcome` unwrapped, because its `warnings` already
carry the parser's warnings. Pure progress events (`ParsingBundle`, `ExecutingPlaybook`, …)
are dropped.

### Index lock

The lock is lazy, as in the runtime: `gecko-mcp` takes `<db>.hnsw.lock` the first time a
call opens the index (today, the first `run` whose extensions build an epistemic writer),
not at startup. From then on the runtime keeps the handle, and so the lock, for the
session. If a CLI run held the lock first, `gecko-mcp` opens detached and promotes once the
lock frees (N18). The docs say this, not "the server locks at startup".

The server never releases the lock while it runs (runtime spec Decision 3: long-lived
servers hold it). Until N20's watermark lands, this has two consequences, both listed in
`KNOWN-LIMITATIONS.md`. Every CLI run on that database leaves its index changes unsaved
(each run says so in its `note:`). And the server's recall misses the CLI's beliefs until
its index is next opened (a restart); they are in TypeDB, but the open index never
reconciles with another process's writes. Releasing the lock when idle was considered and rejected: it would churn the
snapshot between processes, and the watermark fixes the visibility half properly.

### Concurrency

`run` takes a permit from a `Semaphore` of `max_concurrent_runs` before calling
`run_playbook`, which closes the gap `KNOWN-LIMITATIONS.md` names for long-lived hosts.
`status`, `query` and `sync` are not gated.

## Testing

- **Unit (`gecko-mcp`, no TypeDB):** the policy (disabled tools absent from the list and
  refused at dispatch); input strictness (unknown fields, non-object `args`, `limit` 0 and
  over the ceiling); the `sync_roots` checks (inside, outside, a sibling prefix such as
  `/root2` against `/root`, `..`, missing paths, all the same error); the absolute-path
  rule (each source, including a relative `GECKO_CACHE_DIR` winning over an absolute
  `cache_dir`, an empty value falling through, and `~/x` refused); `McpConfig` refusing unknown keys; the log cap (line cap, byte
  cap, an oversized multi-byte line, a preserved upstream flag); the result/error adapter
  for each of the four shapes.
- **Subprocess (`gecko-mcp/tests`, live TypeDB):** spawn `CARGO_BIN_EXE_gecko-mcp` and drive
  it with `rmcp`'s client over stdio: `initialize`, `tools/list` under each policy, `status`,
  a `run`, a failing `run` (`isError: true` with the run result), a missing `--config` and
  an invalid `--database` exiting non-zero, and the password read from the environment.
- **Concurrent CLI + MCP (`gecko-bin/tests`, live TypeDB):** `gecko-bin` takes `gecko-mcp` as
  a dev-dependency with `default-features = false` (so the candle-free guard holds, and
  Stage 3's slim build is exercised). The test builds a `GeckoMcp` in process over a duplex
  transport and has it run a belief-writing playbook, so it holds the lock. It then spawns
  `CARGO_BIN_EXE_gecko` running a belief-writing playbook on the same database, which must
  print the `IndexNotSaved` note and leave the `.hnsw` file's bytes unchanged.
  Both runs' beliefs are in TypeDB. The test does not assert that the MCP side's index
  sees the CLI's belief: an open index reconciles only on first use, after a failure, or
  on promotion, and the watermark that triggers a reconcile on another process's write is
  N20.
- **CI:** `cargo deny check`, `cargo audit` and the `cargo tree … | grep candle` guard pass
  with `rmcp` and its transitive dependencies added, checked before the handlers are
  written. The workspace commands run with `--no-default-features`, which drops `stdio`, so
  they cover only the library. `ci.yml` gains `gecko-mcp` steps, mirroring the
  `gecko-runtime` no-`orchestrate` ones:
  - clippy and nextest for `-p gecko-mcp --no-default-features --features stdio,cyber`
    (`main.rs` and the subprocess test);
  - clippy for `-p gecko-mcp --no-default-features --all-targets` (Stage 3's slim library
    build).

## Docs

- `README.md`: a short "Use GECKO from an MCP client" section with a client config example
  (command, `--config`, `--database`, `GECKO_TYPEDB_PASSWORD`), the `[mcp]` table, and a
  warning against pointing `typedb-mcp` at a GECKO database: its writes bypass identity,
  the belief invariants and the index, and even its reads bypass `visible-to`.
- `KNOWN-LIMITATIONS.md`: the lock is taken on first index use, not at startup; one
  database per server; no live notifications.
- The ledger: N19 moves to Done with its test names.

## Left to the builder

- Exact `rmcp` version, its feature set, and how its macros express the policy-filtered
  tool list (a filtered router or a custom `list_tools`).
- The duplex transport used in the in-process test.
- The exact text of the notes and the stderr startup line.
- Whether the ceiling and log cap are constants or `[mcp]` keys. Constants are fine for N19.
