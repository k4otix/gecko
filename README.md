<p align="center">
  <img src="assets/gecko_logo.png" alt="GECKO Logo" width="250" />
</p>

# GECKO: Graph Execution of Contextual Knowledge Objects

[![Rust](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org)
[![TypeDB](https://img.shields.io/badge/TypeDB-3.16-blue.svg)](https://typedb.com/)
[![WebAssembly](https://img.shields.io/badge/WebAssembly-Wasmtime-654FF0.svg)](https://wasmtime.dev/)
[![Build Status](https://github.com/k4otix/gecko/actions/workflows/ci.yml/badge.svg)](https://github.com/k4otix/gecko/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

At its core, **GECKO** is a strongly-typed semantic knowledge graph designed to underlie Open Knowledge Framework (OKF) objects. While GECKO acts as a high-performance framework for orchestrating execution and context-aware workflows, its foundational capability is ingesting human-readable documentation bundles and rigorously mapping them into an interconnected, queryable graph of domain knowledge.

Built in Rust and backed by TypeDB 3.x, GECKO bridges the gap between static domain documentation and automated execution, enabling complex, graph-traversal-driven capabilities in a secure, all-WebAssembly sandboxed environment. It also ships an **epistemic memory substrate** — a bitemporal graph of beliefs, provenance, and semantic recall — so agents can remember, retrieve, and derive new conclusions with a full audit trail.

## Use Cases

GECKO is designed to serve as the intelligence and orchestration layer for complex, domain-specific systems. Common use cases include:

*   **Workflow Orchestration:** Automate multi-step processes by executing playbooks that interact with host capabilities through a capability-gated WebAssembly sandbox.
*   **Knowledge Management:** Parse Markdown and YAML documentation bundles to build a dynamic, relational ontology of your organization's infrastructure, policies, and concepts.
*   **Intelligent Autonomous Agents:** Provide a semantic, contextual graph memory (the run ledger) and a rigorous operational environment (`cyber-gecko`) for AI agents reasoning over complex environments — with belief revision, retrieval-provenance, and as-of-time recall.
*   **Extensible Domain Logic:** Compose custom capabilities using the Assembler pattern, binding new host functions without sacrificing security or rewriting the core engine.

## Core Architecture

GECKO is built around a few fundamental components:

*   **Open Knowledge Format (OKF) Parser**: Ingests Markdown bundles augmented with YAML frontmatter, parsing hierarchical directories of domain concepts, playbooks, and relationships.
*   **Knowledge Graph Syncer**: Maps parsed OKF concepts into a TypeDB 3.x database. The syncer is idempotent (content-hashed, parameterized writes) and builds the entity-relation hierarchy (containment, concept links, hierarchy edges, and citations). A sync that would change the belief tier is refused and rolled back; a record a belief references is retired rather than deleted.
*   **All-WASM Execution Engine**: Executes playbook code blocks in a secure, isolated **Wasmtime** WebAssembly sandbox with deterministic execution limits (epoch timeouts, bounded memory) and a single, JSON-marshalled host-function boundary. JavaScript playbooks run inside a checked-in WASM guest (a Boa JS engine, selected with `engine: quickjs`). Native Rhai was removed in the all-WASM rewrite.
*   **Epistemic Memory Substrate (the run ledger)**: A bitemporal TypeDB schema of beliefs, episodes, host-recorded observations and provenance, exposed to playbooks through a `mem.*` sandbox namespace (`observe`/`assert`/`end`/`withdraw`/`contest`/`restsOn`/`recall`/`observations`). A belief is written once; it stops holding when something ends it, and an ending can be withdrawn. Present-state recall compares the query with an embedding stored on each belief; the embedding is derived, rebuildable data (`gecko index rebuild`), never a source of truth.
*   **The Assembler Pattern**: GECKO uses Rust traits to compose the core engine with domain extensions **at compile time**, producing a single optimized binary. One binary ships every compiled-in extension; `gecko.toml` selects which are *activated* at runtime — registration is the gate for loading host functions and opening write-paths.

## Repository Structure

The project is divided into core abstractions, domain extensions, and the final assembler binary:

*   **`core/gecko-engine/`**: The core framework library — the OKF parser, the TypeDB router and idempotent sync logic, the foundational TypeQL schema, and the Wasmtime execution sandbox with its host bridges.
*   **`core/gecko-extension-api/`**: The extension contract — the `GeckoExtension` trait, the `LedgerWriter`/`LedgerReader` memory traits and shared types, the OKF import types (`gecko_extension_api::okf`), and the `ExtensionCallback` host-bridge type. Extensions depend on this crate alone, never on the engine (CI-enforced by `scripts/check-extension-deps.sh`).
*   **`core/gecko-ledger/`**: The memory store (always-on; not an optional feature): its schema, every operation and read, vector recall and the embedding rebuild. [`verification/ledger/SPEC.md`](verification/ledger/SPEC.md) defines its behaviour.
*   **`core/gecko-ledger-import/`**: An operator's tool that moves the memory of a database from an earlier version into a new one.
*   **`core/gecko-semantic-index/`**: The embedders and the model fetch (a deterministic stub by default; a candle-backed `bge-large-en-v1.5` embedder behind the `real-embedder` feature).
*   **`core/js-sandbox/`**: Source for the WebAssembly JS guest (Boa), compiled to `wasm32-wasip1` and checked in as a prebuilt binary. See [`docs/guest-wasm.md`](docs/guest-wasm.md) for rebuilding.
*   **`extensions/cyber-gecko/`**: A domain extension for detection engineering: it types STIX/ATT&CK objects (techniques, detection strategies, analytics and their log-source requirements) as subtypes of the core schema. It imports STIX/ATT&CK bundles (`gecko sync-stix`), loads a sensor file (`gecko sync-sensors`), reports blind detections, types `attack-procedure` OKF documents as procedures that it lists by technique (`cyber_procedures`), types `threat-hunt` documents as hunts, and records what a search for a procedure found (`cyber_findings`, `cyber_record_finding`); and has a skill that [drafts hunts from a threat report](extensions/cyber-gecko/README.md#drafting-from-a-report); see [`extensions/cyber-gecko/README.md`](extensions/cyber-gecko/README.md).
*   **`gecko-bin/`**: The final Assembler executable (`gecko`). It parses CLI arguments, instantiates the core engine, wires the selected extensions, and dispatches the execution lifecycle.
*   **`gecko-runtime/`**: The operations behind every front end — configuration, typed errors, TypeDB orchestration, sync, playbook runs, and memory reads and writes.
*   **`gecko-mcp/`**: A stdio MCP server over `gecko-runtime`.
*   **`gecko-server/`**: A localhost HTTP API over `gecko-runtime`; its contract is the committed [`gecko-server/openapi.json`](gecko-server/openapi.json).

## Getting Started

### Prerequisites

*   Rust toolchain (stable; edition 2024, so **Rust 1.85+**). The `wasm32-wasip1` target is pinned in `rust-toolchain.toml` and only needed if you rebuild the JS guest.
*   TypeDB 3.x — run your own, or let `gecko up` download and manage a pinned server for you.

### Install (pre-built binaries)

For most users, a pre-built per-platform binary from [GitHub Releases](https://github.com/k4otix/gecko/releases) is faster than compiling. **The download is small (tens of MB): neither the ~1.3 GB embedding model nor TypeDB is ever bundled** — both are runtime assets fetched separately, on your terms.

```bash
# 1. Install the binary (detects OS/arch, grabs the matching release asset)
curl -fsSL https://raw.githubusercontent.com/k4otix/gecko/main/scripts/install.sh | sh

# 2. Bring up the pinned TypeDB (downloaded once, run as a managed child process)
gecko up

# 3. Apply the schema, then sync a bundle — records-only, no embedding model required
gecko schema-init
gecko sync sample-bundle
```

That basic path never touches the ~1.3 GB embedding model. **Semantic retrieval is a separate, explicit opt-in** (see below).

A Homebrew formula template is at `HomebrewFormula/gecko.rb` for maintainers cutting a tap. For the full first-run walkthrough and the **air-gapped / enterprise path** (pre-staged model + external TypeDB, zero runtime downloads), see [`docs/INSTALL.md`](docs/INSTALL.md).

### Build from source

```bash
# Fast dev build (stub embedder, candle NOT compiled)
cargo build --no-default-features

# Shipped binary with the working candle embedder
cargo build --release --features real-embedder

# Or install to your PATH
cargo install --path gecko-bin
```

*(You can also run any command straight from source: `cargo run -p gecko-bin -- <command>`.)*

## Usage

The `gecko` CLI manages the full lifecycle of the knowledge graph and playbook execution. A `sample-bundle/` is included to try it out.

| Command | Purpose |
| --- | --- |
| `gecko init` | Write a default `gecko.toml` if absent (idempotent; never clobbers). |
| `gecko up` / `gecko down` | Start/stop TypeDB (orchestrated pinned child, `compose`, or `external` mode). |
| `gecko schema-init` | Apply the core schema plus every activated extension's schema. |
| `gecko sync <bundle>` | Parse an OKF bundle directory and sync its concepts, hierarchy, and code blocks. |
| `gecko sync <bundle> --check` | Say what that sync would add, change, remove or refuse, and write nothing. The database must exist and have the schema; a few refusals show only in the sync itself, and it does not say that a sync from a copy moves the bundle's recorded path. |
| `gecko run <concept-id> [--args <json>] [--as-human]` | Execute a synced playbook's code block in the sandbox, with an optional JSON object it reads as the frozen `gecko.args`. It writes memory as an agent unless `--as-human` gives it your authority. Exits non-zero when the playbook fails. |
| `gecko query '<TypeQL>'` | Run an ad-hoc TypeQL read query. |
| `gecko status` | List the synced bundles (name and path). |
| `gecko sync-stix <file>` | Import a STIX 2.1 / ATT&CK bundle (`cyber` builds). |
| `gecko sync-sensors <file>` | Load a sensor file into an ATT&CK database (`cyber` builds). |
| `gecko sync-intel <file> --source <name>` | Load one intelligence source, a STIX report or a MISP event, beside ATT&CK (`cyber` builds). |
| `gecko intel-sources` / `gecko remove-intel <name>` | List the intelligence sources / remove one with all it says (`cyber` builds). |
| `gecko index rebuild` | Re-embed the beliefs of one database whose embedding is missing or from another model. |
| `gecko databases` / `gecko drop <name>` | List / delete TypeDB databases. |
| `gecko model fetch` | Pre-stage the embedding model into the cache (one-time ~1.3 GB). |
| `gecko doctor` | Report every precondition (config, cache, TypeDB, model, index, embedder) as ✓/⚠/✗ with a fix; non-zero exit iff a hard check fails. |

A typical first run:

```bash
gecko up                       # start TypeDB
gecko schema-init              # apply schemas
gecko sync sample-bundle       # ingest the sample OKF bundle

# Execute a JavaScript playbook in the WASM sandbox
gecko run playbooks/hello_js

# Inspect the graph
gecko query 'match $c isa concept, has concept-id $id; fetch {"id": $id};'
```

**Upgrading the pinned TypeDB.** `gecko up` runs the server version the binary pins (`gecko up --json` reports it as `pinned_version`), with one data directory per version, and `gecko down` stops only the pinned version's server. Before switching to a `gecko` build that pins a new version, stop the running server with the old binary's `gecko down` (or stop the PID in `~/.cache/gecko/typedb/<old version>/typedb.pid`), then run the new `gecko up`. The new version starts with no databases: re-run `schema-init` and `sync`, since alpha databases are rebuilt rather than migrated.

`gecko` reaches TypeDB through `--address`, `--username` (default `admin`), `--tls` and `--ca-cert`; the password comes from `--password` or `GECKO_TYPEDB_PASSWORD` (default `password`), and the flag wins.

A playbook takes its inputs from `gecko run <concept-id> --args '<json object>'` and reads them as `gecko.args`. The [cyber worked example](extensions/cyber-gecko/README.md#worked-example) uses it to claim detections, record verdicts and withdraw a claim against a synced ATT&CK database.

Concept IDs are plain bundle-relative OKF paths, e.g. `playbooks/hello_js`. One bundle per database by default (`sync` picks the database from `bundle.json`'s name); bundles may share a database with `--database`, and a sync whose concept IDs collide with another bundle's is refused.

## Moving from an earlier version

A database that holds the memory of an earlier version is refused with `SCHEMA_MISSING`, and nothing is applied to it. A refused `schema-init`, OKF sync or STIX sync says which kind of database it met: `details.earlier_memory` is `true`. To keep its memory, move it into a new database. `gecko-ledger-import` reads the old database, writes an export file (which must not exist), and imports it into the new one:

```bash
# 1. Make the new database and sync into it the bundles the old one had.
gecko schema-init --database <new>
gecko sync <bundle> --database <new>

# 2. Move the memory.
cargo run --release -p gecko-ledger-import -- export --from <old> --file memory.jsonl
cargo run --release -p gecko-ledger-import -- import --file memory.jsonl --to <new> --verify-from <old>

# 3. Embeddings are not exported.
gecko index rebuild --database <new>
```

Run the first step with the same `[extensions] enabled` as before. The tool takes `--address`, `--username`, `--password` (or `GECKO_TYPEDB_PASSWORD`), `--tls` and `--ca-cert`; `verify --from <old> --to <new>` runs the comparison alone and exits 1 on a difference. What an import cannot carry over is in [`docs/KNOWN-LIMITATIONS.md`](docs/KNOWN-LIMITATIONS.md#the-run-ledger).

Also change:

- `gecko.toml`: remove `recall_mode` and `record_retrieval_provenance` from `[semantic_index]`. Either one is refused.
- MCP tools: `remember` is `observe`, `derive` is `assert`, and `supersede` and `retract` are `end` (with or without a `successor`). `withdraw`, `check` and `observations` are new.
- Playbooks and their `scopes`: `mem.remember` is `mem.observe`, `mem.derive` is `mem.assert`, `mem.supersede` and `mem.retract` are `mem.end`, and `mem.restsOn` keeps its name (scope `mem:rests_on`).
- HTTP: every route is under `/api/v1`.

## Use GECKO from an MCP client

`gecko-mcp` serves one database to an MCP client over stdio. Build it with `cargo build -p gecko-mcp`, then register it with the client:

```json
{
  "mcpServers": {
    "gecko": {
      "command": "/abs/path/to/gecko-mcp",
      "args": ["--config", "/abs/gecko.toml", "--database", "<db>"],
      "env": { "GECKO_TYPEDB_PASSWORD": "..." }
    }
  }
}
```

`--config` (an existing file) and `--database` are required. `--address`, `--username` (default `admin`), `--tls` and `--ca-cert` (an absolute path, only with `--tls`) reach TypeDB; the password comes from `--password` or `GECKO_TYPEDB_PASSWORD` (default `password`), and the flag wins. `--log-file <abs-path>` (or `GECKO_LOG_FILE`) appends structured JSONL tracing events (tool calls, recall diagnostics, and write metadata without belief text) alongside stderr logs. The actor comes from `gecko.toml` only. That file is read at the start: when a change since waits for a restart of the server, `status` has `config`, which names the settings, or says that the server would not start with the file as it is (see [Installing GECKO](docs/INSTALL.md#keys-in-credentialstoml)).

With the `candle` embedder a server holds the model, about 1.3 GB, from its first recall by text or belief write until 10 minutes pass without another, and loads it again when it is next needed. On macOS, add `"MallocLargeCache": "0"` to `env`: without it the system's allocator keeps about 540 MB of that after the drop.

`status`, `run`, `recall`, the two playbook reads (`playbooks`, `playbook`) and the five memory reads (`beliefs`, `belief`, `provenance`, `blast_radius`, `observations`) are always available. The `[mcp]` table in `gecko.toml` turns on the rest:

```toml
[mcp]
allow_query = false          # true lists `query`: it reads every actor's beliefs, whatever their visibility
allow_writes = false         # true lists observe, ingest, assert, end, withdraw, contest, rests_on and, with a [check.<name>], check
sync_roots = []              # absolute folders; non-empty lists `sync` for bundle directories inside one
max_concurrent_runs = 4      # runs beyond this wait for a permit
```

With the `cyber` extension, an agent does not read an intelligence source marked red or amber+strict, or with a marking that cannot be read. `[intel] agents_read_restricted = true` lets it, for a model that runs on your own machine (see the [cyber README](extensions/cyber-gecko/README.md#asking-about-threats)).

`recall` returns the beliefs visible to the configured actor that hold now, ranked by `text` (by vector similarity when `[semantic_index]` is enabled, and by the words and identifiers of `text` a belief contains, with confidence and recency deciding between close matches), or, with an RFC 3339 `as_of` (world time) and/or `known_at` (recorded time), what was believed then, which `text` does not rank. A belief that contains an identifier of `text`, such as a CVE id, an IP address, a hash, a path or a function name, is recalled whatever its similarity; `identifiers` lists those looked for, and each belief's `matched_identifiers` those it contains. `min_tier`, `edge_kind` and `exclude_contested` narrow it. `max_chunks` is 8 by default and at most 100. The result's `ranking` says how its beliefs were chosen: `similarity` to `text` (semantic recall), `salience` (semantic recall off; words, identifiers, confidence and recency) or `time` (a temporal recall). It sees beliefs other processes wrote. Every recall that returns at least one belief is recorded. `query` runs in a read transaction with a `limit` of at most 1000.

The playbook reads find what `run` accepts: the concepts that are not retired and have a program. `playbooks` lists them in `concept_id` order, each with its title, description, OKF status, bundles, declared `scopes` and `timeout_ms` (or `timeout_error` when its stored timeout is one `run` refuses), filtered by `bundle`, with `limit` (50 by default, at most 200) and the previous page's `next_cursor`. `playbook` opens one with its markdown body, which is where a playbook says what it reads from `gecko.args`; it refuses an id as `run` does (`NOT_FOUND`, `CONCEPT_RETIRED`, `NOT_EXECUTABLE`). It also has `permissions`, one entry per declared scope with `allowed` (false when a person turned it off) and a `description` when a loaded extension gives one. Both read concepts, not beliefs, so visibility does not apply.

The belief reads answer as the configured actor and write nothing; there is no "view as" over MCP. `beliefs` lists the beliefs it can see, newest first, filtered by `state`, `contested`, `entrenchment`, `cites` (`episode`: those that cite a message or another episode it can see), `owner`, `visibility` and `as_of`/`known_at` (read as `recall` reads them), with `limit` (25 by default, at most 100) and the previous page's `next_cursor`. `belief` opens one belief: its intervals, how it ended and what it replaced, what it rests on, the contradictions over it, and the domain records it is linked to (identifying fields only). The edge ids it shows are what `withdraw` takes. `provenance` walks its derivations back to their roots (`max_depth` 8 by default, at most 32; `max_nodes` 100, at most 500), with each node's origins and, kept apart, the recalls that informed it. `blast_radius` previews ending a belief: the beliefs that rest on it or were derived from it, at any distance, and still hold. `observations` lists the receipts of the checks this session ran. A belief the actor cannot see, a missing id and an id that is not a belief all return the same `NOT_FOUND`, and nothing the actor cannot see is named or counted.

`allow_writes` lists the memory writes, made as the configured actor: `observe` (an episode), `ingest` (the beliefs the agent drew from messages, each with the messages it cites; see below), `assert` (a belief, with optional `evidence`, `confidence`, window and `visibility`; `replaces` corrects a belief with the new one, and a `near-duplicate` reply wrote nothing: it lists the beliefs that say nearly the same, with `retracted` set on one that a person retracted), `end` (the one way a belief stops: with `successor` a new belief replaces it, with `effective_at` it held until then, without it never held), `withdraw` (undoes an ending, a rests-on or a contradiction), `contest` (an anomaly over at least two beliefs, which it leaves unchanged) and `rests_on`. When a `[check.<name>]` table is configured it also lists `check`, which runs that command and records its receipt; a belief whose evidence cites a receipt of outcome `ok` is `tool-derived`, and `llm` otherwise. It does not affect `run`, `sync` or `recall`; `run` stays listed without it. One server process is one run: `recall`, the writes and the checks share it, so an `assert` citing a belief this session recalled is linked to that recall.

`ingest` takes up to 100 `messages` (`text`, optional `author` and `at`) and up to 20 `candidates` (`text`, `from`: the places in `messages` it is drawn from, optional `confidence`), and a `visibility` for the beliefs and the messages they cite, private by default. GECKO calls no model: the agent draws the candidates. Each is compared with the beliefs there are and written by itself, with its messages, at tier `llm` whoever calls. Its entry in `results` is `written` (with `related`, the five beliefs most like it, to check for contradictions), `similar` (nothing was written, because of beliefs nearly the same in text, which may say the same or the opposite), `failed` (which ends the call; the candidates before it stay written) or `not-tried`. A message that no written candidate cites is not stored. A playbook can do the same with `mem.ingest` (see `docs/guest-wasm.md`); `sample-bundle/playbooks/extract_beliefs.md` does it with a model you choose.

An MCP agent cannot write with a human's authority. No tool takes a `method` or a tier: the host decides it from the evidence. An `end` of a belief above `tool-derived`, such as one a human stated, is refused with `ENTRENCHMENT_VIOLATION`, and `contest` is the way to dispute it. A successor never has a lower tier than the belief it replaces, and `end` with a successor refuses a belief carrying a domain edge (revise it through the owning extension's operation, such as `cyber_promote_claim`). The same rules hold for every belief a playbook writes in a `run` the server starts: a refused write fails that call in the playbook. `run_id`, `actor`, `source` and the recorded times are refused if sent. A write that keeps losing to other writers answers `LEDGER_CONTENDED` and has written nothing, so send it again. `sync` takes an absolute `bundle_path` naming an existing bundle directory inside a `sync_roots` folder; the server's instructions list those folders, and every refusal carries the same message.

Every configured path that decides a path the server uses must be absolute: the winning source of the cache root (`GECKO_CACHE_DIR`, `cache_dir`, `XDG_CACHE_HOME` or `HOME`), `model_path` for the `candle` embedder, and `sync_roots`. `~` is not expanded.

Failures are tool results with `isError: true` and `{"error": <envelope>}`; bad arguments are `INVALID_INPUT` on `arguments`. A failed playbook returns its full run result with `isError: true`, and the logs in a result are the last 200 lines, within 32 KiB. Every result's JSON text is at most 1 MiB: a run over it comes back with `execution.output` set to `null` and a note naming its size (a successful run's writes are committed), and a failed run still over it keeps the head of its failure message with a note; a playbook list keeps the leading playbooks that fit, with `has_more`, a `next_cursor` after the last one kept and a note (a first playbook too large alone has its description cut), and a playbook keeps the head of its body that fits, with `body_truncated` and a note (one still over the limit without its body is `INVALID_INPUT` on `concept_id`); a query answer over it is `INVALID_INPUT` on `tql`, and a recall over it `INVALID_INPUT` on `max_chunks`; a sync keeps the leading warnings that fit and says how many it left out; a write that committed is never an error: what it undermined that could not be read is `null` with `undermined_error`, and an over-long list of near duplicates, of related beliefs or of `rests_on` edges is cut with a note; an error leaves out oversized `error.details` and the notes that do not fit, each with a note saying so. A result still over the cap is an `INTERNAL` error naming its size.

**Do not point `typedb-mcp` at a GECKO database.** Its writes bypass host-stamped identity, the ledger head and the rules for ending a belief, the belief-edge registry and the belief embeddings, and can leave rows the schema refuses at a later commit. Even its reads show every actor's beliefs and record no recall.

## HTTP server

`gecko-server` serves the runtime's synchronous operations as a JSON API under `/api/v1`, bound to `127.0.0.1` only (port `7429` by default). Build it with `cargo build -p gecko-server`, then start it:

```bash
GECKO_SERVER_TOKEN=... gecko-server --config /abs/gecko.toml [--port 7429]
```

`--address`, `--username`, `--password`, `--tls` and `--ca-cert` reach TypeDB as they do for `gecko-mcp`, and `--log-file <abs-path>` (or `GECKO_LOG_FILE`) appends structured JSONL request and memory events. Every request needs `Authorization: Bearer <token>` and an allowed `Host`. The token is read from the `GECKO_SERVER_TOKEN` environment variable, never from an argument; otherwise from `[server] token_file`, otherwise from `<cache root>/server/<port>.token`, which the server creates with mode `0600`. `gecko-server --config /abs/gecko.toml --print-token` prints the token and exits.

`gecko.toml` is read at the start. `GET /api/v1/config/pending` names the settings changed since that wait for a restart (see [Installing GECKO](docs/INSTALL.md#keys-in-credentialstoml)).

```toml
[server]
port = 7429
token_file = "/abs/path/to/token"
allowed_origins = []         # exact `scheme://host[:port]`; none by default, so browsers are refused
allow_query = false          # true enables the admin read-only TypeQL route
allowed_roots = []           # absolute directories sync routes may read; empty refuses every sync
editable_roots = []          # directories where a playbook's file is edited; empty refuses every edit
max_concurrent_runs = 4      # playbook runs executing at once; the rest wait queued
```

`--allow-root <dir>` (repeatable) adds to `allowed_roots`. With none configured every sync route is `403 FEATURE_DISABLED`; with some, a path outside them (or one that does not exist) is one uniform `400 INVALID_INPUT`. `GET /api/v1/health` lists the effective roots, canonicalized, as `allowed_roots`; an empty list means sync is disabled.

Each of `editable_roots` lies in an allowed root. With none, every editor route is `403 FEATURE_DISABLED`, and on Windows too. The editor routes are `GET /api/v1/db/{db}/bundles/editable`; `GET /api/v1/db/{db}/concept/file?bundle=&id=`, the file as it is on disk; `POST …/concept/file/preview?id=`; and `POST …/concept/file?id=`, the save, which writes the file and syncs nothing.

### Jobs

TypeDB up/down, model fetch, OKF/STIX/sensor syncs, playbook runs and checks are jobs. The route answers `202` with a `JobRecord`; `GET /api/v1/jobs` lists job summaries (id, kind, database, status and timestamps, plus the `run_id` of a succeeded playbook run, without results or errors; filter by `database` and `status`) and `GET /api/v1/jobs/{id}` reads one job's full record. Jobs are kept in memory, at most 16 active at a time (`429 TOO_MANY_JOBS`). A finished job is kept for at least one hour; finished jobs are evicted when a new job is created, oldest first, once they are older than an hour, more than 128, or their results and errors exceed 256 MiB of JSON in all. Active jobs are never evicted. `POST /api/v1/jobs/{id}/cancel` ends a queued job as `cancelled` (`200`) and stops a running playbook run at its next sandbox checkpoint, or a running check (`202`; it ends `cancelled` unless its work returned first, then it keeps `succeeded` or `failed`); any other running job answers `409 NOT_CANCELLABLE`, and a finished job's record is returned unchanged (`200`). See `docs/KNOWN-LIMITATIONS.md`.

`GET /api/v1/jobs/{id}/events` streams the job as SSE: `progress`, `state`, then one terminal `result`, `error` or `cancelled` frame, after which the stream ends. Each frame carries an `id`; reconnect with `Last-Event-ID` to resume without gaps or repeats, with two exceptions: an id that is not a number, or is beyond the job's last frame, replays from the start, and model-file progress is coalesced to the latest frame, so ids increase but are not contiguous. Reconnecting to a finished job with its terminal frame's id answers `204` with no body; stop reconnecting once a `result`, `error` or `cancelled` frame arrives. A browser `EventSource` cannot send an `Authorization` header and the token is never accepted in a query string, so read the stream with `fetch()`:

```js
const res = await fetch(`http://127.0.0.1:7429/api/v1/jobs/${id}/events`, {
  headers: { Authorization: `Bearer ${token}`, "Last-Event-ID": lastId ?? "" },
});
if (res.status === 204) return; // finished, and every frame was already received
const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
for (;;) {
  const { value, done } = await reader.read();
  if (done) break;
  // buffer value; frames are separated by a blank line, and each frame's
  // `id:`, `event:` and `data:` lines may arrive split across reads
}
```

Knowledge reads under `/api/v1/db/{db}/` are `GET /bundles`, `GET /concepts` (filtered, by a text `q` in the id, title or description and by `entity_type`, the type GECKO gave the document, among others; keyset paged), `GET /concept?id=` (one concept in full, with its linked beliefs) and `GET /schema` (the live schema text with its `@doc` notes). Run reads are `GET /runs` (the runs you can see, newest first, filtered by actor, kind or concept) and `GET /runs/{run_id}` (everything one run wrote to memory that you can see).

Memory is under `/api/v1/db/{db}/memory/`. The server writes as the configured actor with a human's authority, so a write names its `method`, except `ingest`, whose beliefs a model drew: `POST episodes`, `ingest`, `beliefs`, `end?id=`, `withdraw?id=`, `anomalies`, `rests-on` and `recall`. A playbook run (`POST /playbooks/run`) writes as an agent unless its body sets `"as_human": true`. `GET /api/v1/checks` lists the configured checks by name, with their `description` and `timeout_secs` and nothing of what they run. `POST /check` with `{"name": "<check>"}` runs a `[check.<name>]` command as a job; the job holds the receipt, and the end of the command's output is only in `GET /memory/observation?id=`, for the actor who asked. The reads are `beliefs` (with `cites=episode`, those drawn from messages; with `messages=true`, each with the messages it cites), `belief`, `provenance`, `blast-radius`, `timeline`, `diff`, `anomalies`, `observations` and `observation`.

A person turns a declared scope off or on for one playbook with `POST /api/v1/db/{db}/playbook/permission?id=<concept id>` and `{"scope": "mem:assert", "allowed": false}`, which answers the playbook's `permissions`. A scope the playbook does not declare is `INVALID_INPUT`. The switch holds for every run that starts after it, whoever starts it, and outlives a sync; the outcome of a run names what was off in `revoked_scopes`, and `gecko run` warns of it. No MCP tool or CLI command changes a switch. A switch covers the calls of that scope and no more: `cyber-gecko:claim` writes a belief with `mem:assert` off. Turning a scope off in a database initialized before the switches answers `SCHEMA_MISSING` until `gecko schema-init` or a sync adds them; until then its playbooks run with all they declare.

The contract is the committed [`gecko-server/openapi.json`](gecko-server/openapi.json) (OpenAPI 3.1); `just openapi` regenerates it.

## Epistemic Memory & Semantic Retrieval

The `mem` substrate is always compiled and always active — no feature flag, no rebuild. Playbooks reach it through an ergonomic sandbox namespace, each call **capability-gated** (see Security Model):

```javascript
// Surface prior memories, then assert a new belief from that evidence.
// GECKO links the belief to the recall it drew on (retrieval provenance).
const chunks = mem.recall("lateral movement", { maxChunks: 5 });
const belief = mem.assert(
  "the host was likely compromised via SMB lateral movement",
  chunks.map((c) => c.id),
);
({ recalled: chunks.length, belief: belief.id });
```

`mem.*` exposes `observe`, `assert`, `end`, `withdraw`, `contest`, `restsOn`, `recall` and `observations`. `mem.assert(text, evidence?, opts?)` takes `confidence`, `validFrom`, `validTo`, `visibility` (`private`, the default, or `team`), `proceed` and `replaces`. `mem.end(id, successor?, { reason, effectiveAt, sameClaim }?)` ends a belief and returns what it `undermined`; a successor is `{ text, ...options }` and keeps the old belief's visibility, and one that would narrow `team` to `private` is refused. `mem.end` with a successor refuses a belief carrying a domain edge, such as a cyber claim or verdict: revise it through the owning extension's operation. `mem.withdraw(id)` undoes an ending, a rests-on or a contradiction. `mem.restsOn(resting, assumptions)` declares that a belief rests on others.

A playbook writes as an **agent** unless the person who starts it asks for their own authority (`gecko run --as-human`, or `as_human` over HTTP): an agent names no `method` (it is `external-tool` when the evidence cites a successful observation, `llm-synthesis` otherwise) and cannot end a belief above `tool-derived`; a human names one of `human-assertion`, `external-tool` and `llm-synthesis`. The **host** stamps the run's identity and authority; sandbox code cannot supply them. A worked example ships at [`sample-bundle/playbooks/mem_recall_demo.md`](sample-bundle/playbooks/mem_recall_demo.md).

Semantic recall is an **explicit opt-in**. The default `gecko.toml` runs with a deterministic **stub** embedder (correctness/gating only). For real retrieval quality:

```bash
gecko model fetch      # stage bge-large-en-v1.5 (~1.3 GB, one time)
```

```toml
# gecko.toml
[semantic_index]
enabled  = true
embedder = "candle"   # the bge-large-en-v1.5 model; requires a build with the `real-embedder` feature
```

Each belief carries its embedding (`belief-embedding` and `embedding-model`) in the graph, written in the belief's own transaction, so a write is searchable in every process once it commits. The embedding is derived data: when `enabled = false` (or absent), nothing is embedded and recall ranks by shared words and identifiers, confidence and recency, with no drag on writes. `recall_floor` (the lowest similarity returned without a shared identifier; `0.55` for `candle`, `-1.0` for `stub`) tunes the search. With `candle`, `assert` returns a belief that says nearly the same (a similarity of 0.92 or more) as `near-duplicate` instead of writing, unless `proceed` or `replaces` is given. An agent is also shown one that a person retracted. A belief written while the model is not staged, or under another embedder, has no usable embedding until `gecko index rebuild [--database <db>] [--force] [--dry-run]` restores it; `gecko doctor` warns when a database needs one. `dir`, `backend`, `path`, `recall_mode` and `record_retrieval_provenance` are not accepted.

## Security Model

Security and isolation are foundational to GECKO's execution model. Playbooks run in a bounded Wasmtime sandbox and reach host capabilities only through an explicit, default-deny gate.

*   **Default-Deny Capability Scopes (S3)**: Every host call is gated on an `"ext:func"` scope the concept must grant in its frontmatter (`scopes: [mem:recall, mem:assert]`). Anything not granted is denied before the host callback ever runs. A person can also turn a declared scope off for one playbook in one database; a run then refuses that scope's calls, whatever the playbook declares.
*   **Deterministic, Bounded Execution**: The sandbox enforces epoch timeouts and bounded memory to guarantee termination and prevent denial-of-service via infinite loops.
*   **State Isolation**: Each playbook invocation gets an ephemeral, isolated execution context; there is no shared mutable state across parallel runs.
*   **No Ambient Authority**: Playbooks have no files and no network by default. A playbook reads only a folder, and reaches the network only over a connection, that the owner names in `gecko.toml` and a person turns on for it. It cannot write a file. Capabilities are supplied only through vetted extension host functions, across a single JSON-marshalled boundary.

## Development

Common tasks are wrapped in the [`justfile`](justfile) (run `just` with no arguments to list recipes):

```bash
just build          # fast dev build (stub embedder, no candle)
just build-release  # release build with the candle embedder

just test           # Tier 1 — fast, serviceless, stub embedder (no candle/model/network)
just test-it        # Tier 2 — real TypeDB, still the stub embedder
just test-model     # Tier 3 — OPT-IN real bge-large model (first run downloads ~1.3 GB)

just up / just down # manage TypeDB
just doctor         # environment health check
just build-guest    # rebuild + re-commit the WASM JS guest after editing core/js-sandbox
just check          # pre-push gate: fmt + clippy + fast tests
```

CI (`ci.yml`) runs the candle-free, model-free suite against a TypeDB 3.16.0-rc1 service on every push; the real-model Tier-3 tests run on manual dispatch only (`model-integration.yml`). The checked-in WASM guest is never rebuilt in CI — rebuild it locally with `just build-guest` and commit the binary.

## Contributing

GECKO is a solo hobby and research project, maintained in spare time — support is **best-effort** and there are no guarantees on review or merge timelines. That said, bug reports and small, focused pull requests are welcome. For larger changes, please open an issue to discuss the idea first. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the full details, and [`CLAUDE.md`](CLAUDE.md) for the code conventions.

When developing new extensions, adhere strictly to the `GeckoExtension` trait (in `core/gecko-extension-api`) and avoid breaking changes to the core TypeQL schema hierarchy. If you change the WASM JS guest (`core/js-sandbox/src/main.rs`), rebuild and commit the guest binary with `just build-guest`.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Unless you explicitly state otherwise, any contribution you submit for inclusion in GECKO shall be licensed as above, without any additional terms or conditions.
