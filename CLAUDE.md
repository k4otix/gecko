# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What GECKO is

A Rust workspace + TypeDB 3.16 engine that ingests human-readable "OKF" documentation bundles into a strongly-typed knowledge graph, then executes playbook code blocks in an all-WebAssembly sandbox. It also ships an always-on **epistemic memory substrate** (bitemporal beliefs, provenance, semantic recall). See `README.md` for the product-level overview and `docs/KNOWN-LIMITATIONS.md` for load-bearing caveats.

## Build / test / lint

The **fast, default path is `--no-default-features`** — it uses the deterministic *stub* embedder and never compiles `candle` (the ML lib). Prefer it for everything except real-model work.

```bash
# Build (fast dev; stub embedder, no candle)
cargo build --no-default-features

# Test tiers (via justfile — run `just` to list all recipes):
just test         # Tier 1: lib/bins, serviceless, stub embedder. No candle/model/network.
just test-it      # Tier 2: real TypeDB (starts it), still the stub embedder.
just test-model   # Tier 3: OPT-IN real bge-large model (first run downloads ~1.3GB) + real TypeDB.

# What CI runs: each check is a function in scripts/ci-checks.sh, which CI and these recipes share.
just pre-review         # fmt, every clippy configuration, the structural guards, serviceless tests
just pre-review-it      # plus the TypeDB tests, six at a time (needs TypeDB already on localhost:1729)
just pre-review-extra   # cargo audit + cargo deny (network) and the candle compile check
scripts/ci-checks.sh list   # every check by name; run any one as scripts/ci-checks.sh <name>

# Disk: Cargo never deletes old artifacts, so target/ grows with every manifest change.
just worktree <name>    # .worktrees/<name> on a new branch, dependencies already compiled (copy-on-write)
just gc                 # delete stale dev artifacts (keeps dependencies, target/release); list merged worktrees

# Test counts per test binary, for docs and ledger rows that quote them:
just test-counts -p gecko-server

# Before and after a change to a query, a sync or the ledger: times them at two sizes (a few minutes once built,
# less with `--only memory` or another part; builds in target/bench). Fails on a cost that outgrows its data, or on a case slower than an earlier report.
just bench --out after.json --compare before.json

# Opt-in verification, never in per-push CI (dispatch workflow: .github/workflows/verification.yml):
just verify-models      # Quint models in verification/quint/ (Node; Java for `quint verify`) and the memory model in verification/ledger/ (Python 3)
just openapi-ts         # local only, not in verification.yml: the TypeScript types gecko-studio generates from openapi.json, openapi-typescript + tsc --strict (Node)
just fuzz <target>      # cargo-fuzz targets in fuzz/ (nightly + cargo-fuzz; fuzz/ is outside the workspace)

# A single test (nextest substring filter, or plain cargo):
cargo test -p gecko-bin --test mem_recall_e2e_test a_belief_that_cites_a_recall --no-default-features -- --test-threads=1
```

**No live-TypeDB test lives in `src/`:** `just test` runs `--lib --bins` and must stay serviceless. When an integration test under `tests/` needs to observe crate-private state, expose a `#[doc(hidden)] pub` accessor.

**The tests of the skill `draft-hunts` need Python 3.11 or newer as `python3`**, in `just pre-review` and in two live tests (`draft_hunts_skill_test.rs`).

**Integration tests need a live TypeDB on `localhost:1729`** (admin/password). They create uniquely-named throwaway databases and self-delete. **Never touch the database named `gecko`**, and don't disrupt a TypeDB you didn't start. `cargo nextest run` runs them in parallel, each test in its own process (`just pre-review-it` uses 6 threads; `NEXTEST_TEST_THREADS` overrides it); with plain `cargo test`, pass `--test-threads=1`. Don't switch `CARGO_INCREMENTAL` per command: each setting keeps its own artifacts.

`git commit`/`git push` run `cargo fmt --all -- --check` via `core.hooksPath=.githooks` (see `scripts/setup-hooks.sh`).

## The WASM guest is prebuilt and out of CI

JavaScript playbooks run in a **Boa** JS engine compiled to `wasm32-wasip1`, checked in **prebuilt** as `core/gecko-engine/src/sandbox/quickjs.wasm` (a Boa build despite the historical name) from source at `core/js-sandbox/src/main.rs`. CI never rebuilds it (`--exclude js-sandbox` on every host build, test and clippy; `js-sandbox` is a workspace member but **not** a default-member, and can't be built/tested on the host because of its wasm import). CI does clippy the guest source with `cargo clippy -p js-sandbox --target wasm32-wasip1`.

**After editing anything under `core/js-sandbox/` you must `just build-guest` and commit the regenerated `quickjs.wasm` and its stamp `quickjs.wasm.inputs`**, or the change never reaches a run; `scripts/ci-checks.sh guest-stamp` fails when they don't match the guest's sources. The rebuild targets *behavioral* equivalence (existing guest tests green), not a byte-identical binary. See `docs/guest-wasm.md`.

## Architecture (the parts that span files)

**Assembler pattern.** One binary statically composes the core engine with domain extensions at *compile time* (`GeckoExtension` trait in `core/gecko-extension-api`). `gecko.toml`'s `[extensions] enabled` selects which are *activated* at runtime — registration is the gate for loading host functions and opening write-paths. The `mem` substrate is forced-on and not listed. **The extension-authoring contract — the two host-import seams (`call_import` vs. the host bridge), the schema-fragment rules, and typed-attribute persistence — is `extensions/README.md`.** An extension can define document types for OKF files (`document_type`, `check_documents`, `document_hook`); cyber's are `attack-procedure` and `threat-hunt`.

**Intelligence sources** (`extensions/cyber-gecko/src/intel/`, `gecko-runtime/src/ops/intel.rs`): a source is one bundle with one concept, both named `intel/<name>`; what its file says is in types that are no `concept` (`intel-record`, `intel-content`, `intel-statement`, `intel-mention`, and `intel-next` for the arrows between the steps of an Attack Flow), so no list, coverage or belief takes them for documents. The core deletes or keeps the concept before the extension's writes run, so those begin with a sweep that deletes every record without a source; a new relation on a record must be deleted there too. A step of a flow is a record that only `flow` shows (`is_step`), and is no use of its technique. Match records by a standard identifier (STIX, ATT&CK with its kind, CVE), never by name. Every read of what sources say goes through `Intel` (`intel/read.rs`), which loads only the sources that its `Access` allows: `All` for a person, `Unrestricted` for an agent, whom a source marked red, amber+strict or unknown is withheld from unless `[intel] agents_read_restricted` is set. The runtime keeps an `Intel` per database and `Access` in `IntelCache` (`gecko-runtime/src/cache.rs`) while `intel_epoch`, every bundle's `synced-at`, is unchanged, so whatever writes what `Intel` reads must stamp its bundle. A new surface chooses its `Access` in `intel_access` (`gecko-runtime/src/ops/cyber.rs`) or the bridge, and never queries the `intel-*` types itself.

**Host-import seams.** A host import that needs only its arguments uses the synchronous `GeckoExtension::call_import`. An import that needs the graph, the belief-write path, or run identity cannot use `call_import` (it has none of those) — it is serviced by a **host bridge**: a wrapper around the sandbox `ExtensionCallback`, composed in `build_host_bridge` (`gecko-runtime/src/ops/mod.rs`), that captures a `GraphReader`/`LedgerEdgeWriter`/`RunContext` (mem's own bridge captures the ledger as `LedgerWriter` and `LedgerReader`) and drives the async work sync→async (`block_in_place` + `block_on`, multi-thread runtime). Reference bridges: mem's `ledger_extension_callback` and cyber's `cyber_extension_callback`, which captures a `GraphSnapshots` so each detect read answers from one snapshot. Bridges compose (each wraps the previous); the S3 scope gate runs before any of them.

**Connections (`http`)** (`gecko-runtime/src/http/`): a playbook reaches the network only through the reserved extension `http`, whose functions are the `[connection.<name>]` tables of `gecko.toml` (scope `http:<name>`). `http_layer` wraps the bridge outside `observing_callback` and records a call itself, only for `evidence = true` and a 2xx. A scope of `http` starts off, never uses `playbook-revocation`, and is on only while `approvals.json` in the config directory holds the *review* of what would run: concept id, program, declared scopes, and the connection's url, methods, headers and evidence. Whatever a new key lets a connection do belongs in `Program::review`. `ops::permissions::decide` is the one decision, for a run and for `GET /playbook`; a run with a person's authority then uses no connection at all (`Off::AsHuman`). Connections, keys (`credentials.toml`, by origin) and approvals are read when used; only the environment names their directory. A key is never in an error, a log or a reply.

**Folders (`files`)** (`gecko-runtime/src/files/`): the reserved extension `files` lists and reads the `[folder.<name>]` tables of `gecko.toml` (scope `files:<name>`), and never writes. What it shares with `http` is in `owner/`: the approvals, `HostScope`, `Program::review` (for a folder: concept id, program, declared scopes, the resolved path and `evidence`), and `OwnerFiles::load`, which touches only the tables that the program declares. `Tree` opens the approved path from `/` and every path below it part by part with `O_NOFOLLOW`; never open by a joined path, or a name that its directory does not list (`listed`): some filesystems open `..` or a hidden file by another name. Secrets are kept out twice: a folder near one is refused (`Secrets::keep_from`), and `Tree` refuses their device and inode by any name. Anything that touches a folder goes through `patience::{wait_on_folder, ask_folder}`, since a drive that is gone never answers. The folder's place is in no error a guest sees, and no path or text is in the log.

**Playbook files (`editor`)** (`gecko-runtime/src/editor/`): reads, previews and saves the file of one playbook under `[server] editable_roots` (`EditableRoots`, `policy.rs`). The database's path for the bundle is compared with the roots as text before the disk is touched. `BundleDir` (`editor/dir.rs`) then walks the bundle's directory by descriptor, as `files/` does, through the shared `opendir.rs`. A save writes a temporary file in the file's folder and renames it over the file, or hard-links it when the file is absent, so no save follows a link. `preview` decides with the sync's own `plan_sync_of`, in a read transaction, and writes nothing; it and the save start with the same `admit`, so what one refuses the other does too.

**Direct memory ops & single validation.** Direct memory ops run on `gecko-runtime`'s `MemSession` (one actor, one `run_id`, and a bounded retrieval scratch across calls). Every write has an actor class the host sets and no caller can: `Surface::{Cli, Http}` sessions are `human`, `Surface::Mcp` is `agent`, a playbook run is `agent` unless `RunOpts::cli(true)`/`http(true)` opts into the person's authority, and only the host writes observations (`check`). Memory-write input is validated once by `mem_host`'s typed requests (`Assert`, `End`, …) backed by `gecko_extension_api::validation`, built from JSON in the sandbox and from typed values in `gecko-runtime` — never copy the rules. Keep `EpistemicError` typed into `RuntimeInner::epistemic_error` (convert to `String` only at the sandbox boundary) so `TYPEDB_UNREACHABLE`, `ENTRENCHMENT_VIOLATION`, `LEDGER_CONTENDED`, `SCHEMA_MISSING` (`EpistemicError::SchemaMismatch`), and the `NOT_FOUND` and `INVALID_INPUT` of a refused write (`EpistemicError::NotFound` and `Refused`) survive intact. Those two carry the ledger's name for the input; a surface that calls it something else renames it with `RuntimeError::with_field_renamed`.

**Lifecycle** (`gecko-bin/src/main.rs` → `gecko-runtime/src/ops/` → `core/gecko-engine/src/pipeline.rs`): parse OKF bundle → idempotent TypeDB sync (content-hashed, parameterized writes) → retrieve a concept's code block → execute in the sandbox. One bundle per database by default (`sync` picks the database from `bundle.json`'s name); bundles may share a database with `--database`. Concept IDs are plain bundle-relative OKF paths (e.g. `playbooks/hello_js`) and must not collide across the bundles of one database; a colliding sync is refused. `sync_prepared` types the files before it applies the schema, checks them against the graph before the transaction, and runs the extensions' hooks inside it. `gecko sync --check` (`Database::check_sync`, `ops/sync_check.rs`) and the editor's preview share one decision, `foresee`, which reads alone; a new reason for a sync to refuse belongs where that reads it.

**Sandbox host boundary** (`core/gecko-engine/src/sandbox/wasm_executor.rs`): two wasm imports. `host_call_extension(ext, func, args)` runs the extension callback **at most once**, holds its JSON reply or error message host-side (capped at 16 MiB), and returns `+len` or `-len`; the guest allocates exactly that and reads it with `host_read_reply(ptr, cap)`, which takes the outcome (readable once). Every host call is **S3 default-deny gated** on an `"ext:func"` scope the concept must declare in frontmatter (`scopes: [mem:recall, mem:assert]`) and no person has turned off — checked before the args are even read, so an undeclared or turned-off call fails before the callback runs. The ABI and its return codes: `docs/guest-wasm.md`. The guest exposes `console.log`, `gecko.callExtension(ext, func, args)`, the run's arguments as the deep-frozen `gecko.args` (passed as `GECKO_ARGS`; `gecko run --args`), and the `mem.*` namespace.

**Epistemic memory** (`core/gecko-ledger`; traits and request types in `core/gecko-extension-api/src/ledger.rs`; behaviour in `verification/ledger/SPEC.md`): beliefs are written once and never changed. A belief stops holding by an `ending` edge (with or without a successor), which a `withdrawal` can undo; there is no update in place. Method (`human-assertion`, `external-tool`, `llm-synthesis`) gives the tier; a human names it, and an agent's is `external-tool` only when its evidence cites a successful observation. Every batch that changes what is believed reads its preconditions from one snapshot and moves the single `ledger-head` by equality (`head::commit`), so two processes cannot both act on the same state; a write that keeps losing is `Contended`. `Ledger::init` writes the head once the schema is applied. Its recursive functions call themselves first with their argument unchanged; the other form overflows the server's stack at about 36 levels. A `recall` records what it returned, and a later belief in the same run that cites one of those is linked to that recall. `sync_bundle(…, belief_tier_roots)` (`gecko_ledger::TIER_ROOTS`) takes the database's single-writer gate, retires, rather than deletes, a concept a belief edge references (`retired-at`; `gecko run` refuses it), fingerprints the introspected belief tier (`gecko_engine::db::surface`) at the start and end of its transaction, and refuses any change; the runtime reconciliation is `gecko-bin/tests/belief_tier_reconciliation_test.rs`.

**Import** (`core/gecko-ledger-import`): an operator's tool that moves a database holding the memory schema of an earlier version, which every other surface refuses, into a new one, in one transaction that writes past the ledger's authority rules, so no crate may depend on it (`scripts/ci-checks.sh extension-deps`); it reads the old database by query, and its tests write one from a frozen schema, `tests/fixtures/earlier_memory.tql`, which other crates' tests include by path. The ledger's production dependencies exclude the engine and the driver.

**HTTP server** (`gecko-server`): a localhost axum service over `gecko-runtime`; its routes, locks and jobs are in `gecko-server/CLAUDE.md`. Any route, request-type or response-type change (a `gecko-runtime` type a route serializes included) needs `just openapi` and the regenerated `gecko-server/openapi.json` committed with it.

**Semantic recall** (`core/gecko-ledger`, embedders in `core/gecko-semantic-index`): a belief carries a `belief-embedding` / `embedding-model` pair (`vector(1024, "float32") @index(hnsw:cosine)`), **derived, rebuildable data (invariant 8) — never a source of truth**: the ledger writes it in the belief's own transaction, and `gecko index rebuild` is the recovery path. Present-state recall computes the similarity of each embedded belief and ranks outside the database, because the index search returns only some of many matches. The rank adds the shares of the text's words and identifiers that a belief contains (`lexical.rs`), and a belief that contains an identifier is recalled below the floor or without an embedding. Recall works without embeddings (ranked by those shares, confidence and recency when `[semantic_index]` is off). Embedder is the deterministic stub by default; the candle-backed `bge-large-en-v1.5` compiles only under the `real-embedder` feature. Its model is in an `IdleCell` (`idle.rs`), which drops it after 10 minutes without an embed, so never keep a handle to it beyond one embed.

## Feature flags and the model-as-runtime-asset rule

- `real-embedder` (default-ON for `gecko-bin` and `gecko-mcp`) → compiles the candle `CandleEmbedder`. `--no-default-features` drops it (and `cyber`/`stdio`) for the fast, candle-free build.
- `stdio` (default-ON for `gecko-mcp`) → compiles the `gecko-mcp` binary and its `stdio_test` suite.
- `integration-model` (NON-default) → the ONLY flag that compiles the Tier-3 real-model tests. Implies `real-embedder`.
- `cyber` → the optional cyber-gecko domain extension.

**The embedding model is a runtime asset, never in the build tree.** `auto_fetch` defaults to `false` (no silent 1.3GB pull). The model id is pinned by immutable HuggingFace commit SHA as `BAAI/bge-large-en-v1.5@<sha>` (`default_model_id()` in `gecko-runtime/src/config.rs`, single-sourced from `PINNED_MODEL_REVISION` in `core/gecko-semantic-index/src/fetch.rs`) — the **`BAAI/` org prefix is required** or the HF fetch 401s. Downloads are checksum-verified.

**CI structure** (`.github/workflows/`): `ci.yml` is per-push, **must stay candle-free** (a `cargo tree | grep candle` guard enforces this) and runs against a TypeDB 3.16.0-rc1 service. Its `checks` job (lints, guards, smaller test builds) and two `test` shards run side by side; `build-and-test`, the required check, passes only if they all do. Only `main` saves the Rust cache. `model-integration.yml` is the Tier-3 real-model job — **manual `workflow_dispatch` only**; validate the model locally otherwise. Changing the pinned model id/revision trips the `model-bump-gate` job, which requires a green Tier-3 run and the `tier3-validated` PR label. Tier-3 tests read `GECKO_SMOKE_MODEL_DIR` (a staged model dir) or they skip.

## Code-quality conventions

Hold new code to these — they encode recurring pitfalls specific to this codebase.

**Comments are greenfield.** Describe what the code does *now*. No plan/epic tags (`A5.7`, `P2`, `C1`, `WS3`), no changelog phrasing (`FIX 2:`, `Carry-forward fix:`, "used to", "no longer", "now ships"). Keep permanent design vocabulary — `invariant N`, the `S1`–`S5` security tiers, and `design §X.Y` references are load-bearing, not history. A doc comment whose second sentence just restates the first is noise — write one accurate sentence.

**Never fabricate success over bad input.** A host import, guest arg-marshaling path, or extension handler that receives a missing/invalid field must return an error, not default it (`""`, `"unknown"`) and report success — that masks a caller bug as a confusing failure far downstream. If a `GeckoExtension` exposes no plain host imports, `host_imports()` returns `vec![]` and `call_import` errors; mem's real surface is the `mem.*` sandbox bridge (`ledger_extension_callback`, which `build_host_bridge` binds to the ledger), not `call_import`.

**The guest is untrusted.** At the `host_call_extension` boundary, cap every guest-supplied length against a constant *before* allocating a host buffer (see `MAX_IMPORT_NAME_LEN`/`MAX_ARGS_JSON_LEN` in `wasm_executor.rs`). Scope-deny (S3) is checked before anything else, so an ungranted call never leaks whether its payload was even well-formed.

**Embeddings are derived data (invariant 8).** Embed on `tokio::task::spawn_blocking` *before* the write transaction opens, never while holding it or the single-writer gate, once per operation and not once per attempt. An embedder failure, a model that is not `Embedder::is_ready`, or a vector `validate_vector` refuses logs a warning and the belief commits without the pair; it never fails or rolls back the write, and a write never downloads the model (`is_ready` is checked inside the blocking task, since it touches the filesystem). Recall treats a belief whose `embedding-model` is not the configured one as without an embedding, and returns it only for an identifier. Bulk repair goes through `Ledger::rebuild_embeddings` in batches (one transaction per batch), never a per-belief loop and never outside the ledger (invariant 2).

**Don't block the async runtime.** CPU-heavy embedding, `ureq` downloads, and `std::thread::sleep`/`std::fs` reached from an `async fn` must go through `tokio::task::spawn_blocking` (or the `tokio::*` async equivalent). The real embedder and `gecko up`/`down` orchestration are the usual offenders.

**Lock poisoning on best-effort or `Drop` paths** uses `.unwrap_or_else(|e| e.into_inner())`, not `.expect()`/`.unwrap()` — a panic in one task must not cascade into every later access (or abort the process from a `Drop`).

**Visibility reads must work for an actor with no `agent` node.** A memory item is visible when it is `team` or its owner is the actor. Binding the actor's `agent` (`$ag isa agent`) before that check returns nothing for a fresh actor — even on `team` beliefs — causing a guard that treats "none" as "unconstrained" to fail open. Never write an `agent` node before the check either (a refused write must write nothing). Check visibility by actor id: inline `tql::visible_to_actor(var, tag)` (`gecko_extension_api::visibility::visible_to_actor` bound to `$aid`). Whether a belief holds is likewise inlined from `gecko_extension_api::ledger::clauses`, not restated.

**Assembler wiring.** Assemble extensions lazily on `GeckoRuntime` only for operations that need them (`schema_init`/`sync`/`run_playbook`); a typo in `[extensions] enabled` must not break `up`/`down`/`databases`/`drop`/`status`/`query`/`recall` or direct memory writes (pinned by `server_and_read_ops_never_assemble_extensions`). The engine refuses to delete the reserved `gecko` database.

**Observability tells the truth.** Idempotent syncs use `not { … }` guards, so counts are *attempted*, not *created* (`SyncResult.links_attempted`/`citations_attempted`); don't relabel an attempt count as a mutation count. Stream loops (`while let Some(Ok(row)) = …`) must handle `Some(Err(e))` explicitly — silently ending on error truncates results or masks a real DB failure as "not found". A write that committed is never reported as an error; a post-commit failure (a follow-up read, or an oversized MCP result) is returned alongside a success outcome with a note.

**All TQL is parameterized** — values go through `Params`, never string interpolation (injection-safe). `tql.rs` owns the schema-specific query text.

**Schema types self-document with `@doc`.** Every entity, relation, role, and function in a `.tql` schema carries a one-sentence, greenfield `@doc("…")` — these strings live in the graph and are read at runtime by clients/agents introspecting it. `@doc` is never inherited, so each subtype and `as`-renamed role needs its own. Placement and the parked `@meta` decision are in `extensions/README.md`.

<!-- OPENWIKI:START -->

## OpenWiki

@AGENTS.md

<!-- OPENWIKI:END -->
