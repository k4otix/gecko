# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What GECKO is

A Rust workspace + TypeDB 3.15 engine that ingests human-readable "OKF" documentation bundles into a strongly-typed knowledge graph, then executes playbook code blocks in an all-WebAssembly sandbox. It also ships an always-on **epistemic memory substrate** (bitemporal beliefs, provenance, semantic recall). See `README.md` for the product-level overview and `docs/refactor/KNOWN-LIMITATIONS.md` for load-bearing caveats.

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
just pre-review-it      # plus the TypeDB tests (needs TypeDB already on localhost:1729)
just pre-review-extra   # cargo audit + cargo deny (network) and the candle compile check
scripts/ci-checks.sh list   # every check by name; run any one as scripts/ci-checks.sh <name>

# Test counts per test binary, for docs and ledger rows that quote them:
just test-counts -p gecko-server

# Opt-in verification, never in per-push CI (dispatch workflow: .github/workflows/verification.yml):
just verify-models      # Quint models in verification/quint/ (Node; Java for `quint verify`)
just fuzz <target>      # cargo-fuzz targets in fuzz/ (nightly + cargo-fuzz; fuzz/ is outside the workspace)

# A single test (nextest substring filter, or plain cargo):
cargo test -p gecko-bin --test mem_recall_e2e_test recall_then_derive --no-default-features -- --test-threads=1
```

**No live-TypeDB test lives in `src/`:** `just test` runs `--lib --bins` and must stay serviceless. When an integration test under `tests/` needs to observe crate-private state, expose a `#[doc(hidden)] pub` accessor (e.g. `GeckoRuntime::index_reconciles`).

**Integration tests need a live TypeDB on `localhost:1729`** (admin/password). They create uniquely-named throwaway databases and self-delete. **Never touch the database named `gecko`**, and don't disrupt a TypeDB you didn't start — run integration tests with `--test-threads=1` to avoid contention.

`git commit`/`git push` run `cargo fmt --all -- --check` via `core.hooksPath=.githooks` (see `scripts/setup-hooks.sh`).

## The WASM guest is prebuilt and out of CI

JavaScript playbooks run in a **Boa** JS engine compiled to `wasm32-wasip1`, checked in **prebuilt** as `core/gecko-engine/src/sandbox/quickjs.wasm` (a Boa build despite the historical name) from source at `core/js-sandbox/src/main.rs`. CI never rebuilds it (`--exclude js-sandbox` on every host build, test and clippy; `js-sandbox` is a workspace member but **not** a default-member, and can't be built/tested on the host because of its wasm import). CI does clippy the guest source with `cargo clippy -p js-sandbox --target wasm32-wasip1`.

**After editing `core/js-sandbox/src/main.rs` you must `just build-guest` and commit the regenerated `quickjs.wasm`**, or the change never reaches a run. The rebuild targets *behavioral* equivalence (existing guest tests green), not a byte-identical binary. See `docs/refactor/guest-wasm.md`.

## Architecture (the parts that span files)

**Assembler pattern.** One binary statically composes the core engine with domain extensions at *compile time* (`GeckoExtension` trait in `core/gecko-extension-api`). `gecko.toml`'s `[extensions] enabled` selects which are *activated* at runtime — registration is the gate for loading host functions and opening write-paths. The `mem` substrate is forced-on and not listed. **The extension-authoring contract — the two host-import seams (`call_import` vs. the host bridge), the schema-fragment rules, and typed-attribute persistence — is `extensions/README.md`.**

**Host-import seams.** A host import that needs only its arguments uses the synchronous `GeckoExtension::call_import`. An import that needs the graph, the belief-write path, or run identity cannot use `call_import` (it has none of those) — it is serviced by a **host bridge**: a wrapper around the sandbox `ExtensionCallback`, composed in `build_host_bridge` (`gecko-runtime/src/ops/mod.rs`), that captures a `GraphReader`/`BeliefEdgeWriter`/`RunContext` (mem's own bridge captures the `EpistemicWriter`) and drives the async work sync→async (`block_in_place` + `block_on`, multi-thread runtime). Reference bridges: mem's `epistemic_extension_callback` and cyber's `cyber_extension_callback`. Bridges compose (each wraps the previous); the S3 scope gate runs before any of them.

**Direct memory ops & single validation.** Direct runtime/MCP memory ops run on `gecko-runtime`'s `MemSession` (one actor, one `run_id`, and a bounded retrieval scratch across calls). Memory-write input is validated once by `mem_host`'s typed requests (`DeriveRequest`, …) backed by `gecko_extension_api::validation`, built from JSON in the sandbox and from typed values in `gecko-runtime` — never copy the rules. Keep `EpistemicError` typed into `RuntimeInner::epistemic_error` (convert to `String` only at the sandbox boundary) so `TYPEDB_UNREACHABLE` and `ENTRENCHMENT_VIOLATION` survive intact.

**Lifecycle** (`gecko-bin/src/main.rs` → `gecko-runtime/src/ops/` → `core/gecko-engine/src/pipeline.rs`): parse OKF bundle → idempotent TypeDB sync (content-hashed, parameterized writes) → retrieve a concept's code block → execute in the sandbox. One bundle per database by default (`sync` picks the database from `bundle.json`'s name); bundles may share a database with `--database`. Concept IDs are plain bundle-relative OKF paths (e.g. `playbooks/hello_js`) and must not collide across the bundles of one database; a colliding sync is refused.

**Sandbox host boundary** (`core/gecko-engine/src/sandbox/wasm_executor.rs`): two wasm imports. `host_call_extension(ext, func, args)` runs the extension callback **at most once**, holds its JSON reply or error message host-side (capped at 16 MiB), and returns `+len` or `-len`; the guest allocates exactly that and reads it with `host_read_reply(ptr, cap)`, which takes the outcome (readable once). Every host call is **S3 default-deny gated** on an `"ext:func"` scope the concept must grant in frontmatter (`scopes: [mem:recall, mem:derive]`) — checked before the args are even read, so ungranted calls fail before the callback runs. The ABI and its return codes: `docs/refactor/guest-wasm.md`. The guest exposes `console.log`, `gecko.callExtension(ext, func, args)`, the run's arguments as the deep-frozen `gecko.args` (passed as `GECKO_ARGS`; `gecko run --args`), and the `mem.*` namespace.

**Epistemic memory** (`core/gecko-extension-api/src/epistemic.rs` traits; `core/mem-gecko`): `EpistemicWriter`/`EpistemicReader` over a bitemporal belief/provenance schema. The sandbox→mem bridge is `core/gecko-engine/src/sandbox/mem_host.rs` (`epistemic_extension_callback`, `dispatch_mem_call`/`dispatch_mem_recall`). The host stamps run identity (`run_id`/`actor`/`source`) — the sandbox cannot forge it. A `recall` and a later `derive` in the same run share one `RunContext` scratch, auto-linking the synthesized belief to the retrieval (`retrieval-provenance`, `informs-synthesis`, `surfaced was-used`). End-to-end proof: `gecko-bin/tests/mem_recall_e2e_test.rs`. `sync_bundle(…, belief_tier_roots)` takes the database's single-writer gate, retires, rather than deletes, a concept a belief edge references (`retired-at`; `gecko run` refuses it), fingerprints the introspected belief tier (`gecko_engine::db::surface`) at the start and end of its transaction, and refuses any change; the runtime reconciliation is `gecko-bin/tests/belief_tier_reconciliation_test.rs`. A belief's validity lives in host-stamped `belief-validity` interval rows on two axes (world time and recorded time), and `believed-at`/`believed-as-of` read each axis.

**HTTP server** (`gecko-server`): a localhost axum service (127.0.0.1 only, default port 7429) over `gecko-runtime`, every route under `/api/v0`, behind a bearer token and Host/Origin/CORS checks. Routes are registered through a typed registry (`gecko-server/src/openapi/`) that builds the axum router and the OpenAPI document from the same call, and wraps each handler so its feature gates (`403`) run first and any query key its operation does not document is `400 INVALID_INPUT`; the committed `gecko-server/openapi.json` is checked against both by a drift test and wire-conformance tests (run only with `--features cyber`), and `just openapi` regenerates it — commit it with any route, request-type or response-type change. `DbLocks` (`gecko-server/src/locks.rs`) holds per-database locks: schema-init and `DELETE` take an exclusive hold, memory/cyber writes and present-state recall a shared one, and a conflict is `409 CONFLICT` listing the holders. The database extractors (`gecko-server/src/db.rs`) check the name, and (all but `TargetDb`, used by schema-init, `DELETE` and `cyber/sync-stix`) existence, before any `rt.database(..)` call, so an unknown `{db}` is `404` and never opens an index lock. Long operations (TypeDB up/down, model fetch, syncs, playbook runs) are **jobs**: the route validates, takes its `DbLocks` holds naming the job id, and answers `202`; an in-memory `JobStore` (`gecko-server/src/jobs/`) keeps a bounded event buffer per job and evicts finished jobs by age, count and result bytes and serves it over SSE at `/jobs/{id}/events`, and sync routes are gated by `[server] allowed_roots`. The knowledge reads (`bundles`, `concepts`, `concept?id=`, `schema`) are `gecko-runtime` ops (`bundles`, `concept_list`, `concept`, `schema_text`), and the run reads (`runs`, `runs/{run_id}`) are `run_list` and `run_detail` over `mem_gecko::reads::runs`. The audit reads (`memory/timeline`, `memory/diff`, `memory/anomalies`) are `gecko-runtime` ops `memory_timeline`, `memory_diff`, `anomaly_list` over `mem_gecko::reads::{timeline, diff, anomalies}`; the cyber STIX reads (`cyber/stix`, `cyber/stix/neighborhood`) are `cyber-gecko`'s `detect::{catalog, neighborhood}`.

**Semantic index** (`core/gecko-semantic-index`): an in-process HNSW accelerator for recall. It is a **pure, rebuildable bolt-on (invariant 8) — never a source of truth**; recall works without it (non-vector fallback). Embedder is the deterministic stub by default; the candle-backed `bge-large-en-v1.5` compiles only under the `real-embedder` feature.

## Feature flags and the model-as-runtime-asset rule

- `real-embedder` (default-ON for `gecko-bin` and `gecko-mcp`) → compiles the candle `CandleEmbedder`. `--no-default-features` drops it (and `cyber`/`stdio`) for the fast, candle-free build.
- `stdio` (default-ON for `gecko-mcp`) → compiles the `gecko-mcp` binary and its `stdio_test` suite.
- `integration-model` (NON-default) → the ONLY flag that compiles the Tier-3 real-model tests. Implies `real-embedder`.
- `cyber` → the optional cyber-gecko domain extension.

**The embedding model is a runtime asset, never in the build tree.** `auto_fetch` defaults to `false` (no silent 1.3GB pull). The model id is pinned by immutable HuggingFace commit SHA as `BAAI/bge-large-en-v1.5@<sha>` (`default_model_id()` in `gecko-runtime/src/config.rs`, single-sourced from `PINNED_MODEL_REVISION` in `core/gecko-semantic-index/src/fetch.rs`) — the **`BAAI/` org prefix is required** or the HF fetch 401s. Downloads are checksum-verified.

**CI structure** (`.github/workflows/`): `ci.yml` is per-push, **must stay candle-free** (a `cargo tree | grep candle` guard enforces this) and runs against a TypeDB 3.15 service. `model-integration.yml` is the Tier-3 real-model job — **manual `workflow_dispatch` only**; validate the model locally otherwise. Changing the pinned model id/revision trips the `model-bump-gate` job, which requires a green Tier-3 run and the `tier3-validated` PR label. Tier-3 tests read `GECKO_SMOKE_MODEL_DIR` (a staged model dir) or they skip.

## Code-quality conventions

Hold new code to these — they encode recurring pitfalls specific to this codebase.

**Comments are greenfield.** Describe what the code does *now*. No plan/epic tags (`A5.7`, `P2`, `C1`, `WS3`), no changelog phrasing (`FIX 2:`, `Carry-forward fix:`, "used to", "no longer", "now ships"). Keep permanent design vocabulary — `invariant N`, the `S1`–`S5` security tiers, and `design §X.Y` references are load-bearing, not history. A doc comment whose second sentence just restates the first is noise — write one accurate sentence.

**Never fabricate success over bad input.** A host import, guest arg-marshaling path, or extension handler that receives a missing/invalid field must return an error, not default it (`""`, `"unknown"`) and report success — that masks a caller bug as a confusing failure far downstream. If a `GeckoExtension` exposes no plain host imports, `host_imports()` returns `vec![]` and `call_import` errors; mem's real surface is the `mem.*` sandbox bridge (`epistemic_extension_callback`, which `build_host_bridge` binds to mem's writer), not `call_import`.

**The guest is untrusted.** At the `host_call_extension` boundary, cap every guest-supplied length against a constant *before* allocating a host buffer (see `MAX_IMPORT_NAME_LEN`/`MAX_ARGS_JSON_LEN` in `wasm_executor.rs`). Scope-deny (S3) is checked before anything else, so an ungranted call never leaks whether its payload was even well-formed.

**The semantic index is a rebuildable bolt-on (invariant 8).** Bulk load/rebuild paths must call `SemanticIndex::upsert_many` (one persist for the batch) — never `upsert` in a loop, which re-serializes the whole snapshot per item (O(n²)). Index mutations are best-effort and post-commit under `<db>.hnsw.lock`; a failure logs a warning, never fails the authoritative graph write, and raises `IndexDrift`. Reads (`recall`, `run_playbook`) reconcile lazily when the belief-tier watermark moves or `IndexDrift` is raised; direct writes skip pre-write reconciliation (`Reconcile::Skip`).

**Don't block the async runtime.** CPU-heavy embedding, `ureq` downloads, and `std::thread::sleep`/`std::fs` reached from an `async fn` must go through `tokio::task::spawn_blocking` (or the `tokio::*` async equivalent). The real embedder and `gecko up`/`down` orchestration are the usual offenders.

**Lock poisoning on best-effort or `Drop` paths** uses `.unwrap_or_else(|e| e.into_inner())`, not `.expect()`/`.unwrap()` — a panic in one task must not cascade into every later access (or abort the process from a `Drop`).

**Visibility reads must work for an actor with no `agent` node.** Binding the actor's `agent` (`$ag isa agent`) before a visibility check returns nothing for a fresh actor — even on `team`/`shared` beliefs — causing a guard that treats "none" as "unconstrained" to fail open. Never write an `agent` node before the check either (a refused write must write nothing). Check visibility by actor id: inline `tql::visible_to_actor(var, tag)` (`gecko_extension_api::visibility::visible_to_actor` bound to `$aid`), or call the schema's `gate($b, $aid, $now)` / `visible-to($n, $aid)`.

**Assembler wiring.** Assemble extensions lazily on `GeckoRuntime` only for operations that need them (`schema_init`/`sync`/`run_playbook`); a typo in `[extensions] enabled` must not break `up`/`down`/`databases`/`drop`/`status`/`query`/`recall` or direct memory writes (pinned by `server_and_read_ops_never_assemble_extensions`). The engine refuses to delete the reserved `gecko` database.

**Observability tells the truth.** Idempotent syncs use `not { … }` guards, so counts are *attempted*, not *created* (`SyncResult.links_attempted`/`citations_attempted`); don't relabel an attempt count as a mutation count. Stream loops (`while let Some(Ok(row)) = …`) must handle `Some(Err(e))` explicitly — silently ending on error truncates results or masks a real DB failure as "not found". A write that committed is never reported as an error; a post-commit failure (a follow-up read, or an oversized MCP result) is returned alongside a success outcome with a note.

**All TQL is parameterized** — values go through `Params`, never string interpolation (injection-safe). `tql.rs` owns the schema-specific query text.

**Schema types self-document with `@doc`.** Every entity, relation, role, and function in a `.tql` schema carries a one-sentence, greenfield `@doc("…")` — these strings live in the graph and are read at runtime by clients/agents introspecting it. `@doc` is never inherited, so each subtype and `as`-renamed role needs its own. Placement and the parked `@meta` decision are in `extensions/README.md`.

<!-- OPENWIKI:START -->

## OpenWiki

@AGENTS.md

<!-- OPENWIKI:END -->
