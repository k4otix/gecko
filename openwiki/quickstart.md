---
type: guide
title: GECKO Quickstart
description: Orientation for working in the GECKO repository — what the system does, the fast build/test commands, the first-run CLI flow, the rules that most often trip contributors, and a task-to-page routing map for the rest of this wiki.
tags: [quickstart, orientation, build, testing, routing]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-29T03:35:00.790Z
sources:
  - id: openwiki-source-c42ae122f8faf30c8246ac70
    resource: repo://gecko-bin/src/main.rs
  - id: openwiki-source-76f0bf90f43c9d32df797b11
    resource: repo://gecko.toml
  - id: openwiki-source-c59fe4336a371ea1052a01dd
    resource: repo://justfile
  - id: openwiki-source-5f3e739e296777bc21a9a199
    resource: repo://sample-bundle/bundle.json
generated: { by: "claude-code", at: "2026-11-29T03:35:00.790Z" }
---

# GECKO Quickstart

GECKO is a Rust workspace with a TypeDB 3.15 backend. It ingests OKF documentation bundles (Markdown + YAML frontmatter) into a typed knowledge graph, runs playbook code blocks in an all-WebAssembly sandbox (a Boa JS guest under Wasmtime), and maintains an always-on epistemic memory substrate: bitemporal beliefs, provenance, and semantic recall. Start with the [Architecture Overview](architecture/overview.md).

## Build and test fast

The default development path is **`--no-default-features`**: stub embedder, no `candle`, no `cyber`.

```bash
cargo build --no-default-features
just test        # Tier 1: serviceless
just test-it     # Tier 2: starts TypeDB; stub embedder; --test-threads=1
just test-model  # Tier 3: opt-in real model (~1.3 GB)

# What CI runs
cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber
cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings
cargo fmt --all -- --check
```

Details: [Test Tiers, Integration Tests and CI](testing/test-tiers-and-ci.md).

## First run

```bash
gecko up                          # orchestrated TypeDB 3.15.0 child (or compose/external)
gecko schema-init
gecko sync sample-bundle          # database "gecko-sample" from bundle.json
gecko run playbooks/hello_js --database gecko-sample
gecko doctor                      # ✓/⚠/✗ preconditions
```

From source, prefix commands with `cargo run -p gecko-bin --no-default-features --`. Without `--database`, `gecko run` targets the reserved `gecko` database. See [CLI, Configuration and TypeDB Orchestration](operations/cli-config-and-orchestration.md).

## Rules that bite

- **Never touch the `gecko` database** in tests; use self-deleting `TestDb`s and `--test-threads=1`.
- **The guest wasm is prebuilt.** After editing `core/js-sandbox/src/main.rs`, run `just build-guest` and commit `quickjs.wasm`. CI never rebuilds it.
- **All TQL is parameterized.** Only validated schema labels are interpolated.
- **Belief writes go only through mem's writer** (invariant 2). The syncer refuses any change to the belief tier, and a lint enforces this.
- **The semantic index is a rebuildable bolt-on** (invariant 8). Index failures only warn, and bulk loads use `upsert_many`.
- **Never fabricate success over bad input** in host imports or bridges; return an error.
- **Extensions depend only on `gecko-extension-api`**, enforced by `scripts/check-extension-deps.sh`.
- The embedding model is a runtime asset under the cache dir, pinned as `BAAI/bge-large-en-v1.5@<sha>`. A bump needs a Tier-3 run and the `tier3-validated` label.

Repo conventions are in `CLAUDE.md`, the extension contract is in `extensions/README.md`, and caveats are in `docs/refactor/KNOWN-LIMITATIONS.md`.

## Where to look

| Task | Page |
| --- | --- |
| Understand the crates and the run lifecycle | [Architecture Overview](architecture/overview.md) |
| Add or change an extension, host import or bridge | [Assembler Pattern and Extension Contract](architecture/assembler-and-extensions.md) |
| Change bundle parsing or frontmatter (`engine`, `scopes`, `timeout-ms`, provenance, `superseded_by`, `sources`), link and path resolution, or footnote checks | [OKF Bundles and the Parser](okf/bundle-format-and-parser.md) |
| Change how bundles land in TypeDB (citations, supersessions, bundle metadata), GC or retirement | [Bundle Sync into TypeDB](okf/graph-sync.md) |
| Touch the router, schema application or migrations | [TypeDB Access, Schemas and Migrations](database/typedb-and-schemas.md) |
| Sandbox limits, the host ABI or S3 scopes | [WASM Sandbox Executor and Host ABI](sandbox/wasm-executor.md) |
| Playbook-facing JS API, or rebuilding the guest | [JavaScript Guest and Playbook API](sandbox/js-guest.md) |
| Belief schema, supersede/retract and visibility | [Epistemic Memory Substrate](memory/epistemic-substrate.md) |
| `mem.*` calls and recall → derive provenance | [Sandbox → mem Bridge](memory/sandbox-mem-bridge.md) |
| Linking beliefs to records, and registry refusals | [Belief Edges and the Belief-Tier Boundary](memory/belief-edges.md) |
| Embeddings, HNSW and model fetching | [Semantic Index and Embedders](semantic-index/index-and-embedders.md) |
| ATT&CK, sensors and detection coverage | [cyber-gecko](extensions/cyber-gecko.md) |
| Config, `gecko up`/`doctor` and releases | [CLI, Configuration and TypeDB Orchestration](operations/cli-config-and-orchestration.md) |
| Tests and CI gates | [Test Tiers, Integration Tests and CI](testing/test-tiers-and-ci.md) |
