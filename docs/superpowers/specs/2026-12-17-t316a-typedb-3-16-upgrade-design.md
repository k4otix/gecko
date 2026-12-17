# T316a: TypeDB 3.16 driver/server upgrade and vector plumbing

Ledger row: **T316a** in [`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md). Prior
work: the 2026-12-09 spike (`.worktrees/t316-spike`, `spikes/T316-REPORT.md`, encoder fix
`08531c9`) and its follow-up (`.worktrees/t316-followup`, `c1431a2`).

## Intent

Move GECKO onto TypeDB 3.16 so **T316b** can store belief embeddings in TypeDB and delete
the in-process HNSW sidecar before Studio builds on recall. The upgrade is accepted on a
release candidate under **D-ALPHA**: no database survives it, and every database rebuilds.
T316a is the upgrade alone, plus the smallest vector plumbing that is proven live on 3.16.
It makes no HNSW change.

## Goals

- Every TypeDB pin moves to 3.16 together: the driver, `gecko up`, `docker-compose.yml`
  and both CI workflows.
- Row and fetch answers encode a `vector` value the same way.
- `GraphValue::Vector` writes and reads a `vector(N, "float32")` attribute through
  `RouterGraphStore` on a live 3.16 server.
- `validate_vector` refuses a zero-norm vector, matching 3.16's `COR33` query check.
- Claims that cite measured 3.15 behaviour are re-measured on 3.16, not relabelled.

## Non-goals

- Any change to HNSW, recall, the belief schema or `gecko-server`'s contract (all
  **T316b**). `openapi.json` does not change.
- `Params::vector` and `GraphReader::read_until` from `c1431a2`. Both serve only T316b's
  recall query. `mod tql` is private to `mem-gecko`, so `Params::vector` would be dead code
  under `-D warnings` until a caller exists.
- An in-place upgrade of 3.15 data. An rc1 database records its WAL and storage versions,
  so a version change means a rebuild.

## Approaches

1. **Upgrade plus live-proven plumbing (chosen).** Bump the pins, add `Value::Vector` to
   both encoders, and add `GraphValue::Vector` through `graph_store` with a live round-trip
   test and zero-norm refusal. T316b then starts on a vector path already proven on 3.16.
2. **Pure upgrade, all plumbing in T316b.** This is the smallest diff, but it leaves T316b
   proving the value path and the recall query in one step.
3. **Port `c1431a2` whole, minus `typedb_recall.rs`.** This brings `read_until` and
   `Params::vector` in with no caller, which means dead code or `#[allow]`, and a wrong
   doc comment on `GraphValue::Vector`.

The user approved approach 1: the spike's pin, with the plumbing kept in T316a minus
`Params::vector` and `read_until`.

## Decisions

**Pin.** Server `3.16.0-rc1`: the Docker image `typedb/typedb:3.16.0-rc1` and all four
Cloudsmith archives (mac-arm64, mac-x86_64, linux-arm64, linux-x86_64) exist. Driver
`typedb-driver = "=3.16.0-rc0"`, the only 3.16 driver on crates.io. The spike ran this
pair, and every tier passed. Cargo resolves a pre-release only through an exact pin, but
Dependabot still treats `3.16.0-rc0` → `3.16.0` as a patch update and bumps exact pins.
So `.github/dependabot.yml` adds `version-update:semver-patch` to `typedb-driver`'s ignore
list, and every driver bump stays deliberate and paired with the server.

Pin sites:
- `Cargo.toml` and `Cargo.lock`, plus `fuzz/Cargo.lock`, since `fuzz/` is its own
  workspace.
- `PINNED_TYPEDB` and `pinned_sha256` in `gecko-runtime/src/orchestrator.rs`, with the
  rc1 SHA-256 of each platform taken from Cloudsmith.
- `docker-compose.yml`, `.github/workflows/ci.yml` and
  `.github/workflows/model-integration.yml`.
- Hardcoded version strings in tests and fixtures: `orchestrator.rs` (the
  `PINNED_TYPEDB` assert), `gecko-bin/tests/orchestrator_test.rs`,
  `gecko-runtime/src/ops/lifecycle.rs` fixtures and
  `gecko-server/src/openapi/contract_tests.rs`. A test that asserts the pin reads
  `PINNED_TYPEDB` where it can, rather than a second literal. The exception is the
  `orchestrator.rs` assert that guards against an accidental float of `PINNED_TYPEDB`,
  which keeps the literal `"3.16.0-rc1"`.

**Value encoding.** `encode_value` in `gecko-runtime/src/ops/query.rs` encodes a
`Value::Vector` as a JSON array. Each finite component is a number, and a non-finite one
uses the existing `"NaN"`/`"Infinity"`/`"-Infinity"` strings (from `08531c9`). `value_json`
routes `Value::Vector` through `encode_value` too. The driver's
`ConceptDocument::into_json` writes a vector as a bare `JSON::Double` array, with no
non-finite handling, so fetch and row answers would otherwise disagree. The rc0 driver has
no `#[non_exhaustive]` enum, so the wildcard arms the ledger row anticipated are not
needed. If the build shows otherwise, they are added.

**`GraphValue::Vector(Vec<f32>)`** in `core/gecko-extension-api/src/graph.rs`.
Its doc comment says it is a `vector(N, "float32")` value, usable in both reads and
writes: `entry()` in `core/gecko-engine/src/db/graph_store.rs` builds the `given` row for
both. `entry()` maps it to `Value::Vector`. mem-gecko has two exhaustive matches on
`GraphValue`, and both gain an arm:
- `graph_value_type` (`tql.rs`) returns the full declaration
  `vector(N, "float32")`, so it returns an owned `String`.
- `shown` (`writer/edges.rs`) shows a vector by its dimension, as `a vector(N)`.

A vector cannot be a TypeDB `@key`, so `validate_edge` refuses a `GraphValue::Vector`
player key with `EpistemicError::InvalidInput` before any TypeQL is built. Edge
attributes already refuse it through `AttrValueType::admits`.

Pinning tests follow the three code paths a vector crosses:
- **Graph store (Tier 2, `RouterGraphStore`):** a `given` vector is written as a
  `vector(4, "float32")` attribute and read back by `fetch`, equal component for
  component. A query with a zero vector is refused by the server (`COR33`).
- **Runtime encoders (unit, `gecko-runtime/src/ops/query.rs`):** `encode_value` and the
  fetch path through `value_json` encode a finite vector and one with
  `NaN`/`±Infinity` components identically.
- **Runtime query (Tier 2, `Database::query`):** a `match` (row path) and a `fetch`
  (document path) over the stored vector return the same JSON array.
- **Edge validation (unit, mem-gecko):** a vector player key is refused as invalid
  input.

**Zero-norm refusal.** `validate_vector` in `core/gecko-semantic-index/src/index.rs`
refuses a vector whose squared norm is `0`, as it already refuses one below `1e-30`.
`StubEmbedder` already returns a fixed unit vector for empty text, so no embedder output
changes. What changes:
- `a_zero_vector_is_accepted` becomes a refusal test.
- The `prop` strategies (`valid_vector`, `invalid_vector`, `valid()`) move zero vectors
  from valid to invalid.
- `core/mem-gecko/tests/semantic_index_integration.rs:186` and `:1017` query with
  `[0.0; DIM]`. These tests use the zero vector only as a probe, so each takes a unit
  vector instead, and each keeps what it pins.

**`gecko doctor` and pre-release versions.** `version_status` returns `Ok` on an exact
match. Otherwise `parse_semver` drops the `-rcN` suffix, so a `3.16.0` GA or `3.16.0-rc2`
server against a `3.16.0-rc1` pin compares as equal and falls to `Fail`.

`parse_semver` returns `(major, minor, patch, Pre)`, where `enum Pre { Rc(u32), Release }`
derives `Ord` in that variant order, so every `Rc` sorts before `Release`:
- No suffix parses as `Release`.
- `-rc<N>` parses as `Rc(N)`, and `N` compares as a number.
- Any other suffix (`-alpha1`, `-dev`, `-rc`, `-rcX`) does not parse. A version that does
  not parse is `Fail` unless it equals the pin exactly.

`version_status` keeps its rule: equal is `Ok`, the same major and newer is `Warn`, and
anything else is `Fail`. Reaching `version_status` means the driver has already completed
its handshake with the server, so `Warn` for a newer server is safe.

Unit tests pin these comparisons:
- `3.16.0` > `3.16.0-rc1`, and `3.16.0-rc1` < `3.16.0`;
- `3.16.0-rc10` > `3.16.0-rc2`;
- `3.16.0-alpha1` against a `3.16.0-rc1` pin is `Fail`.

The string the rc1 server reports through `server_version()` is checked live before the
test is written.

**Re-measured 3.15 claims.** Each tracked mention of 3.15 is checked:
- **Re-measured on 3.16:** a mention that states observed behaviour a test or probe can
  still reproduce. These are `TYPEDB-NOTES.md` entries with a live probe,
  `verification/quint/sync_vs_beliefs.qnt` and its README row,
  `core/gecko-engine/src/db/required.rs`, `core/mem-gecko/src/reads/linked.rs`, the
  concurrency test comment and `cyber_stix_sync_test.rs`. The text then says what 3.16
  does.
- **Re-checked against the 3.16 driver:** the `query.rs:582,706` comments, which say the
  3.15 driver neither builds nor decodes a struct value. They are checked against
  `typedb-driver` `3.16.0-rc0`'s source and rewritten for what it does.
- **Kept as 3.15 provenance:** measurements tied to a version that are not re-run here.
  The `KNOWN-LIMITATIONS.md` cursor-page timing ("on local TypeDB 3.15, release build,
  about 1.2 s") stays as written. So do the `TYPEDB-NOTES.md` benchmarks whose probe was
  cut at `8bf1131`, such as `shipped_two_axis_reads_over_10k_beliefs`.
- **Updated:** a plain version mention, such as `CLAUDE.md`, `README.md`, the rest of
  `KNOWN-LIMITATIONS.md`, `.agents/skills/spec-review/SKILL.md` and the ledger's standing
  rule.
- **Left alone:** ratified and historical documents (`SPEC-W5.md`, `LEDGER-HISTORY.md`,
  landed specs and plans) and generated `openwiki/` pages.

**Local upgrade order** (operational, not code). `gecko down` reads only the pinned
version's pidfile, so a 3.16-pinned binary reports `NotRunning` while 3.15 still holds
`:1729`, and the new `gecko up` then cannot bind the port. The order is:
1. Run `gecko down` with the current 3.15 build (main's binary), or stop the PID in
   `~/.cache/gecko/typedb/3.15.0/typedb.pid`.
2. Build T316a.
3. Run `gecko up`.

The user runs step 1, because this session did not start that server. README's upgrade
note records the order. Teaching `down` to find another version's pidfile is not in scope:
under D-ALPHA, the note is enough.

## Done when

- The full Tier 1 and Tier 2 suites, `just pre-review` and `just pre-review-extra`
  (`cargo audit` and `cargo deny` against the new lockfile) pass against TypeDB
  `3.16.0-rc1`.
- No HNSW code changes.
- The ledger row moves to Landed, and `KNOWN-LIMITATIONS.md` is updated.

## Left to the builder

- Whether the vector round-trip test lives in `gecko-engine`'s graph-store tests or a new
  file.
- Exact wording of re-measured notes.
