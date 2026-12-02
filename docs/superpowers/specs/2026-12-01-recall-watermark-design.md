# N20 — Watermark, lazy reconcile, and a direct `recall` tool — Design

**Status:** Approved 2026-12-01
**Ledger:** N20 (`docs/refactor/OWED-WORK-LEDGER.md`)
**Implements:** Decision 3 of `2026-11-29-gecko-runtime-and-cli-json-design.md` (the "runtime
spec"), the watermark half. N18 (`2026-12-01-hnsw-index-lock-design.md`) shipped the persist
lock; N19 (`2026-12-01-gecko-mcp-skeleton-design.md`) shipped the MCP server.

## Intent

An AI agent connected to `gecko-mcp` can run playbooks, but it can only recall memory from
inside one: `mem.recall` in sandboxed JavaScript. Stage 2's goal is an agent that recalls,
derives and runs cyber analysis directly over MCP, so recall becomes a first-class runtime
operation and MCP tool.

A direct recall is only useful if it is current. `gecko-mcp` holds a database's semantic
index open for its whole session (N18's lock). An open index is reconciled with the graph
on its first run and again only after one of its own index updates failed
(`OpenIndex::reconcile_if_drifted`, `gecko-runtime/src/ops/resources.rs:112-124`). A belief
that a separate `gecko run` process commits is never seen: the ANN never surfaces it, so
the server's recall misses it until the server restarts. `KNOWN-LIMITATIONS.md` records
the gap ("until the per-database watermark lands"). N20 closes it with a cheap per-database
change token, the **watermark**, read before the index is used. When the token has moved
since the last reconcile, the handle reconciles again.

## Goals, non-goals, anti-goals

- **Goals:**
  - a long-lived runtime's present-state recall returns beliefs and episodes another process
    committed to the same database, with no restart and no eviction;
  - a handle in step with an unchanged graph pays one small read, never a full
    enumeration;
  - `Database::recall` is a typed runtime operation, and `recall` is an MCP tool;
  - a recall through the tool records its retrieval exactly as `mem.recall` does in a run;
  - `as_of`/`known_at` recall works through the tool and never touches the index.
- **Non-goals:**
  - direct memory writes over MCP (`derive`, `remember`, …: N21), and the run-scope
    question that comes with them (what a `run_id` spans across calls);
  - belief read models (cards, provenance trees: N22);
  - a `gecko recall` CLI command (not asked for; the runtime operation makes it a small
    later addition);
  - noticing world time passing: a belief whose `valid-to` passes leaves the current set
    without changing the watermark. That is already accepted (`KNOWN-LIMITATIONS.md`,
    "Bitemporal recall"): time passing only removes index members, and the authoritative
    gate never returns the stale extra;
  - live MCP notifications when the graph changes.
- **Anti-goals:**
  - a write path that fails or serializes because of the watermark. Two writers on
    unrelated beliefs must still both commit;
  - a watermark that can miss a write: a belief another process committed that stays
    invisible to recall with no later trigger;
  - a temporal recall that fails, or even touches the index, because the index or model is
    unavailable (invariant 8: the index is a bolt-on);
  - a present-state recall that answers with results not matched to its text and reports
    success (see "When the index cannot be used");
  - an MCP recall that silently ignores a forged provenance field, or silently clamps an
    oversized request.

## Approaches

1. **Computed from belief-tier counts and stamps (chosen).** The watermark is read from the
   rows the index is built from. `belief-validity` rows are only ever added, or closed by
   having `recorded-to` set once (schema `@doc`, `mem_types.tql:91`). Episodes are only
   added. The only deletes in the mem write path are orphan-relation cleanup, which removes
   neither. So the counts only go up, and every change to the indexed set moves one of them.
   No schema change, and no write path has to cooperate. It sees only belief-tier writes, and
   that is exactly what the index holds (`enumerate_current_state_embeddables`,
   `core/mem-gecko/src/writer/index.rs:104-128`).
2. **A counter in the graph that every write increments (rejected).** This would see every
   write, but every write transaction would update one shared row. On TypeDB 3.15, overlapping
   writes to a checked-cardinality attribute conflict at commit (`[STC2]`,
   `TYPEDB-NOTES.md`), so a CLI run and an MCP call writing unrelated beliefs at the same time
   would abort one of them. It also needs a schema change, and every future write path (N21,
   N23) would have to remember to bump it.
3. **Reconcile before every recall, with no token (rejected).** This is correct but runs a full
   enumeration of every current belief and episode on every recall, which the runtime spec
   rules out ("only on delta").

The user chose 1, with the refinements of a pasted review, each checked against the code and
folded in below.

## Design

### The watermark

```rust
/// A cheap fingerprint of a database's belief tier: the rows its semantic index is
/// built from. It changes whenever the indexed set may have changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexWatermark {
    pub validity_rows: u64,
    pub closed_validity_rows: u64,
    pub episodes: u64,
    pub last_recorded_from: Option<DateTime>,
    pub last_recorded_to: Option<DateTime>,
    pub last_episode_ingest: Option<DateTime>,
}
```

- **What it counts.** `belief-validity` rows, those with `recorded-to`, and episodes other
  than `retrieval-event`s. Retrieval-events are excluded because a recall with recording on
  mints one, and they are never indexed. Counting them would make every recall move the
  watermark and force the next recall to reconcile.
- **Why the stamps too.** The counts alone have an ABA hole: another process drops the
  database, recreates it and writes the same number of rows. The counts match, and the held
  index keeps vectors from the dropped database. The maximum host-stamped `recorded-from`
  and `recorded-to` differ after a recreate. The maximum episode `ingest-time` is taken
  from the episode draft, not host-stamped, but adds coverage for episode-only databases.
  The stamps are a backstop. The counts carry correctness and do not depend on any clock.
- **Where it lives.** `mem-gecko` owns all mem-schema TQL, so it owns the watermark query:
  `MemWriter::index_watermark()` (or a free function over a `GraphReader`).
  `gecko-runtime` only compares values.
- **One snapshot.** The fields must come from one read transaction. Three separate reads
  can straddle a concurrent commit and see a torn value, which costs an extra reconcile.
  `GraphReader::read` opens one transaction per call and accepts only `fetch` queries
  (`core/gecko-engine/src/db/graph_store.rs:273-344`), and every `reduce … count` in the
  repo runs on a raw transaction. So the query is either:
  - **(a)** one `fetch` whose body holds the counts and maxima as subqueries or function
    calls, returning exactly one document even on an empty database; or
  - **(b)** a new neutral `GraphReader` method that runs a fixed slice of read queries in
    one transaction, implemented by `RouterGraphStore` and the test doubles.

  The plan's first task is a live probe on TypeDB 3.15 that settles which works,
  including how `count`/`max` behave over zero rows. Prefer (a), since it adds no trait
  surface. The result is recorded in `TYPEDB-NOTES.md`.

### Lazy reconcile

`OpenIndex::reconcile_if_drifted` becomes `reconcile_if_stale`, which takes two closures:
a cheap `read_watermark` and the existing `reconcile`. The cached watermark lives inside
the reconciliation lock, so it cannot be read or written without holding it:

```rust
reconciling: tokio::sync::Mutex<Option<IndexWatermark>>,
```

A new or promoted handle starts at `None`, so its first use always reconciles. That
preserves today's "reconcile on open". Under the lock:

1. Read `current = read_watermark()`. **Before** reconciling, never after: a write that
   lands between the enumeration and a later read would be cached as seen without ever
   being indexed.
2. Reconcile when any of these holds:
   - the drift flag is raised (today's rule, unchanged, including the superseded-handle
     handling);
   - the cached watermark is `None`;
   - the cached watermark differs from `current`.
3. When it reconciles and the reconcile returns `Ok` and leaves drift lowered (zero
   failures), cache `current`. On `Err` or on failures, leave the cache alone, so the next
   use tries again. Drift stays an independent trigger.
4. A write that lands during the reconcile moves the database past `current`, so the next
   use sees a mismatch and runs one cheap catch-up reconcile. Nothing is lost.

If reading the watermark fails, that fails the run or recall the same way a failed graph
read does today. The watermark is a graph read on the authoritative store, not an index
operation. A lost server is `TYPEDB_UNREACHABLE` through `RuntimeInner::epistemic_error`.

**Where it applies.** `build_epistemic_writer` already calls `reconcile_if_drifted` before
every run that uses the index (`gecko-runtime/src/ops/mod.rs:203`). The watermark check goes
there, so a playbook's `mem.recall` also sees other processes' writes. `Database::recall`
uses the same path. The other call sites (`ops/mod.rs:785`, `resources.rs:999`) move to
`reconcile_if_stale` too.

**A known cost, accepted.** A run in the holder's own process that writes beliefs moves the
watermark. Its post-commit hooks already updated the index, so the next use reconciles: one
enumeration, matching id sets, zero embeds (`index.rs:190-192`). It must not be avoided by
re-reading the watermark after a local write, because that would swallow an interleaved
external write. It must not be avoided by predicting local deltas either, because a
supersede closes and adds a variable number of rows. Tests expect it.

### `Database::recall`

A new module, `gecko-runtime/src/ops/recall.rs`, alongside `query.rs` and `run.rs`:

```rust
pub struct RecallOpts {
    pub text: Option<String>,
    pub as_of: Option<DateTime<Utc>>,
    pub known_at: Option<DateTime<Utc>>,
    pub max_chunks: Option<NonZeroUsize>,   // default 8, ceiling MAX_RECALL_CHUNKS
    pub source: ProvenanceSource,           // Tool { name: "recall" } from MCP; Manual for HTTP later
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecallOutcome {
    pub database: String,
    pub actor: String,
    pub temporal: bool,          // true when as_of or known_at was given
    pub chunks: Vec<RecallChunk>,// { id, text, score }
}

impl Database {
    pub async fn recall(&self, opts: RecallOpts) -> Result<RecallOutcome, RuntimeError>;
}
```

- **Validation first, typed errors.** Every input check finishes before `MemWriter` runs and
  returns `RuntimeError::InvalidInput { field, .. }`:
  - present-state recall needs `text` that is not empty after trimming (whitespace-only is
    refused, as `ActorName` and database names are);
  - a temporal recall ignores `text` whatever it holds, including `""`, because the
    temporal path never reads it;
  - `max_chunks` is above zero and at most `MAX_RECALL_CHUNKS = 100`. A larger value is
    refused, never clamped. Recall over-fetches 4× from the ANN and gates each candidate
    with its own graph read, so the bound caps that work.

  `dispatch_mem_recall` is not reused: it returns `Result<Value, String>`, which flattens
  `EpistemicError::Unreachable` into a string and loses N15's typed `TYPEDB_UNREACHABLE`.
  It also takes untyped JSON. The default of 8 becomes one constant both paths read.
  `mem.recall` keeps its own JSON parsing. **The ceiling applies only to `Database::recall`
  and the MCP tool** (builder-check call): a playbook asking `mem.recall` for more than 100
  keeps working, since tightening the guest surface would break existing playbooks and is
  not what N20 is for.
- **Run identity.** A fresh `RunContext::new(actor, opts.source, Utc::now())` per call: the
  handle's actor, and `occurred_at` stamped at call time. A stale time would fail
  `retrieval-score`'s `$la <= $now`.
- **Temporal recall bypasses the index entirely (invariant 8).** When `as_of` or `known_at`
  is set, `Database::recall` builds `MemWriter::without_index(store)`: no embedder, no
  `.hnsw` open, no lock, no watermark read. A temporal recall then works even before the
  model is fetched. `text` is optional on this path and does not rank results
  (`recall_as_of` reads the believed set at that time). The tool description says so.
- **Present-state recall** builds its writer like a run does: the open index, the shared
  drift flag, `reconcile_if_stale`, and retrieval recording per `[semantic_index]
  record_provenance`. With the index disabled it is the non-vector fallback.
- **When the index cannot be used** (user decision): a present-state recall with
  `[semantic_index] enabled` fails with the runtime's typed error and never falls back to
  the non-vector path. The faults that heal themselves already do: a contended or broken
  lock file opens detached (`resources.rs:390-410`), and a missing or corrupt `.hnsw`
  cold-starts empty and reconciles. What is left is configuration or provisioning:
  - `candle` configured but not compiled in, or an unknown embedder or backend:
    `CONFIG_ERROR`;
  - the model never fetched, which surfaces from `embed_query` inside `recall_indexed`:
    `STORAGE_ERROR`, with the embedder's message naming `gecko model fetch`.

  The reasons:
  - The fallback ranks by activation and recency and ignores `text`. An agent handed
    unrelated beliefs as a success, behind a flag it may overlook, would read them as
    matches, or conclude the graph knows nothing about the topic.
  - `build_embedder` already refuses to fall back over bad embedder config
    (`resources.rs:512-513`).
  - N19 commits to surfacing a lazy `[semantic_index]` misconfiguration as a tool error on
    the first call that needs it.

  `mem.recall` in playbooks fails the same way, so every consumer has one behaviour and
  `RecallOutcome` has no `degraded` field. A temporal recall still succeeds, since it
  never opens the index.
- **Retrieval recording** is whatever `MemWriter::recall` does, unchanged: an index-seeded
  recall with recording on and at least one gated hit mints a `retrieval-event` and its
  `surfaced` edges. A recall with zero hits, a fallback recall, or a temporal recall
  records nothing.
- **No extension assembly.** Recall never writes belief edges, so it builds its `MemWriter`
  with an empty belief-edge registry and never calls `inner.extensions()` or
  `inner.belief_edges()`. `server_and_read_ops_never_assemble_extensions` is extended to
  cover recall: a typo in `[extensions] enabled` must not break it.
- **No sandbox requirements.** Pure async, with no `block_in_place`. It does not require a
  multi-thread runtime and takes no run permit.
- **A missing database** fails the way it does for `query`, `status` and `run` today:
  the read transaction cannot begin, which is `STORAGE_ERROR`. No `database_exists`
  round trip is added to a warm recall. Classifying TypeDB's missing-database error as
  `DATABASE_NOT_FOUND` for every operation is a separate change, out of scope here.
- **Errors from `MemWriter`** go through `RuntimeInner::epistemic_error`. That mapping gains
  one arm, so an `EpistemicError::InvalidInput` that still escapes becomes
  `RuntimeError::InvalidInput { field: "input", .. }` instead of `STORAGE_ERROR`.
  `EpistemicError` carries no field name, and every recall input is validated by name
  before `MemWriter` runs, so this arm is a backstop.

### Fallback recall returns text

`recall_fallback` returns `text: ""` for every chunk (`core/mem-gecko/src/writer/reader.rs:258-271`),
because `select_for_context_read` (`tql.rs:1103`) fetches no title. `[semantic_index]
enabled` defaults to false, and the `query` tool is off by default, so an MCP agent on a
default config would get ids it has no way to read. N20 adds `$b.title` to that fetch and
fills `text`. `MemWriter::select_for_context` is public and returns `Vec<(MemId, f64)>`
(pinned by `fixture_functions.rs`), so its signature stays. It and `recall_fallback` share
a private helper that returns `(MemId, String, f64)`.

### The MCP tool

In `gecko-mcp/src/server.rs`:

```rust
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecallInput {
    /// What to recall. Required unless as_of or known_at is given; it does not rank a temporal recall.
    pub(crate) text: Option<String>,
    /// RFC 3339 world time: what held then.
    pub(crate) as_of: Option<String>,
    /// RFC 3339 recorded time: what the system believed then.
    pub(crate) known_at: Option<String>,
    /// The most chunks to return; default 8, at most 100.
    #[schemars(range(min = 1, max = MAX_RECALL_CHUNKS))]
    pub(crate) max_chunks: Option<NonZeroUsize>,
}
```

- `deny_unknown_fields` means a client that sends `actor`, `run_id` or `source` gets
  `INVALID_INPUT`. A forged provenance field is never silently stripped.
- A malformed timestamp is `INVALID_INPUT` naming the field.
- The source is `ProvenanceSource::Tool { name: "recall" }`.
- The result goes through a `recall_result` adapter in `result.rs`, alongside
  `query_result`. If the chunks exceed the 1 MiB cap, the result is `INVALID_INPUT` asking
  for a lower `max_chunks`, never `INTERNAL`. The adapter is a post-step, so a refused
  recall with recording on has already written its retrieval-event (builder-check call):
  the recall did happen, and at 100 chunks of belief titles the cap is out of reach in
  practice. Moving the size check before recording would need a byte budget inside
  `MemWriter`, which is not worth it.
- **Annotations:** `read_only_hint = false`, `destructive_hint = false`,
  `idempotent_hint = false`. With recording on, a recall writes a retrieval-event, so
  "read-only" would be untrue. It never deletes or changes existing data.
- It is not gated on the run permits (`server.rs:247`): a long playbook must not block
  recall.
- It is enabled by default in `ToolPolicy`, like `status` and `run`.
  `GeckoMcp::instructions()` advertises it.

## Testing

Each test watches failing first, unless marked regression.

- **mem-gecko, live TypeDB:**
  - the watermark is unchanged by a no-op;
  - each moves it: `assert_belief` (derive), `supersede` (closes a row), `retract`, and
    `observe` (`mem.remember`);
  - a recall that mints a retrieval-event leaves it unchanged;
  - an empty database yields a well-formed value;
  - a dropped and recreated database with equal counts yields a different value;
  - fallback recall returns each belief's title.
- **gecko-runtime unit** (`ops/mod.rs` and `resources.rs` test doubles):
  - a warm handle with an unchanged watermark reads the watermark and does not reconcile.
    This updates `the_index_is_reconciled_only_while_it_may_be_out_of_step`, which today
    asserts that a warm run reads no graph;
  - a moved watermark reconciles once, then caches;
  - a reconcile with failures does not cache, so the next use reconciles;
  - the watermark is read before the reconcile: a write injected mid-reconcile triggers a
    catch-up on the next use;
  - a watermark read error fails the use and does not lower drift.
- **gecko-runtime `Database::recall`:**
  - input refusals (empty or whitespace-only text on a present-state recall, `max_chunks`
    101), each with its field; a temporal recall with `text: ""` succeeds;
  - a temporal recall with an unloadable model succeeds and opens no index file;
  - a present-state recall with an unusable embedder fails with its typed code
    (`CONFIG_ERROR` for an unknown embedder; `STORAGE_ERROR` naming `gecko model fetch`
    for an unfetched model) and returns no results;
  - present-state recall finds a belief;
  - a missing database is `STORAGE_ERROR`, as for `query`;
  - an invalid `[extensions] enabled` does not break recall.
- **gecko-mcp:**
  - the tool is listed with its schema;
  - an unknown field (`actor`) is `INVALID_INPUT`;
  - `max_chunks: 0` is `INVALID_INPUT`, refused when the `NonZeroUsize` is parsed;
  - the oversize adapter;
  - the annotations.
- **Concurrent, end to end:** extend `gecko-bin/tests/mcp_cli_concurrent_test.rs`. With an
  MCP session holding the index, a CLI `gecko run` writes a belief, and the MCP `recall`
  tool returns it with no restart. This is the gap this item closes. A second case: with
  recording on, the MCP recall mints a retrieval-event stamped with source `Tool`.

## Docs

- `KNOWN-LIMITATIONS.md`: replace the "until the per-database watermark lands" passages
  (around lines 349-378). State the accepted costs: a reconcile after the holder's own
  writes, and time passing not moving the watermark.
- Update the `resources.rs:112-124` doc comment.
- Add the TypeDB probe result to `TYPEDB-NOTES.md`.
- Close the ledger row in the item's PR.

## Left to the builder

- The exact watermark TQL, (a) or (b), from the live probe.
- Whether `index_watermark` is a `MemWriter` method or a free function over `GraphReader`.
- The `RecallChunk` field types and the `tracing` fields logged on a watermark-triggered
  reconcile (include the old and new watermark).
- Test-double plumbing for counting watermark reads and reconciles.
- Whether `RecallOpts` takes a `RecallTarget` enum (`Present { text }` /
  `Temporal { as_of, known_at, .. }`), so a recall with no target cannot be built in Rust.
  `RecallInput` stays flat for MCP JSON either way.
