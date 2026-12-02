# N21 — Direct memory writes over MCP — Design

**Status:** Approved 2026-12-01
**Ledger:** N21 (`docs/refactor/OWED-WORK-LEDGER.md`)
**Implements:** Decision 2 of `2026-11-29-gecko-runtime-and-cli-json-design.md` (the "runtime
spec") for MCP: direct writes stamped `ProvenanceSource::Tool { name }`, never a synthesized
playbook. Builds on N19 (`2026-12-01-gecko-mcp-skeleton-design.md`) and N20
(`2026-12-01-recall-watermark-design.md`).

## Intent

An agent over `gecko-mcp` can recall memory (N20) but can write it only by running a synced
playbook whose frontmatter grants `mem:*` scopes. Stage 2's goal is an agent that recalls,
derives and runs cyber analysis directly. N21 gives it the six memory writes the sandbox
already has — `remember`, `derive`, `supersede`, `contest`, `retract`, `rests_on` — as typed
`gecko-runtime` operations and MCP tools.

Two properties carry over from playbooks and must survive the move:

- **Provenance links.** In a playbook, a `mem.recall` and a later `mem.derive` share one
  `RunContext` scratch, so the derived belief is linked to the retrieval that informed it
  (`informs-synthesis`, `surfaced was-used`). An MCP agent recalling then deriving must get
  the same link.
- **One validation.** The sandbox's payload checks (`mem_host.rs`) are the contract. The
  direct path reuses them; it never copies them, and it never wraps a write in a fake
  playbook.

One property is deliberately **not** carried over: a playbook may claim `human-assertion` and
inherit a superseded belief's tier. A playbook is a reviewed document a human runs; an MCP
agent is an LLM writing as `[identity] actor`, often the human's own identity. Over MCP,
invariant 7 (entrenchment) is enforced against the agent.

## Goals, non-goals, anti-goals

- **Goals:**
  - six `Database`-level write operations with typed options and `Serialize + Deserialize`
    outcome DTOs (shared with Stage 3 HTTP), each stamped with a caller-given
    `ProvenanceSource`;
  - one validation of each write's input, used by the sandbox bridge and the runtime;
  - an MCP session is one run: recall → derive over MCP links provenance exactly as a
    playbook does;
  - six MCP tools behind `[mcp] allow_writes` (default off), stamped
    `ProvenanceSource::Tool { name: <tool> }`;
  - over MCP an agent cannot create, inherit onto a replacement, or retract a belief more
    entrenched than `tool-derived`.
- **Non-goals:**
  - persisting the tool name (only the source kind `"tool"` is stored; `origin_kind`,
    `core/mem-gecko/src/tql.rs:194`). If ever persisted, it belongs on `source-link`, since
    one `doc-run` spans many tools;
  - agent-declared runs (`begin`/`end`, or a `run_id` passed between calls). Revisit if
    Stage 3 HTTP needs finer scoping;
  - any change to playbook behaviour, beyond the shared validator refusing duplicate
    `evidence` ids (below);
  - N22's read models and N23's cyber writes (N23 reuses the session and `allow_writes`).
- **Anti-goals:**
  - a second copy of the payload validation;
  - a session's scratch shared across two actors, or across two MCP clients;
  - a stale `occurred_at`: every call is stamped at its own time;
  - a write tool that is on when `[mcp]` is absent;
  - an error that hides a committed write (an oversized retract result reported as
    `INTERNAL`).

## Approaches

How long a `run_id` lasts was the open question.

1. **One run per tool call.** Nothing held in the server; recall → derive never links. The
   `derive`'s `evidence` is still recorded, but retrieval provenance is lost.
2. **One run per MCP session (chosen).** `gecko-mcp` is stdio, one client per process, so the
   session ends when the process exits. The server holds one `run_id` and its scratch; each
   call gets a fresh `occurred_at`. Recall → derive links as in a playbook. Costs: one
   `doc-run` collects many writes, the scratch needs a cap, and there is no explicit end.
3. **Runs the agent starts.** `recall` returns a `run_id` that `derive` passes back; the
   server keeps a bounded, expiring map. Precise, but adds lifecycle rules, eviction and an
   "unknown or expired run" failure.

Option 2 was picked: it matches a playbook's behaviour and stays honest about provenance at
the cost of one shared handle. Option 3 can be layered on later.

For MCP entrenchment, three options were weighed: (a) restrict MCP and leave playbooks as
they are (chosen); (b) MCP behaves like playbooks, which leaves invariant 7 dead on the
surface where an LLM writes as the human; (c) restrict playbooks too, which breaks the
shipped cyber walkthrough (`extensions/cyber-gecko/sample-bundle/playbooks/claim_detection.md`
documents `method: "human-assertion"`, and `gecko-bin/tests/cyber_sample_test.rs` runs it).

## Design

### 1. One typed validator in `mem_host.rs`

`dispatch_mem_call` today returns `Result<Value, String>` and flattens every
`EpistemicError` with `to_string()` (`core/gecko-engine/src/sandbox/mem_host.rs:387`), which
would lose `Unreachable` (N15's `TYPEDB_UNREACHABLE`), `InvalidInput` and
`EntrenchmentViolation` on the direct path. `bind_mem_call` silently strips reserved
provenance keys, where MCP's `deny_unknown_fields` refuses them.

Split the module into three layers:

- **Typed requests.** One struct per write, holding parsed values:
  `RememberRequest { text, event_time: Option<DateTime> }`,
  `DeriveRequest { text, evidence: Vec<MemId>, method: DerivationMethod, confidence,
  valid_from, valid_to }`,
  `SupersedeRequest { old, text, reason, confidence, valid_from, valid_to, mode,
  entrenchment: Option<Entrenchment> }`, `ContestRequest { claims }`,
  `RetractRequest { id, reason }`, `RestsOnRequest { resting, assumptions }`. These are
  public (re-exported for `gecko-runtime`), constructed through validating constructors or a
  `validate()` method that returns `Result<_, MemInputError>`, where
  `MemInputError { field: &'static str, message: String }`.
- **Parsing.** `parse_<op>(payload: &Value) -> Result<<Op>Request, MemInputError>` keeps
  today's JSON rules (`check_payload`, `allowed_keys`, the `req_str`/`opt_*`/`mem_ids`
  helpers) and ends by calling the same validation the typed constructors use. The sandbox
  never sets `entrenchment` (no JSON key maps to it), so playbooks keep inheriting.
- **Typed dispatch.** `execute_<op>(writer, ctx, req) -> Result<<Op>Reply, EpistemicError>`
  calls the writer. `dispatch_mem_call` becomes parse → execute → `json!` → `to_string()`
  at the sandbox boundary, with byte-identical sandbox output and error text except where
  this design changes a rule. `dispatch_mem_recall` is unchanged.

The validation rules live once, in the request types' validation, used by both the JSON
parse and the runtime's typed construction. Rule changes, applied to both paths:

- **Duplicate `evidence` ids are refused**, as `contest` and `rests_on` already refuse
  duplicates in the writer (`core/mem-gecko/src/writer/beliefs.rs:388-394`, `422-428`). Two
  places, one rule:
  - in mem-gecko, a `validate_evidence(evidence)` beside `validate_confidence` and
    `validate_window`, called at the top of both `MemWriter::assert_belief` and cyber's
    `BoundEdgeWriter::assert_belief_with_edges` (`writer/edges.rs:85`), before `live_check`,
    before `mint` and before any I/O. `belief_ops` stays infallible. Every caller gets it:
    the sandbox, the runtime, direct Rust callers, cyber claims today and N23's MCP `claim`
    later;
  - in `DeriveRequest` validation, so the sandbox, the runtime and MCP refuse before
    connecting to TypeDB, with `field: "evidence"` rather than the writer's `"input"`.

  *(My call: this tightens the `claim_detection` playbook too, which is accepted; duplicate
  evidence is always a caller bug, and the shipped playbook passes distinct ids.)* The same
  pre-I/O placement applies to the existing writer-side checks that are pure input rules
  (`contest` with fewer than two or duplicate claims; `rests_on` with empty, duplicate or
  self-referencing assumptions): their requests check them too, with their own field names,
  and the writer keeps its checks for direct callers.
- **A supersede to an `llm` belief must carry confidence below 1.0** (invariant 7).
  `MemWriter::supersede` calls `validate_confidence(new.confidence, None)`
  (`beliefs.rs:252`), so today a supersede that inherits an `llm` tier can set confidence
  1.0, which `derive` with `llm-synthesis` refuses. The writer adds the check on the tier it
  resolves (explicit or inherited): `llm` with confidence ≥ 1.0 is `InvalidInput`, refused
  before anything is written. `SupersedeRequest` also refuses it pre-I/O, with
  `field: "confidence"`, when `entrenchment` is `Some(Llm)`. *(My call: this tightens
  playbooks; it closes an invariant-7 hole, not a behaviour anyone relies on.)*
- Everything else keeps today's rules: `rests_on` refuses empty ids, `remember`/`derive`/
  `supersede` accept today's inputs. The runtime ops add blank-text refusal on top (below);
  the sandbox does not tighten.

### 2. `Entrenchment::for_method`

`entrenchment_for` (`core/mem-gecko/src/tql.rs:205`) is crate-private and returns `&str`.
Add `Entrenchment::for_method(DerivationMethod) -> Entrenchment` in `gecko-extension-api`
(`human-assertion` → `UserStated`, `llm-synthesis` → `Llm`, the rest → `ToolDerived`), and
make `entrenchment_for` delegate to it, so the mapping has one home.

### 3. `MemSession` in `gecko-runtime`

A run that outlives one call, bound to one `Database` handle (and so to one actor).

```rust
pub struct MemSession {
    db: Database,                 // owns the actor; no with_actor
    shared: Arc<SessionRun>,      // run_id + capped scratch, shared by clones
}
struct SessionRun { run_id: RunId, scratch: SharedScratch }

impl Database {
    /// A new session: a fresh run_id and an empty scratch, acting as this handle's actor.
    pub fn mem_session(&self) -> MemSession;
}
impl MemSession {
    pub fn run_id(&self) -> RunId;
    /// The same session reporting to `observer` (per-call notes); the run and actor are kept.
    pub fn with_observer(&self, observer: Arc<dyn Observer>) -> MemSession;
    fn context(&self, source: ProvenanceSource) -> RunContext; // run_id + scratch + actor, occurred_at = Utc::now()
}
```

- `context` is the only way a session mints a `RunContext`; every call is stamped at its own
  wall-clock time with the session's `run_id` and scratch. A caller cannot forget to refresh
  `occurred_at` or drop the scratch.
- There is no `MemSession::with_actor`: the provenance ops (`informs_synthesis_op`,
  `set_was_used_op`, `tql.rs:970-998`) do not check `visible-to`, so two actors must never
  share a scratch. A `Database::with_actor` clone has no session.
- `run_playbook` never uses a session; each playbook keeps its own
  `ExecutableDoc` run.
- `Database::recall(opts)` stays as it is for one-shot callers (the CLI, if it gains a
  `recall`); it becomes `self.mem_session().recall(opts)`. `MemSession::recall` is N20's body
  with the session's context. `RecallOutcome.run_id` is the session's run id.

**Scratch cap.** `RunScratch` becomes a `VecDeque` with a capacity, constructed through
`RunScratch::with_cap(n)`; `push_retrieval` drops the oldest entry when full. A session uses
a cap of 64 retrievals (`MEM_SESSION_SCRATCH_CAP`); a playbook run keeps the current unbounded
default, since its life is one run. A recall records up to `4 × max_chunks` gated candidates
(`core/mem-gecko/src/writer/reader.rs:224-264`), so 64 × 400 ids is the worst case held. A belief cited in a later
`derive` links to every retrieval still in the ring that surfaced it; that is truthful and is
documented.

**Poison.** `push_retrieval` and `matched_retrievals` (`provenance.rs:82-107`) use
`.unwrap_or_else(|e| e.into_inner())` instead of `.expect(…)`, so a panic in one call cannot
brick every later recall and derive in a long session.

### 4. The six operations

On `MemSession`, each `async fn <op>(&self, opts: <Op>Opts) -> Result<<Op>Outcome,
RuntimeError>`, co-located in `gecko-runtime/src/ops/memory.rs`. `Database` gets no
duplicate methods; a one-shot caller uses `db.mem_session().<op>(…)`.

- **Opts** carry typed values plus `source: ProvenanceSource`: `RememberOpts { text,
  event_time, source }`, `DeriveOpts { text, evidence, method, confidence, valid_from,
  valid_to, source }`, `SupersedeOpts { old, text, reason, confidence, valid_from, valid_to,
  mode, entrenchment: Option<Entrenchment>, source }` (`None` inherits, as today),
  `ContestOpts { claims, source }`, `RetractOpts { id, reason, max_entrenchment:
  Option<Entrenchment>, source }`, `RestsOnOpts { resting, assumptions, source }`.
  Each builds the matching `mem_host` request through its validation; a `MemInputError`
  becomes `RuntimeError::InvalidInput { field, message }`.
- **Runtime-only tightening:** blank `text` (`remember`/`derive`/`supersede`) and empty ids
  are refused with `INVALID_INPUT`, as N20's `recall` refuses blank text.
- **Outcomes**, each carrying `database`, `actor`, `run_id`:
  `RememberOutcome { id }`, `DeriveOutcome { id }`, `SupersedeOutcome { id, mode }`,
  `ContestOutcome { anomaly }`, `RetractOutcome { id, blast_radius: Option<Vec<String>>,
  blast_radius_error: Option<String> }` (`blast_radius` always serializes, as `null` when the
  read failed; `blast_radius_error` is skipped when `None`),
  `RestsOnOutcome { resting, assumptions }`. Snapshot-tested like the others.
- **Policy stays general.** The runtime accepts any `DerivationMethod` and any
  `entrenchment`; the MCP layer applies MCP's restrictions (§6). Stage 3's UI calls these
  same operations with `ProvenanceSource::Manual` and must be able to write
  `human-assertion` and supersede a `user-stated` belief.
- **`retract`'s `max_entrenchment`:** when set, the operation reads the belief's entrenchment
  (the writer's `read_entrenchment`, made `pub` on `MemWriter`) and refuses with
  `ENTRENCHMENT_VIOLATION` when it ranks above the cap, writing nothing. Entrenchment is
  write-once, so the read-then-write has no race that matters. Only `Ok(None)` and an
  over-cap tier are refusals; an `Err` from the read (`Unreachable`, `Storage`) propagates
  through `epistemic_error` as `TYPEDB_UNREACHABLE`/`STORAGE_ERROR`. The cap **fails closed**:
  `read_entrenchment` returns `Ok(None)` both for a belief the actor cannot see and for a visible
  belief with no `entrenchment` attribute (the schema allows it, `owns entrenchment
  @card(0..1)`, though every current writer sets it). Both are refused with
  `ENTRENCHMENT_VIOLATION` and one message, "its entrenchment is not readable as this actor",
  so the answer reveals nothing about a belief the actor cannot see. *(My call.)*
- **`retract` that commits but whose blast-radius read fails.** Today the writer returns
  `Err(Storage("retract of X committed; reading its blast radius failed"))` after the commit
  (`beliefs.rs:365-371`); reported as an error, an agent retries and the retry is refused.
  `MemWriter` gains an inherent `retract_committed(ctx, id, reason) ->
  Result<RetractReport, EpistemicError>`, where `RetractReport { radius: Result<Vec<MemId>,
  EpistemicError> }`: `Err` from it means nothing committed, and `radius` carries the
  post-commit read. The trait's `retract` wraps it and keeps today's behaviour and text, so
  the sandbox is unchanged. The runtime holds the concrete `Arc<MemWriter>` and calls
  `retract_committed`; `RetractOutcome.blast_radius` is `Option<Vec<String>>`, `None` with
  `blast_radius_error: Option<String>` when the read failed. *(My call.)*

**Writer wiring.** Writes need the graph, sometimes the index, and no extensions
(`BeliefEdgeRegistry::default()`; `server_and_read_ops_never_assemble_extensions` gains the
six ops).

- `contest` and `rests_on` never touch the semantic index
  (`core/mem-gecko/src/writer/beliefs.rs:382-448`): they use
  `MemWriter::without_index(store)`, never open `.hnsw`, never build the embedder, and work
  under a misconfigured `[semantic_index]`.
- `remember`, `derive`, `supersede`, `retract` make best-effort post-commit index updates but
  never query it. They get the database's cached `OpenIndex` and embedder **without**
  `reconcile_if_stale`: otherwise each write sees the watermark its predecessor moved and
  enumerates the whole graph first. Split `build_epistemic_writer` into the index acquisition
  and the reconcile step (a `Reconcile::{Before, Skip}` argument or two functions — builder's
  choice); recall and `run_playbook` keep reconciling.
- Each index-touching write holds its `RunIndex` until the write returns, so its `Drop`
  raises shared drift if the handle was superseded (`ops/mod.rs:277-283`), and calls
  `run_index.report(observer, database)` so `IndexNotSaved` reaches the caller.
- None of these take the MCP run semaphore.

### 5. Errors

- New `ErrorCode::EntrenchmentViolation` (`ENTRENCHMENT_VIOLATION`), additive to the
  envelope. `RuntimeInner::epistemic_error` maps `EpistemicError::EntrenchmentViolation` to
  it instead of `STORAGE_ERROR` (`gecko-runtime/src/lib.rs:123-146`). The CLI `--json`
  contract gains the code; `docs` list it.
- `EpistemicError::InvalidInput` from the writer keeps mapping to `INVALID_INPUT` with field
  `"input"`; validation errors carry their own field name.
- `Unreachable` keeps N15's mapping and hint.

### 6. MCP tools

Six tools, offered only when `[mcp] allow_writes = true`, named as the runtime ops:
`remember`, `derive`, `supersede`, `contest`, `retract`, `rests_on`. Each is stamped
`ProvenanceSource::Tool { name: "<tool>" }`.

**Session.** `GeckoMcp::new` builds one `MemSession` from its `Database`; `recall` and the
six writes use it, each through `session.with_observer(per-call CollectingObserver)`.
`GeckoMcp` stays `Clone` and clones share the session: one `GeckoMcp` is one MCP session.
The type's doc says so, and that Stage 3 builds one `GeckoMcp` per client session, never
one shared across clients.

**Inputs.** `#[serde(deny_unknown_fields)]` structs, so `run_id`, `actor`, `source`,
`occurred_at`, `recorded_from`, `recorded_to` are refused with `INVALID_INPUT` rather than
stripped. `method` and `mode` are `Option<String>` in the input structs, with a
`#[schemars(...)]` attribute advertising only the values MCP accepts (`method`:
`llm-synthesis`, `external-tool`; `mode`: `world-change`, `correction`). The handler parses
them with `DerivationMethod::from_str`/`SupersedeMode::from_str`, so a refused or unknown
value is `INVALID_INPUT` on `method`/`mode` naming the accepted values, not a serde error on
`arguments`. `gecko-extension-api` gains no `schemars` dependency and its enums keep their
serde form. *(My call.)* Times are RFC 3339 strings parsed as `recall` parses them.

**Entrenchment policy (MCP only):**

- `derive` accepts `method` ∈ {`llm-synthesis` (default), `external-tool`}. `human-assertion`
  claims a human; `type-join`, `cardinality`, `functional-dependency` are `provable()` and
  may carry confidence 1.0, a claim an agent's tool call cannot back; `type-db-function` is
  for host-run functions. All are refused with `INVALID_INPUT` on `method`, naming the
  accepted values.
- `supersede` takes the same optional `method` (same set, same default) and passes
  `entrenchment: Some(Entrenchment::for_method(method))`. The new belief gets the agent's
  tier, never the old one's, so the invariant-7 guard refuses replacing a `user-stated` or
  `axiom` belief (`ENTRENCHMENT_VIOLATION`), and an agent can still revise its own
  `tool-derived` beliefs with `method: "external-tool"`.
- `retract` passes `max_entrenchment: Some(Entrenchment::ToolDerived)`: an agent cannot
  retract a `user-stated` or `axiom` belief. *(My call: without it an agent that cannot
  supersede a human's belief could retract it and derive a replacement.)*
- `remember`, `contest`, `rests_on` carry no entrenchment and are unrestricted. `contest`
  opens an anomaly over claims without changing them, which is the agent's honest route when
  it disagrees with a human's belief.

**Annotations.** `remember`, `derive`, `contest`, `rests_on`: `read_only_hint = false,
destructive_hint = false, idempotent_hint = false`. `supersede`, `retract`:
`destructive_hint = true`.

**Results.** The writes that touch the index (`remember`, `derive`, `supersede`, `retract`)
run with a per-call `CollectingObserver`, so `IndexNotSaved` reaches the client on success
as well as failure. `ok_result` takes no notes (`gecko-mcp/src/result.rs:90-95`), so a
`noted_ok_result(&outcome, notes)` wraps the outcome as `run_result` does (`McpRunResult`,
`result.rs:73-78`: the outcome flattened, `notes` skipped when empty) for `remember`,
`derive` and `supersede`; their errors are `err_result(&e, obs.notes())`. `contest` and
`rests_on` never touch the index and use `ok_result` with no observer. `retract` gets a `retract_result` adapter: a
`blast_radius` that would push the result over `MAX_RESULT_BYTES` is truncated to the ids
that fit, with `blast_radius_truncated: true`, `blast_radius_total: N`, and a note saying the
retraction committed; it also carries the observer's notes. A failed radius read is a success result with `blast_radius: null`,
`blast_radius_error`, and the same note. A retraction is never reported as an error after it
commits.

**Descriptions** state the behaviour an agent cannot infer:

- `supersede`: with the default `world-change` mode, the old belief stays valid up to the
  call's time; a supersede soon after a `derive` is a world change, not a correction (in a
  playbook both share one timestamp and it becomes a correction). Pass
  `mode: "correction"` to replace the belief from its start.
- `derive`: `evidence` ids recalled earlier in this session link the belief to that recall.
- `retract`: refuses beliefs above `tool-derived`; returns the visible beliefs resting on it.

### 7. `[mcp] allow_writes`

- `McpConfig.allow_writes: bool`, `#[serde(default)]` false, matching `McpConfig::default()`.
  An absent `[mcp]` table keeps every gated tool off.
- `ToolPolicy::allow_writes()`; `GeckoMcp::new` removes the six routes when false;
  `tool_names` (`gecko-mcp/src/main.rs:69`) and `GeckoMcp::instructions()` list them when
  true.
- It gates only the six direct writes now and N23's `claim`/`disposition` later. It does not
  affect `run` (gated per playbook by S3 scopes), `sync` (gated by `sync_roots`) or `recall`
  (which may record retrieval events). `default_gecko_toml()`
  (`gecko-runtime/src/config.rs:399-402`), `McpConfig` docs and the gecko-mcp README say so.

## Testing

TDD per task; each test watched failing first unless labelled a regression test.

- **mem_host (unit):** every existing sandbox validation test still passes unchanged; parse
  and typed construction refuse the same inputs with the same field; duplicate `evidence`
  refused on both paths with `field: "evidence"`, before any I/O; typed dispatch surfaces `EpistemicError` variants intact.
- **extension-api (unit):** `RunScratch::with_cap` drops the oldest; a poisoned scratch
  still serves `push_retrieval`/`matched_retrievals`; `Entrenchment::for_method` table.
- **mem-gecko (live):** `assert_belief` and `assert_belief_with_edges` refuse duplicate
  evidence before any write or edge live-check; `supersede` refuses confidence 1.0 when the
  resolved tier is `llm`, inherited or explicit; `retract_committed` returns `Ok` with an `Err` radius when the radius read fails
  (via a graph double or a forced read failure), and the trait's `retract` keeps today's error.
- **gecko-runtime (unit):** each op's input refusals; `EntrenchmentViolation` →
  `ENTRENCHMENT_VIOLATION`; the six ops in `server_and_read_ops_never_assemble_extensions`;
  `contest`/`rests_on` succeed with a misconfigured `[semantic_index]` (no index opened);
  `MemSession::context` stamps a fresh `occurred_at` per call with one `run_id`.
- **gecko-runtime (live TypeDB):** the session links recall → derive (`informs-synthesis`
  present, `was-used` true); two separate `mem_session()`s do not link; sequential writes do
  not trigger a reconcile (count via the reconcile hook or log); `IndexNotSaved` reaches the
  observer on a detached handle; `retract` with `max_entrenchment` refuses a `user-stated`
  belief and writes nothing, and refuses a belief the actor cannot see with the same
  message, while an unreachable server on the entrenchment read is `TYPEDB_UNREACHABLE`; `supersede` with an explicit lower entrenchment is refused.
- **gecko-mcp:** routes absent without `allow_writes`, present with it; `tool_names` and
  instructions follow; forged provenance fields refused; MCP `derive` refuses
  `human-assertion` and the provable methods; MCP `supersede` of a `user-stated` belief →
  `ENTRENCHMENT_VIOLATION`; MCP `supersede` with `llm-synthesis` and confidence 1.0
  refused on `confidence`; MCP `retract` of a `user-stated` belief refused; the emitted
  input schemas list only the accepted `method` and `mode` values (as
  `the_query_limit_schema_carries_its_range` checks `query`'s range); an `IndexNotSaved` note
  reaches a successful `derive`'s result; `retract_result`
  truncates an oversized radius and reports success; an end-to-end stdio test: `recall` then
  `derive` citing a recalled id links provenance, and every write's `run_id` equals the
  recall's.
- **CLI contract:** the error-code snapshot gains `ENTRENCHMENT_VIOLATION`.

## Docs

- `KNOWN-LIMITATIONS.md`: a section on MCP memory writes — the session run, the scratch cap,
  the entrenchment policy and its asymmetry with playbooks, the tool name not persisted.
- gecko-mcp README and `default_gecko_toml()`: `allow_writes`.
- The ledger: N21 moved to Landed with this doc and its pinning tests.

## Left to the builder

- The exact shape of the request types' validation (constructor vs. `validate()`), keeping
  one rule set.
- How `build_epistemic_writer` is split for the no-reconcile path.
- The test hook used to observe that writes skip the reconcile.
