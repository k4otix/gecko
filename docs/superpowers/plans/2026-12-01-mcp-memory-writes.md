# N21 — Direct memory writes over MCP — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An MCP agent can `remember`, `derive`, `supersede`, `contest`, `retract` and `rests_on` directly, through the sandbox's own validation, in one session run that links recall → derive provenance, under MCP-only entrenchment limits.

**Architecture:**
- `gecko-extension-api` gains `Entrenchment::for_method` and a capped, poison-safe `RunScratch`.
- `mem-gecko`'s writer tightens three input rules (duplicate evidence, `llm` confidence on supersede) and exposes `entrenchment_of` and `retract_committed`.
- `mem_host.rs` splits into typed requests (one validation), JSON parsing and typed dispatch; the sandbox converts to strings only at its boundary.
- `gecko-runtime` adds `MemSession` (one run, one actor, fresh `occurred_at` per call) with `recall` and the six writes, and an `ENTRENCHMENT_VIOLATION` code.
- `gecko-mcp` holds one `MemSession`, adds six tools behind `[mcp] allow_writes`, and applies the MCP entrenchment policy.

**Tech Stack:** Rust, TypeDB 3.15 (typedb-driver), tokio, rmcp, schemars, cargo-nextest.

**Spec:** `docs/superpowers/specs/2026-12-01-mcp-memory-writes-design.md`. Read it first: the plan argues from it, and its section numbers (§1–§7) are cited below.

## Global Constraints

- The candle-free build is the dev path: `--no-default-features`. The CI suite is `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`.
- Gates before every commit, each checked by its own exit code:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`
  - the same clippy with `--features cyber`
  - `cargo clippy -p gecko-mcp --no-default-features --features stdio,cyber --all-targets -- -D warnings` (the `stdio` feature builds `main.rs` and `stdio_test`)
- Tier 1 (`just test` = `cargo test --lib --bins --no-default-features`) stays serviceless: **no live-TypeDB test inside `src/`**. Live tests go in `tests/`; a crate-private value an integration test must observe is exposed as a `#[doc(hidden)] pub` accessor (precedent: `GeckoMcp::run_permits`).
- Recall → derive linking needs a recalled **belief**: recall gates only `belief`s (`gated_candidate_read`, `tql.rs:1327`), never episodes. Seed with `remember` → `derive` (evidence = the episode), then recall the belief. It also needs `[semantic_index] enabled` with provenance recording on.
- Live TypeDB on `127.0.0.1:1729` (admin/password). Never touch the database named `gecko`; never stop a TypeDB this session did not start.
- Stage named paths only. Never `git add -A <dir>`.
- All TQL values go through `Params`; mem query text lives in `core/mem-gecko/src/tql.rs`.
- Comments are greenfield, no plan or task tags. Every new pub item gets a one-sentence doc.
- Lock poisoning on these paths uses `.unwrap_or_else(|e| e.into_inner())`.
- The sandbox's observable behaviour is unchanged except for the two spec'd tightenings (duplicate `evidence`; `llm` supersede confidence ≥ 1.0). Every existing `mem_host` and guest test passes untouched. No `core/js-sandbox` change, so no guest rebuild.
- Values pinned by the spec:
  - session scratch cap `MEM_SESSION_SCRATCH_CAP = 64`; playbook runs stay unbounded;
  - MCP source `ProvenanceSource::Tool { name: "<tool name>".into() }`;
  - MCP `method` ∈ {`llm-synthesis` (default), `external-tool`}; `mode` ∈ {`world-change` (default), `correction`};
  - MCP `retract` cap `Entrenchment::ToolDerived`;
  - error code `ENTRENCHMENT_VIOLATION`; refusal message for an unreadable tier: `its entrenchment is not readable as this actor`;
  - annotations: `remember`/`derive`/`contest`/`rests_on` `read_only_hint = false, destructive_hint = false, idempotent_hint = false`; `supersede`/`retract` `destructive_hint = true` (others false);
  - `[mcp] allow_writes` defaults to `false`.
- Each test is watched failing before its code is written; a test that cannot fail first is labelled a regression test in its doc comment.

## Review Focus

1. **A session must never mix actors or clients.** `MemSession` has no `with_actor`, and `Database::with_actor` gives no session. Pinned in Task 6: `two_sessions_do_not_link`.
2. **A retraction that committed is never an error.** Both an oversized radius and a failed radius read return success. Pinned in Task 2 (`retract_committed_reports_a_failed_radius_read`) and Task 8 (`an_oversized_blast_radius_is_truncated_not_an_error`).
3. **Sequential writes must not reconcile the index.** Otherwise every write enumerates the graph. Pinned in Task 7: `writes_skip_the_reconcile`.
4. **A failed entrenchment read on retract is its own error, not `ENTRENCHMENT_VIOLATION`; and the cap allows what it should.** Pinned in Task 7 by the pure `cap_verdict` unit tests and `retract_cap_allows_a_tool_derived_and_an_llm_belief`.
5. **A forged provenance field over MCP is refused, not stripped**, for every write tool. Pinned in Task 8: `writes_refuse_forged_provenance`.

---

### Task 1: Entrenchment by method; a capped, poison-safe scratch

**Files:**
- Modify: `core/gecko-extension-api/src/semantic.rs` (`Entrenchment::for_method`)
- Modify: `core/gecko-extension-api/src/provenance.rs` (`RunScratch`, `push_retrieval`, `matched_retrievals`)
- Modify: `core/mem-gecko/src/tql.rs:205` (`entrenchment_for` delegates)

**Interfaces:**
- Produces:
  - `impl Entrenchment { pub fn for_method(method: DerivationMethod) -> Entrenchment }` — `HumanAssertion` → `UserStated`, `LlmSynthesis` → `Llm`, all others → `ToolDerived`.
  - `pub struct RunScratch { retrievals: VecDeque<(MemId, HashSet<ConceptId>)>, cap: Option<usize> }` (fields private), `Default` = unbounded; `pub fn with_cap(cap: usize) -> RunScratch`; `pub fn len(&self) -> usize`.
  - `impl RunContext { pub fn with_scratch(actor: ActorId, source: ProvenanceSource, occurred_at: DateTime, run_id: RunId, scratch: SharedScratch) -> RunContext }` — the session's constructor.

- [ ] **Step 1: Write failing tests** in `provenance.rs`/`semantic.rs` test modules:
  - `for_method_maps_every_method`: the seven methods map as above, and `entrenchment_for(m) == Entrenchment::for_method(m).as_str()` for all seven (in a mem-gecko unit test).
  - `a_capped_scratch_drops_the_oldest`: `with_cap(2)`, push ev1, ev2, ev3 → `matched_retrievals` sees ev2, ev3 only; `len() == 2`.
  - `a_poisoned_scratch_still_serves`: poison the mutex (panic in a thread holding the lock), then `push_retrieval` and `matched_retrievals` succeed.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-extension-api -p mem-gecko --no-default-features --lib` — expect the three to fail (missing items / panic on poison).
- [ ] **Step 3: Implement.** `push_retrieval` pops front when `cap` is reached. Both methods lock with `.unwrap_or_else(|e| e.into_inner())`. `with_scratch` sets every field from its arguments.
- [ ] **Step 4: Run** the same command — PASS.
- [ ] **Step 5: Gates, then commit** `gecko-extension-api: entrenchment by method; a capped, poison-safe run scratch`.

---

### Task 2: mem-gecko writer rules, `entrenchment_of`, `retract_committed`

**Files:**
- Modify: `core/mem-gecko/src/writer/beliefs.rs` (`validate_evidence`; `assert_belief`; `supersede` llm check; `entrenchment_of`; `retract_committed`, `RetractReport`; trait `retract` wraps it)
- Modify: `core/mem-gecko/src/writer/edges.rs:85` (call `validate_evidence`)
- Modify: `core/mem-gecko/src/lib.rs` (re-export `RetractReport`)
- Test: `core/mem-gecko/tests/writer_reader_integration/{derivation_provenance,supersede,retract}.rs`; cyber edges test in `belief_edge_integration.rs`

**Interfaces:**
- Produces:
  - `pub(super) fn validate_evidence(evidence: &[MemId]) -> Result<()>` — `InvalidInput("derive names evidence {id} more than once")` on a duplicate.
  - `impl MemWriter { pub async fn entrenchment_of(&self, id: &MemId, actor: &ActorId) -> Result<Option<Entrenchment>> }` — the existing `read_entrenchment`, parsed; an unparseable string is `Ok(None)`.
  - `pub struct RetractReport { pub radius: Result<Vec<MemId>, EpistemicError> }`; `impl MemWriter { pub async fn retract_committed(&self, ctx: &RunContext, id: MemId, reason: Option<&str>) -> Result<RetractReport> }`. `Err` ⇒ nothing committed.

- [ ] **Step 1: Write failing live tests:**
  - `derive_refuses_duplicate_evidence`: `assert_belief` with evidence `[e, e]` → `InvalidInput` naming `e`; no belief written (count beliefs before/after).
  - `a_claim_refuses_duplicate_evidence_before_live_check`: `assert_belief_with_edges` with duplicate evidence and a declared edge whose relation is absent from the schema → `InvalidInput` about evidence (not the live-check error).
  - `supersede_to_llm_refuses_confidence_one`: old belief derived with `llm-synthesis`; `supersede` with `confidence: Some(1.0)` and `entrenchment: None` (inherited `llm`) → `InvalidInput` naming invariant 7; again with explicit `Some(Entrenchment::Llm)` over the same `llm` old → the same. Nothing written in either.
  - `retract_committed_reports_a_failed_radius_read`: with a `GraphStore` wrapper (in `support.rs`) that delegates to a real store and fails reads once an explicit `fail_reads` switch is armed (seed through the plain store, arm, then call), `retract_committed` returns `Ok` with `radius: Err(_)`, and the belief is retracted (check with a fresh store); the trait's `retract` on the same setup returns `Err(Storage(..))` whose text contains `committed; reading its blast radius failed`.
  - `entrenchment_of_reads_the_tier`: a `human-assertion` belief → `Some(UserStated)`; an id the actor cannot see → `None`.
- [ ] **Step 2: Run** `cargo nextest run -p mem-gecko --no-default-features --test writer_reader_integration --test belief_edge_integration -j 1` — the five fail.
- [ ] **Step 3: Implement.** `validate_evidence` is called beside `validate_confidence` at the top of `assert_belief` and at `edges.rs:85`, before `live_check` and `mint`. In `supersede`, after resolving `new_entrenchment` and before the entrenchment guard's write path, refuse `llm` with confidence ≥ 1.0. `retract` (trait) = `retract_committed(..).await?.radius`, with the existing error text preserved.
- [ ] **Step 4: Run** — PASS, plus the whole `mem-gecko` suite.
- [ ] **Step 5: Gates, then commit** `mem-gecko: refuse duplicate evidence and certain llm supersedes; retract_committed`.

---

### Task 3: Typed requests and dispatch in `mem_host.rs`

**Files:**
- Modify: `core/gecko-engine/src/sandbox/mem_host.rs`
- Modify: `core/gecko-engine/src/sandbox/mod.rs` (re-exports if needed)

**Interfaces:**
- Produces (all `pub`, in `gecko_engine::sandbox::mem_host`):
  - `pub struct MemInputError { pub field: &'static str, pub message: String }` (`Display` = message).
  - Requests with private fields and `pub fn new(..) -> Result<Self, MemInputError>` constructors that run the one validation:
    - `RememberRequest::new(text: String, event_time: Option<DateTime>)`
    - `DeriveRequest::new(text: String, evidence: Vec<MemId>, method: DerivationMethod, confidence: Option<f64>, valid_from: Option<DateTime>, valid_to: Option<DateTime>)` — refuses duplicate evidence (`field: "evidence"`).
    - `SupersedeRequest::new(old: MemId, text: String, reason: Option<String>, confidence: Option<f64>, valid_from: Option<DateTime>, valid_to: Option<DateTime>, mode: SupersedeMode, entrenchment: Option<Entrenchment>)` — refuses confidence ≥ 1.0 with `Some(Entrenchment::Llm)` (`field: "confidence"`).
    - `ContestRequest::new(claims: Vec<MemId>)` — fewer than two or duplicate claims (`field: "claims"`), matching the writer's rules.
    - `RetractRequest::new(id: MemId, reason: Option<String>)`
    - `RestsOnRequest::new(resting: MemId, assumptions: Vec<MemId>)` — empty, duplicate or self-referencing ids (`field: "resting"`/`"assumptions"`), matching the writer's rules.
  - `pub fn parse_remember(p: &Value) -> Result<RememberRequest, MemInputError>` and likewise `parse_derive`, `parse_supersede`, `parse_contest`, `parse_retract`, `parse_rests_on` — today's JSON rules, ending in `::new`.
  - Replies: `RememberReply { id: MemId }`, `DeriveReply { id }`, `SupersedeReply { id, mode: SupersedeMode }`, `ContestReply { anomaly: MemId }`, `RestsOnReply { resting, assumptions }`.
  - `pub async fn execute_remember(writer: &dyn EpistemicWriter, ctx: &RunContext, req: RememberRequest) -> Result<RememberReply, EpistemicError>`, and likewise `execute_derive`, `execute_supersede`, `execute_contest`, `execute_rests_on`. Retract has no shared execute: the sandbox keeps `writer.retract`, the runtime calls `retract_committed` (Task 7).
  - `dispatch_mem_call` = parse → execute → `json!` with today's shapes → `to_string()`.

- [ ] **Step 1: Write failing unit tests:**
  - `parse_and_new_refuse_alike`: for a table of bad inputs per op (blank `old` excluded — today's rules), the JSON parse and the typed `new` give the same `field`.
  - `duplicate_evidence_is_refused_before_io`: `dispatch_mem_call` with a writer double that panics if called, payload `evidence: ["a","a"]` → `Err` containing `evidence`.
  - `llm_supersede_confidence_one_is_refused_by_the_request`: `SupersedeRequest::new(.., Some(1.0), .., Some(Entrenchment::Llm))` → `field: "confidence"`.
  - `execute_keeps_the_error_variant`: a writer double returning `EpistemicError::Unreachable` → `execute_derive` returns `Unreachable`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-engine --no-default-features --lib mem_host` — new tests fail; existing pass.
- [ ] **Step 3: Implement** the split. `bind_mem_call` and `allowed_keys`/`check_payload` stay for the sandbox. Existing error strings are kept byte-for-byte for every input that was already refused: the `contest`/`rests_on` request checks reuse the writer's exact messages (`contest names claim {id} more than once`, `rests_on requires at least one assumption`, `rests_on names assumption {id} more than once`, `rests_on: {id} cannot rest on itself`, and contest's fewer-than-two text). The sandbox saw those through `EpistemicError::InvalidInput`'s `Display`, i.e. prefixed `invalid input: `; `dispatch_mem_call` renders a request refusal that mirrors a writer rule with the same prefix (e.g. a `MemInputError` flag or variant for writer-mirrored rules — builder's choice), so moving them before I/O changes no sandbox text. The new duplicate-evidence and llm-confidence refusals use the same prefix. Pin it with `moved_checks_keep_their_sandbox_text`.
- [ ] **Step 4: Run** the `gecko-engine` lib suite and `cargo nextest run -p gecko-bin --no-default-features --test mem_recall_e2e_test -j 1` — PASS.
- [ ] **Step 5: Gates, then commit** `mem_host: one typed validation for the sandbox and direct callers`.

---

### Task 4: `ENTRENCHMENT_VIOLATION` and `MemInputError` in the runtime

**Files:**
- Modify: `gecko-runtime/src/error.rs` (`ErrorCode::EntrenchmentViolation`, `RuntimeError::EntrenchmentViolation { message }`, envelope arm, `From<MemInputError>`)
- Modify: `gecko-runtime/src/lib.rs:123-146` (`epistemic_error` arm)
- Test: the envelope table test in `gecko-runtime/src/error.rs` (~860-960) gains an `EntrenchmentViolation` row (the spec's "error-code snapshot")

**Interfaces:**
- Produces: `RuntimeError::EntrenchmentViolation { message: String }` → envelope code `ENTRENCHMENT_VIOLATION`, no field; `impl From<MemInputError> for RuntimeError` → `InvalidInput { field: e.field.to_string(), message: e.message }`.

- [ ] **Step 1: Failing unit tests** in `error.rs`/`lib.rs` tests: `entrenchment_violation_has_its_code` (envelope code serializes as `"ENTRENCHMENT_VIOLATION"`); `epistemic_entrenchment_maps_to_its_code`; `mem_input_error_keeps_its_field`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --no-default-features --lib error` — fail.
- [ ] **Step 3: Implement.** (gecko-bin has no per-code match; nothing to extend there.)
- [ ] **Step 4: Run** — PASS; also `cargo nextest run -p gecko-bin --no-default-features --lib`.
- [ ] **Step 5: Gates, then commit** `gecko-runtime: an ENTRENCHMENT_VIOLATION error code`.

---

### Task 5: A writer that skips the reconcile

**Files:**
- Modify: `gecko-runtime/src/ops/mod.rs:164-240` (`build_epistemic_writer`)
- Modify: callers in `ops/run.rs`, `ops/recall.rs`, `ops/mod.rs`

**Interfaces:**
- Produces: `pub(crate) enum Reconcile { Before, Skip }`; `build_epistemic_writer(store, inner, edges, database, reconcile: Reconcile)`. `run_playbook` and recall pass `Before`; Task 7's writes pass `Skip`. Under `Skip`, the index and embedder are acquired exactly as now and `reconcile_if_stale` is not called.
- Test hook: a reconcile counter on `OpenIndex` (`reconciles(&self) -> u64`, incremented on each successful reconcile), exposed as `#[doc(hidden)] pub fn index_reconciles(&self, database: &str) -> Option<u64>` on `GeckoRuntime` (`None` when no index is open). Task 7 pins `Skip` through it.

This task is a refactor: no new behaviour is reachable until Task 7 passes `Skip`.

- [ ] **Step 1: Implement** `Reconcile`, the counter and the accessor; all existing callers pass `Before`.
- [ ] **Step 2: Unit test** `reconciles_counts_each_reconcile` on `OpenIndex` (serviceless: drive `reconcile_if_stale` with closure doubles, as the existing `OpenIndex` tests do) — labelled a regression test if it passes first.
- [ ] **Step 3: Run** `cargo nextest run -p gecko-runtime --no-default-features -j 1` — `recall_test` and the rest stay green.
- [ ] **Step 4: Gates, then commit** `gecko-runtime: a writer that can skip the pre-write reconcile`.

---

### Task 6: `MemSession` and recall through it

**Files:**
- Create: `gecko-runtime/src/ops/session.rs`
- Modify: `gecko-runtime/src/ops/recall.rs` (body moves to `MemSession::recall`; `Database::recall` delegates)
- Modify: `gecko-runtime/src/ops/mod.rs`, `gecko-runtime/src/lib.rs` (export `MemSession`, `MEM_SESSION_SCRATCH_CAP`)
- Test: unit tests in `ops/session.rs` (serviceless)

**Interfaces:**
- Consumes: `RunContext::with_scratch`, `RunScratch::with_cap` (Task 1).
- Produces:
  - `pub const MEM_SESSION_SCRATCH_CAP: usize = 64;`
  - `#[derive(Clone)] pub struct MemSession { db: Database, shared: Arc<SessionRun> }`, `struct SessionRun { run_id: RunId, scratch: SharedScratch }`.
  - `impl Database { pub fn mem_session(&self) -> MemSession }`.
  - `impl MemSession { pub fn run_id(&self) -> RunId; pub fn database(&self) -> &Database; pub fn with_observer(&self, observer: Arc<dyn Observer>) -> MemSession; pub(crate) fn context(&self, source: ProvenanceSource) -> RunContext; pub async fn recall(&self, opts: RecallOpts) -> Result<RecallOutcome, RuntimeError> }`.
  - `context` stamps `occurred_at = Utc::now()` and the actor from `db.actor()`.

- [ ] **Step 1: Failing unit tests** (serviceless; the linking tests are live and live in Task 7):
  - `each_call_is_stamped_now`: two `context()` calls share `run_id` and scratch (`Arc::ptr_eq`), carry the handle's actor, and the second `occurred_at` ≥ the first.
  - `a_session_scratch_is_capped`: push 65 retrievals through `session.context(..).push_retrieval` → scratch `len() == MEM_SESSION_SCRATCH_CAP`; a `RunContext::new` scratch takes 65 unbounded.
  - `with_observer_keeps_the_run`: `with_observer` returns a session with the same `run_id` and scratch.
  - `two_sessions_differ`: two `mem_session()` calls give different run ids and scratches.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --no-default-features --lib session` — fail.
- [ ] **Step 3: Implement.** `Database::recall(opts)` = `self.mem_session().recall(opts)`; N20's `recall_test.rs` passes unchanged.
- [ ] **Step 4: Run** the unit tests and `recall_test` (`-j 1`) — PASS.
- [ ] **Step 5: Gates, then commit** `gecko-runtime: MemSession, one run across calls`.

---

### Task 7: The six write operations

**Files:**
- Create: `gecko-runtime/src/ops/memory.rs`
- Modify: `gecko-runtime/src/lib.rs` (exports), `gecko-runtime/src/lib.rs:497` test (`server_and_read_ops_never_assemble_extensions` gains the six)
- Test: `gecko-runtime/tests/memory_test.rs` (new; copy `recall_test.rs`'s `unique`/`Cleanup`/`runtime`/deriving-bundle helpers, as each integration test file is its own crate); unit tests and DTO snapshots in `ops/memory.rs`

**Interfaces:**
- Consumes: Task 3 requests/`execute_*`; Task 2 `entrenchment_of`, `retract_committed`; Task 5 `Reconcile::Skip`; Task 6 `MemSession::context`; Task 4 errors.
- Produces (each `impl MemSession { pub async fn <op>(&self, opts: <Op>Opts) -> Result<<Op>Outcome, RuntimeError> }`):
  - `RememberOpts { text: String, event_time: Option<DateTime<Utc>>, source: ProvenanceSource }` → `RememberOutcome { database, actor, run_id, id }`
  - `DeriveOpts { text, evidence: Vec<String>, method: DerivationMethod, confidence: Option<f64>, valid_from, valid_to, source }` → `DeriveOutcome { database, actor, run_id, id }`
  - `SupersedeOpts { old: String, text, reason: Option<String>, confidence, valid_from, valid_to, mode: SupersedeMode, entrenchment: Option<Entrenchment>, source }` → `SupersedeOutcome { database, actor, run_id, id, mode: String }`
  - `ContestOpts { claims: Vec<String>, source }` → `ContestOutcome { database, actor, run_id, anomaly }`
  - `RetractOpts { id: String, reason: Option<String>, max_entrenchment: Option<Entrenchment>, source }` → `RetractOutcome { database, actor, run_id, id, blast_radius: Option<Vec<String>>, #[serde(skip_serializing_if = "Option::is_none")] blast_radius_error: Option<String> }`
  - `RestsOnOpts { resting: String, assumptions: Vec<String>, source }` → `RestsOnOutcome { database, actor, run_id, resting, assumptions }`
  - All outcomes `Debug, Clone, PartialEq, Serialize, Deserialize`; re-export `DerivationMethod`, `SupersedeMode`, `Entrenchment` from `gecko_runtime`.
- Rules (spec §4): blank text / empty id → `InvalidInput` naming the field; `contest`/`rests_on` use `MemWriter::without_index`; the other four use `Reconcile::Skip`, hold the `RunIndex` until return and call `run_index.report(observer, database)`; edges are `BeliefEdgeRegistry::default()`; retract's cap reads `entrenchment_of` and decides through a pure `fn cap_verdict(read: Result<Option<Entrenchment>, EpistemicError>, cap: Entrenchment) -> Result<(), EpistemicError>` — `Ok(None)` or over-cap → `EntrenchmentViolation("… its entrenchment is not readable as this actor" | "… is <tier>, above <cap>")`, `Err(e)` → `Err(e)` unchanged (then `epistemic_error`). The outcome is built by a pure `fn retract_outcome(session_fields, id, report: RetractReport) -> RetractOutcome` that never fails: `radius: Err(e)` → `blast_radius: None, blast_radius_error: Some(e.to_string())`. `run_index.report(..)` runs on every exit after the write, including the error path, so a failed write's notes still carry `IndexNotSaved`.

- [ ] **Step 1: Failing tests** (live unless noted):
  - `each_write_round_trips` — remember → derive (evidence = remembered id) → supersede → contest (two beliefs) → rests_on → retract with `max_entrenchment: Some(ToolDerived)` on an `llm` belief; every outcome's `run_id` equals `session.run_id()`.
  - `a_session_links_recall_to_derive` (index on, stub embedder, recording on) — remember → derive (belief B, evidence = episode) → `session.recall` text of B → `session.derive` citing B → `informs-synthesis` and `was-used` present (read with `db.query`).
  - `two_sessions_do_not_link` — the same, with the recall in session A and the second derive in session B → no `informs-synthesis` on it.
  - `retract_cap_allows_a_tool_derived_and_an_llm_belief` — both retracted under `Some(ToolDerived)`.
  - `cap_verdict_*` (unit): `Err(Unreachable)` → `Err(Unreachable)`; `Ok(None)` → violation with the unreadable message; `Some(UserStated)` → violation; `Some(ToolDerived)` and `Some(Llm)` → `Ok`.
  - `retract_outcome_keeps_a_failed_radius` (unit): `radius: Err(Storage(..))` → `blast_radius: None`, `blast_radius_error: Some(..)`.
  - `blank_text_is_refused` (unit, unreachable port) — `remember` with `"  "` → `InvalidInput { field: "text" }` with no connection attempted.
  - `contest_and_rests_on_open_no_index` — `[semantic_index]` enabled with an embedder name that cannot build; `contest` and `rests_on` succeed.
  - `writes_skip_the_reconcile` — through `GeckoRuntime::index_reconciles`: `recall` (count 1) → three `derive`s (still 1) → `recall` (2).
  - `an_unsaved_write_reports_it` — a detached index handle (second runtime holding the lock, as N18's tests do) + `RecordingObserver`: `derive` emits `IndexNotSaved`.
  - `retract_cap_refuses_a_user_stated_belief` — `derive` with `HumanAssertion`, then `retract` with `max_entrenchment: Some(ToolDerived)` → `ENTRENCHMENT_VIOLATION`; belief still asserted.
  - `retract_cap_refuses_an_invisible_belief_alike` — another actor's private belief → same code and message.
  - `supersede_with_a_lower_tier_is_refused` — `HumanAssertion` old, `entrenchment: Some(Llm)` → `ENTRENCHMENT_VIOLATION`.
  - snapshot: each outcome's JSON; `RetractOutcome` with `blast_radius: None` serializes `"blast_radius": null` and omits `blast_radius_error` only when `None`.
  - extend `server_and_read_ops_never_assemble_extensions` with the six.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --no-default-features -j 1 memory` (covers `tests/memory_test.rs` and `ops::memory`) — fail.
- [ ] **Step 3: Implement** in `ops/memory.rs`.
- [ ] **Step 4: Run** the gecko-runtime suite — PASS.
- [ ] **Step 5: Gates, then commit** `gecko-runtime: six direct memory writes on MemSession`.

---

### Task 8: The MCP write tools

**Files:**
- Modify: `gecko-mcp/src/config.rs` (`allow_writes` in `McpConfig`, `Default`, `ToolPolicy::new(allow_query, allow_writes, sync_roots, max_concurrent_runs)`, `allow_writes()`; update all callers incl. `main.rs:160` and `tests/server_test.rs:21`)
- Modify: `gecko-mcp/src/server.rs` (session on `GeckoMcp`, six tools, inputs, policy, instructions, the type's one-session doc)
- Modify: `gecko-mcp/src/result.rs` (`noted_ok_result`, `retract_result`)
- Modify: `gecko-mcp/src/main.rs:69` (`tool_names`)
- Modify: `gecko-runtime/src/config.rs:399-402` (`default_gecko_toml`: `# allow_writes = false  # true lists remember, derive, supersede, contest, retract and rests_on; does not affect run, sync or recall`)
- Test: `gecko-mcp/tests/server_test.rs` (no-TypeDB tests only, per its header), new `gecko-mcp/tests/writes_test.rs` (live), `gecko-mcp/src/result.rs`, `config.rs` and `main.rs` unit tests

**Interfaces:**
- Consumes: Task 6 `MemSession`, Task 7 ops and outcomes, `Entrenchment::for_method`.
- Produces:
  - `GeckoMcp { db, session: MemSession, policy, runs, tool_router }`; `recall` now calls `self.session.recall`.
  - Inputs, all `#[serde(deny_unknown_fields)]`, `JsonSchema`: `RememberInput { text, event_time: Option<String> }`, `DeriveInput { text, evidence: Option<Vec<String>>, method: Option<String>, confidence: Option<f64>, valid_from: Option<String>, valid_to: Option<String> }`, `SupersedeInput { old, text, reason, method, confidence, valid_from, valid_to, mode: Option<String> }`, `ContestInput { claims: Vec<String> }`, `RetractInput { id, reason: Option<String> }`, `RestsOnInput { resting, assumptions: Vec<String> }`. `method`/`mode` carry `#[schemars(extend("enum" = [...]))]` (or the rmcp schemars version's equivalent) listing only the accepted values plus `null` (the fields are `Option`, so an explicit `null` must validate).
  - `fn mcp_method(raw: Option<String>) -> Result<DerivationMethod, RuntimeError>` — `None` → `LlmSynthesis`; `llm-synthesis`/`external-tool` accepted; anything else `InvalidInput { field: "method", message: "method must be one of llm-synthesis, external-tool, got …" }`. `fn mcp_mode(raw) -> Result<SupersedeMode, RuntimeError>` likewise on `mode`.
  - Supersede passes `entrenchment: Some(Entrenchment::for_method(method))`; retract passes `max_entrenchment: Some(Entrenchment::ToolDerived)`.
  - `pub(crate) fn noted_ok_result<T: Serialize>(value: &T, notes: Vec<String>) -> CallToolResult` (value flattened, `notes` skipped when empty); `pub(crate) fn retract_result(outcome: RetractOutcome, notes: Vec<String>) -> CallToolResult` — over `MAX_RESULT_BYTES`, keeps the leading ids that fit, adds `blast_radius_truncated: true`, `blast_radius_total`, and a note `the retraction committed; N blast-radius ids were left out`; a `None` radius adds the note `the retraction committed; its blast radius could not be read`.
  - `remember`/`derive`/`supersede`/`retract` use a per-call `CollectingObserver` via `session.with_observer`; `contest`/`rests_on` use `ok_result` with the session as is. None takes a run permit.
  - Tool descriptions carry spec §6's three texts (supersede's world-change timing, derive's evidence linking, retract's cap and radius), plus: `derive` — evidence links to an earlier recall only when the semantic index is enabled; `supersede` — the default method (`llm-synthesis`) cannot replace a `tool-derived` belief: pass `method: "external-tool"`.

- [ ] **Step 1: Failing tests:**
  - config: `allow_writes_defaults_off` (absent table and empty table); `allow_writes_parses`.
  - main.rs unit: `tool_names_lists_the_writes_when_allowed`.
  - server_test: `writes_are_absent_by_default` (`names` == recall, status, run); `allow_writes_lists_the_six` (and `tool_names` matches, and instructions mention them); `the_write_schemas_list_only_accepted_values` (derive and supersede `method` enum == `["llm-synthesis","external-tool"]`, supersede `mode` == `["world-change","correction"]`); `writes_refuse_forged_provenance` (each of the six with an extra `run_id` → `INVALID_INPUT` on `arguments`); `derive_refuses_human_assertion_and_provable_methods` (each of `human-assertion`, `type-join`, `cardinality`, `functional-dependency`, `type-db-function` → `INVALID_INPUT` field `method`, no connection needed: use an unreachable address); `supersede_llm_confidence_one_is_refused` (field `confidence`, pre-I/O).
  - live writes_test: `each_write_tool_round_trips` — remember, derive, supersede (no `method`, over the agent's own `llm` belief), supersede with `method: "external-tool"` over a `tool-derived` belief, contest, rests_on, retract of the agent's own belief; asserts each result's keys (flattened outcome, no `notes` key when empty) and one shared `run_id`; `supersede_of_a_user_stated_belief_is_refused` (belief made through `gecko_runtime` with `HumanAssertion` under the same actor, then MCP `supersede` → `ENTRENCHMENT_VIOLATION`); `retract_of_a_user_stated_belief_is_refused`; `an_unsaved_derive_carries_its_note` (a second runtime holding `<db>.hnsw.lock`; MCP `derive` result has a `notes` entry).
  - result.rs unit: `an_oversized_blast_radius_is_truncated_not_an_error` (200k ids → not `is_error`, `blast_radius_truncated: true`, `blast_radius_total: 200000`, body ≤ `MAX_RESULT_BYTES`); `an_unread_blast_radius_is_success_with_a_note`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -j 1` — new tests fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — PASS.
- [ ] **Step 5: Gates, then commit** `gecko-mcp: six memory write tools behind allow_writes`.

---

### Task 9: End to end over stdio; docs; ledger

**Files:**
- Modify: `gecko-mcp/tests/stdio_test.rs` (new test)
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (new section "MCP memory writes")
- (No gecko-mcp README exists; `[mcp]` keys are documented in `default_gecko_toml()` (Task 8) and `KNOWN-LIMITATIONS.md`.)
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (N21 → Landed since the review, naming the design doc and pinning tests; update N23's row: `claim`/`disposition` reuse `MemSession` and `allow_writes`)

- [ ] **Step 1: Failing test** `recall_then_derive_links_over_stdio`: config with `[mcp] allow_writes = true`, semantic index on with the stub embedder, `record_provenance` on; over stdio: `remember` "x", `derive` belief B (evidence = the episode), `recall` B's text, `derive` citing B; assert every result's `run_id` is equal, then (direct `gecko_runtime` query on the throwaway database) `informs-synthesis` links the derived belief to a retrieval-event.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber --test stdio_test -j 1 recall_then_derive` — expect PASS on first run (Tasks 6–8 already built it); label it a regression test in its doc comment if so.
- [ ] **Step 3: Docs.** KNOWN-LIMITATIONS: one MCP session is one run (no explicit end; process exit ends it); the 64-retrieval cap and its linking consequence; the MCP entrenchment policy and that playbooks keep `human-assertion` and inheritance; `contest` as the agent's route to disagree with a human belief; the tool name is not persisted (source kind only); `GeckoMcp` is one session — Stage 3 builds one per client; derive evidence links only with the semantic index enabled and recording on; `allow_writes`'s exact scope. Touch the `mem_host.rs:23` module doc (`scratch.retrievals` is private now).
- [ ] **Step 4: Full suite** `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1` and `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -j 1` — PASS; gates.
- [ ] **Step 5: Commit** `N21: MCP memory writes end to end; docs and ledger`.
