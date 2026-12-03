# The Agent Write Policy for MCP Runs (N25) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every belief write an MCP server causes, through its own tools or a playbook it
`run`s, obeys the MCP agent entrenchment policy, enforced in mem's `MemWriter`.

**Architecture:** A closed `WritePolicy { Unrestricted, Agent }` lives in
`gecko-extension-api`. `MemWriter` carries one and checks it on `assert_belief`, the bound
edge writer, `supersede` and `retract`. `Database::with_write_policy` (tighten-only) scopes a
handle; every writer the handle builds carries it. `GeckoMcp::new` scopes its handle to
`Agent`. The sandbox gains an optional `method` on `mem.supersede` and cyber's `disposition`.

**Tech Stack:** Rust workspace, TypeDB 3.15, Boa guest in `wasm32-wasip1`, rmcp.

**Spec:** `docs/superpowers/specs/2026-12-02-mcp-run-write-policy-design.md`

## Global Constraints

- `Unrestricted` behaviour is byte-for-byte today's: the CLI, `the_readme_walkthrough_runs`
  (`gecko-bin/tests/cyber_sample_test.rs`) and every existing test stay green unmodified,
  except where a signature change forces a mechanical call-site edit.
- Every policy refusal is `EpistemicError::EntrenchmentViolation` (displays
  `"entrenchment violation: …"`; maps to `ENTRENCHMENT_VIOLATION`).
- Checks that need no read run before any graph I/O. `Err(Unreachable)` from a read always
  propagates unchanged.
- No silent downgrade anywhere: an absent `method` never becomes a different method because
  of the policy, except `supersede`'s absent tier → `llm` under `Agent` (spec).
- `RunContext`, `ProvenanceSource` and TypeDB `origin-kind` are untouched.
- Comments greenfield (CLAUDE.md "Code-quality conventions"); no ledger IDs in code.
- After editing `core/js-sandbox/src/main.rs`: `just build-guest` and commit
  `core/gecko-engine/src/sandbox/quickjs.wasm`.
- Integration tests: live TypeDB on `localhost:1729`, `--test-threads=1`, never touch the
  `gecko` database.
- CI gate before the PR: the five commands in CLAUDE.md "What CI actually runs".

## Review Focus

1. **A playbook that catches the refusal and retries** with `human-assertion` via another
   import (e.g. `gecko.callExtension("mem", "derive", …)` directly) — still refused, because
   the writer, not the guest binding, checks. Pinned in Task 6.
2. **`mem.supersede` with `method: null`** — must behave as absent (inherit under
   `Unrestricted`, `llm` under `Agent`), not refuse and not default to `llm-synthesis` under
   `Unrestricted`. Pinned in Task 4.
3. **An `Agent` handle passed through `with_actor`/`with_observer`/`with_write_policy(Unrestricted)`**
   — stays `Agent`. Pinned in Task 3.
4. **Superseding a belief the actor cannot see** under `Agent` — `ENTRENCHMENT_VIOLATION`,
   nothing written, no leak of whether it exists. Pinned in Task 2.
5. **Direct MCP `retract` with `max_entrenchment: None` on the `Agent` handle** — still capped
   at `tool-derived`, one tier read. Pinned in Task 3.

---

### Task 1: `WritePolicy`

**Files:**
- Create: `core/gecko-extension-api/src/write_policy.rs`
- Modify: `core/gecko-extension-api/src/lib.rs` (module + `pub use write_policy::WritePolicy;`)

**Interfaces:**
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)] pub enum WritePolicy { #[default] Unrestricted, Agent }`
  - `pub const AGENT_METHODS: [DerivationMethod; 2] = [LlmSynthesis, ExternalTool]` (associated const on `WritePolicy`)
  - `pub fn allows_method(self, m: DerivationMethod) -> bool` — `Unrestricted`: all; `Agent`: `AGENT_METHODS`.
  - `pub fn tier_cap(self) -> Option<Entrenchment>` — `Agent`: `Some(ToolDerived)`; used for both the written tier and the retract target.
  - `pub fn tighten(self, other: WritePolicy) -> WritePolicy` — `Agent` if either is.
  - `pub fn stricter_cap(a: Option<Entrenchment>, b: Option<Entrenchment>) -> Option<Entrenchment>` — the lower `strength()`; `None` only when both are.

- [ ] **Step 1: Write the failing tests** (in the new module):
  `agent_allows_only_llm_and_external_tool` (iterate `DerivationMethod::ALL`; `Agent` true
  exactly for the two; `Unrestricted` true for all seven);
  `agent_caps_at_tool_derived` (`Agent.tier_cap() == Some(ToolDerived)`,
  `Unrestricted.tier_cap() == None`);
  `tighten_never_widens` (all four pairs; `Agent.tighten(Unrestricted) == Agent`);
  `stricter_cap_takes_the_weaker_tier` (`(Some(ToolDerived), Some(Llm)) → Some(Llm)`,
  `(None, Some(ToolDerived)) → Some(ToolDerived)`, `(None, None) → None`).
- [ ] **Step 2:** `cargo test -p gecko-extension-api write_policy` → FAIL (not defined).
- [ ] **Step 3:** Implement. One-sentence `///` per item; the enum doc says `Agent` is the
  policy for writes an AI agent causes.
- [ ] **Step 4:** Re-run → PASS.
- [ ] **Step 5:** Commit `N25: WritePolicy`.

### Task 2: `MemWriter` enforces the policy

**Files:**
- Modify: `core/mem-gecko/src/writer/mod.rs` (field, builder, accessor)
- Modify: `core/mem-gecko/src/writer/beliefs.rs` (`assert_belief`, `supersede`, `retract_committed`, `retract`, new helpers, `cap_verdict`)
- Modify: `core/mem-gecko/src/writer/edges.rs` (`assert_belief_with_edges`)
- Modify: `gecko-runtime/src/ops/memory.rs` (delete `cap_verdict` and its tests; `MemSession::retract` drops its own pre-read and passes `opts.max_entrenchment` as `retract_committed`'s `cap` — same behaviour for today's callers, one tier read)
- Modify: `core/mem-gecko/tests/writer_reader_integration/retract.rs:476` (pass `None`)
- Test: `core/mem-gecko/src/writer/tests.rs`

**Interfaces:**
- Consumes: Task 1.
- Produces:
  - `MemWriter::with_write_policy(self, p: WritePolicy) -> Self` (tightens) and `MemWriter::write_policy(&self) -> WritePolicy`.
  - `MemWriter::retract_committed(&self, ctx, id: MemId, reason: Option<&str>, cap: Option<Entrenchment>) -> Result<RetractReport>` — effective cap `WritePolicy::stricter_cap(cap, self.write_policy.tier_cap())`; when `Some`, reads `entrenchment_of` and applies `cap_verdict` before writing.
  - `pub fn cap_verdict(id: &MemId, read: Result<Option<Entrenchment>>, cap: Entrenchment) -> Result<()>` moved verbatim (with its tests) from `gecko-runtime/src/ops/memory.rs` into `beliefs.rs`.
  - A private pre-check `fn precheck_assert(&self, ctx, draft: &BeliefDraft, evidence, method) -> Result<()>`: policy (`allows_method`, explicit `draft.entrenchment` above `tier_cap`), then today's `validate_confidence`/`validate_evidence`/window checks. `assert_belief` runs it first; the edge path runs it right after `validate_edge` (keeping today's error precedence) and before `live_check`.

- [ ] **Step 1: Write the failing tests** (stub `RecordingGraphStore`; "no store call" = the
  recorder saw no read and no write). Under `Agent`:
  - `agent_assert_refuses_a_human_or_provable_method_before_io` — for each of
    `HumanAssertion, TypeJoin, Cardinality, FunctionalDependency, TypeDbFunction`:
    `EntrenchmentViolation`, message names the method and `llm-synthesis, external-tool`; no store call.
  - `agent_assert_refuses_an_explicit_tier_above_tool_derived` — `UserStated`, `Axiom`; no store call.
  - `agent_edge_write_refuses_human_assertion_before_live_check` — via `edge_writer_for`; no store call.
  - `agent_supersede_without_a_tier_writes_llm` — old is `llm`; the inserted belief carries `entrenchment "llm"`. (This and `unrestricted_supersede_still_inherits` use `SupersedeMode::Correction`: the stub returns one `read_reply` to every read, and a world change also reads `current_rows`, which needs `vf`.)
  - `agent_supersede_refuses_an_explicit_user_stated_tier_before_io`.
  - `agent_supersede_refuses_full_confidence_without_a_tier_before_io` (confidence 1.0, no tier).
  - `agent_supersede_of_an_unreadable_old_tier_is_refused` — read returns no row → `EntrenchmentViolation` containing `"not readable as this actor"`; no write.
  - `agent_supersede_of_an_unknown_old_tier_is_refused` — read returns `"bogus"`; no write.
  - `agent_supersede_of_a_user_stated_belief_is_refused` — old `"user-stated"`, no tier given; no write.
  - `agent_supersede_propagates_unreachable` — read fails `Unreachable` → same variant.
  - `agent_retract_above_tool_derived_is_refused` — old `"user-stated"`; no write.
  - `caller_cap_and_policy_cap_take_the_stricter` — `Agent` + `Some(Llm)` refuses a `tool-derived` target; `Unrestricted` + `None` makes no read before the write and retracts (the blast-radius read after the commit is expected).
  - `unrestricted_supersede_still_inherits` — old `"user-stated"`, no tier → inserted `"user-stated"`.
  - `with_write_policy_only_tightens` — `Agent` then `Unrestricted` → `Agent`.
- [ ] **Step 2:** `cargo nextest run -p mem-gecko --lib -E 'test(agent_) | test(caller_cap) | test(unrestricted_supersede) | test(with_write_policy)'` → FAIL (compile).
- [ ] **Step 3:** Implement. `supersede` under `Agent`: compute the new tier (`draft.entrenchment.unwrap_or(Llm)`), refuse above `tier_cap`, run the `llm` confidence check, *then* read; parse the read with `Entrenchment::from_str`, refusing `None`/unparsable with
  `"cannot supersede {id}: its entrenchment is not readable as this actor"`; the existing rank guard follows. `Unrestricted` keeps today's code path exactly. `EpistemicWriter::retract` passes `cap: None`.
- [ ] **Step 4:** Re-run the new tests → PASS; then `cargo nextest run -p mem-gecko -p gecko-runtime --lib --no-default-features` → all PASS.
- [ ] **Step 5:** Commit `N25: MemWriter enforces the write policy`.

### Task 3: `Database::with_write_policy` and wiring

**Files:**
- Modify: `gecko-runtime/src/lib.rs` (`Database` field, `with_write_policy`, `write_policy`, re-export `WritePolicy`; handle-scoping tests in the existing `#[cfg(test)]` module)
- Modify: `gecko-runtime/src/ops/mod.rs` (`build_epistemic_writer`, `build_host_bridge` gain `policy: WritePolicy`; in-file test call sites pass `WritePolicy::Unrestricted`)
- Modify: `gecko-runtime/src/ops/run.rs` (pass `self.write_policy`)
- Modify: `gecko-runtime/src/ops/memory.rs` (`indexed_writer`, `cyber_writer` pass the handle's policy), `gecko-runtime/src/ops/recall.rs`, `gecko-runtime/src/ops/resources.rs:1380` (pass the policy / `Unrestricted`)
- Test: `gecko-runtime/tests/memory_test.rs`

**Interfaces:**
- Consumes: Tasks 1–2.
- Produces: `Database::with_write_policy(&self, p: WritePolicy) -> Database` (tightens; rustdoc says so), `Database::write_policy(&self) -> WritePolicy`; `gecko_runtime::WritePolicy`.

- [ ] **Step 1: Write the failing tests.**
  - lib unit tests: `an_agent_handle_cannot_be_widened` (`with_write_policy(Agent).with_write_policy(Unrestricted).write_policy() == Agent`);
    `actor_and_observer_keep_the_write_policy` (both orders of `with_actor`/`with_observer` around `with_write_policy(Agent)`).
  - `memory_test.rs` (live): `an_agent_handle_retract_without_a_cap_is_capped_at_tool_derived` — a `HumanAssertion` belief derived on an unscoped handle; `retract` with `max_entrenchment: None` on `db.with_write_policy(Agent).mem_session()` → `ErrorCode::EntrenchmentViolation`, belief still current;
    `a_caller_cap_tightens_an_agent_handle` — an `ExternalTool` belief, `max_entrenchment: Some(Llm)` → refused;
    `an_agent_handle_derive_refuses_human_assertion` → `EntrenchmentViolation`, nothing written.
- [ ] **Step 2:** `cargo nextest run -p gecko-runtime --no-default-features -E 'test(agent_handle) | test(widened) | test(keep_the_write_policy) | test(tightens_an_agent)' --test-threads=1` → FAIL (compile).
- [ ] **Step 3:** Implement; every `MemWriter` that `build_epistemic_writer` returns (both index branches) is built `.with_write_policy(policy)`. `MemSession` reads `self.database().write_policy()`.
- [ ] **Step 4:** Re-run → PASS; `just test` and `cargo nextest run -p gecko-runtime --no-default-features --features cyber --test-threads=1` → all PASS.
- [ ] **Step 5:** Commit `N25: scope a Database handle to a write policy`.

### Task 4: Sandbox `method` on `mem.supersede` and cyber `disposition`

**Files:**
- Modify: `core/gecko-engine/src/sandbox/mem_host.rs` (`allowed_keys` Supersede += `"method"`; `parse_supersede`; new `opt_derivation_method`)
- Modify: `core/js-sandbox/src/main.rs` (`mem_supersede` `read_bag` += `("method", "method")`; its doc comment lists `method?`)
- Regenerate: `core/gecko-engine/src/sandbox/quickjs.wasm` (`just build-guest`)
- Modify: `extensions/cyber-gecko/src/detect/mod.rs` (`disposition_request`, new `opt_method`)
- Modify: `extensions/cyber-gecko/sample-bundle/playbooks/record_verdict.md`, `claim_detection.md`, `extensions/cyber-gecko/README.md` (disposition argument table)
- Test: `mem_host.rs` tests, `core/gecko-engine/tests/wasm_tests.rs`, `detect/mod.rs` tests

**Interfaces:**
- Produces:
  - `fn opt_derivation_method(p: &Value) -> Input<Option<DerivationMethod>>` — absent or `null` → `None`; else parsed as `derivation_method` does, same error text.
  - `parse_supersede` passes `entrenchment = method.map(Entrenchment::for_method)` and validates confidence against `method` (as `derive` does) when one is given.
  - cyber `fn opt_method(args: &Value) -> Result<Option<DerivationMethod>, String>` — absent/`null` → `None`; non-string, blank or unknown → `Err` naming `method` and the seven accepted values. `disposition_request` uses `opt_method(args)?.unwrap_or(HumanAssertion)`.

- [ ] **Step 1: Write the failing tests.**
  - mem_host: `supersede_method_sets_the_tier` (`"external-tool"` → `Some(ToolDerived)`, `"human-assertion"` → `Some(UserStated)`);
    `supersede_without_or_with_null_method_leaves_the_tier_unset` (absent and `null` → `None`);
    `supersede_refuses_an_unknown_method` (`"guess"`, `7` → field `method`);
    `supersede_llm_method_at_full_confidence_is_refused`.
  - wasm_tests: `mem_supersede_passes_method_to_the_host` — guest `mem.supersede("b","t","r",{method:"external-tool"})` against the `recording` rig; the recorded `("mem","supersede")` payload carries `"method": "external-tool"` (the tier mapping is pinned by `supersede_method_sets_the_tier`).
  - cyber: `disposition_defaults_to_human_assertion` (absent and `null`);
    `disposition_takes_an_explicit_method` (`"llm-synthesis"`);
    `disposition_refuses_a_bad_method` (`""`, `"nope"`, `3` → `Err` mentioning `method`).
- [ ] **Step 2:** `cargo test -p gecko-engine --no-default-features supersede` and `cargo test -p cyber-gecko disposition` → FAIL.
- [ ] **Step 3:** Implement host and cyber parsing; edit the guest; `just build-guest`; `cargo clippy -p js-sandbox`.
- [ ] **Step 4:** Playbooks: `record_verdict.md` destructures `method` from `gecko.args` and passes it to `disposition` (omitted when undefined, so the CLI default holds); its prose documents `method` (optional; `human-assertion` by default; over MCP pass `llm-synthesis` or `external-tool`). `claim_detection.md` prose states the same MCP rule. README disposition table gains the `method` row.
- [ ] **Step 5:** Re-run → PASS; `cargo nextest run -p gecko-bin --no-default-features --features cyber --test cyber_sample_test --test-threads=1` → PASS (walkthrough unchanged).
- [ ] **Step 6:** Commit `N25: method on mem.supersede and cyber disposition` (include `quickjs.wasm`).

### Task 5: `gecko-mcp` scopes its handle

**Files:**
- Modify: `gecko-mcp/src/server.rs` (`GeckoMcp::new`, `MCP_METHODS`/`MCP_RETRACT_CAP` → `WritePolicy::AGENT_METHODS`/`WritePolicy::Agent.tier_cap()`, `instructions()`, `run` tool description)
- Modify: `gecko-mcp/tests/common/mod.rs` (`Rig` writes one more playbook, `playbooks/human`, deriving with `method: "human-assertion"`)
- Test: `gecko-mcp/tests/server_test.rs` (instructions/description text), `gecko-mcp/tests/stdio_test.rs`

**Interfaces:**
- Consumes: Task 3 (`Database::with_write_policy`, `gecko_runtime::WritePolicy`).

- [ ] **Step 1: Write the failing tests.**
  - `server_test.rs`: `instructions_state_the_agent_tier_rule_under_every_policy` — with
    `allow_writes` off, the instructions contain `llm-synthesis` and `run`;
    `the_run_tool_says_its_writes_are_capped` — the `run` description contains `entrenchment`.
  - `stdio_test.rs`: `a_run_cannot_write_a_human_assertion` — `run` of `playbooks/human` →
    `error_body` has `execution.success == false` and `execution.failure.message` containing
    `entrenchment violation` (shape as `stdio_test.rs:102-106`); no `user-stated` belief exists.
    Existing tests listing the Rig's playbooks are updated for the added one.
    Existing `writes_test.rs` tests stay unchanged and green (field-level `INVALID_INPUT` on `method`).
- [ ] **Step 2:** `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -E 'test(agent_tier) | test(capped) | test(human_assertion)' --test-threads=1` → FAIL.
- [ ] **Step 3:** Implement: `let db = db.with_write_policy(WritePolicy::Agent);` first in `GeckoMcp::new`; the agent rule sentence moves out of the `allow_writes` branch and names `run`; `run`'s description adds that a run's belief writes are capped the same way and a refused write fails that call in the playbook.
- [ ] **Step 4:** Re-run → PASS; full `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber --test-threads=1` → PASS.
- [ ] **Step 5:** Commit `N25: MCP scopes its database handle to the agent policy`.

### Task 6: End-to-end over the sample bundle

**Files:**
- Test: `gecko-runtime/tests/cyber_test.rs` (Agent-scoped `Database`), `gecko-mcp/tests/cyber_stdio_test.rs` (stdio)

**Interfaces:**
- Consumes: Tasks 3–5; `seed` in each file.

- [ ] **Step 1: Write the tests** (`cyber_test.rs`, `db = seeded.with_write_policy(WritePolicy::Agent)`, runs via `run_playbook`):
  - `agent_record_verdict_without_a_method_is_refused` — `execution.success() == false`, failure message contains `entrenchment violation`; `precision` of that logic unchanged.
  - `agent_record_verdict_with_llm_synthesis_is_recorded` — succeeds; the belief's entrenchment is `llm`.
  - `agent_claim_detection_with_human_assertion_is_refused`.
  - `agent_withdraw_claim_of_a_user_stated_claim_is_refused` — claim made on the unscoped handle with `human-assertion`.
  - `agent_playbook_cannot_supersede_a_user_stated_belief` and
    `agent_playbook_supersedes_its_own_tool_derived_belief_with_external_tool` — small inline
    playbooks in a temp bundle (see `gecko-mcp/tests/common` `derive_playbook` for the shape).
  - `agent_playbook_that_catches_a_refusal_is_still_refused` — catches the `mem.derive`
    refusal, then calls `gecko.callExtension("mem", "derive", { text, method: "human-assertion" })` → refused again; no `user-stated` belief exists.
  - `unscoped_handle_runs_record_verdict_as_human_assertion` — today's behaviour, entrenchment `user-stated`.
  - stdio (`cyber_stdio_test.rs`): `run_of_record_verdict_over_mcp_needs_an_agent_method` — `run` with no `method` → failed execution naming the violation; with `"method": "llm-synthesis"` → success.
- [ ] **Step 2:** `cargo nextest run -p gecko-runtime --no-default-features --features cyber --test cyber_test --test-threads=1` and the stdio test → PASS (Tasks 2–5 implement them; a failure here is a defect in those tasks, fixed there).
- [ ] **Step 3:** Commit `N25: agent-scoped runs over the sample bundle`.

### Task 7: Docs, ledger, full gate

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (replace "MCP `run` can still write `user-stated` beliefs" with the policy, including that `run` stays listed when `allow_writes` is off; add the `mem.supersede` tier-only note: under `Agent` the provable and `type-db-function` methods are accepted there as `tool-derived`, unlike MCP `supersede`; update the MCP-writes section to say the agent policy covers `run`)
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (N25 out of Next up into the done table with its proving tests; header reconciliation line)

- [ ] **Step 1:** Edit both docs (greenfield wording).
- [ ] **Step 2:** Run the CI gate (CLAUDE.md "What CI actually runs") plus `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber --test-threads=1` against live TypeDB → all green; `cargo tree --no-default-features | grep candle` empty.
- [ ] **Step 3:** Commit `N25: docs and ledger`.
