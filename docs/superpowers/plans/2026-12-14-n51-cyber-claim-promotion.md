# N51: Cyber Claim Promotion and the Supersede Guard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Plain `supersede` refuses a domain-edged belief. One atomic call promotes a cyber claim and one revises a verdict. Both are built on a generic mem primitive that re-supplies or explicitly drops the edges.

**Architecture:**
- **mem-gecko.** A graph read classifies a belief's relation instances, using one shared domain-relation set. `MemWriter::supersede_with` refuses when that read finds a domain edge.
- **The primitive.** `BeliefEdgeWriter::supersede_belief_with_edges` shares the supersede checks and commit with `supersede_with`. It writes the assertion's belief ops, the edges and the lineage in one transaction.
- **cyber-gecko.** It adds `promote_claim` and `revise_disposition` over the primitive. Each surface exposes them: the playbook bridge, `MemSession`, HTTP and MCP.

**Tech Stack:** Rust 2024 workspace, TypeDB 3.15 (TypeQL 3), axum, rmcp, nextest.

**Spec:** `docs/superpowers/specs/2026-12-14-n51-cyber-claim-promotion-design.md`, approved in spec r3 at `8b76bd5`. Reviews are in `.superpowers/sdd/N51/`.

## Global Constraints

- Invariant 5: no mem-gecko file names a cyber relation, role or operation, tests included. Mem tests use the probe extension in `core/mem-gecko/tests/belief_edge_integration.rs`. Its relation is `probe-link` (`:350-355`); `probe-object` is a role, and `edge()`'s first argument is that role's key.
- The guard classifies edges from the graph. It never consults `MemWriter::belief_edges` (spec §1).
- All TQL is parameterized through `Params`, and query text lives in `core/mem-gecko/src/tql.rs`.
- Visibility is checked by actor id with `tql::visible_to_actor`, never by binding `$ag isa agent`.
- A refused write writes nothing.
- Every refusal added here is `EpistemicError::InvalidInput` or `DetectError::{InvalidInput, NotFound, Malformed, RetiredTechnique}`, as the spec names it.
- `reason` is required and non-blank on `PromoteClaimRequest` and `ReviseDispositionRequest` only. Plain `supersede` keeps an optional reason.
- Cyber operations use `SupersedeMode::Correction` and pass an empty `dropped`.
- Comments are greenfield: no plan tags, no changelog phrasing.
- Route, request or response changes run `just openapi` and commit `gecko-server/openapi.json`.
- Integration tests use `--test-threads=1` / `-j 1`, and never touch the database `gecko`. Never stop a TypeDB this session did not start.
- Stage named paths only. Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Clippy must pass on both local stable and `+1.100.1`.

Suite command: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`. Below it is called **the suite**.

## Review Focus

1. **A hidden or non-current edged belief.** The guard and the coverage check must answer as the plain refusal does ("not visible" / "already superseded"). They must never give the edge refusal. Tests: Task 7 steps 1c and 1d, and Task 2 `primitive_on_a_hidden_belief_gets_the_not_visible_refusal`.
2. **A belief with an edge from a disabled extension.** A runtime with cyber off, or a writer built with an empty registry, must still refuse. Test: Task 7 step 1e, the `MemSession` path.
3. **`promote_claim` on a claim whose technique was revoked and whose id was reused.** It must refuse, and never retarget. Test: Task 4 step 1, `promote_refuses_a_revoked_technique_without_retargeting`.
4. **A revised verdict and `precision` windows.** The successor must keep `held-since`, so it counts once in the same window. Tests: Task 6 `revising_a_verdict_keeps_its_precision_window` and `precision_counts_a_revised_disposition_once`.
5. **A primitive failure after a valid prelude.** A failing edge op or a link-op refusal must commit nothing, and must name the cause. Tests: Task 2 step 1.

---

### Task 1: Shared domain-relation set and the edge-relation read

**Files:**
- Create: `core/mem-gecko/src/belief_edge/domain.rs`
- Modify: `core/mem-gecko/src/belief_edge/mod.rs` (add `mod domain; pub(crate) use domain::is_domain_relation;`)
- Modify: `core/mem-gecko/src/reads/edges.rs:45-70,253`. Delete `CUT_RELATIONS` and `MEM_RELATIONS`, and call `is_domain_relation`.
- Modify: `core/mem-gecko/src/tql.rs`. Add `domain_edge_relations_read`.
- Modify: `core/mem-gecko/src/writer/beliefs.rs`. Add `MemWriter::domain_edge_relations`.

**Interfaces:**
- Produces: `pub(crate) fn is_domain_relation(label: &str) -> bool`. It is true when `label` is neither one of mem's own relation labels (`relation_labels(MemGecko::new().schema())`) nor in `CUT_RELATIONS`.
- Produces: `pub(crate) fn domain_edge_relations_read(id: &MemId, actor: &ActorId) -> Read`, built with `Params` like `supersede_old_read` (`tql.rs:49`), because `visible_to_actor` returns a `String` (`tql.rs:237`). It returns rows `{ "rt": <label> }` (spec §1 "The read"), filtered by `belief-state "asserted"` and `visible_to_actor("$b", "b")`.
- Produces: `pub(crate) async fn domain_edge_relations(&self, id: &MemId, actor: &ActorId) -> Result<BTreeSet<String>>` on `MemWriter`. It returns the read's labels with `is_domain_relation` applied. Stream errors propagate. A row with no string `rt` is `EpistemicError::Storage`, never skipped.

- [ ] **Step 1: Write the failing unit test** in `domain.rs`:
  `is_domain_relation_classifies_mem_cut_and_domain_labels`:
  - `!is_domain_relation("supersession")`
  - `!is_domain_relation("derivation")`
  - `!is_domain_relation("belief-validity")`
  - `!is_domain_relation("evidence")` (a cut relation)
  - `is_domain_relation("probe-link")`
- [ ] **Step 2: Run it and watch it fail.** Run `cargo test -p mem-gecko --lib --no-default-features is_domain_relation`. Expected: a compile error, because `domain` is missing.
- [ ] **Step 2b: Route the unit-test fake's replies.** `RecordingGraphStore` answers every read with one `read_reply` (`core/mem-gecko/src/writer/tests.rs:118-127`). Its supersede tests feed `[{"e": …}]` (`:3361-3370`). The edge read added here would get rows with no `rt` and be refused as `Storage`. Give the fake a reply routed by query text: when the query is `domain_edge_relations_read`'s, answer `[]` unless a test sets an edge reply, as `ScriptedReadsGraph` does (`:1876-1909`). Run `cargo test -p mem-gecko --lib --no-default-features`. Expected: PASS, before and after Task 7's guard.
- [ ] **Step 3: Implement.** Move the two sets into `domain.rs`, with their doc comments kept. Point `reads/edges.rs` at `is_domain_relation`. Add the tql read and the `MemWriter` method. The writer method is exercised by Task 2's coverage check and Task 7's guard.
- [ ] **Step 4: Check it passes, and that the edge reads are unchanged.** Run the unit test, then `cargo nextest run -p mem-gecko --no-default-features -j 1 -E 'test(edges)'`. Expected: PASS.
- [ ] **Step 5: Commit** `refactor(mem): one domain-relation set, and a belief's domain-edge read`.

### Task 2: The primitive `supersede_belief_with_edges`

**Files:**
- Modify: `core/gecko-extension-api/src/belief_edge.rs:99`. Add the trait method with the exact spec §2 signature, ending in `dropped: &[&str]`.
- Modify: `core/mem-gecko/src/writer/beliefs.rs`. Split `supersede_with`, and generalize `belief_ops`.
- Modify: `core/mem-gecko/src/writer/edges.rs`. Add the `BoundEdgeWriter` impl and a `validate_dropped` fn.
- Modify: `extensions/cyber-gecko/src/detect/mod.rs:2299`. The `NoEdges` fake's new method does `panic!("no write expected")`, as its existing method does.
- Test: `core/mem-gecko/tests/belief_edge_integration.rs`

**Interfaces:**
- Produces, in `beliefs.rs`:
  - `pub(super) struct PlannedSupersede { new: BeliefDraft, new_rows: Option<(DateTime, Option<DateTime>)>, entrenchment: Entrenchment, visibility: Visibility, res: tql::SupersedeResolution, kept: Vec<(DateTime, Option<DateTime>)> }`
  - `pub(super) async fn plan_supersede(&self, ctx: &RunContext, old: &MemId, new: BeliefDraft, mode: SupersedeMode, method: Option<DerivationMethod>) -> Result<PlannedSupersede>`. It covers everything in today's `supersede_with` from the method check through the `(res, kept)` resolution. That includes invariant 7 and `successor_visibility`, and excludes the guard.
  - `pub(super) async fn commit_supersede(&self, ctx: &RunContext, old: &MemId, plan: &PlannedSupersede, new_id: &MemId, ops: Vec<GraphWrite>, reason: &str, rewrite: impl FnOnce(EpistemicError) -> EpistemicError) -> Result<Superseded>`. It appends `supersession_ops`, and writes. A `RowCountMismatch` at or past the link op goes to `refusal_reason`, as today; any other error goes through `rewrite`. It then runs today's index hooks.
  - `supersede_with` becomes: plan, then `commit_supersede` with `tql::insert_belief_ops(..)` and an identity `rewrite`. Task 7 inserts the guard between the two calls.
  - `belief_ops(&self, ctx, b, id, evidence, method, entrenchment: Entrenchment, visibility: Visibility, window: Option<(DateTime, Option<DateTime>)>) -> BeliefOps`. `assert_belief` and `assert_belief_with_edges` pass `Some((checked.valid_from, b.valid_to))`, `checked.entrenchment` and `checked.visibility`.
- Produces, in `edges.rs`: `fn validate_dropped(registry: &BeliefEdgeRegistry, extension: &str, dropped: &[&str], edges: &[BeliefEdge]) -> Result<()>`. It refuses in this order:
  1. a relation not declared by `extension`, with `validate_edge`'s wording;
  2. a duplicate;
  3. a relation that is also an edge's relation.
- The impl runs in the order given in spec §2:
  1. `validate_edge` on each edge, then `validate_dropped`;
  2. `validate_evidence` (add a `verb: &str` parameter; assertion passes `"derive"`);
  3. `plan_supersede(.., Some(method))`;
  4. `domain_edge_relations`; refuse each relation in neither edges nor `dropped`;
  5. `live_check` each distinct edge decl;
  6. `belief_ops` with `plan.new_rows`, then the edge ops, then `commit_supersede`. Its `rewrite` chains `name_missing_evidence`, `name_missing_provenance` and `name_failing_edge` (`first_edge` = belief ops' length).

- [ ] **Step 1: Write the failing tests** in `belief_edge_integration.rs`, with probe edges throughout:
  - `primitive_commits_successor_edge_and_lineage`. The successor is asserted with one `probe-link` edge, the old belief is `superseded`, and a `supersession` links them with the reason.
  - `primitive_successor_inherits_team_visibility`. This takes over the pin from `superseding_a_team_cyber_claim_keeps_team`, which Task 7 turns into a refusal test: the old belief is `team`, the draft visibility is unset, and the successor is `team`.
  - `primitive_correction_keeps_held_since`. With Correction and no bounds, the successor's earliest `belief-validity` `valid-from` equals the old belief's.
  - `primitive_failing_edge_commits_nothing`. The edge names a missing probe target: `EpistemicError::Storage` naming `probe-link`, as `name_failing_edge` gives (`edges.rs:163`; the analogue asserts it at `belief_edge_integration.rs:525`). The old belief is still asserted, and there is no successor.
  - `primitive_refuses_an_unsupplied_edge`. The old belief has a `probe-link` edge, and the new `edges` is empty with `dropped` empty: `InvalidInput` naming `probe-link`.
  - `primitive_drops_a_named_edge_at_a_world_time`. Use `WorldChange` with `valid_from = eff` and `dropped = ["probe-link"]`. The successor has no edge. `believed_at(eff - 1s)` holds the old belief, and `believed_at(eff + 1s)` does not. The old belief's `probe-link` instance still exists (`fx.raw_fetch`), so world-time reads before `eff` see it with its edge.
  - `primitive_refuses_bad_dropped_before_any_read`. Table-driven over four cases, each `InvalidInput`:
    - a relation declared by another extension: the message contains "registered to extension". `registry()` builds only `probe-ext`, so add a helper that registers a second probe extension declaring another relation;
    - `"no-such-rel"`: "no extension declares";
    - `["probe-link","probe-link"]`;
    - the same relation in both `edges` and `dropped`.

    A nonexistent `old` does not prove ordering, because `read_old_belief` returns `None` without an error (`beliefs.rs:170-175`). Prove it twice:
    - In `core/mem-gecko/src/writer/tests.rs`, a serviceless unit test against `RecordingGraphStore` asserts `reads == 0` (pattern at `:3384`).
    - In the integration test, use the `GHOST_SCHEMA`/`DECL_MISSING` registry, as `a_claim_refuses_duplicate_evidence_before_live_check` does (`belief_edge_integration.rs:620`), so that a late check would fail `live_check` first.
  - `primitive_refuses_duplicate_evidence_before_io`: `InvalidInput` mentioning `supersede`, proved the same two ways.
  - `primitive_links_evidence_to_a_recall`. Recall in the same `RunContext`, then supersede citing a recalled id. `informs-synthesis` links to the successor (mirror the existing `assert_belief_with_edges` recall test).
  - `primitive_refuses_a_downgrade`. The old belief is `user-stated`, and the method is `LlmSynthesis`: `EntrenchmentViolation`.
  - `primitive_on_a_hidden_belief_gets_the_not_visible_refusal`. It passes empty `edges` and `dropped`, so the coverage check runs. The error does not name `probe-link`.
- [ ] **Step 2: Run them and watch them fail.** Expected: a compile error, because the method is missing.
- [ ] **Step 3: Implement** the trait method, the split, `validate_dropped`, the impl and the `NoEdges` fake. The split must not change plain `supersede`.
- [ ] **Step 4: Run** the mem-gecko and gecko-extension-api tests, then the suite. Expected: PASS.
- [ ] **Step 5: Commit** `feat(mem): supersede a belief with its edges, or drop them by name`.

### Task 3: Migrate the oracle and the detect tests that end a claim

**Files:**
- Modify: `gecko-bin/tests/cyber_oracle/harness.rs:627-655`
- Modify: `gecko-bin/tests/cyber_detect_test.rs`, the claim correction near :647

**Interfaces:**
- Consumes: `BeliefEdgeWriter::supersede_belief_with_edges` (Task 2). `claim_writer_at(t)` already returns cyber's bound writer as its second element.

- [ ] **Step 1: Migrate.**
  - `FollowUp::Correct` and `FollowUp::WorldChange` call `edges.supersede_belief_with_edges(&ctx, id.clone(), <same draft>, "oracle", <same mode>, DerivationMethod::HumanAssertion, &[], &[], &["technique-detection"])`.
  - The :647 test uses the same call, with its existing mode and draft, and `DerivationMethod::HumanAssertion`. It must call cyber's bound writer from `detect_handles` (`cyber_detect_test.rs:92`), not the `MemWriter::without_index` it holds now. Keep its coverage-gap assertions unchanged.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-bin --no-default-features --features cyber -j 1 -E 'binary(cyber_oracle) | test(/<name of the :647 test>/)'`. Expected: PASS, with the oracle's reference model agreeing on every follow-up kind.
- [ ] **Step 3: Commit** `test(cyber): the oracle ends claims through the edge-aware supersede`.

### Task 4: `promote_claim` (cyber-gecko)

**Files:**
- Modify: `extensions/cyber-gecko/src/detect/request.rs`. Add `PromoteClaimRequest`.
- Modify: `extensions/cyber-gecko/src/detect/report.rs`. Add `PromoteClaimReply`.
- Modify: `extensions/cyber-gecko/src/detect/mod.rs`:
  - add `promote_claim` and its edge read;
  - add the bridge entries in `DETECT_FNS`, `detect_arg_names`, `decode_detect_call` and `dispatch`;
  - add `opt_visibility_inherit`.
- Modify: `extensions/cyber-gecko/src/lib.rs:96-123` (`host_imports`)
- Test: unit tests in `detect/mod.rs` (`ScriptedReader`). The live path is tested in Task 6.

**Interfaces:**
- Produces: `PromoteClaimRequest::new(belief_id: String, method: DerivationMethod, confidence: f64, evidence: Vec<MemId>, visibility: Option<Visibility>, reason: String) -> Result<Self, DetectError>`. It checks:
  - `belief_id` and `reason` with `non_blank`;
  - confidence as `ClaimRequest` checks it;
  - evidence with `checked_evidence`.
- Produces: `#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))] pub struct PromoteClaimReply { pub belief_id: String, pub superseded: String, pub logic_id: String, pub technique_id: String, pub mode: SupersedeMode }`. `technique_id` is the live `attack-id`.
- Produces: `pub async fn promote_claim(graph: &dyn GraphReader, edges: &dyn BeliefEdgeWriter, ctx: &RunContext, req: PromoteClaimRequest) -> Result<PromoteClaimReply, DetectError>`. It follows spec §3 steps 1–4:
  - Zero edges is `NotFound { resource: "claim", id: belief_id, message }`, the message saying the belief is absent, not visible, or not a claim.
  - More than one is `Malformed`, naming `belief_id` and the count.
  - A technique that is not live is `RetiredTechnique`, with `live_replacements(graph, &[t_concept_id].into(), "attack-pattern")`.
  - Then call the primitive with Correction, `[the same edge]` and `dropped = &[]`.
- Produces: `fn opt_visibility_inherit(args: &Value) -> Result<Option<Visibility>, String>`, like `opt_visibility` (`detect/mod.rs:347`). Absent or null gives `None`.
- Bridge argument names: `belief_id, method, confidence, evidence, visibility, reason`. `method` is required, as in `claim_request`. The scope is `cyber-gecko:promote_claim`.

- [ ] **Step 1: Write the failing tests** with `ScriptedReader` and a recording `BeliefEdgeWriter` fake (extend `NoEdges`, or add `RecordingEdges` in `testing.rs`):
  - `promote_request_refuses_blank_reason_and_belief_id`
  - `promote_claim_resupplies_the_edge_in_correction_mode`. It asserts the recorded call:
    - mode `Correction`;
    - one `technique-detection` edge whose `detected-technique` player equals the scripted `attack-id` (not `$t`'s concept id), and whose `detecting-logic` player equals the logic's concept id;
    - `dropped` empty;
    - the draft text in `claim`'s format.
  - `promote_missing_claim_is_not_found`: the scripted read returns zero rows.
  - `promote_two_edges_is_malformed`: two rows.
  - `promote_refuses_a_revoked_technique_without_retargeting`. The scripted `$t` has `revoked`, has `retired-attack-id "T9999"` and has no `attack-id`. The result is `RetiredTechnique`, the message names `T9999` and the replacement, and the recorder saw no call.
  - `promote_absent_visibility_inherits`: the recorded draft has `visibility == None`.
  - The bridge: `decode_detect_call` refuses an unknown argument for `promote_claim`, and `host_imports()` lists `promote_claim`.
- [ ] **Step 2: Run** `cargo test -p cyber-gecko --lib --no-default-features promote`. Expected: a compile error, then FAIL.
- [ ] **Step 3: Implement.** Put the edge read's TQL beside `visible_claims` (`detect/mod.rs:734-760`), keyed on the belief's `concept-id` and scoped by `visible_to_actor`. "Current" is `has belief-state "asserted"`, **not** `visible_claims`' `holds-at($b, $now)` (`:731`), which would make an asserted claim with an ended window `NotFound`. The re-supplied edge's `detected-technique` player is keyed by `attack-id` (`lib.rs:35-37`), so pass the edge's `$t` `attack-id`. Pass `$d`'s `concept-id` for `detecting-logic`.
- [ ] **Step 4: Run** the cyber-gecko lib tests. Expected: PASS. The fuzz target iterates `DETECT_FNS` (`fuzz/fuzz_targets/cyber_guest_args.rs:14`) and needs no change. Run `cargo check --manifest-path fuzz/Cargo.toml` if the toolchain is present; otherwise note it as not run.
- [ ] **Step 5: Commit** `feat(cyber): promote a claim in one atomic supersede`.

### Task 5: `revise_disposition` (cyber-gecko)

**Files:**
- Modify: the same cyber-gecko files as Task 4.

**Interfaces:**
- Produces: `ReviseDispositionRequest::new(belief_id: String, verdict: DetectionVerdict, method: DerivationMethod, evidence: Vec<MemId>, visibility: Option<Visibility>, reason: String)`. `method` is required in the Rust type. The bridge defaults it to `HumanAssertion`, as `disposition_request` does.
- Produces: `pub struct ReviseDispositionReply { pub belief_id: String, pub superseded: String, pub logic_id: String, pub verdict: DetectionVerdict, pub mode: SupersedeMode }`, with the same derives as `PromoteClaimReply`.
- Produces: `pub async fn revise_disposition(graph, edges, ctx, req: ReviseDispositionRequest) -> Result<ReviseDispositionReply, DetectError>`. It follows spec §3:
  - 0 edges is `NotFound { resource: "disposition", id: belief_id, message }`, and more than 1 is `Malformed`;
  - call `ensure_concept` on the logic;
  - build a new edge with the new `detection-verdict`;
  - use Correction mode and an empty `dropped`.
- Bridge argument names: `belief_id, verdict, method, evidence, visibility, reason`. The scope is `cyber-gecko:revise_disposition`.

- [ ] **Step 1: Write the failing tests.**
  - `revise_request_refuses_blank_reason`;
  - `revise_writes_the_new_verdict_on_the_edge`, which records `detection-verdict` = the new verdict;
  - `revise_missing_is_not_found`;
  - `revise_two_edges_is_malformed`;
  - `revise_to_the_same_verdict_is_allowed`;
  - the bridge's unknown-argument refusal and `host_imports`.
- [ ] **Step 2: Run** `cargo test -p cyber-gecko --lib --no-default-features revise`. Expected: a compile error, then FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the tests again. Expected: PASS.
- [ ] **Step 5: Commit** `feat(cyber): revise a verdict in one atomic supersede`.

### Task 6: `MemSession` operations

**Files:**
- Modify: `gecko-runtime/src/ops/cyber.rs`
- Modify: `gecko-runtime/src/lib.rs` (re-exports, matching `ClaimOpts`)
- Test: `gecko-runtime/tests/cyber_test.rs`
- Modify: `gecko-bin/tests/cyber_detect_test.rs` (:184, ~:240, ~:647 is Task 3's, ~:2227)

**Interfaces:**
- Produces: `PromoteClaimOpts { belief_id: String, method: DerivationMethod, confidence: f64, evidence: Vec<String>, visibility: Option<Visibility>, reason: String, source: ProvenanceSource }`.
- Produces: `PromoteClaimOutcome { database, actor, run_id, #[serde(flatten)] reply: PromoteClaimReply }`, with derives as `ClaimOutcome`.
- Produces: `ReviseDispositionOpts { belief_id, verdict: DetectionVerdict, method, evidence: Vec<String>, visibility: Option<Visibility>, reason, source }` and `ReviseDispositionOutcome`.
- Produces: `MemSession::promote_claim(&self, PromoteClaimOpts) -> Result<PromoteClaimOutcome, RuntimeError>` and `MemSession::revise_disposition(&self, ReviseDispositionOpts) -> Result<ReviseDispositionOutcome, RuntimeError>`. Each has the shape of `MemSession::claim`, with `doing` set to `"promoting a claim"` or `"revising a verdict"`.
- In `promote_claim` only, map `DetectError::RetiredTechnique { message, .. }` to `DetectError::InvalidInput { field: "belief_id", message }` before `db.detect_error`.

- [ ] **Step 1: Write the failing tests** in `cyber_test.rs`, using `cyber_runtime()`, `seed(&db, true)`, `claim(db, logic, technique)` and `Cleanup`:
  - `promoting_a_team_agent_claim_to_user_stated_keeps_coverage`:
    - write an agent claim with method `LlmSynthesis` and visibility `team`;
    - promote it with `HumanAssertion`;
    - `coverage_gaps` does not list the technique;
    - the old claim is ended with `EndReason::Superseded`;
    - the reply's `superseded` equals the old id, and its `mode` is `Correction`.
  - Migrate `a_superseded_claim_is_ended_as_superseded` (:1975) to `promote_claim`. Its `claims.is_empty()` (`:2004`) becomes: `claims.len() == 1`, holding the new belief id, plus one ended claim, the old id, with `EndReason::Superseded`.
  - Migrate the `cyber_detect_test.rs` tests. Call the new operations through whatever API the file already uses (the detect functions or `MemSession`):
    - :184 `precision_ignores_a_superseded_disposition` becomes `precision_counts_a_revised_disposition_once`. The test writes an FP and a TP (`:193`), and `precision` counts one row per disposition belief (`detect/mod.rs:1220-1227`). Revising the FP to TP therefore gives `true_positives == 2` and `false_positives == 0`. The revised verdict is counted once, in a window bounded by the original's `held-since` (Review Focus 4).
    - ~:240 `precision_with_no_asserted_dispositions_is_null` uses the primitive through `detect_handles`' bound writer, with `DerivationMethod::HumanAssertion`, empty `edges` and `dropped = &["alert-disposition"]`. That keeps its "no asserted disposition" invariant (reviewer r3 note), and its `0/0 → null` assertion is unchanged.
    - :2204 `a_corrected_disposition_leaves_precision` (FP→TP) uses `revise_disposition` through the callback `cb` it already builds. It also writes both verdicts (`:2212`), so its expectation becomes TP=2, FP=0.
  - `promoting_a_claim_on_a_revoked_technique_names_belief_id`:
    - claim T1059.001;
    - with a raw write (`SharedConnection`, as `close_valid_to` does), remove its `attack-id`, add `retired-attack-id "T1059.001"` and `revoked true`, and insert a live attack-pattern with `attack-id "T1059.001"`;
    - promoting gives `RuntimeError::InvalidInput { field: "belief_id", .. }`, and the claim still points at the old technique.
  - `promoting_a_hidden_claim_is_not_found`: another actor's private claim gives `RuntimeError::NotFound`.
  - `revising_a_verdict_keeps_its_precision_window`: through `MemSession`, the successor's `held-since` equals the original's.
  - The playbook path and the S3 gate. Model these on the `rig_cyber` playbook (`gecko-bin/tests/belief_tier_reconciliation_test.rs:214-232`), or use this file's `sync_probes` helper:
    - `playbook_promotes_a_claim_with_its_scope`: a probe granted `cyber-gecko:promote_claim` promotes a claim;
    - `playbook_without_the_scope_is_denied`: a probe without the scope is refused before the callback runs;
    - the same pair for `revise_disposition`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --test cyber_test --no-default-features --features cyber -j 1`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** that file and `cargo nextest run -p gecko-bin --test cyber_detect_test --no-default-features --features cyber -j 1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(runtime): promote a claim and revise a verdict in a session`.

### Task 7: The supersede guard

**Files:**
- Modify: `core/mem-gecko/src/writer/beliefs.rs:426-567` (`supersede_with`)
- Test: `core/mem-gecko/tests/belief_edge_integration.rs` (migrate `superseding_a_team_cyber_claim_keeps_team` at :1352)
- Test: `gecko-runtime/tests/cyber_test.rs` (the empty-registry case)

**Interfaces:**
- Consumes: `MemWriter::domain_edge_relations` (Task 1).
- Produces: `fn domain_edge_refusal(old: &MemId, relations: &BTreeSet<String>) -> EpistemicError`, a module-private helper in `beliefs.rs`. It returns `InvalidInput`, with the spec §1 example text, relations in backticks and comma-separated.

- [ ] **Step 1: Write the failing tests** in `belief_edge_integration.rs`. Use the existing helpers `writer_with`, `registry(PROBE_SCHEMA, &DECL_BY_REF)`, `run_ctx`, `draft`, `edge`, `seed_probe` and `beliefs_titled`.
  - a. Rename `superseding_a_team_cyber_claim_keeps_team` to `plain_supersede_of_an_edged_belief_is_refused`. Assert `Err(EpistemicError::InvalidInput(m))` where `m` contains `` `probe-link` `` and `"retract"`. The old belief is still `asserted`, and no belief with the successor's title exists. Task 2 already carries the team-inheritance pin.
  - b. `plain_supersede_of_an_edge_free_belief_is_unchanged`: it succeeds, as before. This is a regression check, so label it as one; it need not fail first.
  - c. `an_already_superseded_edged_belief_gets_the_usual_refusal`. Supersede the edged belief through the primitive (Task 2). Then a plain supersede gives the existing "already superseded" refusal, and `m` does not contain `probe-link`.
  - d. `a_hidden_edged_belief_gets_the_not_visible_refusal`. Another actor's `private` edged belief: the error does not contain `probe-link`.
  - e. In `gecko-runtime/tests/cyber_test.rs`, `session_supersede_refuses_a_claim`. Write a claim with `MemSession::claim`. `MemSession::supersede` on it gives `RuntimeError::InvalidInput`, with a message naming `technique-detection`. That session's writer has an empty registry, which is the fail-open case.
  - f. In the same file, `session_supersede_refuses_a_verdict`: the same, for a `MemSession::disposition` verdict, naming `alert-disposition`.
- [ ] **Step 2: Run them and watch them fail.** Run `cargo nextest run -p mem-gecko --test belief_edge_integration --no-default-features -j 1` and the runtime test. Expected: a, e and f fail because the supersede succeeds.
- [ ] **Step 3: Implement.** In `supersede_with`, between `plan_supersede` and `commit_supersede`:

  ```rust
  let edged = self.domain_edge_relations(&old, &ctx.actor).await?;
  if !edged.is_empty() { return Err(domain_edge_refusal(&old, &edged)); }
  ```

  The guard goes in `supersede_with` only.
- [ ] **Step 4: Run the suite.** Expected: PASS. Every known plain supersede of an edged belief moved in Tasks 3 and 6. Any other failure is unexpected. Stop, and report it with its output.
- [ ] **Step 5: Commit** `feat(mem): supersede refuses a belief that carries a domain edge`.

### Task 8: HTTP routes

**Files:**
- Modify: `gecko-server/src/routes/cyber.rs`:
  - `WRITE_ERRORS` (:58) becomes `[&str; 12]` and gains `"ENTRENCHMENT_VIOLATION"`;
  - add the bodies, handlers and route registrations beside `cyberClaim` and `cyberDisposition` (:362-380).
- Modify: `gecko-server/openapi.json` (`just openapi`)
- Test: `gecko-server/tests/cyber_test.rs`

**Interfaces:**
- Produces: `PromoteClaimBody` and `ReviseDispositionBody`. Both are `deny_unknown_fields` and kebab-case `method`/`visibility`, as `ClaimBody` (:209).
  - Fields: `belief_id`, `method`, `confidence` (promote only), `verdict` (revise only), `evidence` (default empty), `visibility` (`Option`, absent inherits; the doc comment says so), `reason`.
  - `method` is required on both bodies, as on `ClaimBody` and `DispositionBody` (`routes/cyber.rs:240`). Only the playbook bridge defaults a verdict's method.
- Routes:
  - `POST /api/v0/db/{db}/cyber/claim/promote`, op id `cyberPromoteClaim`, summary "Promote or revise a detection claim";
  - `POST /api/v0/db/{db}/cyber/disposition/revise`, op id `cyberReviseDisposition`, summary "Revise a verdict on a detection's alert".
  - Both answer `200` with the Outcome, and use `WRITE_ERRORS`, `CyberEnabled`, `WriteDb`, `hold` and `run_held`, as the `claim` handler (:525) does.

- [ ] **Step 1: Write the failing tests:**
  - `promote_claim_route_round_trip`: claim, promote, then `200` with `superseded` = the old id;
  - `revise_disposition_route_round_trip`;
  - `promote_claim_refuses_unknown_fields` (`400 INVALID_INPUT`);
  - `promote_claim_blank_reason_is_invalid_input`;
  - `promote_claim_downgrade_is_entrenchment_violation`: a user-stated claim revised with `llm-synthesis` gives the `ENTRENCHMENT_VIOLATION` code;
  - `plain_supersede_route_refuses_a_claim`: `POST /memory/supersede` on a claim gives `400 INVALID_INPUT`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-server --test cyber_test --no-default-features --features cyber -j 1`. Expected: FAIL (404s).
- [ ] **Step 3: Implement, then run `just openapi`.**
- [ ] **Step 4: Run** the test file and the openapi drift and conformance tests: `cargo nextest run -p gecko-server --no-default-features --features cyber -j 1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(server): routes to promote a claim and revise a verdict`, with `openapi.json`.

### Task 9: MCP tools

**Files:**
- Modify: `gecko-mcp/src/server.rs:69` (`CYBER_WRITE_TOOLS` becomes `[&str; 4]`) and the doc string at :646.
- Modify: `gecko-mcp/src/server/cyber.rs`. Add the input types and tools, mirroring `cyber_claim` (:225) and `cyber_disposition`.
- Test: `gecko-mcp/tests/cyber_stdio_test.rs`, and the tool-list assertions in `gecko-mcp/tests/server_test.rs`.

**Interfaces:**
- Produces: tools `cyber_promote_claim` and `cyber_revise_disposition`.
  - Inputs: `CyberPromoteClaimInput` and `CyberReviseDispositionInput`, with the HTTP bodies' fields.
  - The method is checked through `mcp_method`, so only `llm-synthesis` and `external-tool` are accepted.
  - `visibility` is forwarded as `Option<Visibility>`, so an absent visibility inherits the old belief's. Do not reuse the `visibility()` helper (`gecko-mcp/src/server/cyber.rs:80-88`), which turns `None` into `Private`. Parse with `kebab_value(..)` and no `unwrap_or`. Add a test, `cyber_promote_claim_without_visibility_inherits_team`.
  - The source is `super::tool("<name>")`.
- The doc string at :646 adds one sentence: `cyber_promote_claim` and `cyber_revise_disposition` replace a claim or verdict in one write, keeping its lineage, and plain `supersede` refuses them.

- [ ] **Step 1: Write the failing tests:**
  - `cyber_promote_claim_round_trip_over_stdio`, an agent revising its own claim with `external-tool`;
  - `cyber_promote_claim_refuses_human_assertion`;
  - `cyber_revise_disposition_round_trip_over_stdio`;
  - the tool lists include both names only when `allow_writes` is set.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-mcp --no-default-features --features cyber,stdio -j 1`. Use the features the existing cyber stdio tests need, as in its `required-features`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the tests again. Expected: PASS.
- [ ] **Step 5: Commit** `feat(mcp): tools to promote a claim and revise a verdict`.

### Task 10: Docs, ledger and the full gate

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md`, §Cyber claim and verdict visibility
- Modify: `extensions/README.md`
- Modify: `docs/refactor/OWED-WORK-LEDGER.md`, row N51 → Landed
- Modify: `gecko-server/CLAUDE.md` / `CLAUDE.md`, only if a statement in them became wrong (memory: claude-md-stays-current)

- [ ] **Step 1: Update the docs.**
  - KNOWN-LIMITATIONS replaces "promote with a new claim and a retract" with three things: the guard, the two operations, and the fact that no product surface ends a claim at a world time.
  - extensions/README covers the new trait method, `dropped`, and the guard's rule.
  - The ledger row quotes test counts from `just test-counts -p <crate>` for mem-gecko, cyber-gecko, gecko-runtime, gecko-server, gecko-mcp and gecko-bin.
- [ ] **Step 2: Run the gates.**
  - `just pre-review`: exit 0.
  - `just pre-review-it`, when TypeDB is already up: exit 0.
  - `cargo +1.100.1 clippy --workspace --exclude js-sandbox --no-default-features --features cyber --all-targets -- -D warnings`: clean.
- [ ] **Step 3: Commit** `docs(n51): the supersede guard and the cyber revise operations; close N51`.
