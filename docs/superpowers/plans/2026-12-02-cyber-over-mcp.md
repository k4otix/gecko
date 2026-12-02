# N23 — Cyber over MCP — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An agent over `gecko-mcp` runs the cyber detection loop (claim, verdict, coverage gaps, blindness, log-source recommendations, precision) through six typed tools, closing Stage 2.

**Architecture:** `cyber_gecko::detect` becomes a typed API (requests validated before I/O, serde reports, a typed `DetectError`) over `&dyn GraphReader`; the sandbox bridge is a JSON wrapper over it with unchanged output. `gecko-runtime` adds four reads on `Database` (one `TransactionReader` each) and two writes on `MemSession` (cyber's belief edges, the session's scratch). `gecko-mcp` merges a cyber-only tool router when the config enables cyber, with one function deciding the offered tool list.

**Tech Stack:** Rust 2024, TypeDB 3.15, `rmcp`, `serde`/`schemars`, `tokio`, `cargo nextest`.

**Spec:** `docs/superpowers/specs/2026-12-02-cyber-over-mcp-design.md` (approved 2026-12-02). Reviewed by Fable 2026-12-02; its findings and the user's plan review are folded in. Executors read the spec; this plan cites its sections and does not restate them.

## Global Constraints

- The sandbox's JSON for the six detect functions does not change: `gecko-bin/tests/cyber_detect_test.rs` and `gecko-bin/tests/cyber_sample_test.rs` pass unedited.
- No cyber failure reaches `gecko-runtime` as a `String`; no error is classified by its wording.
- Over MCP, `cyber_claim`/`cyber_disposition` accept only `llm-synthesis` and `external-tool` (default `llm-synthesis`), via the existing `mcp_method`.
- `GeckoMcp::new` stays synchronous, offline and non-assembling.
- No MCP cyber result reaches `ok_result`'s `INTERNAL` for size; a list that dropped nothing never reports `_truncated`.
- Entrenchment tier names are `llm` and `tool-derived` (never "llm-derived").
- Error mapping is spec §1's table; `NotJudgeable` → `NotFound { id: <database name> }`; cyber reads on a database without the cyber schema → `STORAGE_ERROR`.
- Gates before every commit, each by its own exit code: `cargo fmt --all -- --check`; `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`; the same with `--features cyber`; `cargo clippy -p gecko-mcp --no-default-features --features stdio,cyber --all-targets -- -D warnings`.
- Suite: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1` and `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -j 1`. TypeDB 3.15 on `127.0.0.1:1729`; never touch the `gecko` database.
- Stage named paths only. Comments are greenfield (no `N23`/task ids in code). Frozen fixtures and ratified/historical docs are never edited.

## Review Focus

1. **`confidence: 1.0` with `llm-synthesis`** (an agent's natural "I'm sure") — must be `INVALID_INPUT` on `confidence` before any connection, not a late `field: "input"` from the writer or `TYPEDB_UNREACHABLE` on a lost server (Task 1 pins the constructor; Task 5 pins it end to end on a server at `127.0.0.1:1`).
2. **A claim on a retired technique over MCP** — must be `INVALID_INPUT` on `technique_id` naming the live replacement, not `NOT_FOUND` or `STORAGE_ERROR` (Task 4 pins it on the walkthrough graph if it holds a retired technique, else on a STIX bundle that revokes one, the way `cyber_detect_test.rs` seeds it).
3. **`cyber_blinded` on a database with ATT&CK but no sensor file** — must be `NOT_FOUND` with `resource: "sensor-file"` and `id` the database, not an empty report (Task 3).
4. **TypeDB unreachable during a cyber read or write** — must be `TYPEDB_UNREACHABLE`, not `STORAGE_ERROR` (Task 3 and Task 4, against `127.0.0.1:1`).
5. **A config enabling cyber whose `[extensions] enabled` also holds a typo** — the server still starts and lists the cyber tools; the first cyber call is `CONFIG_ERROR` on `extensions.enabled` (Task 5).

## Plan-level rulings

- (R1 and R2 approved by the user 2026-12-02.)
- **R1 — `DetectError::Internal(String)`.** Failures the spec's table does not name that break an invariant of the detect code itself (`recommend::plan` on an empty gap set, `readings_for`, "log source … was never read") map to `RuntimeError::Internal`. Data the graph should not hold (a tactic without an ATT&CK id, an unnamed gap component, "an analytic row matched no requested pair") is `Malformed` → `STORAGE_ERROR`. `window_cutoff`'s failure is `InvalidInput { field: "window" }`.
- **R2 — the offered-tool list prunes the router.** `GeckoMcp::new` builds the full router (plus the cyber router when compiled and enabled) and removes every route not in `offered_tools(...)`, so the list is the only gate.

---

### Task 1: Typed detect requests, verdict, window and `DetectError`

**Files:**
- Modify: `extensions/cyber-gecko/Cargo.toml` (`serde = { workspace = true, features = ["derive"] }`) and `Cargo.lock` (CI runs `--locked`; stage it in this task's commit)
- Create: `extensions/cyber-gecko/src/detect/request.rs`, `extensions/cyber-gecko/src/detect/error.rs`
- Modify: `extensions/cyber-gecko/src/detect/mod.rs` (sandbox parsers build requests; remove `VERDICTS`, `req_str`'s non-blank gap)

**Interfaces:**
- Produces (all `pub`, re-exported from `cyber_gecko::detect`):
  - `enum DetectionVerdict { TruePositive, FalsePositive, BenignTrue }` with `as_str(&self) -> &'static str`, `from_str(&str) -> Option<Self>`, serde kebab-case.
  - `const MAX_WINDOW_SECONDS: u64 = 3_155_760_000;` `struct PrecisionWindow(NonZeroU64)` with `new(seconds: u64) -> Result<Self, DetectError>` (`field: "window"`, today's sentence with the number) and `seconds(&self) -> u64`. The sandbox keeps `window_seconds(&Value)`, which echoes the raw JSON value (`shown(v)`) and is pinned by the existing `"60"`/`5.5`/`null`/`-5`/`1e20`/long-string tests; it wraps its refusal as `InvalidInput { field: "window" }` and builds the window from the validated `u64`.
  - `ClaimRequest::new(logic_id: String, technique_id: String, method: DerivationMethod, confidence: f64, evidence: Vec<MemId>) -> Result<ClaimRequest, DetectError>`
  - `DispositionRequest::new(logic_id: String, verdict: DetectionVerdict, method: DerivationMethod, evidence: Vec<MemId>) -> Result<DispositionRequest, DetectError>`
  - `PrecisionRequest::new(logic_id: String, window: PrecisionWindow) -> Result<PrecisionRequest, DetectError>`
  - `enum DetectError { InvalidInput { field: String, message: String }, NotFound { resource: String, id: String, message: String }, RetiredTechnique { technique_id: String, message: String }, NotJudgeable { resource: String, message: String }, GraphChanged(String), Malformed(String), Internal(String), Epistemic(#[from] EpistemicError) }`; `Display` is the message (the inner error's for `Epistemic`).

- [ ] **Step 1: Write failing unit tests** in `request.rs`: `a_blank_logic_id_is_refused` (`"  "` → `InvalidInput { field: "logic_id" }`), same for `technique_id`; `a_blank_evidence_id_is_refused` (`field: "evidence"`); `duplicate_evidence_is_refused`; `full_confidence_from_an_llm_is_refused` (`LlmSynthesis`, `1.0` → `field: "confidence"`, message equals `validation::confidence_refusal(Some(1.0), Some(LlmSynthesis))`); `confidence_outside_the_range_is_refused` (`1.5`, `HumanAssertion`); `a_zero_window_is_refused` and `a_window_over_a_century_is_refused` (`field: "window"`); `verdicts_round_trip` (`from_str(v.as_str()) == Some(v)` for all three; `from_str("maybe") == None`; `serde_json::to_value(TruePositive) == "true-positive"`).
- [ ] **Step 2: Run** `cargo nextest run -p cyber-gecko -j 1 request` → FAIL (types missing).
- [ ] **Step 3: Implement** the types. Constructors use `validation::confidence_refusal` and `validation::duplicate_refusal` (`gecko_extension_api::validation`); non-blank means `!s.trim().is_empty()`.
- [ ] **Step 4: Rewire the sandbox parsers** in `mod.rs` so `claim`, `disposition` and `precision` build these requests from JSON (`method` still required for `claim`; `disposition`'s method is `HumanAssertion`; `verdict` via `DetectionVerdict::from_str` with today's "unknown verdict … expected one of …" message). The functions still return `Result<Value, String>` in this task, converting `DetectError` with `to_string()`.
- [ ] **Step 5: Run** `cargo nextest run -p cyber-gecko -j 1` and `cargo nextest run -p gecko-bin --no-default-features --features cyber --test cyber_detect_test -j 1` → PASS.
- [ ] **Step 6: Gates, commit** `cyber-gecko: typed detect requests and DetectError`.

### Task 2: Typed reports and functions over `&dyn GraphReader`

**Files:**
- Create: `extensions/cyber-gecko/src/detect/report.rs`; a `#[cfg(test)]` scripted `GraphReader` fake in `detect/` (returns queued rows per call, panics on an unexpected read). The crate has none: `sensors.rs`'s `FakeReader` is private to its tests, and there is no `BeliefEdgeWriter` stub.
- Modify: `extensions/cyber-gecko/src/detect/mod.rs`, `extensions/cyber-gecko/src/detect/recommend.rs`. The existing helper unit tests (`window_seconds`, `gap_sets`, `blind_platform_entries`, `group_by_tactic`, `req_str`, `mem_ids`, `recommend::plan`) are rewritten to match on `DetectError` variants (it cannot derive `PartialEq`: `EpistemicError` does not).

**Interfaces:**
- Consumes: Task 1's requests and `DetectError`.
- Produces (`pub`, `Serialize + Deserialize + PartialEq + Debug + Clone`): `ClaimReply { belief_id, logic_id, technique_id }`, `DispositionReply { belief_id, logic_id, verdict: DetectionVerdict }`, `CoverageGaps { undetected_techniques: Vec<UndetectedTechnique>, by_tactic: … }` (not `GapRow`: a private `struct GapRow` for analytic gaps already exists), `Blinded { blinded_detections: Vec<BlindedRow>, stale_sensor_components: Vec<StaleComponent> }`, `SourceRecommendation { steps, unfixable }`, `Precision { logic_id, window_seconds: u64, true_positives: u64, false_positives: u64, precision: Option<f64> }`; row types mirror today's `json!` fields in order (spec §1: `sub_techniques` skipped when `None`, `attack_id: Option<String>` serialized, `#[serde(flatten)] retired: Option<RetiredTechnique>`).
- Produces functions: `pub async fn claim(graph: &dyn GraphReader, edges: &dyn BeliefEdgeWriter, ctx: &RunContext, req: ClaimRequest) -> Result<ClaimReply, DetectError>`; `disposition(… , req: DispositionRequest) -> Result<DispositionReply, DetectError>`; `coverage_gaps(graph: &dyn GraphReader, now: DateTime<Utc>) -> Result<CoverageGaps, DetectError>`; `blinded(graph, now) -> Result<Blinded, DetectError>`; `recommend_sources(graph, now) -> Result<SourceRecommendation, DetectError>`; `precision(graph: &dyn GraphReader, now: DateTime<Utc>, req: PrecisionRequest) -> Result<Precision, DetectError>`.

- [ ] **Step 1: Write failing unit tests** in `report.rs`: `a_gap_row_omits_absent_sub_techniques` (no `sub_techniques` key) and `…_keeps_present_ones`; `a_gap_row_without_an_attack_id_serializes_null`; `a_live_blinded_row_has_no_retirement_fields`; `a_retired_row_without_a_replacement_has_replaced_by_null`; `a_retired_row_names_its_replacement`; `precision_without_positives_is_null` (`"precision": null` present). Each compares `serde_json::to_value(&x)` with a `json!` literal of today's shape. Add in `mod.rs` tests: `a_missing_logic_is_not_found_on_detection_logic`, `a_missing_technique_is_not_found_on_technique`, `a_retired_technique_is_retired_technique`, `no_sensor_file_is_not_judgeable_on_sensor_file`, `no_strategies_is_not_judgeable_on_attack_detection_strategies`, using the new scripted fake reader (`a_missing_logic_on_a_live_technique_is_not_called_revoked` stays and passes).
- [ ] **Step 2: Run** `cargo nextest run -p cyber-gecko -j 1` → FAIL.
- [ ] **Step 3: Implement** the reports and convert the six functions and their helpers (`read`, `read_rows`, `ensure_*`, `require_judgeable`, `claim_statuses`, `analytic_readings`, `recommend::plan`, …) to `&dyn GraphReader` and `DetectError` (R1). Messages stay word for word.
- [ ] **Step 4: Make `cyber_extension_callback`'s `dispatch` the JSON wrapper**: parse args into requests (Task 1), call the typed function with `graph.as_ref()`/`edges.as_ref()`, return `serde_json::to_value(report)`, mapping `DetectError` to its `Display` string here only.
- [ ] **Step 5: Run** `cargo nextest run -p cyber-gecko -j 1`, then `cargo nextest run -p gecko-bin --no-default-features --features cyber --test cyber_detect_test --test cyber_sample_test -j 1` → PASS unedited.
- [ ] **Step 6: Gates, commit** `cyber-gecko: typed detect reports over &dyn GraphReader`.

### Task 3: Runtime cyber reads

**Files:**
- Create: `gecko-runtime/src/ops/cyber.rs` (`#[cfg(feature = "cyber")] pub mod cyber;` in `ops/mod.rs`)
- Modify: `gecko-runtime/src/ops/beliefs.rs` (`snapshot` → `pub(crate)`), `gecko-runtime/src/ops/sync.rs` (`require_cyber` → `pub(crate)` or moved to `ops/mod.rs`), `gecko-runtime/src/lib.rs` (re-exports under `cfg(feature = "cyber")`)
- Test: `gecko-runtime/tests/cyber_test.rs` (`#![cfg(feature = "cyber")]`; walkthrough via `#[path = "../../gecko-bin/tests/common/walkthrough.rs"]`). `gecko-runtime/tests` has no `TestDb`: use the per-file `unique()` + `Cleanup` pattern (`memory_test.rs:22-52`) and the cyber-enabled runtime construction of `beliefs_test.rs:211-227`. The "without the cyber schema" cases use two runtimes on one database: one without cyber runs `schema_init`, one with cyber makes the call.

**Interfaces:**
- Consumes: Task 2's functions and reports.
- Produces: `impl Database { pub async fn coverage_gaps(&self) -> Result<CoverageGapsOutcome, RuntimeError>; pub async fn blinded(&self) -> Result<BlindedOutcome, RuntimeError>; pub async fn recommend_sources(&self) -> Result<SourceRecommendationOutcome, RuntimeError>; pub async fn precision(&self, opts: PrecisionOpts) -> Result<PrecisionOutcome, RuntimeError>; }`; `pub struct PrecisionOpts { pub logic_id: String, pub window: PrecisionWindow }`; each `…Outcome { pub database: String, #[serde(flatten)] pub report: <Report> }` (`Serialize, Deserialize, PartialEq, Debug`); `pub(crate) fn detect_error(&self /* Database */, err: DetectError, doing: &str) -> RuntimeError` implementing spec §1's table (`Epistemic` → `self.inner.epistemic_error(e, Some(doing))`); re-exports of `DetectionVerdict`, `PrecisionWindow`, `MAX_WINDOW_SECONDS` and the report types.

- [ ] **Step 1: Write failing integration tests** in `cyber_test.rs`, each on a `TestDb` with `[extensions] enabled = ["cyber"]`, `schema_init`, `sync_stix` of `walkthrough::bundle()` (written to a temp file), `sync_okf` of `extensions/cyber-gecko/sample-bundle`, `sync_sensors` of `extensions/cyber-gecko/sample-sensors.yaml`:
  - `coverage_gaps_lists_the_unclaimed_techniques`: `T1059.001` is in `undetected_techniques` before any claim; `outcome.database` is the db name.
  - `blinded_and_recommend_sources_run_on_the_walkthrough`: both return `Ok`.
  - `blinded_without_a_sensor_file_is_not_found`: same seed minus `sync_sensors` → `RuntimeError::NotFound { resource: "sensor-file", id: <db name>, .. }`.
  - `precision_of_an_unknown_logic_is_zero`: `true_positives == 0`, `precision == None`.
  - `cyber_reads_without_cyber_enabled_are_a_config_error`: config without `"cyber"` → `ErrorCode::ConfigError`, field `extensions.enabled`.
  - `a_cyber_read_on_a_lost_server_is_unreachable`: runtime on `127.0.0.1:1` → `ErrorCode::TypedbUnreachable`.
  - `a_cyber_read_without_the_cyber_schema_is_a_storage_error`: cyber enabled, core-only schema → `ErrorCode::StorageError`.
  - `cyber_reads_never_touch_the_index`: with the stub index enabled, after all four reads `inner.resources.is_untouched()` (through the existing `#[doc(hidden)]` accessor pattern, as `lib.rs:689` asserts).
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --no-default-features --features cyber --test cyber_test -j 1` → FAIL.
- [ ] **Step 3: Implement**: each read calls `self.inner.extensions()?` then `require_cyber`, opens `self.snapshot(doing)`, calls the detect function with `&reader` and `Utc::now()`, maps errors with `detect_error`.
- [ ] **Step 4: Run** Step 2 → PASS.
- [ ] **Step 5: Gates, commit** `gecko-runtime: cyber detect reads on Database`.

### Task 4: Runtime cyber writes on `MemSession`, and `cyber_enabled`

**Files:**
- Modify: `gecko-runtime/src/ops/cyber.rs`, `gecko-runtime/src/ops/memory.rs` (a `#[cfg(feature = "cyber")]` cyber writer beside `indexed_writer`; `MemSession::{store, report, stamp}` become `pub(super)`), `gecko-runtime/src/ops/mod.rs` (`cyber_bridge_handles` reused), `gecko-runtime/src/lib.rs` (`Database::cyber_enabled` lives here, outside the cfg-gated `ops/cyber.rs`, since the no-cyber `GeckoMcp::new` calls it)
- Test: `gecko-runtime/tests/cyber_test.rs`; unit tests for `cyber_enabled` in `lib.rs`

**Interfaces:**
- Consumes: Task 3's seeding helper, `detect_error`.
- Produces: `pub struct ClaimOpts { pub logic_id: String, pub technique_id: String, pub method: DerivationMethod, pub confidence: f64, pub evidence: Vec<String>, pub source: ProvenanceSource }`; `pub struct DispositionOpts { pub logic_id: String, pub verdict: DetectionVerdict, pub method: DerivationMethod, pub evidence: Vec<String>, pub source: ProvenanceSource }`; `impl MemSession { pub async fn claim(&self, opts: ClaimOpts) -> Result<ClaimOutcome, RuntimeError>; pub async fn disposition(&self, opts: DispositionOpts) -> Result<DispositionOutcome, RuntimeError>; }`; `ClaimOutcome { database, actor, run_id, #[serde(flatten)] reply: ClaimReply }`, `DispositionOutcome` likewise; `impl Database { pub fn cyber_enabled(&self) -> bool }` (not feature-gated; `cfg!(feature = "cyber") && config lists "cyber"`).

- [ ] **Step 1: Write failing tests**:
  - unit: `cyber_enabled_reads_the_config_only` (a runtime on `127.0.0.1:1` with `enabled = ["cyber", "nope"]` → `true` under `cfg(feature = "cyber")`, no connection attempted; `enabled = []` → `false`).
  - integration: `a_claim_citing_a_recalled_belief_links_to_the_recall` (session: `remember` an episode, `derive` a belief from it, `recall` (which surfaces beliefs only) to get that belief's id, `claim` `detections/encoded_powershell` / `T1059.001` with `LlmSynthesis`, `0.8`, the recalled id → `belief_id` starts `mem/bel/`; the runtime has the stub index enabled (`SemanticIndexConfig { enabled: true, dir: <tempdir>, embedder: "stub" }`, as `a_session_links_recall_to_derive` builds it), since retrieval provenance defaults to the index's `enabled`; assert one `informs-synthesis … links (synthesized: $claim)` row); `a_disposition_counts_toward_precision` (`TruePositive` with `ExternalTool`, then `precision` window 86400 → `true_positives == 1`, `precision == Some(1.0)`); `a_claim_on_a_missing_logic_is_not_found` (`resource == "detection-logic"`); `a_claim_on_a_retired_technique_names_its_replacement` (the walkthrough has no retired object: parse `walkthrough::bundle()` as JSON, push one revoked `attack-pattern` with its own ATT&CK id and a `revoked-by` relationship to `T1059.001`, modelled on `gecko-bin/tests/common/structure.rs`'s revocation objects, `sync_stix` it; claim the revoked id → `InvalidInput { field: "technique_id" }`, message contains `'T1059.001'`); `a_claim_without_the_cyber_schema_is_a_storage_error`; `a_disposition_without_the_cyber_schema_is_invalid_input`; `a_cyber_write_on_a_lost_server_is_unreachable`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime --no-default-features --features cyber --test cyber_test -j 1` and `cargo nextest run -p gecko-runtime --no-default-features --features cyber --lib cyber_enabled` → FAIL.
- [ ] **Step 3: Implement**: gate with `extensions()?` + `require_cyber`; then build the request (before `store()`, as `derive` does, so a bad input never connects or opens the index); then the writer from `build_epistemic_writer(store, inner, inner.belief_edges()?, name, Reconcile::Skip)`; edges from `cyber_bridge_handles`; graph for the existence checks is the same store; `ctx = self.context(opts.source)`; hold the `RunIndex` and `self.report(&run_index)`; stamp `database`/`actor`/`run_id` as `derive` does.
- [ ] **Step 4: Run** Step 2 → PASS.
- [ ] **Step 5: Gates, commit** `gecko-runtime: cyber claim and disposition on MemSession`.

### Task 5: MCP cyber tools

**Files:**
- Modify: `gecko-mcp/src/server.rs` (consts, `offered_tools`, inputs, cyber router, `new`, `instructions`), `gecko-mcp/src/result.rs` (list-cutting adapter), `gecko-mcp/src/main.rs` (`tool_names` → `offered_tools`), `gecko-mcp/src/lib.rs` (re-export `offered_tools`, `CYBER_READ_TOOLS`, `CYBER_WRITE_TOOLS`; `main.rs` imports through `gecko_mcp::`)
- `#[cfg(feature = "cyber")]` on `listed_result` and its tests, the cyber input structs and the cyber router, so the no-cyber `-D warnings` build has no dead code.
- Test: unit tests in `server.rs`/`result.rs`/`main.rs`; `gecko-mcp/tests/server_test.rs` (its `server()` hard-codes `GeckoConfig::default()`: add a variant taking the `[extensions] enabled` list)

**Interfaces:**
- Consumes: Tasks 3–4.
- Produces: `pub const CYBER_READ_TOOLS: [&str; 4] = ["cyber_coverage_gaps", "cyber_blinded", "cyber_recommend_sources", "cyber_precision"];` `pub const CYBER_WRITE_TOOLS: [&str; 2] = ["cyber_claim", "cyber_disposition"];` `pub fn offered_tools(policy: &ToolPolicy, cyber: bool) -> Vec<&'static str>` (today's order, then cyber reads, then cyber writes when `allow_writes`); `#[cfg(feature = "cyber")] #[tool_router(router = cyber_tool_router)] impl GeckoMcp { … six tools … }`; `pub(crate) fn listed_result(value: Value, lists: &[&str]) -> CallToolResult` in `result.rs`.

- [ ] **Step 1: Write failing tests**:
  - `offered_tools_adds_cyber_reads_when_enabled` / `…_adds_cyber_writes_only_with_allow_writes` / `…_lists_no_cyber_tools_when_disabled`; `main.rs`'s `tool_names_*` tests now call `offered_tools`.
  - `listed_result`: `a_report_under_the_cap_is_untouched` (no `_truncated` key); `an_oversized_report_cuts_its_main_list` (main list of 2 000 × 1 KiB strings → `<list>_truncated: true`, `<list>_total: 2000`, serialized length ≤ `MAX_RESULT_BYTES`, one note); `an_oversized_secondary_list_is_cut_too` (main list empty, secondary oversized → secondary cut, main has no `_truncated`); `an_empty_list_is_never_reported_as_cut`.
  - `server_test.rs` (cyber feature): `the_listed_tools_are_exactly_the_offered_tools` (for every `allow_query` × `allow_writes` × sync roots empty/non-empty × cyber enabled/disabled, the server's `tools/list` names equal `offered_tools(&policy, cyber)` as sets, and `instructions()` names exactly those tools); `cyber_claim_refuses_human_assertion` (`INVALID_INPUT`, field `method`) and the same for `cyber_disposition`; `a_bad_verdict_is_invalid_input_on_verdict`; `a_config_typo_still_lists_cyber_and_fails_the_call` (`enabled = ["cyber", "nope"]` → listed; `cyber_coverage_gaps` → `CONFIG_ERROR`); `an_overconfident_llm_claim_is_refused_before_connecting` (server on `127.0.0.1:1`, `cyber_claim` with `confidence: 1.0` and no method → `INVALID_INPUT` on `confidence`, not `TYPEDB_UNREACHABLE`). `gecko-runtime`'s `server_and_read_ops_never_assemble_extensions` (`gecko-runtime/src/lib.rs:563`) still passes.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -j 1` → FAIL.
- [ ] **Step 3: Implement**:
  - Inputs per spec §4 (`deny_unknown_fields`, `JsonSchema`). `method` reuses `mcp_method` and its schema `extend`; `verdict: String` with `#[schemars(extend("enum" = ["true-positive", "false-positive", "benign-true"]))]`, parsed with `DetectionVerdict::from_str` → `InvalidInput { field: "verdict" }`; `window: u64` with `#[schemars(range(min = 1, max = MAX_WINDOW_SECONDS))]`, built with `PrecisionWindow::new`, its refusal mapped in the handler to `RuntimeError::InvalidInput { field: "window", message: e.to_string() }`.
  - Writes: `self.session.with_observer(obs.clone()).claim(...)` with `source: tool("cyber_claim")` / `tool("cyber_disposition")`, results via `noted_ok_result` / `err_result(&e, obs.notes())`.
  - Reads: `self.db.<op>()`; `cyber_precision` via `ok_result`; the other three via `listed_result(to_value(outcome), &[main, secondary])` with main/secondary = `undetected_techniques`/`by_tactic`, `blinded_detections`/`stale_sensor_components`, `steps`/`unfixable`. All six lists are JSON arrays. Cut the main list first; if the result is still over the cap with the main list empty, cut the secondary list the same way, so no input reaches `INTERNAL`. A cut list gets `<list>_truncated: true`, `<list>_total`, and a note "`<n>` of `<list>` left out to fit the result limit".
  - `new`: under `cfg(feature = "cyber")`, `if db.cyber_enabled() { tool_router.merge(Self::cyber_tool_router()) }`; then remove every route not in `offered_tools(&policy, db.cyber_enabled())` (R2).
  - `instructions()`: one sentence for the cyber reads when offered, one for the cyber writes when offered, decided from the same `offered_tools` list.
  - Annotations per spec §4.
- [ ] **Step 4: Run** Step 2, and `cargo clippy -p gecko-mcp --no-default-features --all-targets -- -D warnings` (no cyber) → PASS, no dead code.
- [ ] **Step 5: Gates, commit** `gecko-mcp: six cyber tools`.

### Task 6: Stage 2 gate over stdio

**Files:**
- Create: `gecko-mcp/tests/cyber_stdio_test.rs` (`mod common;`, walkthrough via `#[path = "../../gecko-bin/tests/common/walkthrough.rs"]`)
- Modify: `gecko-mcp/Cargo.toml`: `[[test]] name = "cyber_stdio_test"`, `required-features = ["stdio", "cyber"]` (as `stdio_test` is gated), so the workspace gates without `stdio` never compile it
- `common::Settings.extensions` already exists; the `Rig` already enables the stub index, so the recall link is written. Seeding through `rig.runtime()` is safe: sync never opens the index.
- Modify: `justfile` (`test-it` also runs `--test cyber_stdio_test`)

**Interfaces:**
- Consumes: Task 5's tools; `common::Rig`, `common::TestDb`.

- [ ] **Step 1: Write the test** `an_agent_runs_the_detection_loop_over_stdio`: seed through `rig.runtime()` as Task 3 does (cyber schema, walkthrough STIX, sample bundle, sample sensors); start the binary with `allow_writes = true` and cyber enabled; `remember` an episode, `derive` a belief from it, `recall` (surfacing that belief), `cyber_claim` (`detections/encoded_powershell`, `T1059.001`, `confidence: 0.8`, `evidence: [<recalled belief id>]`), a second `cyber_claim` (`detections/scheduled_task_persistence`, `T1053.005`, `confidence: 0.8`), which the sample sensors leave blind on `WinEventLog:Security`, `cyber_disposition` (`true-positive` on `detections/encoded_powershell`), then `cyber_coverage_gaps` (`T1059.001` no longer listed), `cyber_blinded` (lists the `T1053.005` claim), `cyber_recommend_sources` (a step adds `WinEventLog:Security`), `cyber_precision` (`window: 86400` → `precision: 1.0`). Assert the claim's recall link the way `recall_then_derive_links_over_stdio` asserts the derive's.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber --test cyber_stdio_test -j 1`. It should pass on Tasks 1–5; it is a smoke test of the gate, labelled as such in the SDD ledger. If it fails, fix the owning task's code.
- [ ] **Step 3: Gates, commit** `gecko-mcp: Stage 2 gate over stdio`.

### Task 7: Docs, ledger, limitations

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (spec §6's five entries; the `run` entry points to N25), `docs/refactor/OWED-WORK-LEDGER.md` (N23 → "Landed since the review" naming the spec and pinning tests; new Next-up row **N25**: cap the derivation method for runs started over MCP; reconcile header), `extensions/README.md` (the typed detect API as the reference for a surface shared by a bridge and the runtime), `gecko-mcp` README or its doc comments (six tools, gating), `gecko-runtime/src/config.rs` sample `[mcp]` comments and `McpConfig::allow_writes` doc (name the cyber writes), `extensions/cyber-gecko/README.md` if it describes the detect error text or the bridge internals.

- [ ] **Step 1: Edit** the files above. Tier names `llm`/`tool-derived`.
- [ ] **Step 2: Run** the full suite (both Global Constraints commands) and all gates → PASS.
- [ ] **Step 3: Commit** `N23: docs, limitations and ledger`.
