# N29-pre Cyber Visibility Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every cyber detect read counts only claims and verdicts visible to the reading actor, the four HTTP cyber reads take `view_as`, and every claim/verdict write surface takes an optional `visibility`.

**Architecture:** The memory visibility fragment moves to `gecko-extension-api` so cyber-gecko can use it. A new cyber-gecko `detect/telemetry.rs` evaluates (technique, platform) pairs against live sensors in Rust and replaces `claim-platforms($now)` as the source of blindness; a visible-claims read replaces it as the source of claims. Each detect read takes an `&ActorId`; the runtime, server and MCP plumb the actor and the write visibility through.

**Tech Stack:** Rust, TypeDB 3.15 / TypeQL, axum, serde/schemars, rmcp, cargo-nextest.

**Spec:** `docs/superpowers/specs/2026-12-05-n29-pre-cyber-visibility-design.md` (read it first).

## Global Constraints

- No schema change: `cyber_functions.tql` and every `.tql` file stay byte-identical; `undetected-techniques` and `claim-platforms` stay defined and are no longer called by `detect`.
- cyber-gecko depends only on `gecko-extension-api` (`scripts/check-extension-deps.sh`); never on mem-gecko, gecko-engine or typedb-driver.
- Visibility only through `gecko_extension_api::visibility::visible_to_actor` (the `not { not { … } }` form); never bind `$ag isa agent` first; no read writes an `agent` node. Cyber queries name the actor parameter `actor` (`$aid` is cyber's analytic-id parameter).
- Default write visibility is `Visibility::Private` on every surface; absent and JSON `null` both mean private; any other bad value is an error naming `visibility` (never a silent `private`).
- Liveness: `revoked != Some(true) && deprecated != Some(true) && retired_at.is_none()` (STIX stores explicit `false`), never `is_some()`.
- Status is evaluated over every live analytic; the duplicate-attack-id tie-break (keep the smaller concept id) only shapes the listed analytics.
- Optional attributes (`component-key`, component `title`, `attack-id`, channels) are fetched, never matched, so a requirement is never dropped for lacking one.
- Batched reads only (`read_rows` with a row per key); no per-pair read in a loop.
- Report shapes (`CoverageGaps`, `Blinded`, `SourceRecommendation`, `Precision`) unchanged on the wire; runtime outcomes gain `actor: String`.
- Comments greenfield (CLAUDE.md); `schemars` derives behind `cfg_attr(feature = "schema", …)`; kebab enums in DTOs via `with = "kebab::option"` + `schemars(with = "Option<KebabVisibility>")`.
- Gates before every commit, each by its own exit code: `cargo fmt --all -- --check`; `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`; the same with `--features cyber`; `cargo clippy -p gecko-mcp --no-default-features --features stdio,cyber --all-targets -- -D warnings`.
- Tests: live TypeDB `127.0.0.1:1729`, throwaway databases, one at a time (`cargo nextest run -j 1 …`); never touch `gecko`. Each test is watched failing before its code is written; one that cannot fail first is labelled a regression test.
- Stage named paths only; every commit message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **A fresh actor (no `agent` node) reading another actor's claims** — sees `team`/`shared`, never `private`, and no `agent` node appears. Pinned in Task 5 (`a_fresh_actor_sees_team_claims_and_no_private_ones`) and Task 7 (`view_as_an_unknown_actor_sees_team_claims_only`).
2. **A technique with explicit `revoked: false` / `deprecated: false`, and one retired by a re-sync** — the first is live and evaluated; the second is unassessed on every platform with its `retired` fields as today. Pinned in Task 3 (unit) and Task 4 (`a_resync_retired_technique_stays_unassessed`).
3. **Two analytics on one platform sharing an attack-id, only the dropped one covered** — the platform is covered. Pinned in Task 3 (`status_counts_an_analytic_the_listing_drops`).
4. **A requirement whose data component has no title or no `component-key`** — never dropped: `blinded` still fails as today and `recommend_sources` still succeeds. Pinned by the existing `a_gap_with_no_component_name_fails_blinded_only` (regression, Task 4) and Task 3 (`a_requirement_without_component_key_is_kept`).
5. **`{"visibility": null}` from a playbook and `visibility: 7` / `"public"`** — null is private; the others are errors naming `visibility`. Pinned in Task 2.

---

### Task 1: Single-source the visibility fragment

**Files:**
- Create: `core/gecko-extension-api/src/visibility.rs`
- Modify: `core/gecko-extension-api/src/lib.rs` (`pub mod visibility;`), `core/mem-gecko/src/tql.rs:406-421`

**Interfaces:**
- Produces: `pub fn visible_to_actor(var: &str, tag: &str, actor_param: &'static str) -> String` in `gecko_extension_api::visibility`, the text of today's mem-gecko fragment with `$aid` replaced by `${actor_param}`, carrying today's doc comment (plus one sentence on `actor_param`).
- mem-gecko keeps `pub(crate) fn visible_to_actor(var, tag) -> String` as a one-line call with `"aid"`, so its 33 call sites are untouched (a deliberate deviation from the spec's "deleted": the wrapper keeps mem's `$aid` name in one place).

- [ ] **Step 1: Write the failing unit tests** in `visibility.rs`:
  - `binds_the_named_actor_parameter`: `visible_to_actor("$b", "x", "actor")` contains `== $actor;` and does not contain `$aid`.
  - `never_binds_an_agent_outside_the_negation`: the output starts with `not {` and its only `isa agent` sits inside the inner `not`.
- [ ] **Step 2:** `cargo nextest run -p gecko-extension-api --no-default-features visibility` → FAIL (module missing).
- [ ] **Step 3: Implement** the function and the mem-gecko delegation.
- [ ] **Step 4:** the two tests PASS; `cargo nextest run -j 1 -p mem-gecko --no-default-features` PASS (regression: mem's queries are textually identical).
- [ ] **Step 5: Commit** `api: one visible_to_actor fragment for mem and cyber`.

### Task 2: Write visibility in cyber-gecko and the sandbox

**Files:**
- Modify: `extensions/cyber-gecko/src/detect/request.rs:88-148`, `extensions/cyber-gecko/src/detect/mod.rs:151-195` (parsers), `:236-246`, `:290-298` (drafts)
- Test: `extensions/cyber-gecko/src/detect/mod.rs` tests; `gecko-bin/tests/cyber_detect_test.rs`

**Interfaces:**
- Produces: `ClaimRequest::new(logic_id, technique_id, method, confidence, evidence, visibility: Visibility)`; `DispositionRequest::new(logic_id, verdict, method, evidence, visibility: Visibility)`; both store `pub(crate) visibility`. `claim`/`disposition` put it on the `BeliefDraft`.
- Sandbox: `fn opt_visibility(args: &Value) -> Result<Visibility, String>`: absent or `null` → `Private`; a string from `Visibility::from_str` → it; anything else → `"argument 'visibility' must be one of [\"private\", \"team\", \"shared\"], got …"` (same shape as `opt_method`, using `gecko_extension_api::shown`).

- [ ] **Step 1: Write the failing tests:**
  - Unit `visibility_arg_defaults_to_private`: `{}` and `{"visibility": null}` → `Private`; `{"visibility": "team"}` → `Team`.
  - Unit `a_bad_visibility_arg_is_refused_by_name`: `"public"` and `7` → `Err` containing `'visibility'`.
  - Live `a_team_claim_is_written_team` in `cyber_detect_test.rs`: bridge `claim` with `"visibility": "team"`; the claim belief's `ownership` has `visibility "team"`; a claim without it has `"private"`.
- [ ] **Step 2:** run them → FAIL.
- [ ] **Step 3: Implement**; update every `ClaimRequest::new`/`DispositionRequest::new` caller in the workspace to pass `Visibility::Private` (runtime and MCP get real plumbing in Tasks 6 and 8).
- [ ] **Step 4:** PASS; `cargo nextest run -j 1 -p gecko-bin --no-default-features --features cyber --test cyber_detect_test` PASS.
- [ ] **Step 5: Commit** `cyber: claims and verdicts take a visibility`.

### Task 3: The telemetry evaluator (pure + batched reads)

**Files:**
- Create: `extensions/cyber-gecko/src/detect/telemetry.rs` (`mod telemetry;` in `detect/mod.rs`)

**Interfaces:**
- Produces (all `pub(crate)`):
  - `type Pair = (String, String)` (technique concept id, platform) — reuse the existing alias.
  - `enum PlatformStatus { Covered, Blind, Unassessed }`
  - `enum RequirementStatus { CollectedByLogSource { sensors: Vec<String> }, CoveredByFallback { sensors: Vec<String> }, Missing }` (sensor concept ids, sorted; collected wins when both hold).
  - `struct RequirementCheck { name: String, key: String, channels: Vec<String>, component_concept_id: String, component: Option<String> /* trimmed title, as mod.rs:926 trims it */, component_key: Option<String>, status: RequirementStatus }`
  - `struct AnalyticCheck { analytic: Option<String>, concept_id: String, requirements: Vec<RequirementCheck> }` with `fn covered(&self) -> bool` (≥1 requirement, none `Missing`).
  - `struct PairTelemetry { status: PlatformStatus, analytics: Vec<AnalyticCheck> }` — `analytics` sorted and tie-broken as `readings_from_analytics` does today; `status` from all analytics before the tie-break.
  - `struct LiveSensor { concept_id: String, title: Option<String>, platforms: BTreeSet<String>, log_source_keys: BTreeSet<String>, component_keys: BTreeSet<String> }`
  - `fn evaluate(pairs: &BTreeSet<Pair>, analytics: &BTreeMap<Pair, Vec<(Option<String>, String)>>, requirements: &BTreeMap<String, Vec<RequirementRow>>, sensors: &[LiveSensor]) -> BTreeMap<Pair, PairTelemetry>` where `RequirementRow { name, key, channels, component_concept_id, component_title: Option<String>, component_key: Option<String> }`. Every requested pair is in the result; a pair with no analytics is `Unassessed`.
  - `async fn telemetry(graph: &dyn GraphReader, pairs: &BTreeSet<Pair>) -> Result<BTreeMap<Pair, PairTelemetry>, DetectError>` — three or four `read_rows` reads: live analytics per pair (today's first `analytic_readings` read **plus `live("t")`**, so a dead technique has no analytics and is `Unassessed`, matching `live-analytic`); requirements per analytic on live components (fetch `$c.title`, `$c.component-key`, `[ $r.log-source-channel ]` in `fetch`, never `match`); live sensors (one read, no params); then `evaluate`.
  - `async fn declared_platforms(graph: &dyn GraphReader) -> Result<BTreeSet<String>, DetectError>` — the union over live `monitored-environment`s.
- Live means `revoked != true`, `deprecated != true`, no `retired-at`, for technique, strategy, analytic, component, sensor and `monitored-environment` (use the existing `live(var)` match helper).

- [ ] **Step 1: Write the failing unit tests** over `evaluate` (no graph):
  - `a_requirement_collected_by_a_sensor_covers_the_analytic` (and the status is `Covered`).
  - `a_fallback_component_covers_a_requirement` → `CoveredByFallback`.
  - `collected_wins_over_fallback` when one sensor does both.
  - `a_sensor_on_another_platform_does_not_count` → `Missing`, status `Blind`.
  - `an_analytic_with_no_requirements_is_blind`.
  - `one_covered_analytic_covers_the_platform` (two analytics, one blind).
  - `status_counts_an_analytic_the_listing_drops`: two analytics with one attack-id; only the larger concept id is covered → status `Covered`, listing keeps the smaller.
  - `a_pair_with_no_analytic_is_unassessed`.
  - `a_requirement_without_component_key_is_kept`: `component_key: None` → present, `Missing` unless collected by log source.
  - Over `ScriptedReader`: `declared_platforms_unions_every_environment` (two environment rows → union).
  - Live (in `gecko-bin/tests/cyber_detect_test.rs`, written here, needs Task 4's `claim_platform_statuses`; so it lands with Task 4): see Task 4's parity fixture for the dead-technique pair.
- [ ] **Step 2:** `cargo nextest run -p cyber-gecko --no-default-features telemetry` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** PASS; `cargo clippy -p cyber-gecko --no-default-features --all-targets -- -D warnings` clean. The module is declared `#[allow(dead_code)] mod telemetry;` in this task only; Task 4 removes the `allow` when it consumes the module.
- [ ] **Step 5: Commit** `cyber: a Rust telemetry evaluator over analytics and live sensors`.

### Task 4: Visible claims; `blinded` and `recommend_sources` on the evaluator

**Files:**
- Modify: `extensions/cyber-gecko/src/detect/mod.rs` (`claim_statuses`, `blinded`, `analytic_readings` and helpers, `recommend_sources`, `dispatch`), `extensions/cyber-gecko/src/detect/recommend.rs`, `extensions/cyber-gecko/src/detect/error.rs:30`, `gecko-runtime/src/ops/cyber.rs:283`
- Test: `gecko-bin/tests/cyber_detect_test.rs`

**Interfaces:**
- Consumes: Task 1 `visible_to_actor`; Task 3 `telemetry`, `declared_platforms`, `PairTelemetry`.
- Produces:
  - `pub async fn blinded(graph: &dyn GraphReader, actor: &ActorId, now: DateTime<Utc>) -> Result<Blinded, DetectError>`; same for `recommend_sources`.
  - `async fn visible_claims(graph, actor, now) -> Result<BTreeMap<ClaimKey, ClaimFacts>, DetectError>` where `ClaimFacts { technique: Option<String>, retired: Option<String>, live: bool }`: one read of `technique-detection` with `true == holds-at($b, $now)` and `visible_to_actor("$b", "c", "actor")`, fetching `$t`'s `attack-id`, `retired-attack-id`, `revoked`, `deprecated` and `retired-at` (as a list or optional).
  - `#[doc(hidden)] pub async fn claim_platform_statuses(graph, actor, now) -> Result<BTreeSet<(String, String, String, &'static str)>, DetectError>` — (logic, technique concept id, platform, `"covered"|"blind"|"unassessed"`), for the parity test.
  - A claim's per-platform status: dead technique → `Unassessed` on every declared platform; else the evaluator's status for (technique, platform). The `blinded` and `recommend_sources` bodies keep their output logic, fed from `PairTelemetry` (missing log sources = `Missing` requirements; `no-requirements` / `no-analytic` reasons as today).
  - `DetectError::GraphChanged` and its runtime arm are removed; `blind_platform_entries`/`gap_sets` become infallible where their only error was the tautology.
  - `dispatch` passes `&ctx.actor` to both.

- [ ] **Step 1: Write the failing live tests** in `cyber_detect_test.rs`:
  - `the_evaluator_matches_claim_platforms`: a fixture of `team` claims covering covered, blind (missing source), blind (no requirements), unassessed (no analytic), a fallback-covered requirement, two sensor bundles plus a third retired one (its platforms are not declared), two analytics on one platform with one covered, and a technique kept in the bundle as `x_mitre_deprecated: true` with a live strategy, analytic and covering sensor (unassessed everywhere). `claim-platforms` emits one row per disjunct, so reduce its rows per (d, t, p) with covered > blind > unassessed (today's `status.contains("covered")` rule, `mod.rs:615`) before asserting equality with `claim_platform_statuses(graph, actor, now)`.
  - The existing `claim_on_retired_technique_is_unassessed` (`cyber_detect_test.rs:966`) stays as the regression for a sync-retired technique; no new test duplicates it.
  - `blinded_ignores_another_actors_private_claim`: actor A's private blind claim is absent from actor B's `blinded` and `recommend_sources`; present in A's.
- [ ] **Step 2:** run → FAIL (signatures, missing fn).
- [ ] **Step 3: Implement;** remove Task 3's `#[allow(dead_code)]`. The pure-helper unit tests at `detect/mod.rs:1908-2156` test the helpers this task replaces:
  - delete the five that pin `GraphChanged` (`mod.rs:1946, 1951, 2004, 2011, 2032`);
  - port to the evaluator's types, keeping their assertions, those at `mod.rs:1929, 1959, 1968, 1987, 2048, 2078, 2085, 2141`. The port of `a_gap_with_no_component_name_fails_blinded_only` (2141) must still assert that `blinded` errors with "has no name" naming the analytic and log source while the recommend path succeeds; it is a rewrite, so watch it fail against a stub first.
- [ ] **Step 4:** the whole `cyber_detect_test.rs` and `cyber-gecko` lib suites PASS, including the regression `a_gap_with_no_component_name_fails_blinded_only`.
- [ ] **Step 5: Commit** `cyber: blindness from visible claims and the telemetry evaluator`.

### Task 5: `coverage_gaps` and `precision` read visibly

**Files:**
- Modify: `extensions/cyber-gecko/src/detect/mod.rs` (`coverage_gaps`, `precision`, `dispatch`, module doc lines 1-50)
- Test: `gecko-bin/tests/cyber_detect_test.rs`

**Interfaces:**
- Produces: `pub async fn coverage_gaps(graph, actor: &ActorId, now)`; `pub async fn precision(graph, actor: &ActorId, now, req)`.
  - `coverage_gaps`: read live techniques (`$t isa attack-pattern` + `live("t")`, fetching concept id and attack id) and subtract the techniques of `visible_claims` (Task 4, any liveness); the sub-technique and tactic grouping code is unchanged.
  - `precision`: add `visible_to_actor("$bel", "v", "actor")` and the `actor` parameter to the disposition read.
  - The module doc describes the visibility rule and drops the `claim-platforms`/`undetected-techniques` wording.

- [ ] **Step 1: Write the failing live tests:**
  - `a_fresh_actor_sees_team_claims_and_no_private_ones`: A writes one private and one team claim and a private and a team verdict; fresh actor B (assert no `agent` node with B's id exists before and after) sees the private claim's technique as a gap and the team claim's as claimed, counts only the team verdict in `precision`, and has no `blinded` entry for the private claim.
  - `coverage_gaps_matches_undetected_techniques_for_the_owner`: for A, the gap concept ids equal `undetected-techniques($now)`'s (regression parity).
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** `cyber_detect_test.rs`, `cyber_sample_test.rs` and `cyber-gecko` lib PASS.
- [ ] **Step 5: Commit** `cyber: coverage gaps and precision count only visible beliefs`.

### Task 6: Runtime plumbing

**Files:**
- Modify: `gecko-runtime/src/ops/cyber.rs` (incl. its test at ~338), `gecko-runtime/tests/watermark_test.rs:232,243`; and, so the workspace stays green at this commit, the struct literals downstream: `gecko-server/src/routes/cyber.rs:245,264`, `gecko-server/src/openapi/contract_tests.rs:1550-1598`, `gecko-server/tests/knowledge_routes_test.rs:249`, `gecko-mcp/src/server/cyber.rs:215,252,302-350` (pass `Visibility::Private` and the outcome's `actor`; Tasks 7 and 8 replace the placeholders with real plumbing); regenerate `gecko-server/openapi.json` with `just openapi`.
- Test: `gecko-runtime/tests/cyber_test.rs`

**Interfaces:**
- Produces: `ClaimOpts.visibility: Visibility`, `DispositionOpts.visibility: Visibility`; `CoverageGapsOutcome`, `BlindedOutcome`, `SourceRecommendationOutcome`, `PrecisionOutcome` gain `pub actor: String` (after `database`). Each `Database` read passes `&ActorId::new(self.actor.as_str())` and sets `actor` from it.

- [ ] **Step 1: Write the failing tests:** `a_team_verdict_reaches_another_actors_precision` (`DispositionOpts.visibility: Team`), `a_view_as_read_sees_only_visible_claims` (claim private as the configured actor through `mem_session().claim`; `database.with_actor(B).coverage_gaps()` lists the technique and `actor == "B"`; the configured actor's does not), and `a_team_claim_reaches_another_actor` (`visibility: Team`).
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** `cargo nextest run -j 1 -p gecko-runtime --no-default-features --features cyber` PASS; all four clippy gates clean; `gecko-server` drift test PASS.
- [ ] **Step 5: Commit** `runtime: cyber writes take a visibility and reads name their actor`.

### Task 7: Server routes and OpenAPI

**Files:**
- Modify: `gecko-server/src/routes/cyber.rs` (module doc, `PlainDb` → `ReadDb` on the four reads, `ClaimBody`/`DispositionBody`), `gecko-server/src/openapi/contract_tests.rs` (fixtures at ~1549-1605), `gecko-server/openapi.json` (`just openapi`)
- Test: `gecko-server/tests/cyber_test.rs`

**Interfaces:**
- Produces: `ClaimBody.visibility` and `DispositionBody.visibility`: `#[serde(default, with = "kebab::option")] #[schemars(with = "Option<KebabVisibility>")] pub visibility: Option<Visibility>`, passed as `unwrap_or(Visibility::Private)`. Read handlers take `ReadDb { db, .. }`. Module doc: reads honour visibility and take `view_as`; writes run as the configured actor.

- [ ] **Step 1: Write the failing tests:**
  - `view_as_an_unknown_actor_sees_team_claims_only`: post a private and a team claim; `GET /cyber/coverage-gaps?view_as=nobody` → 200, `actor == "nobody"`, private technique listed as a gap, team one not; same shape check on `blinded`, `recommend-sources`, `precision?id=…&window=…`.
  - `a_bad_claim_visibility_is_refused`: `"visibility": "public"` → 400 `INVALID_JSON`. serde rejects it inside `ApiJson` (`gecko-server/src/extract.rs:38-45`), exactly as a bad `method` is refused today (the spec's HTTP line says so). Assert the code; assert the message names `visibility` only if watching it fail shows axum's error carries the field path.
  - `a_team_disposition_round_trips`: `POST /cyber/disposition` with `"visibility": "team"`; the belief reads back `team`.
  - Contract tests include `visibility` and `actor`.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3: Implement;** `just openapi`.
- [ ] **Step 4:** `cargo nextest run -j 1 -p gecko-server --no-default-features --features cyber` PASS (drift + wire conformance).
- [ ] **Step 5: Commit** `server: cyber reads take view_as; claims and verdicts take a visibility`.

### Task 8: MCP inputs

**Files:**
- Modify: `gecko-mcp/src/server/cyber.rs:35-69`, `:205-262`, tests at ~302-355
- Test: `gecko-mcp/tests/cyber_stdio_test.rs`

**Interfaces:**
- Produces: `CyberClaimInput.visibility` / `CyberDispositionInput.visibility`: `#[serde(default)] #[schemars(extend("enum" = ["private", "team", "shared", null]))] Option<String>`, parsed with `kebab_value("visibility", raw, Visibility::from_str, "private, team, shared")` (reached as `super::kebab_value`, like `super::mcp_method`), default `Private`.

- [ ] **Step 1: Write the failing tests:** `cyber_disposition_accepts_team_visibility`, `cyber_claim_accepts_team_visibility` (stdio: the claim's belief reads back `team` via `beliefs`), `cyber_claim_refuses_an_unknown_visibility` (error names `visibility`); unit tests updated for the `actor` field.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** `cargo nextest run -j 1 -p gecko-mcp --no-default-features --features stdio,cyber` PASS.
- [ ] **Step 5: Commit** `mcp: cyber claims and verdicts take a visibility`.

### Task 9: Playbooks, docs and the ledger

**Files:**
- Modify: `extensions/cyber-gecko/sample-bundle/playbooks/claim_detection.md`, `record_verdict.md`; `extensions/cyber-gecko/README.md:212-242` ("as a private belief" and the `claim`/`disposition` argument tables gain `visibility`); `docs/refactor/KNOWN-LIMITATIONS.md` (rewrite the `precision` bullet at ~733 to say it counts visible verdicts, replace the bullet at ~738-743 "The detect reads ignore `visible-to`…", and add a cyber visibility section per the spec's "Behaviour change" part, including claim+retract promotion and cross-actor provenance, and the playbook snapshot note from "Consistency"); `docs/refactor/OWED-WORK-LEDGER.md` (replace the N29 row with N29a and N29b as the spec's last section words them; add N29-pre to Landed since the review naming the design doc and the pinning tests; update the header's reconcile line and "N29–N30 remain")

- [ ] **Step 1:** playbooks forward `visibility` from `gecko.args` (destructure it and pass it; `undefined` drops out of the JSON, so absent stays private). Run `cargo nextest run -j 1 -p gecko-bin --no-default-features --features cyber --test cyber_sample_test` → PASS (regression: sample bundle still syncs and runs).
- [ ] **Step 2:** docs and ledger edits; check no other doc still says cyber reads ignore visibility (`grep -rn "ignore .visible-to\|do not consult the actor\|private belief\|whoever recorded" docs/refactor extensions/cyber-gecko/README.md gecko-server/src`).
- [ ] **Step 3:** full gates and `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1` PASS; `bash scripts/check-extension-deps.sh` OK; `git diff --stat main -- '*.tql'` empty.
- [ ] **Step 4: Commit** `docs: N29-pre cyber visibility; split N29 into N29a and N29b`.
