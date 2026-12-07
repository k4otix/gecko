# N29b Cyber Detection Rules Workbench Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Serve Studio's Detection Rules Workbench from `GET /cyber/detections` and
`GET /cyber/detection?id=`, read at N29a's bitemporal point.

**Architecture:** `gecko-extension-api` gains the bitemporal clause helpers.
`cyber-gecko::detect::detections` builds both reads from batched reads over
`&dyn GraphReader`, reusing the N29-pre telemetry evaluator and N29a's claim order and
roll-up. `gecko-runtime` opens one `TransactionReader`, reads the OKF doc through a new
`concept_doc_on` helper (or slim rows for the list), and runs the cyber read on that same
reader. `gecko-server` adds the two routes.

**Tech Stack:** Rust, TypeDB 3.15 (parameterized TypeQL), axum, schemars 1, serde, tokio,
cargo-nextest.

**Spec:** `docs/superpowers/specs/2026-12-06-n29b-cyber-detections-design.md`. Read it
first. The wire shapes, membership, time words, end reasons and caps are decided there,
and this plan does not repeat them.

## Global Constraints

- No schema change, no new stored function, no new crate, no MCP tool, no write route.
- All TQL is parameterized. Only fixed schema labels and generated clause text are
  interpolated.
- `cyber-gecko` depends only on `gecko-extension-api` (`scripts/check-extension-deps.sh`).
- Visibility goes through `visible_to_actor`, which never creates an `agent` node.
- A wire type derives `Serialize, Deserialize` and
  `#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]`. `Entrenchment`,
  `Visibility` and `DerivationMethod` fields use `gecko_extension_api::kebab` /
  `kebab::option` with the matching `schemars(with = "…Kebab…")`, as `ClaimCell` does in
  `extensions/cyber-gecko/src/detect/report.rs:445`. An optional response field is
  `skip_serializing_if = "Option::is_none"` only where the contract tests require it.
  Follow whatever `MatrixOutcome` does.
- A malformed row is `DetectError::Malformed`, never skipped. Every multi-valued attribute
  is fetched as a list (`[ $c.tag ]`).
- Per-id reads (`read_rows` with `given $id: string`) type the variable first
  (`$b isa belief, has concept-id $bid; $bid == $id;`). An untyped per-row concept-id
  lookup is pathologically slow on a full ATT&CK bundle (N29a measurement).
- Reads on one `TransactionReader` run sequentially, never `try_join!`.
- Comments are greenfield, with no plan IDs.
- Code used only by the cyber ops lives behind `#[cfg(feature = "cyber")]` in
  `gecko-runtime`, and every helper lands in the task that first calls it. Otherwise
  `-D warnings` fails on `dead_code` in one of the two clippy builds.
- `ScriptedReader` answers `read_rows` **once per row**: the default `read_rows` calls
  `read` per row (`core/gecko-extension-api/src/graph.rs:191`). So telemetry,
  `live_replacements` and verdict step 2 each pop one reply per row, as
  `matrix.rs:1011-1022` scripts them.
- The driver fetches a datetime as naive UTC text (`2026-12-04T02:50:23.272376000`).
  Fixtures use that form.
- `MAX_DISPOSITIONS = 100`, `MAX_ENDED_CLAIMS = 100`, `DEFAULT_WINDOW_SECONDS = 604_800`.
- Gates before every commit, each checked by its own exit code:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`
  - the same with `--features cyber`
- Suite: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`.
  TypeDB runs on 127.0.0.1:1729. Never touch the database `gecko`.
- Stage named paths only (`git add <file> …`), never `git add -A <dir>`. Never commit
  `docs/superpowers/specs/2026-11-28-*.md`.
- Every new non-scalar response component needs a fixture in `fixtures()`
  (`gecko-server/src/openapi/contract_tests.rs`), or `every_response_schema_has_a_fixture`
  fails.

## Review Focus

1. **A verdict or claim recorded after `known_at` leaking into a past view**, through the
   list membership, ended claims, `rests_on` or precision. Expected: absent everywhere.
   Pinned in Task 5 (`detection_known_at_hides_later_writes`).
2. **A rule whose only claim was retracted, then the rule file deleted and re-synced.**
   Expected: listed with `retired_at` and no title, its detail `200` with an ended claim
   `retracted`. Pinned in Task 5 (`a_retired_rule_with_a_retracted_claim_stays_listed`).
3. **Two claims (agent and human) on one technique from one rule.** Expected: one
   checklist per (technique, platform), both claims listed, the human one first. Pinned in
   Task 3 (`two_claims_on_one_technique_share_one_checklist`).
4. **A busy rule with more than 100 verdicts in the window.** Expected: 100 listed,
   newest first, an exact total, precision over all of them. Pinned in Task 3
   (`verdicts_cap_at_100_with_precision_over_all`).
5. **`?window=0`, `abc`, a value over the maximum, or a window reaching before the earliest
   representable time.** Expected: `400 INVALID_INPUT` on `window`, never the default,
   never a panic. Pinned in Task 6
   (`detections_window_zero_is_invalid`) and Task 3 (`a_window_past_the_earliest_time_is_invalid`).

---

### Task 1: `BitemporalPoint` helpers

**Files:**
- Modify: `core/gecko-extension-api/src/bitemporal.rs`

**Interfaces:**
- Produces, on `BitemporalPoint`:
  - `pub fn valid_at(&self) -> DateTime`
  - `pub fn recorded_at(&self) -> Option<DateTime>`
  - `pub fn recorded_by_clause(&self, var: &str, tag: &str) -> String`: an existence
    clause (`not { not { … }; };`) that belief `var` has a `belief-validity` row with
    `valid-from <= $pt_vt`, not zero-width (`recorded-to == recorded-from`), and, for
    `AsRecorded`, `recorded-from <= $pt_tt`. Its variables are suffixed with `tag`.
  - `pub fn held_in_window_clause(&self, var: &str, tag: &str) -> String`: the inlined
    body of `holds-at` (`Present`/`AsOf`) or `held-as-of` (`AsRecorded`) over `$pt_vt`
    (and `$pt_tt`), binding `$hw{tag}_vf` to the interval's `valid-from`, plus
    `$hw{tag}_vf >= $cut;`. The caller declares `$cut: datetime`.
  - `pub fn held_at_clause(&self, var: &str, tag: &str) -> String`: the same window,
    binding `$hw{tag}_vf`, with no cutoff. `held_in_window_clause` is this plus the cutoff.

- [ ] **Step 1: Write the failing tests** in `bitemporal::tests`:
  - `valid_at_and_recorded_at_per_variant`: `Present{now}` gives `(now, None)`,
    `AsOf{vt}` gives `(vt, None)`, and `AsRecorded{vt, tt}` gives `(vt, Some(tt))`.
  - `recorded_by_excludes_zero_width_rows`: the clause contains `recorded-to` compared
    `==` to `recorded-from` inside a negation, for all three variants.
  - `recorded_by_bounds_recorded_time_only_when_recorded`: `$pt_tt` appears only for
    `AsRecorded`.
  - `held_in_window_binds_the_start_and_the_cutoff`: it contains `$hwx_vf >= $cut`, and it
    has `not { $… has recorded-to $…; }` (current rows) for `Present`/`AsOf`, and
    `recorded-from` `<= $pt_tt` for `AsRecorded`. It contains no `holds-at(` or
    `held-as-of(` call.
- [ ] **Step 2:** `cargo nextest run -p gecko-extension-api bitemporal`: FAIL (no methods).
- [ ] **Step 3:** Implement the four methods. Copy the window bodies from
  `core/mem-gecko/schema/mem_functions.tql` (`holds-at`, `held-as-of`).
- [ ] **Step 4:** Run again: PASS.
- [ ] **Step 5:** Gates, then commit `extension-api: bitemporal existence and window clauses`.

### Task 2: Workbench wire types and the default window

**Files:**
- Modify: `extensions/cyber-gecko/src/detect/request.rs` (default window)
- Modify: `extensions/cyber-gecko/src/detect/report.rs` (types)

**Interfaces:**
- Produces in `request.rs`: `pub const DEFAULT_WINDOW_SECONDS: u64 = 604_800;` and
  `impl PrecisionWindow { pub const DEFAULT: PrecisionWindow; }`.
- Produces in `report.rs` (all `pub`, re-exported through `report::*`). The field lists
  are the spec's, with these exact names:
  - `RuleStatus { Unmapped, Covered, Blind, Unassessed }` (kebab-case)
  - `EndReason { Retracted, Superseded, Expired }` (kebab-case)
  - `DetectionBasis { claims: ClaimsBasis, verdicts: ClaimsBasis, documents: ReferenceBasis, attack: ReferenceBasis, sensors: ReferenceBasis }`
  - `RulePrecision { true_positives: u64, false_positives: u64, benign_true: u64, precision: Option<f64> }`
  - `RuleClaimCell { belief_id, technique: String, entrenchment: Option<Entrenchment>, confidence: Option<f64> }`
  - `TechniqueBrief { concept_id: String, attack_id: Option<String> }`
  - `RuleSummary { status, techniques: Vec<TechniqueBrief>, claim_count: u32, strongest: Option<RuleClaimCell>, human_verified: bool, precision: RulePrecision }`
    (no `concept_id`: the runtime flattens it beside `ConceptRow`)
  - `Detections { basis, window_seconds: u64, declared_platforms: Vec<String>, rules: BTreeMap<String, RuleSummary>, notes: Vec<String> }`
    (the map is keyed by concept id; the runtime turns it into sorted rows)
  - `TechniqueRef { concept_id, attack_id, name, live: bool, retired_attack_id, replaced_by: Option<String> }`
  - `ActiveClaim`, `EndedClaim`, `Disposition` with the spec's fields. `owners: Vec<String>`
    is sorted and deduplicated. `visibility: Visibility` comes from the single ownership
    row (`ownership:owned` is `@card(1)`), and an absent one reads as `private`.
    `run_id: Option<String>` is the smallest. `method: Option<DerivationMethod>`.
  - `TechniqueTelemetry { technique: String, platforms: Vec<PlatformTelemetry> }`,
    `PlatformTelemetry { platform, status: PlatformCheckStatus, analytics: Vec<AnalyticReport> }`,
    `AnalyticReport { analytic: Option<String>, concept_id: String, status: PlatformCheckStatus, requirements: Vec<RequirementReport> }`,
    `RequirementReport { name, key, channels, component, component_key, met_by: RequirementMet }`,
    `RequirementMet { CollectedByLogSource { sensors: Vec<SensorRef> }, CoveredByFallback { sensors: Vec<SensorRef> }, Missing }`
    (internal tag: `#[serde(tag = "how", rename_all = "kebab-case")]`, as
    `core/mem-gecko/src/reads/timeline.rs:20`), `SensorRef { concept_id, title: Option<String> }`.
    `PlatformCheckStatus { Covered, Blind, Unassessed }` (kebab-case).
  - `DetectionDetail { basis, window_seconds, declared_platforms, status, claims: Vec<ActiveClaim>, ended_claims: Vec<EndedClaim>, ended_claims_total: u64, ended_claims_truncated: bool, telemetry: Vec<TechniqueTelemetry>, precision: RulePrecision, dispositions: Vec<Disposition>, dispositions_total: u64, dispositions_truncated: bool, notes: Vec<String> }`

- [ ] **Step 1: Write the failing tests** in `report.rs` tests:
  - `rule_status_and_end_reason_are_kebab`: `RuleStatus::Unmapped` serializes
    `"unmapped"`, and `EndReason::Superseded` serializes `"superseded"`.
  - `default_window_is_seven_days`: `PrecisionWindow::DEFAULT.seconds() == 604_800`.
- [ ] **Step 2:** `cargo nextest run -p cyber-gecko report`: FAIL.
- [ ] **Step 3:** Add the types and the constant.
- [ ] **Step 4:** Run again: PASS. `cargo clippy -p cyber-gecko --features schema` is clean.
- [ ] **Step 5:** Gates, then commit `cyber: detections workbench wire types`.

### Task 3: `detections` and `detection` in cyber-gecko

**Files:**
- Create: `extensions/cyber-gecko/src/detect/detections.rs` (plus `mod detections;` and
  `pub use detections::{detections, detection};` in `detect/mod.rs`)
- Modify: `extensions/cyber-gecko/src/detect/telemetry.rs`: `telemetry()` also returns
  the live sensors' titles, as `(BTreeMap<Pair, PairTelemetry>, BTreeMap<String, Option<String>>)`.
  Update its callers at `detect/mod.rs:673` and `matrix.rs:102`. No new read.
- Modify: `extensions/cyber-gecko/src/detect/matrix.rs`: `NO_SENSOR_FILE` and `NO_ATTACK`
  become `pub(super)`.
- Modify: `extensions/cyber-gecko/src/detect/testing.rs`: `ScriptedReader` records each
  `(query, row)`, exposes `calls()`, and panics on drop if replies are left (unless
  already panicking).
- Modify: `extensions/cyber-gecko/src/detect/mod.rs`: a `pub(super) fn parse_datetime`
  for the driver's naive-UTC text, following `gecko-runtime/src/ops/knowledge/mod.rs:39`.
  `window_cutoff` and `live_replacements` are already visible to child modules.

**Interfaces:**
- Consumes: Task 1 helpers; Task 2 types; `telemetry::{declared_platforms, telemetry}`;
  `live_replacements` (make it `pub(crate)`); `window_cutoff`.
- Produces:
  - `pub async fn detections(graph: &dyn GraphReader, actor: &ActorId, point: &BitemporalPoint, window: PrecisionWindow) -> Result<Detections, DetectError>`
  - `pub async fn detection(graph: &dyn GraphReader, actor: &ActorId, point: &BitemporalPoint, window: PrecisionWindow, logic_id: &str) -> Result<DetectionDetail, DetectError>`.
    The runtime checks first that the concept exists. Here, an id with nothing attached
    yields `unmapped` and empty lists.

The reads, in order. Each is one batched query. The `ScriptedReader` replies follow this
order, so keep it.

*`detections`:*
1. Tagged rules: `$c isa! concept, has tag $tg; $tg == "detection"; not { $c has engine $e; }; not { $c has concept-type "playbook"; };`. Fetch the concept id.
2. Claims existing at the point (`recorded_by_clause`), visible. Fetch: logic id, belief
   id, technique concept id and attack-id, `revoked`/`deprecated`/`retired-at`,
   entrenchment, confidence, and whether it holds (as a subquery
   `"holds": [ match <holds_clause>; fetch { "h": true }; ]`, or a second read; builder's
   choice).
3. Verdicts existing at the point, visible: logic id only (membership).
4. Verdicts holding in the window, visible (`held_in_window_clause`): logic id, belief
   id, verdict. Deduplicate by (logic, belief).
5. An ATT&CK probe: the `strategy-detects … limit 1` read from `require_judgeable`
   (`detect/mod.rs:821-828`). It drives `NO_ATTACK`.
6. `declared_platforms`, then `telemetry` over the deduplicated (live technique, declared
   platform) pairs of holding claims.

For the "holds" flag in read 2, use the count form
`"holds": ( match <holds_clause>; return count; )`, which has a precedent at
`concepts.rs:238`, not `fetch { "h": true }`.

Membership is the union of 1, 2 and 3. Status is `unmapped` with no holding claim, else
`roll_up` over the rule's live claimed pairs, with a dead-technique claim counted as
unassessed. Notes follow the matrix's two notes (no sensor file; no ATT&CK).

*`detection`:*
1. Active claims (holding, visible, on `logic_id`). Fetch the `TechniqueRef` fields,
   entrenchment, confidence, `owners`, `vis`, `runs` (`source-link (memory: $b, origin: $r); $r isa doc-run`),
   and `method` as an optional subquery over `derivation (derived: $b)`. `valid_from` is
   bound by the inlined holding window (a `held_at_clause(var, tag)` sibling of
   `held_in_window_clause`, without the cutoff, added in Task 1). It is never a bare
   `[ $v.valid-from ]`, which would return rows recorded after `known_at`. If several rows
   hold, take the largest `valid-from`.
2. Ended claims (exist, not holding, visible). Fetch as 1 plus `rows`
   (`valid-from`, `valid-to`, `recorded-from`, `recorded-to` per `belief-validity`), plus
   `ret` and `sup`, each the `created-at` of a `retraction` / `supersession` edge (under
   `AsRecorded`, only those `<= $pt_tt`).
3. `live_replacements` for dead techniques, the ATT&CK probe, then `declared_platforms`
   and `telemetry`.
4. Verdicts step 1: holding in the window, visible: belief id, verdict, `$hw_vf`.
5. Verdicts step 2: `graph.read_rows` with `GraphValue` rows (the string-only helper at
   `detect/mod.rs:570` cannot carry `$pt_tt: datetime`). Each row repeats `actor` and the
   point's parameters, over the kept ids only: entrenchment, `owners`, `vis`,
   `runs`, and `rests_on` (assumptions visible to the actor, and under `AsRecorded`
   `created-at <= $pt_tt`).

Ended claims sort by `ended_recorded_at` desc (`None`, i.e. expired, last), then
`valid_to` desc (`None` last), then belief id desc.

Orders: active claims and `strongest` use `rule_claim_order` (written here): strength
(no entrenchment ranks below `llm`), then higher confidence (`None` last), then technique
concept id, then belief id. This is not N29a's `claim_order`, which breaks ties on logic
id. Telemetry is sorted by technique concept id, then platform. Analytics and
requirements keep the evaluator's order.

The end reason and reference row are worked out in Rust:

```text
rows   = rows with recorded-from <= tt (AsRecorded) else all, minus zero-width rows;
         a recorded-to > tt reads as open
ref    = among open rows: prefer valid-from <= valid_at, then the largest valid-from, then
         the largest recorded-from; with no open row, the row with the largest
         recorded-from (ties: largest valid-from)
EndedClaim.valid_from and valid_to both come from ref
reason = earliest of (sup, ret); sup on a tie; neither -> expired
```

- [ ] **Step 1: Write the failing tests** (`detections::tests`, with `ScriptedReader`
  replies in read order and with the spec's exact values):
  - `membership_excludes_untagged_noise_and_keeps_claimed_concepts`: read 1 returns
    `detections/a`; read 2 returns a claim on `playbooks/p`. Both are listed, and a
    tagged playbook never reaches the result, because read 1's query text contains
    `not { $c has engine`. Assert on the query text through a recording reader. Add a
    `queries()` accessor to `ScriptedReader` if needed.
  - `an_unclaimed_rule_is_unmapped_not_unassessed`.
  - `a_dead_technique_claim_is_unassessed`.
  - `two_claims_on_one_technique_share_one_checklist`: an `llm` claim and a `user-stated`
    claim on one technique give one `TechniqueTelemetry` per (technique, platform), with
    the `user-stated` claim first in `claims`.
  - `verdicts_cap_at_100_with_precision_over_all`: 120 holding verdicts (90 TP, 20 FP,
    10 benign). Expect 100 listed, newest first by (`at` desc, belief id desc),
    `dispositions_total == 120`, `truncated`, `precision == Some(90.0/110.0)`,
    `benign_true == 10`, and `calls()` shows step 2 ran once per kept id, with exactly the
    100 kept ids.
  - `precision_is_null_with_only_benign_verdicts`.
  - `end_reason_is_the_earliest_edge_and_supersession_wins_a_tie`: (ret 10:00, sup 11:00)
    gives `retracted`; (sup 10:00, ret 10:00) gives `superseded`; neither, with
    `valid-to <= valid_at`, gives `expired`, `ended_recorded_at: None`.
  - `ended_claim_valid_to_comes_from_the_reference_row`: under `AsRecorded` at `tt`, a row
    with `recorded-to > tt` reads as open and is the reference.
  - `ended_claims_cap_at_100_newest_first`: includes expired claims, which sort last.
  - `reference_row_prefers_the_open_row_holding_at_the_point`: two open rows give a
    deterministic `valid_from`/`valid_to`.
  - `no_attack_probe_adds_the_note`.
  - `a_window_past_the_earliest_time_is_invalid`:
    `AsOf { valid_at: DateTime::<Utc>::MIN_UTC }` with a 1-second window returns
    `DetectError::InvalidInput { field: "window", .. }`.
- [ ] **Step 2:** `cargo nextest run -p cyber-gecko detections`: FAIL.
- [ ] **Step 3:** Implement `detections` and `detection`.
- [ ] **Step 4:** Run again: PASS. The whole `cyber-gecko` suite stays green.
- [ ] **Step 5:** Gates, then commit `cyber: detections list and rule workbench reads`.

### Task 4: `concept_doc_on` split in gecko-runtime

**Files:**
- Modify: `gecko-runtime/src/ops/knowledge/concept.rs`
- Modify: `gecko-runtime/src/ops/knowledge/mod.rs` (add `ConceptDoc` to its `pub use`),
  `gecko-runtime/src/lib.rs` (re-export `ConceptDoc`)

**Interfaces:**
- Produces:
  - `pub struct ConceptDoc`: every `ConceptDetail` field except `database`, `actor` and the
    three `linked_beliefs*` fields, in the same order, with the same serde attributes.
  - `impl Database { pub(crate) async fn concept_doc_on(&self, reader: &TransactionReader, attrs: ConceptAttrs, id: &str, now: DateTime<Utc>) -> Result<Option<ConceptDoc>, RuntimeError> }`
    (`None` when no `concept` has that id). Read errors go through `self.read_error`, so
    `TYPEDB_UNREACHABLE` stays typed. `Database::concept()` is its first caller, so it is
    not dead code.
  - `Database::concept()` builds its `ConceptDetail` from a `ConceptDoc` and keeps its
    wire shape byte for byte.

- [ ] **Step 1:** Run `just openapi`, then `git diff --exit-code gecko-server/openapi.json`.
  This is the baseline: no diff.
- [ ] **Step 2:** Refactor. `concept_detail` becomes `concept_doc` plus a wrapper.
- [ ] **Step 3:** `just openapi && git diff --exit-code gecko-server/openapi.json`: no diff.
  Then run both, expecting PASS:
  - `cargo nextest run -p gecko-runtime --no-default-features --features cyber -E 'binary(knowledge_test) | test(knowledge)' -j 1`
  - `cargo nextest run -p gecko-server --no-default-features --features cyber -E 'binary(knowledge_routes_test) | test(contract_tests)' -j 1`
- [ ] **Step 4:** Gates, then commit `runtime: read a concept's document on a given snapshot`.

### Task 5: `cyber_detections` / `cyber_detection` ops

**Files:**
- Modify: `gecko-runtime/src/ops/cyber.rs`; `gecko-runtime/src/ops/knowledge/concepts.rs`
  (the slim-row reader, `#[cfg(feature = "cyber")]`); `gecko-runtime/src/lib.rs`. Re-export
  every new cyber-gecko wire type Task 6's fixtures need: `Detections`, `RuleSummary`,
  `DetectionDetail`, `RuleStatus`, `EndReason`, `DetectionBasis`, `RulePrecision`,
  `RuleClaimCell`, `TechniqueBrief`, `TechniqueRef`, `ActiveClaim`, `EndedClaim`,
  `Disposition`, `TechniqueTelemetry`, `PlatformTelemetry`, `AnalyticReport`,
  `RequirementReport`, `RequirementMet`, `SensorRef`, `PlatformCheckStatus`.
- Test: `gecko-runtime/tests/cyber_test.rs` (new `mod detection_reads`, beside `matrix_reads`)

**Interfaces:**
- Consumes: Task 3 functions, Task 4 helpers.
- Produces:
  - `#[cfg(feature = "cyber")] impl Database { pub(crate) async fn concept_rows_on(&self, reader: &TransactionReader, attrs: ConceptAttrs, ids: &BTreeSet<String>, now: DateTime<Utc>) -> Result<BTreeMap<String, ConceptRow>, RuntimeError> }`.
    It runs the `row_fields` fetch: one read for the tagged rules (Task 3's read-1
    filter), then a per-id `read_rows` (typed `$c isa concept`) for the ids that read
    missed.
  - `pub struct DetectionOpts { pub window: Option<PrecisionWindow>, pub as_of: Option<DateTime<Utc>>, pub known_at: Option<DateTime<Utc>> }` (`Default`)
  - `pub struct DetectionsOutcome { database, actor, as_of, known_at, basis: DetectionBasis, window_seconds, declared_platforms, rules: Vec<DetectionRow>, notes }`
  - `pub struct DetectionRow { #[serde(flatten)] row: ConceptRow, #[serde(flatten)] summary: RuleSummary }`
    sorted by `concept_id`
  - `pub struct DetectionOutcome { database, actor, as_of, known_at, rule: ConceptDoc, #[serde(flatten)] detail: DetectionDetail }`
  - `Database::cyber_detections(&self, opts: DetectionOpts) -> Result<DetectionsOutcome, RuntimeError>`
  - `Database::cyber_detection(&self, id: &str, opts: DetectionOpts) -> Result<DetectionOutcome, RuntimeError>`

Order inside each op:
1. `require_cyber`, and for the detail `non_blank("id", id)`.
2. One `now = Utc::now()`, `BitemporalPoint::resolve(as_of, known_at, now)`.
3. `ConceptAttrs::read`, then one `snapshot`.
4. Detail: `concept_doc_on`. `None` is `NotFound { resource: "concept", .. }`.
5. The cyber read.
6. List: `concept_rows_on`.

Errors go through `detect_read_error`.

- [ ] **Step 1: Write the failing tests** in `detection_reads`, each on a fresh database
  and the walkthrough bundle, with test-local bundles where needed as `matrix_reads` does:
  - `detections_lists_the_sample_rules_and_no_playbook`
  - `detection_of_a_concept_with_nothing_attached_is_ok_and_unmapped`
  - `detection_of_a_memory_item_id_is_not_found`
  - `detection_carries_the_doc_and_the_claims` (`rule.body` is present, and
    `claims[0].technique.attack_id == "T1059.001"`)
  - `detection_known_at_hides_later_writes`: at T1, a claim on an untagged playbook and
    a verdict V1. Then `known_at`. After it, a verdict V2 and a `rests-on` from V1 to the
    claim. At `known_at`:
    - the playbook is listed, with `dispositions_total == 1` and precision over V1 only;
    - V1's `rests_on == []`.

    At present, both verdicts appear and `rests_on` is non-empty. With `known_at` before
    T1, the playbook is absent from the list, and its detail has empty `claims` and
    `ended_claims`.
  - `a_tagged_playbook_without_engine_is_not_listed` (`type: playbook`, `tags: [detection]`,
    no code block)
  - `a_zero_width_l5_claim_is_in_no_list`: raw-write, through `QueryOpts` as
    `matrix_reads` does, a claim belief with one zero-width row plus its
    `technique-detection` edge. It appears neither in the list nor in the detail.
  - `detection_known_at_between_claim_and_retraction_shows_it_active`
  - `a_retired_rule_with_a_retracted_claim_stays_listed`: claim, retract, delete the file,
    re-sync. The list row has `retired_at` and no title, and the detail has one ended
    claim, `retracted`.
  - `detections_hides_another_actors_private_claim_unless_view_as` (`view_as` here is a
    runtime actor override, as in `matrix_hides_another_actors_private_claim`)
  - `detections_without_a_sensor_file_is_ok_with_a_note` (and the same note on the detail)
  - `precision_at_as_of_counts_the_window_ending_there`
- [ ] **Step 2:** `cargo nextest run -p gecko-runtime --no-default-features --features cyber detection_reads -j 1`: FAIL.
- [ ] **Step 3:** Implement the opts, outcomes and ops.
- [ ] **Step 4:** Run again: PASS.
- [ ] **Step 5:** Gates, then commit `runtime: cyber detections and detection reads`.

### Task 6: HTTP routes

**Files:**
- Modify: `gecko-server/src/routes/cyber.rs`, `gecko-server/src/openapi/contract_tests.rs`,
  `gecko-server/openapi.json`
- Test: `gecko-server/tests/cyber_test.rs`

**Interfaces:**
- `GET /api/v0/db/{db}/cyber/detections`, op id `cyberDetections`, errors `READ_ERRORS`.
- `GET /api/v0/db/{db}/cyber/detection`, op id `cyberDetection`, errors
  `JUDGED_READ_ERRORS` (it can answer `NOT_FOUND`).
- `DetectionsQuery { window: Option<u64>, as_of, known_at }` and
  `DetectionQuery { id: String, window: Option<u64>, as_of, known_at }`. Neither has
  `view_as` or `deny_unknown_fields`. A present `window` goes through
  `PrecisionWindow::new`; `0` is `400 INVALID_INPUT` on `window`. An absent one is `None`
  (the runtime uses `PrecisionWindow::DEFAULT`). `id` goes through `required_id`.
  Handlers take `_: CyberEnabled, ReadDb { db, .. }`.

- [ ] **Step 1: Write the failing tests:**
  - `detections_accepts_view_as_and_names_the_actor`
  - `detections_window_zero_is_invalid`: `0`, `abc` and `MAX_WINDOW_SECONDS + 1`, each on
    both routes, as `precision_refuses_a_bad_window` (`gecko-server/tests/cyber_test.rs:243`)
  - `detection_unknown_id_is_404`
  - `detections_is_403_without_cyber` (both routes)
  - `detection_echoes_as_of_and_known_at`
- [ ] **Step 2:** `cargo nextest run -p gecko-server --no-default-features --features cyber detection -j 1`: FAIL.
- [ ] **Step 3:** Add the routes and query structs, plus a `detections_fixtures(add)` that
  covers every variant of `RuleStatus`, `EndReason`, `RequirementMet` and
  `PlatformCheckStatus`, and both `Some` and `None` of each optional. Flattened types
  (`RuleSummary`, `DetectionDetail`) are not components, so no fixture is named after them
  (`contract_tests.rs:2437`). Run `just openapi`.
- [ ] **Step 4:** `cargo nextest run -p gecko-server --no-default-features --features cyber -j 1`:
  PASS, including `committed_openapi_matches_the_code` and
  `every_response_schema_has_a_fixture`.
- [ ] **Step 5:** Gates, then commit `server: GET /cyber/detections and /cyber/detection`
  (with `openapi.json`).

### Task 7: Docs and ledger

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` (cyber section): the four *Limits* bullets
  from the spec, plus "a concept whose only link is a retracted verdict stays listed with
  no verdicts".
- Modify: `docs/refactor/OWED-WORK-LEDGER.md`: move N29b to the closed table in N29a's row
  format (summary, design link, tests by name). "Next up" becomes N30 only.
- Modify: `extensions/cyber-gecko/README.md`: one paragraph on the two routes, if the
  README lists the cyber HTTP routes.
- Modify: `CLAUDE.md`: no change unless an architecture paragraph names the cyber reads.
  N29a added none, so nothing is expected here.

- [ ] **Step 1:** Write the edits.
- [ ] **Step 2:** Run the full suite and all gates: PASS.
- [ ] **Step 3:** Commit `docs: close N29b`.
