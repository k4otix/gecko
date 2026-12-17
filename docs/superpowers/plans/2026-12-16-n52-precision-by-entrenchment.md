# N52 Precision by Entrenchment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every cyber precision payload keeps its totals and adds a `human_verified` subtotal,
a `not_human_verified` subtotal and a per-tier `by_entrenchment` list. This lets callers
tell human-verified precision from agent-verdict precision.

**Architecture:**
- **One counts type.** `VerdictCounts` holds the counts. One bucketing function,
  `rule_precision`, in `extensions/cyber-gecko/src/detect/mod.rs`, turns
  `(DetectionVerdict, Option<Entrenchment>)` pairs into a `RulePrecision`.
- **`RulePrecision` reshaped.** It becomes the flattened totals plus the three new fields.
  `Precision` flattens a `RulePrecision`, so both payloads share one shape. The wire JSON
  stays flat, so today's keys keep their place.
- **Reads.** The three verdict reads fetch each verdict belief's `entrenchment` and parse
  rows with shared helpers that refuse unknown values.
- **No new parameters.** No route, MCP tool or playbook import takes a new parameter.

**Tech Stack:** Rust; TypeQL over TypeDB 3.15; serde and schemars; proptest; axum
(`gecko-server`); rmcp (`gecko-mcp`).

**Spec:** `docs/superpowers/specs/2026-12-16-n52-precision-by-entrenchment-design.md`
(approved at spec review r2, `.superpowers/sdd/N52/review-spec-r2.md`).

## Global Constraints

- **Totals unchanged.** The existing count fields keep their names and values.
- **Partitions.** `human_verified` + `not_human_verified` = the totals, field by field. The
  sum of `by_entrenchment` = the totals, field by field.
- **Human-verified** means `axiom` or `user-stated`, as decided by
  `is_human_verified` (`detect/mod.rs:881`). An untiered verdict (`None`) is not
  human-verified.
- **`by_entrenchment` order.** It lists only tiers holding at least one verdict, benign-true
  included. It runs strongest first by `Entrenchment::strength`, with untiered (`null`)
  last, and is `[]` with no verdicts.
- **`precision`.** Each bucket's `precision` is TP / (TP + FP), or `None` with no TP or FP.
  `benign_true` is counted but not in the denominator.
- **Wire form of `TierCounts.entrenchment`.** It is kebab-case or `null`. Use
  `#[serde(default, with = "gecko_extension_api::kebab::option")]` and
  `#[cfg_attr(feature = "schema", schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>"))]`.
  Never the PascalCase derive.
- **Schema derive.** Every new public type derives
  `#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]`.
- **Comments are greenfield** (`CLAUDE.md`): no plan tags, no changelog phrasing.
- **Clippy** runs on both local stable and `+1.100.1`.
- **Every commit** ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- **Staging.** Stage named paths only, never `git add -A <dir>`.
- **Test commands.** Use `--no-default-features` plus the crate's needed features
  (`cyber`; `stdio,cyber` for `gecko-mcp`), never candle. Put several name filters after
  `--`.
- **TypeDB.** Live tests need TypeDB on `localhost:1729`. Run them with
  `--test-threads=1`. Never touch the `gecko` database.

## Review Focus

1. **A human revises an agent's verdict** (`revise_disposition` with `human-assertion` over
   an `llm` verdict). The verdict moves from `not_human_verified` to `human_verified`, and
   the totals are unchanged. Pinned in Task 3.
2. **Another actor's private human verdict.** It shows in neither the totals nor any bucket
   for a reader who cannot see it: `by_entrenchment` is `[]`, not a zero `user-stated` row.
   Pinned in Task 3: the HTTP `view_as=nobody` test's verdict becomes `human-assertion`.
3. **A stored entrenchment outside the five tiers.** It is refused as `Malformed` on all
   three reads, never counted as untiered. Pinned in Task 2.
4. **More than 100 verdicts in the detail.** Every bucket counts all of them, not only the
   100 listed. Pinned in Task 2 by extending `verdicts_cap_at_100_with_precision_over_all`.
5. **An `llm` tier holding only benign-true verdicts.** It still gets a row, with
   `precision: null`. Pinned in Task 1.

---

### Task 1: The counts type, the bucketing function and the payload shape

**Files:**
- Modify: `extensions/cyber-gecko/src/detect/report.rs:248-258` (`Precision`) and `:636-646` (`RulePrecision`); add `VerdictCounts` and `TierCounts` beside it
- Modify: `extensions/cyber-gecko/src/detect/mod.rs:1617-1621` (replace `precision_ratio`) and its test at `:2566`
- Modify: `extensions/cyber-gecko/src/detect/detections.rs:660-672` (remove the local `rule_precision`; call the shared one)
- Modify: `gecko-runtime/src/lib.rs:32-45` (re-export `VerdictCounts`, `TierCounts`)
- Modify: `gecko-server/src/openapi/contract_tests.rs:1010-1023`, `:1057`, `:2450-2463`, `:3327` (fixtures, wire-shape test)
- Modify: `gecko-server/openapi.json` (regenerated)
- Modify: `gecko-bin/tests/cyber_sample_test.rs:299-307` (the precision key set)
- Test: unit tests in `detect/mod.rs`, `detect/report.rs`; proptest in `detect/mod.rs`

**Interfaces:**
- Produces, in `cyber_gecko::detect` (exported through `report::*`):
  - `pub struct VerdictCounts { pub true_positives: u64, pub false_positives: u64, pub benign_true: u64, pub precision: Option<f64> }`,
    deriving `Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize`.
  - `pub struct TierCounts { pub entrenchment: Option<Entrenchment>, #[serde(flatten)] pub counts: VerdictCounts }`,
    deriving `Debug, Clone, PartialEq, Serialize, Deserialize`.
  - `pub struct RulePrecision { #[serde(flatten)] pub totals: VerdictCounts, pub human_verified: VerdictCounts, pub not_human_verified: VerdictCounts, pub by_entrenchment: Vec<TierCounts> }`,
    deriving `Debug, Clone, Default, PartialEq, Serialize, Deserialize`. It drops `Copy`.
  - `pub struct Precision { pub logic_id: String, pub window_seconds: u64, #[serde(flatten)] pub counts: RulePrecision }`.
- Produces, in `detect/mod.rs`:
  `pub(crate) fn rule_precision(verdicts: impl IntoIterator<Item = (DetectionVerdict, Option<Entrenchment>)>) -> RulePrecision`.
- **The new wire shape of `Precision`:** `logic_id`, `window_seconds`, `true_positives`,
  `false_positives`, `benign_true`, `precision`, `human_verified`, `not_human_verified`,
  `by_entrenchment`.

- [ ] **Step 1: Write the failing unit tests in `detect/mod.rs`, replacing `precision_ratio_scores_positives`.**

```rust
use DetectionVerdict::{BenignTrue as B, FalsePositive as F, TruePositive as T};
use Entrenchment::{Llm, ToolDerived, UserStated, Axiom};

fn counts(tp: u64, fp: u64, bt: u64, p: Option<f64>) -> VerdictCounts {
    VerdictCounts { true_positives: tp, false_positives: fp, benign_true: bt, precision: p }
}

#[test]
fn rule_precision_scores_positives() {
    assert_eq!(rule_precision([(T, None), (T, None), (T, None), (F, None)]).totals.precision, Some(0.75));
    assert_eq!(rule_precision([]).totals.precision, None);
    assert_eq!(rule_precision([(T, None), (T, None)]).totals.precision, Some(1.0));
    assert_eq!(rule_precision([(F, None)]).totals.precision, Some(0.0));
}

#[test]
fn rule_precision_splits_human_from_other_tiers() {
    let p = rule_precision([
        (T, Some(UserStated)), (T, Some(Axiom)), (F, Some(Llm)),
        (B, Some(Llm)), (T, Some(ToolDerived)), (F, None),
    ]);
    assert_eq!(p.totals, counts(3, 2, 1, Some(0.6)));
    assert_eq!(p.human_verified, counts(2, 0, 0, Some(1.0)));
    assert_eq!(p.not_human_verified, counts(1, 2, 1, Some(1.0 / 3.0)));
    let tiers: Vec<_> = p.by_entrenchment.iter().map(|t| t.entrenchment).collect();
    assert_eq!(tiers, [Some(Axiom), Some(UserStated), Some(ToolDerived), Some(Llm), None]);
    assert_eq!(p.by_entrenchment[3].counts, counts(0, 1, 1, Some(0.0)));
    assert_eq!(p.by_entrenchment[4].counts, counts(0, 1, 0, Some(0.0)));
}

#[test]
fn a_tier_with_only_benign_verdicts_has_a_null_precision_row() {
    let p = rule_precision([(B, Some(Llm)), (T, Some(UserStated))]);
    assert_eq!(p.by_entrenchment[1].entrenchment, Some(Llm));
    assert_eq!(p.by_entrenchment[1].counts, counts(0, 0, 1, None));
}

#[test]
fn no_verdicts_give_empty_buckets() {
    assert_eq!(rule_precision([]), RulePrecision::default());
    assert!(rule_precision([]).by_entrenchment.is_empty());
}
```

- [ ] **Step 2: Write the proptest in `detect/mod.rs`, in the style of `recommend.rs:355`.**

  Use `proptest!` with `#![proptest_config(crate::prop::prop_config(256))]`. The strategy is
  a `Vec` of up to 40 pairs: one of the three verdicts, and one of the five tiers or `None`.

  The test is `rule_precision_partitions_its_totals`. Assert:
  - `totals` counts each verdict kind exactly as a plain count over the input does;
  - `human_verified` + `not_human_verified` = `totals` for each of the three counts;
  - the per-field sum over `by_entrenchment` = `totals`;
  - no `by_entrenchment` row has all three counts zero;
  - the rows are strictly descending by `strength`, with `None` only last;
  - every bucket's `precision` equals TP / (TP + FP) of its own counts, `None` at zero.

- [ ] **Step 3: Write the failing wire-shape tests in `detect/report.rs`.**

  - Update `precision_without_positives_is_null` (`:363`) to build
    `Precision { logic_id: "detections/d", window_seconds: 60, counts: RulePrecision::default() }`.
    Assert the exact JSON:

```json
{ "logic_id": "detections/d", "window_seconds": 60, "true_positives": 0,
  "false_positives": 0, "benign_true": 0, "precision": null,
  "human_verified": { "true_positives": 0, "false_positives": 0, "benign_true": 0, "precision": null },
  "not_human_verified": { "true_positives": 0, "false_positives": 0, "benign_true": 0, "precision": null },
  "by_entrenchment": [] }
```

  - Add `a_tier_row_writes_its_entrenchment_in_kebab_case`:
    - `TierCounts { entrenchment: Some(Entrenchment::UserStated), counts: VerdictCounts { true_positives: 1, ..Default::default() } }`
      serializes `"entrenchment": "user-stated"`, with the counts flat beside it;
    - `entrenchment: None` serializes `"entrenchment": null`;
    - both round-trip through `serde_json::from_value`.

- [ ] **Step 4: Run the tests and watch them fail.**

  Run: `cargo test -p cyber-gecko --no-default-features --lib -- rule_precision a_tier_row precision_without_positives no_verdicts_give`

  Expected: a compile failure naming `VerdictCounts`, `TierCounts` and `rule_precision`.

- [ ] **Step 5: Implement the types and `rule_precision`, and move every caller onto them.**
  - **`report.rs`:** add the types as in Interfaces, each with a one-sentence doc comment.
    The `RulePrecision` doc names the two partitions.
  - **`mod.rs`:** `rule_precision` replaces `precision_ratio`. `Entrenchment` is `Hash + Eq`
    but not `Ord` (`semantic.rs:21`), so group the tiers in a 6-slot array indexed by
    strength, with slot 5 for `None`, or in a `HashMap`. Emit the rows by
    `strength` descending with `None` last.
  - **`detect::precision`:** it builds `Precision { logic_id, window_seconds, counts: rule_precision(...) }`.
    Until Task 2 it passes `None` as every tier. Its `match` maps `true-positive`,
    `false-positive` and `benign-true` to their verdicts, so `benign_true` is counted from
    this commit, and it still drops anything else until Task 2.
  - **`detections.rs`:**
    - `summary` and `detection` call `rule_precision(... .map(|v| (v, None)))` until Task 2;
    - the local `rule_precision` is deleted;
    - the tests' field reads move under `.totals`: `:1148-1154`
      (`d.rules[…].precision` by reference or `.clone()`, then `p.totals.true_positives`,
      and `d.rules["detections/b"].precision.totals.precision`), `:1204-1207` and
      `:1238-1239`.
  - **`gecko-runtime/src/lib.rs`:** add `TierCounts` and `VerdictCounts` to the first
    `#[cfg(feature = "cyber")]` `pub use cyber_gecko::detect::{…}` block.
  - **`gecko-runtime/tests/cyber_test.rs`:** `report.true_positives` becomes
    `report.counts.totals.true_positives`, and `precision.report.precision` (`:482`) becomes
    `precision.report.counts.totals.precision`, and likewise at each `report.*` count site.
    `:1926-1927` read a summary, so they become `row.summary.precision.totals.*`. Run
    `grep -nE "\.(true_positives|false_positives|benign_true)|report\.precision"` and fix
    every hit.
  - **`contract_tests.rs`:**
    - The `RulePrecision` fixtures (`:1010`, `:1017`) use the new shape. One fixture carries a
      `user-stated` row and a `null` row.
    - Add `add("VerdictCounts", …)` and two `add("TierCounts", …)` fixtures, one named tier
      and one `None`.
    - The `PrecisionOutcome` fixture (`:2452`) uses `counts:`.
    - `v(precision)` at `:1016` and `v(no_precision)` at `:1023` take `.clone()`, because
      the values are reused at `:1057` and `:1065`.
    - `optional_kebab_enums_keep_their_wire_shape` asserts that
      `schemas["TierCounts"]["properties"]["entrenchment"]` has `type` `["string","null"]` and
      `enum` equal to `nullable`, the same check made on `BeliefRow`.

  - **`gecko-bin/tests/cyber_sample_test.rs:299-307`:** the precision key list becomes
    the nine sorted keys `benign_true`, `by_entrenchment`, `false_positives`,
    `human_verified`, `logic_id`, `not_human_verified`, `precision`, `true_positives`,
    `window_seconds`. Without this, `just pre-review-it` stays red until Task 4.

- [ ] **Step 6: Run the tests and watch them pass.**

  Run: `cargo test -p cyber-gecko --no-default-features --lib`

  Expected: PASS.

- [ ] **Step 7: Regenerate the OpenAPI document and run the contract tests.**

  Run: `just openapi && cargo test -p gecko-server --no-default-features --features cyber --lib -- contract_tests`

  Expected: PASS. In the `openapi.json` diff:
  - `VerdictCounts` and `TierCounts` are new components;
  - `RulePrecision` keeps its component, with the totals inline and `$ref`s to the two new
    components;
  - `PrecisionOutcome` gains the new keys inline. There is no `Precision` component, because
    `PrecisionOutcome` flattens it.

- [ ] **Step 8: Run the gate and commit.**

  Run: `just pre-review`. Expected: `OK:` line, exit 0.

```bash
git add extensions/cyber-gecko/src/detect/report.rs extensions/cyber-gecko/src/detect/mod.rs \
  extensions/cyber-gecko/src/detect/detections.rs gecko-runtime/src/lib.rs \
  gecko-runtime/tests/cyber_test.rs gecko-server/src/openapi/contract_tests.rs gecko-server/openapi.json \
  gecko-bin/tests/cyber_sample_test.rs
git commit -m "feat(n52): verdict counts by entrenchment tier on every precision payload"
```

---

### Task 2: The three verdict reads fetch the tier and refuse malformed rows

**Files:**
- Modify: `extensions/cyber-gecko/src/detect/detections.rs:884-906` (move `entrenchment` and `parse_verdict` to `detect/mod.rs` as `pub(crate)`), `:177-190` (list read), `:388-417` (detail step 1 and `held`)
- Modify: `extensions/cyber-gecko/src/detect/mod.rs:1562-1615` (`precision`)
- Test: unit tests in `detect/mod.rs` and `detect/detections.rs`

**Interfaces:**
- Consumes: `rule_precision`, `RulePrecision`, `Precision` from Task 1.
- Produces, in `detect/mod.rs`:
  - `pub(crate) fn parse_verdict(row: &Value) -> Result<DetectionVerdict, DetectError>`;
  - `pub(crate) fn entrenchment(row: &Value) -> Result<Option<Entrenchment>, DetectError>`.

  Both have the same bodies as today. A missing or `null` tier is `None`, and an unknown
  tier or verdict is `DetectError::Malformed`.

- [ ] **Step 1: Write the failing `detect::precision` tests in `detect/mod.rs`, using `testing::ScriptedReader`.**

  Each reply row is `{"verdict": …, "entrenchment": …}`:
  - `precision_splits_verdicts_by_tier`. The rows are TP `user-stated`, FP `llm`,
    benign-true `llm`, and TP with `"entrenchment": null`. Assert:
    - `counts.totals` is `(2, 1, 1)` with `Some(2.0/3.0)`;
    - `counts.human_verified` is `(1, 0, 0)` with `Some(1.0)`;
    - the `by_entrenchment` tiers are `[Some(UserStated), Some(Llm), None]`.
  - `precision_refuses_an_unknown_verdict`: a row with `"verdict": "maybe"` is
    `Err(DetectError::Malformed(_))`.
  - `precision_refuses_an_unknown_tier`: a row with `"entrenchment": "guru"` is
    `Err(DetectError::Malformed(_))`.
  - `precision_fetches_the_verdict_belief_tier`: `graph.calls()[0].0` contains
    `"\"entrenchment\": $bel.entrenchment"`.

- [ ] **Step 2: Write the failing workbench tests in `detections.rs`.**
  - **Update `the_list_counts_precision_per_rule_from_one_read` (`:1127`).** Give its verdict
    rows `"entrenchment"`: `"user-stated"` for the TP, `"llm"` for the FP and benign-true.
    Assert on `detections/a`:
    - `human_verified` is `(1,0,0)`;
    - `not_human_verified` is `(0,1,1)`;
    - two tier rows, `user-stated` first.
  - **Update `verdict` (`:1165`)** to take a tier. `verdicts_cap_at_100_with_precision_over_all`
    keeps the newest 100 (`v020..v119`, since `at = ts(i)`).
    - It gives `i in 0..10` the tier `"user-stated"` (TPs, all outside the kept 100) and
      every other verdict `"llm"`.
    - Assert `precision.human_verified == VerdictCounts { true_positives: 10, false_positives: 0, benign_true: 0, precision: Some(1.0) }`.
    - Assert that no listed disposition id is in `v000..v009`.
    - Assert that `by_entrenchment` is `[user-stated, llm]` (Review Focus 4).
  - **Add `the_list_refuses_an_unknown_tier` and `the_detail_refuses_an_unknown_tier`.** A
    verdict row with `"entrenchment": "guru"` is `Malformed` on each read (Review Focus 3).
    `ScriptedReader` panics on drop with replies left (`testing.rs:44-51`). Script replies
    only up to the in-window read, which is the 5th, or call `discard_rest()` before the
    reader drops. The same applies to the `detect::precision` refusal tests.
  - **Add `the_reads_fetch_the_verdict_belief_tier`.** The claim reads and enrichment already
    fetch `$b.entrenchment` (`detections.rs:57,143`), so index the exact call:
    `calls()[4].0` contains `"\"entrenchment\": $b.entrenchment"` on the list's in-window
    read and on the detail's step 1.

- [ ] **Step 3: Run the tests and watch them fail.**

  Run: `cargo test -p cyber-gecko --no-default-features --lib -- precision_ tier verdicts_cap the_list_counts`

  Expected: FAIL. The breakdown is all-`None`, nothing is refused, and the query lacks
  `entrenchment`.

- [ ] **Step 4: Implement the reads.**
  - **`detect::precision`:** add `"entrenchment": $bel.entrenchment` to the fetch. Replace
    the `match` over `as_str` with
    `rows.iter().map(|r| Ok((parse_verdict(r)?, entrenchment(r)?))).collect::<Result<Vec<_>, DetectError>>()?`,
    fed to `rule_precision`.
  - **List read (`:177-190`):** add `"entrenchment": $b.entrenchment` to the fetch. The
    `verdicts` map value becomes `(DetectionVerdict, Option<Entrenchment>)`, and `summary`
    takes `Option<impl Iterator<Item = (DetectionVerdict, Option<Entrenchment>)>>`.
  - **Detail step 1 (`:388-417`):** add the tier to the fetch. `held`'s value becomes
    `(DetectionVerdict, Option<Entrenchment>, DateTime)`. The dedupe guard at `:406`
    compares `.2`. Precision takes every entry, and `listed` keeps `(id, verdict, at)` for
    `enrich`.

- [ ] **Step 5: Run the tests and watch them pass.**

  Run: `cargo test -p cyber-gecko --no-default-features --lib`

  Expected: PASS.

- [ ] **Step 6: Run the gate and commit.**

  Run: `just pre-review`. Expected: exit 0.

```bash
git add extensions/cyber-gecko/src/detect/mod.rs extensions/cyber-gecko/src/detect/detections.rs
git commit -m "feat(n52): the verdict reads count each verdict under its belief's tier"
```

---

### Task 3: Live surfaces (runtime, HTTP and MCP) and the MCP description

**Files:**
- Test: `gecko-runtime/tests/cyber_test.rs`, near `a_disposition_counts_toward_precision` (`:462`)
- Test: `gecko-server/tests/cyber_test.rs` (`:95-134`, `:332-343`)
- Test: `gecko-mcp/tests/cyber_stdio_test.rs:152-160`
- Test: `gecko-bin/tests/cyber_sample_test.rs:296`
- Modify: `gecko-server/src/routes/cyber.rs:334` (route summary), `gecko-server/openapi.json`
- Modify: `gecko-mcp/src/server/cyber.rs:230-236` (the `cyber_precision` description) and `gecko-mcp/src/server.rs:646`

**Interfaces:**
- Consumes: the payload shape from Task 1, filled by Task 2.

- [ ] **Step 1: Write the live runtime tests in `gecko-runtime/tests/cyber_test.rs`, in `mod revisions` (`:2879`).** It already imports `DetectionOpts`, `ReviseDispositionOpts`, `Entrenchment` and `DerivationMethod`; add `VerdictCounts` and `PrecisionWindow`. Its `POWERSHELL` constant and verdict helpers are reused.
  - **`precision_separates_human_from_agent_verdicts`.** On `detections/encoded_powershell`,
    through one `MemSession`, record:
    - a `HumanAssertion` TP;
    - an `LlmSynthesis` FP;
    - an `LlmSynthesis` `BenignTrue`.

    Use `disposition_opts` with the verdict and method overridden. Then assert on each of
    `db.precision(…)`, `db.cyber_detections(DetectionOpts { window: Some(PrecisionWindow::new(86_400).unwrap()), ..Default::default() })`
    (the `detections/encoded_powershell` row) and `db.cyber_detection("detections/encoded_powershell", same opts)`:
    - totals `(1, 1, 1)`, `Some(0.5)`;
    - `human_verified` `(1, 0, 0)`, `Some(1.0)`;
    - `not_human_verified` `(0, 1, 1)`, `Some(0.0)`;
    - `by_entrenchment` tiers `[Some(UserStated), Some(Llm)]`.
  - **`a_human_revision_moves_an_agent_verdict_to_human_verified`** (Review Focus 1).
    Record an `LlmSynthesis` FP, then call `s.revise_disposition(ReviseDispositionOpts { belief_id, verdict: TruePositive, method: HumanAssertion, evidence: vec![], visibility: None, reason: "analyst review".into(), source: tool("cyber_revise_disposition") })`. `db.precision` gives:
    - totals `(1, 0, 0)`;
    - `human_verified.true_positives == 1`;
    - `not_human_verified == VerdictCounts::default()`;
    - one tier row, `user-stated`.

- [ ] **Step 2: Run them and confirm they pass.**

  Run: `cargo test -p gecko-runtime --no-default-features --features cyber --test cyber_test -- precision_separates a_human_revision --test-threads=1`

  Expected: PASS. These are regression tests over Task 2: check each one fails by
  temporarily passing `None` as the tier in `detect::precision`, then restore it.

- [ ] **Step 3: Extend the HTTP and MCP tests.**
  - **HTTP `:95-134`.** After the `external-tool` TP, POST a second verdict with
    `"method": "human-assertion"`, `"verdict": "false-positive"`. Assert that
    `precision["human_verified"]["false_positives"] == 1`, that
    `precision["by_entrenchment"][0]["entrenchment"] == "user-stated"` and `[1]` is
    `"tool-derived"`, and that `precision["precision"] == 0.5`. GET
    `detections?window=86400` and `detection?id={logic}&window=86400`, and assert the same
    `by_entrenchment` tiers on the rule's `precision` object.
  - **HTTP `view_as_an_unknown_actor_sees_team_claims_only` (`:303-343`, Review Focus 2).**
    The private verdict it posts at `:309-313` becomes `"method": "human-assertion"`. Assert
    `precision["by_entrenchment"] == json!([])` and
    `precision["human_verified"]["true_positives"] == 0`.
  - **MCP `:152-160`.** The `cyber_disposition` defaults to `llm-synthesis`.
    - Before calling `cyber_precision`, seed a human verdict through the rig's runtime
      handle, as `:168-172` does for its query:
      `rig.runtime().database(db.name.clone()).mem_session().disposition(DispositionOpts { logic_id: "detections/encoded_powershell", verdict: FalsePositive, method: HumanAssertion, evidence: vec![], visibility: Visibility::Team, source: ProvenanceSource::Manual })`.
      The visibility is `Team` so the MCP server's actor sees it.
    - Assert that `precision["precision"] == 0.5`.
    - Assert that `precision["by_entrenchment"]` equals the two rows
      `{"entrenchment": "user-stated", "true_positives": 0, "false_positives": 1, "benign_true": 0, "precision": 0.0}`
      and `{"entrenchment": "llm", "true_positives": 1, "false_positives": 0, "benign_true": 0, "precision": 1.0}`,
      in that order.
    - Assert that `precision["human_verified"]["false_positives"] == 1`.
    - The existing `precision == 1.0` assertion becomes 0.5.
  - **`gecko-bin/tests/cyber_sample_test.rs:296`.** With no method, `record_verdict` records
    `human-assertion` (`record_verdict.md:16-17`). Assert
    `precision["by_entrenchment"][0]["entrenchment"] == "user-stated"` and
    `precision["human_verified"]["true_positives"] == 1`.

- [ ] **Step 4: Update the descriptions.**
  - **`cyber.rs:230-232`:** keep the current text, which covers the trailing window and the
    rule that the verdicts counted are `team` or `shared`, or the actor's own. Append one
    sentence: "Splits the counts into `human_verified` (user-stated or axiom),
    `not_human_verified` and per-tier `by_entrenchment`."
  - **`server.rs:646`:** gains the same clause.
  - **`gecko-server/src/routes/cyber.rs:334`:** the route summary gains ", split by
    entrenchment tier". Then run `just openapi`.

- [ ] **Step 5: Run the live suites.**

  Run: `cargo test -p gecko-server --no-default-features --features cyber --test cyber_test -- --test-threads=1 && cargo test -p gecko-mcp --no-default-features --features stdio,cyber --test cyber_stdio_test -- --test-threads=1`

  Expected: PASS.

- [ ] **Step 6: Run the gates and commit.**

  Run: `just pre-review && just pre-review-it`. Expected: both exit 0.

```bash
git add gecko-runtime/tests/cyber_test.rs gecko-server/tests/cyber_test.rs \
  gecko-mcp/tests/cyber_stdio_test.rs gecko-mcp/src/server/cyber.rs gecko-mcp/src/server.rs \
  gecko-server/src/routes/cyber.rs gecko-server/openapi.json gecko-bin/tests/cyber_sample_test.rs
git commit -m "test(n52): human and agent verdict precision on every surface"
```

---

### Task 4: Docs, the README walkthrough, and closing the ledger row

**Files:**
- Modify: `extensions/cyber-gecko/README.md:185` (walkthrough step 7 output), `:458-466` (the `precision` reference)
- Modify: `extensions/cyber-gecko/sample-bundle/playbooks/detection_precision.md:12-14`
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md:852-856`
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (the N52 row moves to Landed; the header note)

- [ ] **Step 1: Update the README's walkthrough output by hand.** `the_readme_walkthrough_runs`
  runs the README's `gecko run` commands but never compares the JSON printed under them, so
  no test can fail first here. Run the walkthrough's precision command (step 7), or read the
  `precision` value that test prints, and paste that output into `README.md:185`.

- [ ] **Step 2: Confirm that the walkthrough still runs.**

  Run: `cargo test -p gecko-bin --no-default-features --features cyber --test cyber_sample_test -- the_readme_walkthrough_runs --test-threads=1`

  Expected: PASS. This is a smoke test: its key set and tier assertions landed in Tasks 1
  and 3.

- [ ] **Step 3: Update the prose.**
  - **`README.md:458-466`:** the example JSON shows the new fields. The text says:
    - `benign-true` verdicts are counted in `benign_true` but kept out of the denominator;
    - `human_verified` counts `user-stated` and `axiom` verdicts, and `not_human_verified`
      counts every other one, untiered included;
    - `by_entrenchment` lists the tiers present, strongest first, untiered (`null`) last.
  - **`detection_precision.md:12-14`:** the same `benign-true` wording, plus one sentence on
    the breakdown.
  - **`KNOWN-LIMITATIONS.md:852-856`:** replace the bullet. `precision` totals still count
    every visible verdict that holds, whatever its tier, and each payload splits them into
    `human_verified`, `not_human_verified` and `by_entrenchment`. Add a bullet: the detail's
    `dispositions` lists at most 100 verdicts, newest first, so many agent verdicts can push
    human ones off the list, though never out of the precision counts.

- [ ] **Step 4: Close the ledger row.**
  - Move N52 from Next up to Landed since the review, naming the design doc and its pinning
    tests:
    - `rule_precision_partitions_its_totals`;
    - `precision_separates_human_from_agent_verdicts`;
    - `a_human_revision_moves_an_agent_verdict_to_human_verified`;
    - `a_tier_row_writes_its_entrenchment_in_kebab_case`;
    - the refusal tests.
  - Update the header's "Last reconciled" note.
  - Any test count quoted comes from
    `just test-counts -p cyber-gecko -p gecko-runtime -p gecko-server -p gecko-mcp -p gecko-bin`.

- [ ] **Step 5: Run the gates and commit.**

  Run: `just pre-review && just pre-review-it`. Expected: both exit 0.

```bash
git add extensions/cyber-gecko/README.md extensions/cyber-gecko/sample-bundle/playbooks/detection_precision.md \
  docs/refactor/KNOWN-LIMITATIONS.md docs/refactor/OWED-WORK-LEDGER.md
git commit -m "docs(n52): precision breakdown in the README, limitations and ledger"
```
