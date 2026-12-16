# N52: precision broken down by entrenchment

Ledger row: **N52** in `docs/refactor/OWED-WORK-LEDGER.md`. Limitation:
`KNOWN-LIMITATIONS.md` §Cyber detection over MCP, first bullet.

## Problem

Every cyber precision surface counts each visible verdict that holds, whatever its tier:

- `detect::precision` (`extensions/cyber-gecko/src/detect/mod.rs:1562`). This serves the
  playbook import `cyber-gecko:precision`, `Database::precision`
  (`gecko-runtime/src/ops/cyber.rs:614`), `GET /cyber/precision` and MCP `cyber_precision`.
- `detect::detections`, the in-window read at `detections.rs:177-190`, which serves
  `GET /cyber/detections`.
- `detect::detection`, step 1 at `detections.rs:388-401`, which serves
  `GET /cyber/detection?id=`.

An agent's `llm`-tier `team` verdict therefore moves a rule's precision exactly as an
analyst's `user-stated` verdict does. Nothing in the payload shows the split, so Studio
cannot draw its Human-Verified / AI-Proposed distinction for precision, and an MCP agent
cannot tell that its own verdicts are what is moving the number.

## Decision (user ruling, 2026-12-16): a breakdown, no filter

Each precision payload keeps its totals unchanged and gains a per-tier breakdown and two
subtotals. No surface gains a parameter.

The user rejected the alternatives:

- **A `min_entrenchment` filter.** A floor can isolate human verdicts but not agent ones.
  A caller who omits it still sees a blended number with no sign of the skew, and it would
  add a parameter to validate on four transports.
- **Both a breakdown and a filter.** A filter is a backward-compatible addition later, if
  Stage 4 shows a need for it. See [Deferred](#deferred).

This follows the N29b pattern (`2026-12-06-n29b-cyber-detections-design.md`): the server
returns the split and Studio filters.

## Shape

One counts type serves every bucket:

```rust
/// Verdict counts and TP / (TP + FP); `benign_true` is counted but not in the denominator.
pub struct VerdictCounts {
    pub true_positives: u64,
    pub false_positives: u64,
    pub benign_true: u64,
    /// `None` when there is no true or false positive.
    pub precision: Option<f64>,
}

/// The verdicts of one entrenchment tier.
pub struct TierCounts {
    /// `None` for a verdict belief with no entrenchment.
    #[serde(default, with = "gecko_extension_api::kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>")
    )]
    pub entrenchment: Option<Entrenchment>,
    #[serde(flatten)]
    pub counts: VerdictCounts,
}
```

The breakdown appears in both payloads:

- **`RulePrecision`** (`report.rs:640`) is the `precision` field of the workbench's list
  rows and of its detail. It keeps `true_positives`, `false_positives`, `benign_true` and
  `precision`, and gains three fields:
  - `human_verified: VerdictCounts` counts the verdicts whose belief is `axiom` or
    `user-stated`, by the existing `is_human_verified` (`detect/mod.rs:881`).
  - `not_human_verified: VerdictCounts` counts every other verdict, untiered ones
    included.
  - `by_entrenchment: Vec<TierCounts>` lists only the tiers holding at least one verdict
    (benign-true counts). It runs strongest first by `Entrenchment::strength`, with
    untiered last.
- **`Precision`** (`report.rs:251`) is what the playbook import, HTTP `/cyber/precision`
  and MCP `cyber_precision` return. It gains `benign_true`, which brings it to parity with
  `RulePrecision` and resolves the mismatch the user raised. It also gains the same three
  fields. `benign_true` is counted from the rows the read already fetches; today the
  `match` arm drops them.

Both new types derive `Debug, Clone, Default` (`VerdictCounts` only), `PartialEq,
Serialize, Deserialize` and `#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]`,
as `RulePrecision` does. `Entrenchment`'s own derives are PascalCase (the semantic index's
snapshot embeds them, `kebab.rs:1-6`), so `TierCounts.entrenchment` takes the
`kebab::option` adapter and the `KebabEntrenchment` schema, exactly as `ClaimCell`
(`report.rs:481-486`) and every other `entrenchment` field in these responses do. The wire
form is `"user-stated"`, `"tool-derived"`, … or `null`, never `"UserStated"`.

`RulePrecision` loses `Copy` once it holds a `Vec<TierCounts>`. Its by-value uses
(`detections.rs:1148`, `contract_tests.rs:1016,1057`) clone or borrow.

These invariants hold on every payload and are pinned by tests:

- `human_verified` + `not_human_verified` = the totals, field by field.
- The sum of `by_entrenchment` = the totals, field by field.
- Each bucket's `precision` comes from its own counts by one shared function. That function
  is `rule_precision` / `precision_ratio`, unified into one.

**Untiered verdicts** (a hand-written or legacy belief without `entrenchment`, which
`owns entrenchment @card(0..1)` allows) count in the totals and in `not_human_verified`,
and appear as the `entrenchment: null` row of `by_entrenchment`. No write path the host
stamps produces one, because `Entrenchment::for_method` always assigns a tier, but the
schema permits it and the totals must stay explainable.

## Reads

Each of the three verdict reads adds the verdict belief's `entrenchment` to its `fetch`:
`"entrenchment": $b.entrenchment` in the two workbench reads, and
`"entrenchment": $bel.entrenchment` in `detect::precision`, which binds the belief as
`$bel`. The attribute is single-valued, so this adds no TypeDB round trips and no extra
rows. Every read parses its rows with the shared helpers: `entrenchment(row)`
(`detections.rs:884`) and `parse_verdict(row)` (`detections.rs:902`), both of which refuse
an unknown value as `DetectError::Malformed`. These helpers become `pub(crate)` in
`detect/mod.rs` (or move there). `detect::precision` uses them too, so its `_ => {}` arm
(`detect/mod.rs:1603`), which silently drops an unknown or missing verdict, is replaced by
the same refusal the workbench gives. In `detect::detection`, the tier is read in step 1 so precision still
covers every verdict in the window, not only the 100 that `enrich` keeps.

`detections.rs` keeps its per-belief dedupe (`verdicts` keyed by `belief_id`, and `held`
in the detail). A belief has one tier, so the dedupe and the tier commute.

A bucketing function in `detect/mod.rs` builds the counts. It takes
`(DetectionVerdict, Option<Entrenchment>)` pairs and returns the totals, the two subtotals
and the tier list. `precision` uses it, and so do both workbench reads.

## Surfaces

- **Playbook bridge:** the `precision` output gains the fields. The arguments and S3 scope
  are unchanged. The guest needs no change, because the call goes through
  `gecko.callExtension`.
- **Runtime:** `PrecisionOutcome`, `DetectionsOutcome` and `DetectionOutcome` gain the
  fields through the flattened reports. No `*Opts` change.
- **HTTP:** the three routes' response schemas change, so `just openapi` regenerates
  `gecko-server/openapi.json`. Query types are unchanged. `VerdictCounts` and
  `TierCounts` become named components. Three places change with them:
  - `cyber_gecko::detect` exports both types, and `gecko-runtime/src/lib.rs`'s
    `#[cfg(feature = "cyber")]` block re-exports them, because `gecko-server` depends only
    on `gecko-runtime`.
  - `contract_tests.rs` registers fixtures for both. The `TierCounts` fixtures cover a
    named tier and `null`, as `every_response_schema_has_a_fixture` requires.
  - The `RulePrecision` and `PrecisionOutcome` fixtures gain the new fields.
- **MCP:** the `cyber_precision` result gains the fields, and the tool description says it
  separates human-verified verdicts. The 1 MiB cap is not a concern, because a tier list
  holds at most 6 rows.

No schema, invariant or S1–S5 tier changes. Visibility is unchanged: the breakdown splits
only verdicts the actor can already see.

## Docs

- `KNOWN-LIMITATIONS.md` §Cyber detection over MCP: rewrite the first bullet. Totals still
  count every tier, and the breakdown separates them.
- `extensions/cyber-gecko/README.md`:
  - the `precision` reference section, with a new example JSON;
  - walkthrough step 7's output, updated by hand: `the_readme_walkthrough_runs` runs the
    README's commands but does not compare their printed JSON;
  - the `benign-true` prose at `README.md:464-465`: it is counted separately and kept out
    of the denominator, no longer "counted as neither".
- `extensions/cyber-gecko/sample-bundle/playbooks/detection_precision.md:14`: the same
  `benign-true` wording, and one sentence on the breakdown.
- The ledger closes the row in this item's PR.

## Tests (each watched failing first)

- **Unit tests** (`detect/mod.rs`), on the bucketing function:
  - mixed tiers produce the documented subtotals and tier order;
  - an untiered verdict lands in `not_human_verified` and the `null` row;
  - a tier with only benign-true appears in the list with `precision: null`;
  - no verdicts give empty buckets.
- **`detect::precision` through `ScriptedReader`** (`detect/testing.rs`):
  - rows with `benign-true` and an untiered verdict give the documented buckets;
  - a row with an unknown verdict, or an unknown tier, is refused as `Malformed`.
- **Wire shape:**
  - a `report.rs` test pins `TierCounts` serializing `"user-stated"` and `null`;
  - `precision_without_positives_is_null` (`report.rs:363-376`), which compares the
    exact JSON, gains the new fields;
  - `contract_tests::optional_kebab_enums_keep_their_wire_shape` gains
    `TierCounts.entrenchment`.
- **A proptest:** over random `(verdict, tier)` lists, both partition invariants hold and
  the totals equal today's counts.
- **Runtime** (`gecko-runtime/tests/cyber_test.rs`, live TypeDB). Write one `user-stated`
  TP, one `llm` FP and one `llm` benign-true on a rule, then check that `precision`, `cyber_detections` and
  `cyber_detection` each report:
  - totals of 0.5, with `benign_true` 1;
  - `human_verified` of 1.0;
  - `not_human_verified` of 0.0;
  - two tier rows, `user-stated` first.
- **HTTP** (`gecko-server/tests/cyber_test.rs`) and **MCP**
  (`gecko-mcp/tests/cyber_stdio_test.rs`): the precision route and tool return the new
  fields; the MCP tool can write only `llm` or `tool-derived`, so its human verdict is
  seeded by the runtime.
- **`cyber_sample_test.rs`:** the key-set assertion at `:300` and the walkthrough output
  gain the new keys.

## Deferred

- **The verdict list can crowd out human verdicts.** `GET /cyber/detection?id=` lists at
  most `MAX_DISPOSITIONS` (100) verdicts, newest first. More than 100 agent verdicts in a
  window can push the human ones out of the list, though not out of the precision counts.
  An optional tier filter on that list is a backward-compatible addition if Stage 4 shows a
  need. This goes in `KNOWN-LIMITATIONS.md`, not in a new ledger row.
