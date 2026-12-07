# N29b: cyber Detection Rules workbench reads

**Ledger item:** N29b (`docs/refactor/OWED-WORK-LEDGER.md`). **Branch:**
`n29b-cyber-detections`. **Builds on:**
[`2026-12-06-n29a-cyber-matrix-design.md`](./2026-12-06-n29a-cyber-matrix-design.md)
(`BitemporalPoint`, `basis`, claim strength, the `200`-with-notes rule),
[`2026-12-05-n29-pre-cyber-visibility-design.md`](./2026-12-05-n29-pre-cyber-visibility-design.md)
(visibility rule, telemetry evaluator) and
[`2026-12-03-knowledge-read-models-design.md`](./2026-12-03-knowledge-read-models-design.md)
(N27 concept reads). **Consumer:** Studio's Detection Rules Workbench
(`2026-11-28-gecko-studio-cyber-wireframe-spec.md` §6).

## Intent

Studio's workbench is the detection engineer's daily screen: a filterable list of rules
on the left, and one rule in full on the right. That view shows its documentation, the
ATT&CK techniques it is mapped to (and whether by a human or an agent), the telemetry each
mapping needs per platform with what is missing, the alert verdicts recorded against it
and its trailing precision. No read returns this today: `precision` has no `benign_true`
count and no history, `blinded` lists only blind claims, and `GET /concept` carries
`linked_beliefs` that ignore the bitemporal point.

N29b adds two read-only routes that serve the screen from one snapshot, at the same
bitemporal point as the matrix.

## Goals

1. `GET /api/v0/db/{db}/cyber/detections`: every detection rule (membership below), each
   with a slim doc row, its rule status, a claim summary and its precision over the window.
   Query: `?window=`, `?as_of=`, `?known_at=`, and `?view_as=` through `ReadDb`.
2. `GET /api/v0/db/{db}/cyber/detection?id=`: one rule in full: its OKF doc, active claims,
   ended claims, per-(technique, platform) telemetry checklists, verdicts in the window and
   precision. Same query parameters plus `id`.
3. Both state their `basis` (what moved in time and what is current), as N29a does.
4. `BitemporalPoint` gains the helpers both reads need, so two-axis TQL stays single-sourced.

## Non-goals

- No schema change, no new stored function, no MCP tool, no write route. Promotion stays
  claim + retract (N29-pre).
- No change to the playbook-facing `precision` host import or its `Precision` JSON.
- No paging of `/cyber/detections` (see *Limits*). No cursor over verdicts.
- No server-side filtering by UI state. Studio filters the list client-side.
- No history of documents, ATT&CK or sensors: only claims and verdicts move in time.

## Anti-goals

- A playbook, or a STIX object labelled `detection`, listed as a detection rule *because of
  its tag*. (Any concept that is actually claimed or judged is listed; see membership.)
- A retired rule vanishing while its claims or verdicts still exist.
- A historical view that shows anything recorded after `known_at`: a claim, a verdict, a
  `rests-on` link, or a retraction.
- Precision computed over the capped verdict slice instead of the whole window.
- An unmapped rule that looks like a claimed rule with no ATT&CK analytic.
- Any ordering that depends on TypeDB row order.

## Approaches

- **A. Host-side composition in cyber-gecko, doc read in gecko-runtime, one snapshot
  (chosen).** `cyber-gecko::detect` builds both reads from batched reads over
  `&dyn GraphReader`. `gecko-runtime` opens one `TransactionReader`, reads the slim OKF
  doc through a new internal helper, and runs the cyber read on the same reader.
- **B. Stitch existing ops** (`concept` + `precision` + `blinded`). Rejected: separate
  snapshots, `linked_beliefs` ignores `known_at` and duplicates the claims, and `blinded`
  only lists blind claims.
- **C. Stored TypeQL functions.** Rejected for the reason N29a gave: a schema migration,
  and they would still need the actor and time passed in.

The user agreed A was the only sensible way. For list membership the user picked the
revised union below over "tag only" (retired rules lose their tag) and "claims only"
(hides unmapped rules). For verdicts the user picked "window-scoped, capped, with an exact
total" over a cursor.

## Design

### Constraints carried in

- `cyber-gecko` may not depend on `gecko-engine`, `typedb-driver` or `mem-gecko`
  (`scripts/check-extension-deps.sh`). Detection queries live in `cyber-gecko::detect`,
  unit-tested with `ScriptedReader`; the doc read and snapshot live in
  `gecko-runtime/src/ops/cyber.rs`.
- Visibility uses `visible_to_actor` (team, shared, or owned) and never creates an `agent`.
- Reads on the one `TransactionReader` run sequentially, never `try_join!`.
- One `now` per request: it feeds `BitemporalPoint::resolve`, `is_stale` and the window.
- Errors go through `Database::detect_read_error` (`STORAGE_ERROR` / `TYPEDB_UNREACHABLE`
  stay typed). Inputs (`id`, `window`) are validated before any handle is opened.
- Both routes: `ReadDb` (takes `view_as`), `CyberEnabled` (`403 FEATURE_DISABLED`), never
  assemble extensions, `openapi.json` regenerated, wire-conformance fixtures added. Query
  structs follow `MatrixQuery` (no `view_as`, no `deny_unknown_fields`).
- OKF fields are read through `ConceptAttrs`, so pre-O2/O7 core schemas still work.

### `BitemporalPoint` additions (`gecko-extension-api`)

- `valid_at() -> DateTime` (the `now` of `Present`).
- `recorded_at() -> Option<DateTime>` (`Some` only for `AsRecorded`).
- `recorded_by_clause(var)`: belief `var` has a `belief-validity` row this point can see
  (any row for `Present`/`AsOf`; `recorded-from <= $pt_tt` for `AsRecorded`), never a
  zero-width row (`recorded-to == recorded-from`). That keeps legacy L5 beliefs (raw-written
  `retracted`/`superseded` with no ending edge, backfilled as zero-width) out of every
  list, as `KNOWN-LIMITATIONS.md` already states for the mem reads.
- `held_in_window_clause(var, cut_var)`: the inlined `belief-validity` window (the bodies of
  `holds-at` / `held-as-of`) plus `$vf >= $cut`, binding the interval's `valid-from`, so
  holding and the window are checked in one pass with no per-belief check-function call
  (`TYPEDB-NOTES.md`, the ~3× scan cost).

Parameter names stay `pt_vt` / `pt_tt`; the window cutoff is `$cut`.

### Time words

- A belief **exists at the point** when `recorded_by_clause` matches and some visible row
  has `valid-from <= valid_at`.
- It **holds** at the point under `holds_clause`.
- It is **ended** when it exists and does not hold.
- A verdict's **time** is the `valid-from` of the holding interval (`disposition` leaves
  `valid_from` unset, so the writer stamps the write time). There is no alert timestamp.
- **Window:** `[valid_at - window, valid_at]`, cutoff computed with checked chrono
  subtraction; an unrepresentable cutoff is `400 INVALID_INPUT` on `window`. `window` is
  validated by `PrecisionWindow` (`1..=MAX_WINDOW_SECONDS`), never clamped: `?window=0` is
  `400 INVALID_INPUT`, and only an absent `window` takes the default. Default
  `DEFAULT_WINDOW_SECONDS = 604_800` (7 days), one constant for both routes, echoed as
  `window_seconds`.

Under `AsRecorded`, nothing derived from current-only state may leak: an ended claim's
reason comes from the rows recorded by `recorded_at` (a row whose `recorded-to` is after
`recorded_at` reads as open), not from the current `belief-state`.

### List membership (`/cyber/detections`)

Computed in Rust as the union of focused reads, not one TypeQL `or`:

1. **Tagged rules:** `$c isa! concept` (excludes `cyber-object` and other subtypes) with tag
   `detection`, no `engine`, and `concept-type` not `playbook`. Documentation-only rules
   with fenced Sigma/KQL/SPL blocks stay in (no filter on `code-block`).
2. **Claimed or judged:** the logic of any visible `technique-detection` or
   `alert-disposition` belief that exists at the point.

The type filter applies to rule 1 only. Rule 2 takes any `concept` (a playbook, an
`attack-pattern`, any subtype), because `claim` and `disposition` accept any concept and a
claimed rule must never vanish from the workbench while the matrix counts it. The detail
route agrees: any `concept` id answers `200`. A concept the actor can see only through
another actor's private belief, and which lacks the tag, is not listed. Rows are then read slim (the `ConceptRow` fields via
`ConceptAttrs`, no body or code blocks) for the union. A retired rule keeps only
`concept-id`, containment and `retired-at`, so its row has its `bundles`, `entity_type`
and `retired_at`, and no title or tags.

Sorted by `concept_id` ascending. A concept whose only link is a retracted verdict stays
listed, and its detail shows no verdicts and `precision.precision: null`; this is stated in
`KNOWN-LIMITATIONS.md` so it does not look like a bug.

### Rule status

A closed kebab-case enum of its own:

- `unmapped`: no claim holds at the point.
- otherwise N29a's roll-up over the evaluation platforms (the declared platforms) and the
  rule's holding claims on live techniques: any blind ⇒ `blind`, else any covered ⇒
  `covered`, else `unassessed`.

Claims on dead techniques (revoked, deprecated or `retired-at`; checked as
`revoked != Some(true)`, never `is_some()`) contribute `unassessed` and are listed with
`retired_attack_id` and `replaced_by` (via `live_replacements`).

### `/cyber/detections` outcome

```text
DetectionsOutcome {
  database, actor, basis: DetectionBasis, window_seconds,
  as_of: Option<DateTime>, known_at: Option<DateTime>,   // echoed as given
  declared_platforms: [string],
  rules: [DetectionRow {
    row: ConceptRow,                 // slim doc fields, flattened
    status: RuleStatus,
    techniques: [{ concept_id, attack_id: Option }],  // holding claims, dedup, by concept id
    claim_count,                     // holding claim beliefs
    strongest: Option<RuleClaimCell>,  // N29a's strength order
    human_verified: bool,
    precision: RulePrecision,
  }],
  notes: [string],
}
RuleClaimCell { belief_id, technique: concept id, entrenchment, confidence }
                                     // N29a's ClaimCell without the redundant logic_id
RulePrecision { true_positives, false_positives, benign_true, precision: Option<f64> }
DetectionBasis { claims: ClaimsBasis, verdicts: ClaimsBasis,
                 documents: Current, attack: Current, sensors: Current }
```

Precision for every row comes from **one** batched read of visible verdicts holding in the
window (`held_in_window_clause`), deduplicated by (logic, belief id) in Rust. No per-rule
query. The telemetry evaluator runs once over the deduplicated (live technique, declared
platform) pairs of all holding claims.

### `/cyber/detection?id=` outcome

```text
DetectionOutcome {
  database, actor, basis, window_seconds, as_of, known_at, declared_platforms,
  rule: ConceptDoc,          // the N27 doc without linked_beliefs, database or actor
  status: RuleStatus,
  claims: [ActiveClaim],     // holding at the point
  ended_claims: [EndedClaim], ended_claims_total, ended_claims_truncated,
  telemetry: [TechniqueTelemetry],
  precision: RulePrecision,
  dispositions: [Disposition], dispositions_total, dispositions_truncated,
  notes,
}
ActiveClaim { belief_id, technique: TechniqueRef, entrenchment, confidence,
              visibility, owners, method: Option<DerivationMethod>, run_id: Option,
              valid_from }
EndedClaim  { belief_id, technique: TechniqueRef, entrenchment, confidence,
              visibility, owners, run_id: Option, valid_from, valid_to: Option,
              reason: EndReason, ended_recorded_at: Option }
EndReason   = retracted | superseded | expired
TechniqueRef { concept_id, attack_id: Option, name: Option, live: bool,
               retired_attack_id: Option,
               replaced_by: Option<String> }  // the live replacement's ATT&CK id, as
                                               // RetiredTechnique and live_replacements
TechniqueTelemetry { technique: concept id, platforms: [{ platform, status,
               analytics: [{ analytic: Option, concept_id, status, requirements: [RequirementCheck
               with sensors as { concept_id, title }] }] }] }
Disposition { belief_id, verdict, at /* valid-from */, entrenchment, visibility,
              owners, run_id: Option, rests_on: [belief id] }
```

- **Lookup order.** Validate `id`; open the snapshot; read the concept. Missing, or not a
  `concept` (e.g. a `memory-item`) ⇒ `404 NOT_FOUND`. An existing concept, live or retired,
  with nothing attached ⇒ `200`, status `unmapped`, empty lists, zero counts and
  `precision.precision: null`.
- **The doc.** Split an internal `concept_doc_on(&reader, attrs, id, now)` out of
  `Database::concept()` that reads the document only: no `belief_tier_surface`, no
  `linked_beliefs`, no envelope fields. `Database::concept()` calls it and keeps its
  behaviour, and `ConceptDetail` keeps its exact field order so `GET /concept`'s committed
  OpenAPI schema does not change. It is a named field (`rule`), not flattened, so the contract tests'
  `unevaluatedProperties: false` and non-nullable checks hold.
- **Claims.** Active and ended are separate types, so an active claim cannot carry an end.
  `method` is read through an optional subquery (evidence-less claims have no
  `derivation`); never an inner join. Active sorted by N29a's claim order (strength, then
  confidence, `None` last) tie-broken by technique concept id, then belief id. Ended sorted
  by `ended_recorded_at` desc (`None`, i.e. expired, last), then `valid_to` desc (`None`
  last), then belief id desc; capped at 100 with exact total.
- **Why a claim ended.** `belief-validity` rows cannot tell the reasons apart (a
  retraction and a correction both only close `recorded-to`; a world-change supersession
  looks like a written `valid-to`). The reason comes from the `retraction` and
  `supersession` relations, each counted only with `created-at <= $pt_tt` under
  `AsRecorded` (any, otherwise). Precedence matches `GET /memory/diff`'s
  `removed_cause` (`mem-gecko/src/reads/diff.rs`): the earliest such edge wins,
  `superseded` on a tie, else `expired`. `ended_recorded_at` is that edge's `created-at`
  (`None` for `expired`). `valid_to` is the world-time end of the claim's **reference
  row**: among the rows open at the point (no `recorded-to`, or `recorded-to >
  recorded_at`; zero-width rows dropped), the one with `valid-from <= valid_at`, then the
  largest `valid-from`, then the largest `recorded-from`; with none open, the visible row
  with the largest `recorded-from`. `valid_from` comes from the same row. On a retracted or
  corrected claim it is the world-time end the claim had planned (`None` if open), while
  `ended_recorded_at` is when it was withdrawn. Under `AsOf`, `ended_recorded_at` may be after `valid_at`: `AsOf` is current
  knowledge, so a claim retracted today never held. *(Builder's-check answers; author's
  call.)*
- **Telemetry.** Deduplicate (live technique, declared platform) pairs across claims
  before calling `telemetry::telemetry`; one checklist per pair, not per claim. Sensors in
  a requirement carry their title (already fetched as `LiveSensor.title`). Dead techniques
  get no checklist. Sorted by technique concept id, then platform; analytics and
  requirements keep the evaluator's order.
- **Verdicts (two-step).** Step 1: all visible verdicts holding in the window
  (belief id, verdict, `valid-from`), deduplicated by belief id; counts and precision
  computed here over the whole set; sorted by (`valid-from` desc, belief id desc); keep
  the first `MAX_DISPOSITIONS = 100`. Step 2: enrichment (entrenchment, visibility, owners,
  `run_id`, `rests_on`) only for the kept ids. `rests_on` lists only assumptions visible to
  the actor and, under `AsRecorded`, links with `created-at <= $pt_tt`.
  `dispositions_total` = TP + FP + benign_true; `truncated` when total > 100.
- **Precision under history.** TP / (TP + FP), `null` with no positives; `benign_true`
  counted separately and excluded from the denominator. Holding and window both follow
  the point: `Present` and `AsOf` use the current rows at `valid_at`; `AsRecorded` uses
  the rows recorded by `recorded_at`.
- **No sensor file or no ATT&CK data:** `200`, `declared_platforms: []`, claimed rules
  `unassessed`, and a note (N29a's matrix rule, not `require_judgeable`).

### Limits (recorded in `KNOWN-LIMITATIONS.md`)

- `/cyber/detections` is unpaged; it is bounded by the rule count in the database.
- Verdicts carry the time they were recorded, not the alert time.
- The verdict list holds only verdicts holding in the window; a retracted or corrected
  verdict drops out of both the list and precision. Older verdicts need a wider window.
- At a past point, documents, ATT&CK and sensors are current (the `basis` says so).

## Tests (by what they pin)

- `bitemporal::tests`: `valid_at`, `recorded_at`, both new clauses for all three variants.
- `cyber-gecko` (`ScriptedReader`): ended-claim reason (earliest edge, supersession on a
  tie, expiry) and reference-row `valid_to`; a zero-width L5 row is in no list; membership excludes playbooks and STIX objects and
  keeps a retired claimed rule; status `unmapped` vs `unassessed`; telemetry dedup across
  two claims on one technique; verdict cap with exact total and precision over all;
  `benign_true` excluded from the denominator; deterministic orders.
- `gecko-runtime` (live TypeDB, `--test-threads=1`): one snapshot for doc and cyber parts;
  `known_at` before a claim hides it from both lists and membership; `known_at` between a
  claim and its retraction shows it active; a `rests-on` created after `known_at` is
  hidden; a retired rule with a retracted claim is listed with `retired_at`; a concept with
  nothing attached is `200`; a `memory-item` id is `404`; no sensor file is `200` with a
  note; precision at `as_of` counts the window ending there.
- `gecko-server`: `view_as` accepted and named, `CyberEnabled` gate, `window=0` and other
  bad `window` `400` on both routes, `as_of`/`known_at` echoed,
  unknown `id` `404`, drift and wire-conformance tests.

## Left to the builder

Exact Rust names and module split (`detect/detections.rs` suggested), the TQL text of each
batched read, whether `owners`/`run_id` reuse an existing `mem-gecko`-free helper in
`cyber-gecko` or a new one, and the wording of notes.
