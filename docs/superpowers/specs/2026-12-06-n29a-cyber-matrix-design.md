# N29a: cyber sensors, ATT&CK matrix and Navigator export

**Ledger item:** N29a (`docs/refactor/OWED-WORK-LEDGER.md`). **Branch:**
`n29a-cyber-sensors-matrix`. **Builds on:**
[`2026-12-05-n29-pre-cyber-visibility-design.md`](./2026-12-05-n29-pre-cyber-visibility-design.md)
(visibility rule, telemetry evaluator) and
[`2026-12-03-gecko-server-design.md`](./2026-12-03-gecko-server-design.md) (routes, extractors,
OpenAPI registry). **Consumer:** Studio's ATT&CK Coverage Matrix and the sensors panel
(`2026-11-28-gecko-studio-cyber-wireframe-spec.md` §5 and the remediation screen).

## Intent

Studio's cyber home screen is a live ATT&CK matrix. Each cell shows two things: whether the
technique is detected, and if so whether that detection is trusted. A human-verified rule
and an AI-proposed one must never look alike. The screen also offers a threat-group overlay,
a platform filter, a history snapshot (`as_of`, `known_at`) and a Navigator export. Next to
it, the remediation screen lists the sensors a sensor file declared. No read today returns
any of this. `coverage_gaps` lists only gaps, `blinded` lists only blind and unassessed
claims, and neither carries claim strength, tactic order or an overlay.

N29a adds three read-only routes that serve those screens from one host-side composition. It
also adds the shared bitemporal point that N29b reuses.

## Goals

1. `GET /api/v0/db/{db}/cyber/sensors`: declared platforms, live sensors, stale fallback
   components. `PlainDb`, with no `view_as` and no query parameters.
2. `GET /api/v0/db/{db}/cyber/matrix`: ordered live tactics; every live technique and
   sub-technique once, with status, claims, strength and overlay match; counts per tactic
   and deduplicated totals. Filters: `?platform=`, `?overlay=`, `?as_of=`, `?known_at=`, and
   `?view_as=` through `ReadDb`.
3. `GET /api/v0/db/{db}/cyber/matrix/navigator`: the same matrix rendered as an ATT&CK
   Navigator layer (format 4.5), with the same filters. One response shape per route.
4. A shared `BitemporalPoint` in `gecko-extension-api` that resolves `(as_of, known_at, now)`
   so the `known_at`-only case cannot be mis-resolved.
5. An opt-in latency check of the matrix on Enterprise ATT&CK 20.1.
6. STIX ingest stops trusting stale relationships, so the overlay agrees with MITRE (see
   *STIX ingest: stale relationships*).
7. Carried from N29-pre: rename `telemetry::tests::no_pairs_reads_only_the_analytics` to
   `no_pairs_reads_nothing`.

## Non-goals

- N29a is not read-only: it also changes STIX ingest (goal 6). The user chose to fold that
  in rather than ship a known-wrong overlay; it is the builder's process call to keep it in
  this PR rather than a separate pre-PR.
- No schema change and no new stored TypeQL function. Everything is composed host-side from
  batched reads, as N29-pre did.
- No history for ATT&CK objects or sensors. Only claims move in time (see *Historical
  reads*).
- No MCP tools for these reads. HTTP and `gecko-runtime` only.
- No server-side filtering by UI state (`status`, `source`, `q`, `selected` in the
  wireframe URL). Studio filters client-side, so its count pills stay correct.
- No change to `mem-gecko`'s own `as_of`/`known_at` resolution in `reads/list.rs`. It is
  correct already; moving it onto `BitemporalPoint` is a later cleanup.
- No new crates. There is no STIX or Navigator dependency: the Navigator layer is a small set
  of hand-written types, and the STIX adapter keeps its own parsing.

## Anti-goals

- A past-date matrix that reads as if past sensors had been evaluated. Every matrix and layer
  states what moved in time and what is current.
- A cell whose human-vs-AI reading depends on TypeDB row order.
- Summed per-tactic counts presented as totals. A technique in three tactics is one
  technique.
- An overlay that silently drops a direct match because a software match also exists, or
  the reverse.

## Approaches

- **A. Host-side composition in cyber-gecko (chosen).** A new `detect/matrix.rs` makes a few
  batched reads: live tactics, techniques and sub-techniques, the stored matrix's tactic
  order, every visible claim at the point, and the overlay's `uses` links. It runs the
  N29-pre evaluator over the claimed (technique, platform) pairs only. `gecko-runtime` runs
  it on one `TransactionReader` snapshot. The Navigator layer is rendered from that result.
- **B. New stored TypeQL functions.** Rejected: a schema migration, and they would still need
  the actor and time passed in. N29-pre moved blindness out of stored functions for exactly
  this reason.
- **C. Compose from `coverage_gaps` + `blinded` in `gecko-runtime`.** Rejected: two reads,
  neither carries strength or tactic order, and `blinded` lists only blind and unassessed
  claims.

The user picked A. On the overlay, the user picked returning both scopes (direct and via
software) with each match marked, so Studio can default to MITRE's direct-only view and widen
it client-side.

## Design

### The bitemporal point (`gecko-extension-api`)

```rust
pub enum BitemporalPoint {
    /// Neither parameter: `holds-at($b, $now)`.
    Present { now: DateTime<Utc> },
    /// `?as_of=` alone: `holds-at($b, $vt)`, believed now to hold at `valid_at`.
    AsOf { valid_at: DateTime<Utc> },
    /// `held-as-of($b, $vt, $tt)`: as recorded at `recorded_at`, held at `valid_at`.
    AsRecorded { valid_at: DateTime<Utc>, recorded_at: DateTime<Utc> },
}
impl BitemporalPoint {
    pub fn resolve(as_of: Option<DateTime<Utc>>, known_at: Option<DateTime<Utc>>,
                   now: DateTime<Utc>) -> Self;
    /// The TQL predicate on `var`, with its parameters, for a parameterized read.
    pub fn holds_clause(&self, var: &str) -> (String, Vec<(&'static str, GraphValue)>);
}
```

The resolution follows `mem-gecko`'s four cases exactly:

| as_of | known_at | Resolves to |
|---|---|---|
| none | none | `Present { now }` |
| vt | none | `AsOf { valid_at: vt }` |
| vt | kt | `AsRecorded { vt, kt }` |
| none | kt | `AsRecorded { kt, kt }`, never `now` |

It sits beside `visible_to_actor`, because cyber-gecko cannot depend on mem-gecko
(`scripts/check-extension-deps.sh`). Parameter names must not collide with the read's other
`given` parameters; the builder picks names (e.g. `pt_vt`, `pt_tt`).

`basis.claims` comes from the variant, never from comparing timestamps, so an explicit
`?as_of=` equal to now is still `as-of`.

### Historical reads: what moves in time

Only beliefs carry history. ATT&CK objects and sensors are overwritten by each sync
(`synced-at` holds only the last sync), and a concept a sync drops is deleted unless a belief
references it. A matrix at a past point is therefore **past claims judged against current
ATT&CK and current sensors**. Every matrix outcome and Navigator layer carries:

```text
basis: { claims: "current" | "as-of" | "as-recorded", attack: "current", sensors: "current" }
```

The values are closed kebab-case enums. `claims` is `current` when neither parameter is set,
`as-of` for `AsOf`, and `as-recorded` for `AsRecorded`: an exhaustive match. Studio uses it
for the history banner ("claims as of T, judged against current ATT&CK and current
sensors"). `KNOWN-LIMITATIONS.md` records this.

**A visible holding claim on a technique that is not live now** (revoked, deprecated, or
`retired-at`) has no cell. Instead of vanishing, it is counted in
`totals.claims_on_retired_techniques` and listed in `retired_claims` (logic concept id,
technique concept id, retired attack-id if any). The same holds in the present.
Both count claim beliefs, not (logic, technique) pairs: each `retired_claims` entry also
carries its `belief_id`, and two beliefs on one pair are two entries.

### Claims and strength

The matrix reads **every** visible claim holding at the point, without keying by (logic,
technique). Visibility uses `visible_to_actor` (team, shared, or owned) and never creates an
`agent` node. Each claim yields:

```text
ClaimCell { belief_id, logic_id, entrenchment: Option<Entrenchment>, confidence: Option<f64> }
```

`entrenchment` is serialized kebab-case (`kebab::option` + `KebabEntrenchment` in the
schema). Per technique:

- `claims`: all of them, sorted by strength, then higher confidence (`None` last), then logic
  id, then belief id. That is the order `strongest` uses, so `strongest` is always
  `claims[0]`.
- `rule_count`: distinct `logic_id`s.
- `strongest`: the claim with the highest `Entrenchment::strength()`, `None` ranking below
  `llm`. Ties go to the higher confidence (`None` below any value), then the smaller logic
  id, then the smaller belief id. It is the first entry of `claims`.
- `human_verified: bool`: true when any claim's entrenchment is `user-stated` or `axiom`.
  The wireframe's "AI-Proposed only" is `!human_verified && rule_count > 0`. Studio may draw
  `tool-derived` as it likes from `strongest`.

Strength never affects status. `derivation-method` is not read (ledger decision: an
evidence-less claim has none).

### Status

A technique is **undetected** when no visible claim holds on it at the point. Otherwise its
status rolls up over the **evaluation platforms**, using the N29-pre evaluator
(`telemetry::telemetry`) over (technique concept id, platform) pairs for the claimed live
techniques only:

- any platform blind ⇒ `blind`;
- else any covered ⇒ `covered`;
- else `unassessed`, which includes an empty set of evaluation platforms.

The evaluation platforms are the declared platforms (the union over live
`monitored-environment`s), narrowed to `?platform=` when given. Each claimed cell also lists
`platforms: [{ platform, status }]` over the evaluation platforms, so Studio can show the
per-platform picture. The analytic checklists stay with N29b and the drill-down; the matrix
does not carry them, which keeps the response small.

The evaluator is never called for unclaimed techniques. 20.1 has about 700 techniques × 5
platforms, and those pairs are never needed for the grid.

### Tactic order, techniques and sub-techniques

- **Matrices.** Live `cyber-object`s with `concept-type == "x-mitre-matrix"`. Their raw STIX
  is a JSON *string* under `stix-object` inside `metadata-json`; parse it, and read
  `tactic_refs` (STIX ids) and `external_references[*].external_id` (e.g.
  `enterprise-attack`). Map each ref to a live tactic by `stix-id`. With several live
  matrices, order the matrices by external id (then concept id) and concatenate their tactic
  orders, keeping each tactic's first position.
- **Fallback.** A live tactic in no matrix follows, ordered by attack-id; one without an
  attack-id goes last, by concept id. A tactic with no attack-id is **not** an error here
  (unlike `coverage_gaps`); its `attack_id` is `null`.
- **Empty tactics** are listed with zero counts, since the matrix shows every ATT&CK column.
- **Cells are flat and listed once.** `techniques: [Cell]` holds every live technique and
  sub-technique once, with `tactics: [tactic attack-id or concept id]`,
  `parent: Option<concept id>` and `sub_techniques: [concept id]`. Each tactic carries
  `rows: [{ technique, sub_techniques }]` in display order (by attack-id, then attack-id-less
  ones by concept id). A row's `technique` is a top-level technique in that tactic, and its
  `sub_techniques` are its live sub-techniques that are themselves in that tactic, by
  attack-id. A sub-technique whose parent is not live, or not in that tactic, gets a row of
  its own with no sub-techniques. Every cell in a column therefore appears exactly once in
  its rows, so Studio cannot show it twice or not at all.
- **A live technique with no live tactic** is in `techniques` with `tactics: []` and counts in
  `totals`. It appears in no column.
- **`?platform=` narrows the technique universe too.** With a platform set, only techniques
  whose `attack-pattern` `platform`s include it are cells (sub-techniques by their own
  platforms), and the counts follow. Without it, every live technique is a cell. This
  matches Navigator's platform filter and keeps a macOS-only claim from showing as
  unassessed under Windows.

### Counts

Per tactic: `{ live, covered, blind, unassessed, undetected }` over the techniques in that
column, sub-techniques included. `totals` has the same fields **deduplicated over cells**,
plus `claims_on_retired_techniques`. The wireframe's raw counts come straight from these.
There are no percentages.

### Overlay (`?overlay=`)

- **Identifier.** A STIX id (contains `--`) is matched on `stix-id`; anything else is matched
  on `attack-id` (e.g. `G0016`). Both are unique on `cyber-object`. When an ATT&CK id misses
  `attack-id`, it is looked up on `retired-attack-id`, where ingest keeps a revoked or
  deprecated object's id. That id is not unique, so every match is read, as `claim` does for
  retired techniques. A hit is the `400` below, naming each match and its replacement.
- **Valid types:** `intrusion-set`, `campaign`, `threat-actor`, `malware`, `tool`, which are
  the players of `uses:user`. An unknown id is `404 NOT_FOUND`. A known object of another
  type is `400 INVALID_INPUT` on `overlay`. A revoked, deprecated or retired object is
  `400 INVALID_INPUT` naming why (and its replacement, if a `revoked-by` link exists).
- **Matching.** It **marks** cells and filters nothing. A cell gets
  `overlay: Option<{ direct: bool, via_software: bool }>`, where both flags may be true:
  - `direct`: `uses (user: overlay, used: technique)`, with the technique live.
  - `via_software`: only when the overlay is an intrusion-set, campaign or threat-actor:
    `uses (user: overlay, used: $sw)` with `$sw` a **live** malware or tool, and
    `uses (user: $sw, used: technique)` with the technique live. A malware or tool overlay
    gets direct matches only, since malware and tool play both `uses` roles.
- **Summary.** `overlay: { concept_id, stix_id, attack_id, name, type, direct: Counts,
  any: Counts }`, where `Counts = { techniques, covered, blind, unassessed, undetected }`
  over cells, deduplicated, and `any` = direct ∪ via software. Studio's strip uses `direct`
  by default.

### STIX ingest: stale relationships

Today `to_okf` (`stix/mod.rs`, the `for sro in sros` loop) never reads `revoked` or
`x_mitre_deprecated` on a relationship, so every SRO in the bundle becomes a live relation,
and Enterprise 20.1 itself ships deprecated and revoked `uses` SROs. Also, `cyber_post_sync`
only inserts the non-replaced relations (under `not { … }` guards), so a link MITRE drops in
a later release survives every re-sync. The user chose to fix both in N29a:

1. **Skip stale SROs of every type.** An SRO with `revoked: true` or
   `x_mitre_deprecated: true` is neither a typed relation nor a generic concept-link. This
   fixes fresh syncs for every relation type, and N30's neighborhood benefits too.
2. **Make re-sync remove dropped `uses` links by diffing, not by rewriting.** The sources
   in scope are **every concept in the bundle whose subtype plays `uses:user`**
   (intrusion-set, threat-actor, campaign, malware, tool), not only those named by a `uses`
   SRO in the new bundle. Otherwise a group that loses its last link would keep its old one,
   which is the reason `StixRelations` already tracks `techniques` and `revocable` over every
   in-bundle concept. For those sources the existing (source, target) pairs are read, then only the
   pairs absent from the bundle are deleted and only the missing ones inserted. Blanket
   delete-and-reinsert is rejected: 20.1 has about 19,000 `uses` rows, and rewriting them
   would turn today's ~2 s re-sync into tens of seconds and risk TypeDB's 300 s transaction
   limit. The diff runs in the sync's transaction. Today `sync_bundle`
   (`core/gecko-engine/src/syncer/bundle.rs`) takes `extension_writes: &[GraphWrite]` built
   before the transaction opens (`gecko-runtime/src/ops/sync.rs`, `sync_stix`), so there is
   no seam that can read first. **gecko-engine gains one:** a variant of `sync_bundle` that
   takes a hook run inside the write transaction, which may read and then return further
   writes. `sync_bundle` stays as a wrapper with no hook, so its callers do not change. The
   hook's exact shape, and how the existing pairs are read (one batched read or per source),
   are the builder's call.
3. **Gate:** the opt-in `stix_full_bundle_resync_is_stable` (`GECKO_ATTACK_BUNDLE`) is
   timed with the change. Re-sync must stay within a few seconds of today, and both numbers
   go in the PR. If the diff cannot meet that, stop and bring it back to the user rather
   than ship a slow re-sync.
4. **Other relation types** (`mitigates`, `indicates`, `attributed-to`, `targets`, the
   generic links) get (1) but not (2). Dropped links of those types surviving a re-sync go
   in `KNOWN-LIMITATIONS.md`, to be closed with N30, which reads them.

Tests: a unit test that a revoked and a deprecated SRO produce no relation or link; a live
re-sync test where a second bundle drops one `uses` SRO and keeps another, and the dropped
link is gone while the kept one is untouched; the 20.1 timing above.

### Sensors (`/cyber/sensors`)

```text
SensorsOutcome {
  database,
  declared_platforms: [string],
  sensors: [{ concept_id, title, kind: Option<string>, platforms: [string],
              log_sources: [string], fallback_components: [string] }],
  stale_components: [{ sensor, component }],
}
```

- Live sensors only, sorted by concept id; lists sorted.
- `log_sources` are `log-source-name`s and `fallback_components` are
  `covered-component-name`s, each read as its own list, never zipped with the key lists.
- `stale_components` reuses `stale_sensor_components` unchanged. Ingest always gives a sensor
  a title, so its `Malformed` on a missing title stays.
- **No sensor file synced** → `200` with empty lists, not `NOT_FOUND`. The screen must render
  between onboarding steps.

### No sensor file, no schema, bad platform

- **Matrix with no sensor file:** `200`, `declared_platforms: []`, every claimed technique
  `unassessed`, and a note. It never `404`s, so the matrix renders as soon as STIX is synced.
- **Matrix with no ATT&CK synced** (no live techniques): `200` with empty lists and a note.
- **No cyber schema on the database:** the same as the existing cyber reads, `500
  STORAGE_ERROR`, and `KNOWN-LIMITATIONS.md` says to run `schema-init`. **A pre-bitemporal
  memory schema** fails the same way the present cyber reads already do (they call
  `holds-at`). There is no degrade path in N29a.
- **`?platform=`:**
  - blank or padded → `400 INVALID_INPUT`;
  - equal to a declared platform or to some live technique's platform → accepted (a platform
    ATT&CK knows but no sensor declares gives claimed cells `unassessed`, with a note);
  - otherwise `400 INVALID_INPUT`, suggesting the declared or ATT&CK spelling when one
    matches ignoring case (as `sensors::misspelled_platforms` does).

### The matrix outcome

```text
MatrixOutcome {
  database, actor,
  as_of: Option<datetime>, known_at: Option<datetime>,   // as requested
  basis: { claims, attack, sensors },
  platform: Option<string>,
  declared_platforms: [string],
  domains: [string],            // matrix external ids, e.g. ["enterprise-attack"]
  tactics: [{ concept_id, attack_id: Option, shortname: Option, name: Option,
              rows: [{ technique, sub_techniques: [concept id] }], counts: Counts }],
  techniques: [Cell],
  totals: Counts + { claims_on_retired_techniques },
  overlay: Option<OverlaySummary>,
  retired_claims: [{ belief_id, logic_id, technique_concept_id, retired_attack_id: Option }],
  notes: [string],
}
Cell { concept_id, attack_id: Option, name: Option, parent: Option, sub_techniques: [..],
       tactics: [..], status: covered|blind|unassessed|undetected,
       platforms: [{ platform, status }],          // empty when undetected
       rule_count, human_verified, strongest: Option<ClaimCell>, claims: [ClaimCell],
       overlay: Option<{ direct, via_software }> }
```

Field names may be adjusted by the builder. The structure is decided: cells listed once,
tactics referencing them, totals deduplicated, and the basis stated.

### The Navigator layer (`/cyber/matrix/navigator`)

The top-level body **is** the layer, with no envelope, so it imports directly into MITRE's
Navigator. It is built from the same `MatrixOutcome` by a pure function in cyber-gecko
(`navigator::layer(&matrix) -> NavigatorLayer`). Its types are hand-written, `camelCase` on
the wire, with `JsonSchema` under the `schema` feature.

| Field | Value |
|---|---|
| `name` | `GECKO coverage — <db>` (+ ` · <overlay name>` with an overlay) |
| `versions` | `{ attack: <x_mitre_version of the live x-mitre-collection, omitted if none>, navigator: "5.3.2", layer: "4.5" }` |
| `domain` | the single matrix domain; `enterprise-attack` when there is none or more than one, with a note in `metadata` |
| `description` | one line restating `basis`, the point and the actor |
| `filters` | `{ platforms: [platform] }` when `?platform=` is set |
| `techniques[]` | one entry per cell **with an attack-id** whose status is not `undetected`, plus, with an overlay, each overlay-matched undetected cell: `{ techniqueID, color, comment, enabled: true, showSubtechniques, metadata }` |
| `legendItems` | covered, blind, unassessed, and (with an overlay) undetected-and-used |
| `metadata` | `[{name, value}]`: database, actor, `as_of`, `known_at`, basis, overlay id and scope, count of cells skipped for no attack-id |

- **Colors** (from the wireframe, dark theme): covered `#2ECC81`, blind `#E89B25`,
  unassessed `#8A94A6`, undetected-and-used `#5B6270`.
- **`comment`:** status plus strongest strength, e.g. `covered · user-stated 0.90 · 2 rules`;
  with an overlay, `· used directly`, `· used via software` or `· used directly and via
  software`.
- **`showSubtechniques`:** true on a parent when any of its sub-techniques has an entry. A
  parent that would otherwise be omitted (undetected, and not used by the overlay) but has
  a listed sub-technique gets a minimal entry `{ techniqueID, enabled: true,
  showSubtechniques: true }` with no color or comment. Otherwise Navigator opens it collapsed
  and hides the claimed sub-technique, and a claimed `T1059.001` under an unclaimed `T1059`
  is the common case.
- **Overlay in the layer:** includes both scopes, distinguished in `comment` and in per-entry
  `metadata` (`overlay: direct|via-software|both`). Navigator has no dimming, so with an
  overlay, cells not matched are left out unless their status is listed anyway, which keeps
  the coverage picture.
- **No `score` and no `gradient`:** colors carry status. That is the builder's call to revisit
  only if Navigator renders poorly without them.
- Cells with no attack-id are skipped and counted in `metadata`.

The layer is checked in tests against the field list above (types, required keys, ID
pattern `^T\d{4}(\.\d{3})?$`). The source of truth is MITRE's prose spec, `layers/spec/v4.5/layerformat.md` at Navigator tag `v5.3.2` (the newest release; layer format 4.5 is still the newest format there, and `navigator` must be at least `"4.9.0"`). MITRE publishes no JSON Schema for it. `domain` is required and must be `enterprise-attack`, `mobile-attack` or `ics-attack`.

### Layers and wiring

- **cyber-gecko:** `detect/matrix.rs` (reads + composition, all over `&dyn GraphReader`,
  unit-tested on the existing scripted reader), `detect/navigator.rs` (pure rendering),
  `detect/sensors.rs` or an addition to `detect/mod.rs` for the sensors read. The claim read
  is new (all claims with belief id, entrenchment and confidence). The existing
  `visible_claims` used by `blinded` is left as it is.
- **gecko-runtime** (`ops/cyber.rs`): `Database::cyber_sensors()`,
  `Database::cyber_matrix(MatrixOpts)`, `Database::cyber_navigator(MatrixOpts)`. Each is
  `require_cyber` → one snapshot → mapped through the existing detect-read error path.
  `MatrixOpts { platform, overlay, as_of, known_at }`; the actor comes from the read's actor
  (configured or `view_as`), as in the N29-pre reads.
- **gecko-server** (`routes/cyber.rs`): one `MatrixQuery` struct, plain named fields, shared
  by both matrix routes. It does not contain `view_as` (`ReadDb` takes it) and does not use
  `deny_unknown_fields`. Errors: `READ_ERRORS` + `NOT_FOUND` for the matrix routes.
  `/cyber/sensors` uses `PlainDb` and `READ_ERRORS`. All three sit behind `CyberEnabled`.
  Regenerate `openapi.json` (`just openapi`).

## Tests (by what they pin)

- **`BitemporalPoint::resolve`:** the four cases, especially `known_at`-only → `(kt, kt)`.
- **Matrix unit tests** (scripted reader): tactic order from `tactic_refs` including the
  double-encoded `stix-object`; the fallback order; empty tactic listed; tactic without an
  attack-id; technique without a tactic; orphan sub-technique kept; deduplicated totals for a
  multi-tactic technique; strength roll-up independent of row order (permute the rows); `None`
  entrenchment and confidence; `human_verified`; the status roll-up for each rule; evaluator
  called only with claimed pairs; `?platform=` narrowing; overlay direct, via software,
  both, retired software excluded, malware overlay direct-only; retired-technique claims
  counted.
- **Navigator unit tests:** field mapping, colors, comments, skipped no-attack-id count, ID
  pattern, overlay scope metadata.
- **Live TypeDB** (`gecko-bin` or `gecko-runtime` integration, walkthrough fixture):
  - the walkthrough's covered and blind techniques appear as such;
  - visibility: B sees a private claim of A as undetected, and no `agent` node is created;
  - `as_of` before a claim → undetected;
  - `known_at` before a retract → still claimed;
  - `known_at` alone equals `as_of = known_at = kt`;
  - `basis` values;
  - no sensor file → `200` with claimed cells unassessed;
  - sensors listing and an empty listing.
- **HTTP:**
  - each route's status codes (overlay `404`/`400`, platform `400`, `view_as` refused on
    sensors);
  - the Navigator body has no envelope;
  - `openapi.json` drift and wire conformance with `--features cyber`.
- **Latency (opt-in, `GECKO_ATTACK_BUNDLE`):** sync 20.1 plus the sample sensors, then time
  the matrix with 0 claims and with about 50 claims, both with and without an overlay. The
  times are recorded in the PR and in `KNOWN-LIMITATIONS.md`. The test fails only above a
  generous bound (builder's call, e.g. 5 s), so CI stays offline.
- **STIX ingest:** see *STIX ingest: stale relationships*.
- **Rename:** `no_pairs_reads_only_the_analytics` → `no_pairs_reads_nothing`.

## Left to the builder

- Exact Rust type and field names, and module split, within the structure above.
- Batching of the reads (how many queries), as long as there is one snapshot and no
  per-technique query.
- `BitemporalPoint` parameter names.
- The latency bound.

## Closing the item

Move the N29a row to *Landed since the review*, naming this doc and the pinning tests. Add a
`KNOWN-LIMITATIONS.md` section covering:
- what moves in time;
- the overlay scopes;
- the empty-sensor behaviour;
- `?platform=` narrowing;
- the 20.1 timings.
