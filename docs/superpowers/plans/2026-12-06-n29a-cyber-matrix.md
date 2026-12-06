# N29a Cyber Sensors, ATT&CK Matrix and Navigator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Serve Studio's ATT&CK coverage matrix, its Navigator export and the sensors panel
from three read routes, and make STIX ingest drop stale `uses` links so the threat overlay
agrees with MITRE.

**Architecture:** cyber-gecko composes everything host-side from batched reads over
`&dyn GraphReader`. That covers `detect/matrix.rs`, `detect/overlay.rs`, `detect/navigator.rs`
and `detect/sensors_read.rs`, with the N29-pre evaluator called only on claimed pairs.
gecko-runtime runs each read on one `TransactionReader` snapshot, and gecko-server exposes
the three routes. The shared `BitemporalPoint` lives in gecko-extension-api. The STIX fix
skips stale SROs in `to_okf`, and re-sync removes dropped `uses` links through a new
in-transaction sync hook. The `SyncHook` trait is in gecko-extension-api, cyber-gecko
implements it, and gecko-engine runs it.

**Tech Stack:** Rust, TypeDB 3.15 (TypeQL, parameterized), axum, schemars 1, serde, tokio,
cargo-nextest.

**Spec:** `docs/superpowers/specs/2026-12-06-n29a-cyber-matrix-design.md`. Read it first:
the wire shapes, the rules and the error codes are decided there, and this plan does not
repeat them.

## Global Constraints

- No schema change and no new stored TypeQL function. No new crates.
- All TQL is parameterized (`given … ;` with rows), and nothing is interpolated except fixed
  schema labels.
- cyber-gecko depends only on gecko-extension-api, never on gecko-engine or mem-gecko
  (`scripts/check-extension-deps.sh`).
- Every new wire type derives `Serialize, Deserialize` and
  `#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]`. An `Entrenchment` field
  uses `#[serde(with = "gecko_extension_api::kebab::option")]` and
  `schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>")`, as in
  `core/mem-gecko/src/reads/list.rs:78`.
- Comments are greenfield: they say what the code does now, with no plan IDs.
- Visibility goes through `visible_to_actor` (`core/gecko-extension-api/src/visibility.rs`),
  which is read-only and never creates an `agent` node.
- A stream or row read handles errors explicitly. A malformed row is
  `DetectError::Malformed`, never skipped.
- Navigator: `versions = { navigator: "5.3.2", layer: "4.5" }`, plus `attack` when known.
  `domain` is one of `enterprise-attack`, `mobile-attack`, `ics-attack`. Colors: covered
  `#2ECC81`, blind `#E89B25`, unassessed `#8A94A6`, undetected-and-used `#5B6270`.
- Gates before every commit, each checked by its own exit code:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`
  - the same with `--features cyber`
- Suite: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`.
  TypeDB runs on 127.0.0.1:1729; never touch the database `gecko`.
- Stage named paths only (`git add <file> …`); never `git add -A <dir>`.
- Every new non-scalar response component needs a fixture in `fixtures()`
  (`gecko-server/src/openapi/contract_tests.rs:1020`), or
  `every_response_schema_has_a_fixture` fails. The task that adds a route adds its fixtures.
- A multi-valued attribute (`platform`, `log-source-name`, `covered-component-name`, …) is
  fetched as a list, `"x": [ $t.platform ]`, as at `telemetry.rs:192`. A bare `$t.platform`
  is a query error.
- Live tests needing data the shared walkthrough lacks (a group, a second platform, a matrix
  object) build a **test-local** bundle, following `with_revoked_technique`
  (`gecko-runtime/tests/cyber_test.rs:402`). `gecko-bin/tests/common/walkthrough.rs` is
  never edited, since other test binaries count against it.

## Review Focus

1. **A sub-technique claimed under an unclaimed parent.** In the Navigator layer the parent
   must get a minimal `showSubtechniques: true` entry, or the claim is hidden. Pinned in
   Task 9 (`an_unclaimed_parent_of_a_listed_sub_technique_gets_a_minimal_entry`).
2. **A group that drops its last `uses` link on re-sync** keeps no stale link. Pinned in
   Task 3 (`a_resync_drops_every_link_of_a_source_with_no_uses_left`).
3. **An explicit `?as_of=` equal to now** reads as `basis.claims = as-of`, not `current`.
   Pinned in Task 1 (`an_explicit_as_of_is_as_of_even_at_now`).
4. **The same claims returned in a different row order** give the same `strongest` and
   `human_verified`. Pinned in Task 6 (`strength_does_not_depend_on_row_order`).
5. **`?platform=` with a case-only misspelling** (`windows`) answers `400` with the right
   spelling, and a platform ATT&CK knows but no sensor declares answers `200` with claimed
   cells unassessed. Pinned in Task 7 (`matrix_platform_validation`).

---

### Task 1: `BitemporalPoint` and the carried test rename

**Files:**
- Create: `core/gecko-extension-api/src/bitemporal.rs`
- Modify: `core/gecko-extension-api/src/lib.rs` (add `pub mod bitemporal; pub use bitemporal::BitemporalPoint;`)
- Modify: `extensions/cyber-gecko/src/detect/telemetry.rs:482` (rename the test)

**Interfaces:**
- Produces:
  ```rust
  pub enum BitemporalPoint {
      Present { now: DateTime<Utc> },
      AsOf { valid_at: DateTime<Utc> },
      AsRecorded { valid_at: DateTime<Utc>, recorded_at: DateTime<Utc> },
  }
  impl BitemporalPoint {
      pub fn resolve(as_of: Option<DateTime<Utc>>, known_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Self;
      /// `true == holds-at($var, $pt_vt);` or `true == held-as-of($var, $pt_vt, $pt_tt);`
      pub fn holds_clause(&self, var: &str) -> String;
      /// The `given` declarations for the clause's parameters, e.g. `$pt_vt: datetime`.
      pub fn given_decls(&self) -> &'static str;
      /// Parameter names and values, in the order of `given_decls`.
      pub fn params(&self) -> (Vec<String>, Vec<GraphValue>);
  }
  /// The kebab-case basis of the claims: `current`, `as-of`, `as-recorded`.
  #[derive(Serialize, Deserialize, …, schemars under "schema")] #[serde(rename_all = "kebab-case")]
  pub enum ClaimsBasis { Current, AsOf, AsRecorded }
  impl BitemporalPoint { pub fn basis(&self) -> ClaimsBasis; }
  ```

- [ ] **Step 1: Write the failing tests** in `bitemporal.rs` `mod tests`:
  - `resolves_the_four_cases`: `(None,None)` → `Present{now}`; `(Some(vt),None)` → `AsOf{vt}`;
    `(Some(vt),Some(kt))` → `AsRecorded{vt,kt}`; `(None,Some(kt))` →
    `AsRecorded{valid_at: kt, recorded_at: kt}`.
  - `an_explicit_as_of_is_as_of_even_at_now`: `resolve(Some(now), None, now).basis() == ClaimsBasis::AsOf`.
  - `clauses_name_the_function`: `Present`/`AsOf` → `holds_clause("$b")` contains
    `holds-at($b, $pt_vt)`; `AsRecorded` contains `held-as-of($b, $pt_vt, $pt_tt)`, and its
    `params().0 == ["pt_vt","pt_tt"]`.
  - `basis_serializes_kebab`: `serde_json::to_value(ClaimsBasis::AsRecorded) == "as-recorded"`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-extension-api bitemporal`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `bitemporal.rs` per the Interfaces block.
- [ ] **Step 4: Rename** `no_pairs_reads_only_the_analytics` → `no_pairs_reads_nothing` in `telemetry.rs`.
- [ ] **Step 5: Run** `cargo nextest run -p gecko-extension-api bitemporal` and `cargo nextest run -p cyber-gecko no_pairs_reads_nothing`. Expected: PASS.
- [ ] **Step 6: Gates, then commit** `core/gecko-extension-api/src/bitemporal.rs core/gecko-extension-api/src/lib.rs extensions/cyber-gecko/src/detect/telemetry.rs` — `ext-api: a bitemporal point shared by the cyber reads`.

### Task 2: STIX ingest skips stale relationships and tracks `uses` sources

**Files:**
- Modify: `extensions/cyber-gecko/src/stix/mod.rs` (`StixRelations`, the `for sro in sros` loop at ~512, `to_okf`'s collection of in-bundle ids)
- Test: `extensions/cyber-gecko/src/stix/mod.rs` `mod tests`

**Interfaces:**
- Produces: `StixRelations.uses_sources: Vec<String>`, the concept id of every in-bundle
  intrusion-set, threat-actor, campaign, malware and tool, sorted. Take the player list from
  `sro_shape("uses")`'s `source_players` so the list and the schema cannot drift.

- [ ] **Step 1: Write the failing tests:**
  - `a_revoked_or_deprecated_relationship_is_not_linked`: a bundle with one live `uses`, one
    `"revoked": true` `uses`, one `"x_mitre_deprecated": true` `mitigates`, and one stale SRO
    of an untyped kind (e.g. `related-to`). Assert `rels.typed` holds only the live `uses`,
    and no `OkfLink` has `link_text` `related-to`.
  - `uses_sources_lists_every_user_in_the_bundle`: a bundle with an intrusion-set that has no
    `uses` SRO, a tool, and an attack-pattern. Assert `uses_sources == [intrusion-set id, tool id]`, sorted.
- [ ] **Step 2: Run** `cargo nextest run -p cyber-gecko stix::`. Expected: both FAIL.
- [ ] **Step 3: Implement.** At the top of the SRO loop, `continue` when `revoked` or
  `x_mitre_deprecated` is the JSON `true`, before the single-target check. Fill `uses_sources`.
  `STIX_MAPPING_VERSION` stays `"3"`, since concept content is unchanged.
- [ ] **Step 4: Run** `cargo nextest run -p cyber-gecko`. Expected: PASS, with no other stix test changed.
- [ ] **Step 5: Gates, commit** `extensions/cyber-gecko/src/stix/mod.rs` — `cyber: STIX ingest skips revoked and deprecated relationships`.

### Task 3: Re-sync removes dropped `uses` links (sync hook)

**Files:**
- Modify: `core/gecko-extension-api/src/graph.rs` (the `SyncHook` trait, beside `GraphWrite`)
- Modify: `extensions/cyber-gecko/src/stix/mod.rs` (`uses_removals`, `UsesResync`)
- Modify: `core/gecko-engine/src/syncer/bundle.rs` (`sync_bundle_with`, `TxReader`, step 9)
- Modify: `gecko-runtime/src/ops/mod.rs:102-125` (`sync_manifest`, `sync_bundle_applied` take `Option<&dyn SyncHook>`), `gecko-runtime/src/ops/sync.rs` (`sync_stix` passes `UsesResync`; other callers pass `None`)
- Modify: `gecko-bin/tests/cyber_stix_sync_test.rs:451-461` (its `sync_stix` helper calls `sync_bundle_with(…, Some(&UsesResync(&rels)), …)` so the live tests and the timing gate run the production hook)
- Test: unit in `stix/mod.rs` and `bundle.rs`; live in `gecko-bin/tests/cyber_stix_sync_test.rs` and `gecko-runtime/tests/cyber_test.rs`

**Interfaces:**
- Produces, in gecko-extension-api (cyber-gecko may not depend on gecko-engine):
  ```rust
  /// Runs inside a sync's write transaction after its extension writes, reading
  /// through it, and returns more writes for the same transaction.
  #[async_trait]
  pub trait SyncHook: Send + Sync {
      async fn writes(&self, graph: &dyn GraphReader) -> Result<Vec<GraphWrite>, EpistemicError>;
  }
  ```
- Produces, in cyber-gecko:
  - `pub async fn uses_removals(graph: &dyn GraphReader, rels: &StixRelations) -> Result<Vec<GraphWrite>, EpistemicError>`.
    It reads the existing `uses` (user ∈ `uses_sources`, used) pairs in one `read_rows`
    batch, then returns one parameterized delete `GraphWrite` whose rows are the pairs not
    in `rels.typed` (rel_type `uses`), or an empty vec. The delete binds the relation by both
    players' concept ids.
  - `pub struct UsesResync<'a>(pub &'a StixRelations);`, implementing `SyncHook` by calling `uses_removals`.
- Produces, in gecko-engine:
  - `pub async fn sync_bundle_with(db: &mut TypeDbRouter, manifest: &OkfBundle, extension_writes: &[GraphWrite], hook: Option<&dyn SyncHook>, belief_tier_root: &str) -> Result<SyncResult, DbError>`.
    `sync_bundle` keeps its signature and calls it with `None`.
  - `struct TxReader<'a>(&'a Transaction)`, implementing `GraphReader` over the sync's
    borrowed write transaction. `TransactionReader` owns its transaction and handle, so it
    cannot be reused. `read_rows` is overridden to send one query.
  - The hook runs after `run_writes(&tx, extension_writes)` and before the belief-tier
    fingerprint, and its writes go through `run_writes`, labelled `"sync hook write"`.
  - An `EpistemicError` from the hook maps as `Unreachable(m)` → `DbError::Unreachable(m)` and
    anything else → the query error, so `db.observe` and the runtime still report
    `TYPEDB_UNREACHABLE`.

- [ ] **Step 1: Write the failing unit tests:**
  - `uses_removals_deletes_only_dropped_pairs`: the scripted existing pairs are `(g1,t1)`,
    `(g1,t2)`, `(sw,t3)`; the bundle keeps `(g1,t1)`; `uses_sources = [g1, sw]`. Assert one
    write whose rows are exactly `[(g1,t2),(sw,t3)]`.
  - `no_dropped_pairs_no_write`: assert an empty vec.
  - In `bundle.rs`, `a_hook_error_keeps_unreachable_typed`: the mapping above.
- [ ] **Step 2: Run** `cargo nextest run -p cyber-gecko uses_removals` and `cargo nextest run -p gecko-engine hook_error`. Expected: FAIL.
- [ ] **Step 3: Implement** `SyncHook`, `uses_removals`, `UsesResync`, `TxReader`, `sync_bundle_with` and the mapping.
- [ ] **Step 4: Write the failing live tests.** In `cyber_stix_sync_test.rs`, once the
  helper passes the hook:
  - `a_resync_removes_a_dropped_uses_link_and_keeps_the_rest`: the bundle has G uses T1 and
    G uses T2; re-sync without the second SRO. G–T1 remains and G–T2 is gone.
  - `a_resync_drops_every_link_of_a_source_with_no_uses_left`.
  - `a_resync_keeps_uses_of_sources_outside_the_bundle`: a second bundle in the same
    database lacks G, and G's links survive.
  - `a_resync_drops_a_uses_link_marked_deprecated`: the second bundle keeps the SRO but sets
    `x_mitre_deprecated: true`. This is MITRE's usual path and covers databases synced
    before this change.

  In `gecko-runtime/tests/cyber_test.rs`:
  - `sync_stix_resync_drops_a_removed_uses_link`, through `Database::sync_stix` from two
    temp files, so the production wiring is pinned.
- [ ] **Step 5: Run** `cargo test -p gecko-bin --no-default-features --features cyber --test cyber_stix_sync_test a_resync -- --test-threads=1` and `cargo test -p gecko-runtime --no-default-features --features cyber --test cyber_test sync_stix_resync -- --test-threads=1`. Expected: the removal tests FAIL.
- [ ] **Step 6: Implement** the runtime plumbing (`sync_stix` passes `Some(&UsesResync(&rels))`).
- [ ] **Step 7: Run** the step 5 commands. Expected: PASS. Then the full suite. Expected: PASS.
- [ ] **Step 8: Time the gate** if a 20.1 bundle is available. The timed path must include
  the hook; the helper now passes it.
  `GECKO_ATTACK_BUNDLE=<path> cargo test -p gecko-bin --no-default-features --features cyber --test cyber_stix_sync_test stix_full_bundle_resync_is_stable -- --nocapture --test-threads=1`.
  Record the first-sync and re-sync times, on `main` and on the branch, in the SDD ledger.
  If re-sync grows by more than a few seconds, **stop and report to the user** (spec gate).
- [ ] **Step 9: Gates, commit** the named files — `sync: re-sync removes ATT&CK uses links the bundle dropped`.

### Task 4: `/cyber/sensors`

**Files:**
- Create: `extensions/cyber-gecko/src/detect/sensors_read.rs`
- Modify: `extensions/cyber-gecko/src/detect/mod.rs` (mod + `pub use`; a child module already reaches `stale_sensor_components`), `report.rs` (types)
- Modify: `gecko-runtime/src/ops/cyber.rs`, `gecko-runtime/src/lib.rs` re-exports
- Modify: `gecko-server/src/routes/cyber.rs`, `gecko-server/src/openapi/contract_tests.rs` (fixtures for `SensorsOutcome`, `SensorRow`)
- Test: unit in `sensors_read.rs`; live in `gecko-runtime/tests/cyber_test.rs`; HTTP in `gecko-server/tests/cyber_test.rs`

**Interfaces:**
- Produces:
  - `pub async fn sensors(graph: &dyn GraphReader) -> Result<Sensors, DetectError>`
  - `Sensors { declared_platforms: Vec<String>, sensors: Vec<SensorRow>, stale_components: Vec<StaleComponent> }`
  - `SensorRow { concept_id, title: String, kind: Option<String>, platforms, log_sources, fallback_components: Vec<String> }`
  - `SensorsOutcome { database: String, #[serde(flatten)] sensors: Sensors }`
  - `Database::cyber_sensors(&self) -> Result<SensorsOutcome, RuntimeError>`
  - route `GET /api/v0/db/{db}/cyber/sensors`, op id `cyberSensors`, on `PlainDb` with `READ_ERRORS`
- `declared_platforms` reuses `telemetry::declared_platforms`. Names are fetched as their own
  lists (`log-source-name`, `covered-component-name`), never the key lists.

- [ ] **Step 1: Write the failing unit tests:**
  - `sensors_lists_live_sensors_sorted`: two sensors given out of order, one with a `kind`;
    assert the sort order and sorted inner lists.
  - `no_sensor_file_is_empty_not_an_error`: every read empty → `Sensors` with empty lists.
- [ ] **Step 2: Run** `cargo nextest run -p cyber-gecko sensors_read`. Expected: FAIL.
- [ ] **Step 3: Implement** `sensors`, the runtime op (`require_cyber` → `self.snapshot(doing)` → `detect_read_error`), and the route.
- [ ] **Step 4: Write the failing live and HTTP tests:**
  - runtime `cyber_sensors_lists_the_walkthrough_sensors`: `seed(&db, true)`; assert the
    sample sensors' concept ids and declared platforms.
  - runtime `cyber_sensors_without_a_sensor_file_is_empty`: `seed(&db, false)`, assert `Ok`
    with empty lists.
  - HTTP `sensors_refuses_view_as`: `?view_as=x` → `400 INVALID_INPUT`.
  - HTTP `sensors_without_cyber_is_feature_disabled`.
- [ ] **Step 5: Run** them, then `just openapi`, then the openapi drift and contract tests:
  `cargo nextest run -p gecko-server --no-default-features --features cyber openapi`. Expected: PASS.
- [ ] **Step 6: Gates, commit** the named files plus `gecko-server/openapi.json` and `contract_tests.rs` — `cyber: GET /cyber/sensors`.

### Task 5: Matrix structure (tactics, cells, rows, platform narrowing)

**Files:**
- Create: `extensions/cyber-gecko/src/detect/matrix.rs`
- Modify: `detect/mod.rs` (mod + `pub use`), `report.rs` (the wire types below)

**Interfaces:**
- Produces **every** matrix wire type up front, so the later tasks only fill them in:
  `ClaimCell` and `PlatformCell` (shapes in Task 6), and `OverlayMatch`, `OverlaySummary` and
  `OverlayCounts` (shapes in Task 8), all in `report.rs`. Field names as listed; see the
  spec's *The matrix outcome*.
  - `MatrixTactic { concept_id, attack_id: Option<String>, shortname: Option<String>, name: Option<String>, rows: Vec<MatrixRow>, counts: StatusCounts }`
  - `MatrixRow { technique: String, sub_techniques: Vec<String> }`
  - `MatrixCell { concept_id, attack_id: Option<String>, name: Option<String>, parent: Option<String>, sub_techniques: Vec<String>, tactics: Vec<String>, status: CellStatus, platforms: Vec<PlatformCell>, rule_count: u32, human_verified: bool, strongest: Option<ClaimCell>, claims: Vec<ClaimCell>, overlay: Option<OverlayMatch> }`
  - `CellStatus { Covered, Blind, Unassessed, Undetected }` (kebab)
  - `StatusCounts { live, covered, blind, unassessed, undetected: u64 }`
  - `pub(crate) struct Skeleton { domains: Vec<String>, attack_version: Option<String>, tactics: Vec<MatrixTactic>, cells: BTreeMap<String, MatrixCell> }`
  - `pub(crate) async fn skeleton(graph: &dyn GraphReader, platform: Option<&str>) -> Result<Skeleton, DetectError>`.
    It fills every cell as `Undetected` with no claims, and leaves counts at zero (Task 6 fills them).
- Reads, each one batched query:
  - live `x-mitre-matrix` and `x-mitre-collection` objects' `metadata-json`, then
    `serde_json::from_str` of the `stix-object` string → `tactic_refs`, and the collection's
    `x_mitre_version`. The domain is the matrix's `attack-id` (ingest stores its
    `external_id` there). The 20.1 collection blob carries `x_mitre_contents` and runs to
    megabytes, so Task 11 times this read; if it costs over ~100 ms, drop the collection read
    and leave `versions.attack` unset (it is optional in Navigator);
  - live tactics (`concept-id`, `stix-id`, `attack-id`, `tactic-shortname`, `title`);
  - every live technique with its `platform`s, **un-narrowed**. Validating and narrowing
    `?platform=` happen host-side from this read, so Task 7 adds no read and the scripts of
    Task 6 stay valid;
  - live `technique-tactic` pairs;
  - live `subtechnique-of` pairs.
- The ordering rules, the orphan rows and narrowing by `?platform=` are as written in the spec.

- [ ] **Step 1: Write the failing unit tests** (`ScriptedReader`, one reply per read in order):
  - `tactics_follow_the_matrix_tactic_refs`: the matrix's `stix-object` is a JSON *string*
    listing TA0002 before TA0001, and the output order is TA0002, TA0001.
  - `a_tactic_in_no_matrix_follows_by_attack_id_then_concept_id`.
  - `two_matrices_order_by_external_id_and_keep_first_position`.
  - `an_empty_tactic_is_listed` (no rows, zero counts).
  - `a_tactic_without_an_attack_id_is_not_an_error`.
  - `rows_nest_sub_techniques_in_the_same_tactic`: T1059 and T1059.001 both in TA0002 → one
    row `{T1059, [T1059.001]}`.
  - `an_orphan_sub_technique_gets_its_own_row`: its parent is not live, or not in that tactic.
  - `a_technique_without_a_tactic_is_a_cell_in_no_column`.
  - `platform_narrows_the_cells`: with `Some("macOS")` a Windows-only technique is not a cell.
  - `domains_and_attack_version_come_from_the_stored_stix`.
- [ ] **Step 2: Run** `cargo nextest run -p cyber-gecko matrix::`. Expected: FAIL.
- [ ] **Step 3: Implement** `skeleton`.
- [ ] **Step 4: Run** it again. Expected: PASS.
- [ ] **Step 5: Gates, commit** — `cyber: the ATT&CK matrix skeleton`.

### Task 6: Claims, strength, status and counts

**Files:**
- Modify: `extensions/cyber-gecko/src/detect/matrix.rs`, `report.rs`

**Interfaces:**
- Consumes: `Skeleton` (Task 5), `BitemporalPoint` (Task 1), `telemetry::telemetry` and
  `telemetry::declared_platforms` (existing).
- Produces:
  - `ClaimCell { belief_id, logic_id: String, entrenchment: Option<Entrenchment>, confidence: Option<f64> }`
  - `PlatformCell { platform: String, status: CellStatus }`
  - `RetiredClaim { belief_id, logic_id, technique_concept_id: String, retired_attack_id: Option<String> }`
  - `MatrixTotals { #[serde(flatten)] counts: StatusCounts, claims_on_retired_techniques: u64 }`
  - `Matrix { basis: MatrixBasis, platform: Option<String>, declared_platforms: Vec<String>, domains: Vec<String>, attack_version: Option<String>, tactics: Vec<MatrixTactic>, techniques: Vec<MatrixCell>, totals: MatrixTotals, overlay: Option<OverlaySummary>, retired_claims: Vec<RetiredClaim>, notes: Vec<String> }`
  - `MatrixBasis { claims: ClaimsBasis, attack: ReferenceBasis, sensors: ReferenceBasis }`, where `ReferenceBasis { Current }` is kebab
  - `pub struct MatrixRequest { pub platform: Option<String>, pub overlay: Option<String> }`
  - `pub async fn matrix(graph: &dyn GraphReader, actor: &ActorId, point: &BitemporalPoint, req: &MatrixRequest) -> Result<Matrix, DetectError>`
    (overlay handling is added in Task 8; here `req.overlay` must be `None`)
- The claim read: `technique-detection (detecting-logic: $d, detected-technique: $t, detection-claim: $b)`
  plus `point.holds_clause("$b")` plus `visible_to_actor("$b", …)`. It fetches the belief
  concept id, the logic, the technique concept id, the `attack-id` and `retired-attack-id`,
  the liveness flags, `entrenchment` and `confidence`. It is **not keyed by (logic, technique)**.
- Strength order, `human_verified`, the status roll-up and the counts follow the spec.
  `Entrenchment` parses from its stored kebab string through the existing kebab helpers.

- [ ] **Step 1: Write the failing unit tests:**
  - `strength_does_not_depend_on_row_order`: three claims (llm 0.9, user-stated 0.6, none)
    in both orders. Assert `strongest` is user-stated, the claims are sorted user-stated, llm,
    none, and `human_verified`.
  - `none_entrenchment_and_confidence_rank_last`.
  - `equal_strength_ranks_by_confidence_then_logic_then_belief_id`: two user-stated claims
    (logic A at 0.5, logic B at 0.9) in both row orders give `strongest` = B = `claims[0]`.
  - `tactic_counts_include_sub_techniques`.
  - `a_claimed_cell_lists_its_platform_statuses`.
  - `ai_only_is_not_human_verified`: two llm claims from two logics → `rule_count == 2`, `!human_verified`.
  - `status_rolls_up_any_blind_then_any_covered` (scripted evaluator rows: one platform
    blind, one covered → `Blind`; covered + unassessed → `Covered`).
  - `no_declared_platforms_is_unassessed_with_a_note`.
  - `evaluator_reads_only_claimed_pairs`: with no claims, the script holds no telemetry read
    (`ScriptedReader` panics on an extra read).
  - `a_claim_on_a_retired_technique_is_counted_not_celled`: two beliefs on one retired pair → `claims_on_retired_techniques == 2`.
  - `totals_count_a_multi_tactic_technique_once`.
  - `basis_reports_the_point`: `AsRecorded` → `claims: as-recorded`, `attack`/`sensors: current`.
  - `no_attack_synced_is_empty_with_a_note`: no live techniques gives empty `tactics` and
    `techniques`, and one note.
- [ ] **Step 2: Run** `cargo nextest run -p cyber-gecko matrix::`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement** `matrix` (minus the overlay).
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Gates, commit** — `cyber: matrix status and claim strength`.

### Task 7: Runtime op, `?platform=` validation and live matrix tests

**Files:**
- Modify: `gecko-runtime/src/ops/cyber.rs`, `gecko-runtime/src/lib.rs`
- Modify: `extensions/cyber-gecko/src/detect/matrix.rs` (platform validation)
- Test: `gecko-runtime/tests/cyber_test.rs`, with a test-local bundle `with_matrix_extras` that
  adds to the walkthrough an `x-mitre-matrix` whose `tactic_refs` reverse the attack-id
  order, a technique on Windows and Linux, and an intrusion-set with a `uses` SRO (Task 8
  reuses it)

**Interfaces:**
- Produces:
  - `pub struct MatrixOpts { pub platform: Option<String>, pub overlay: Option<String>, pub as_of: Option<DateTime<Utc>>, pub known_at: Option<DateTime<Utc>> }`
  - `MatrixOutcome { database, actor: String, as_of: Option<DateTime<Utc>>, known_at: Option<DateTime<Utc>>, #[serde(flatten)] matrix: Matrix }`
  - `Database::cyber_matrix(&self, opts: MatrixOpts) -> Result<MatrixOutcome, RuntimeError>`
    resolves `BitemporalPoint::resolve(opts.as_of, opts.known_at, Utc::now())` and runs on
    one `self.snapshot(doing)`.
- Platform validation lives in `matrix` and returns `DetectError::InvalidInput { field: "platform", .. }`
  (the variant exists, and `detect_read_error` maps it to `400`). The rules are the spec's (blank or padded; declared or ATT&CK
  platform; case hint).

- [ ] **Step 1: Write the failing live tests** (`seed(&db, true)` plus claims through `MemSession::claim`):
  - `matrix_shows_the_walkthrough_covered_and_blind`.
  - `matrix_orders_tactics_by_the_stored_matrix` (`with_matrix_extras`).
  - `matrix_hides_another_actors_private_claim`: B reads as `view_as` and sees `undetected`,
    and no `agent` node for B exists after the read.
  - `matrix_as_of_before_the_claim_is_undetected`.
  - `matrix_known_at_before_a_retract_still_shows_the_claim`.
  - `matrix_known_at_alone_equals_as_of_and_known_at_equal`.
  - `matrix_without_a_sensor_file_is_ok_and_unassessed` (`seed(&db, false)`).
  - `matrix_without_the_cyber_schema_is_a_storage_error`, modelled on
    `a_cyber_read_without_the_cyber_schema_is_a_storage_error`.
  - `matrix_platform_validation` (`with_matrix_extras`, with a claim on the Windows+Linux
    technique): `" Windows"` → `INVALID_INPUT`; `"windows"` → `INVALID_INPUT` whose
    message contains `Windows`; `"Linux"` (in ATT&CK, not declared) → `Ok` with that cell
    `Unassessed` and a note; `"Nope"` → `INVALID_INPUT`.
- [ ] **Step 2: Run** `cargo test -p gecko-runtime --no-default-features --features cyber --test cyber_test matrix -- --test-threads=1`. Expected: FAIL.
- [ ] **Step 3: Implement** the op and the validation.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Gates, commit** — `runtime: the ATT&CK matrix read`.

### Task 8: Overlay

**Files:**
- Create: `extensions/cyber-gecko/src/detect/overlay.rs`
- Modify: `matrix.rs` (call it when `req.overlay` is `Some`), `report.rs`, `error.rs` if a variant is needed
- Test: unit in `overlay.rs`; live in `gecko-runtime/tests/cyber_test.rs`

**Interfaces:**
- Produces:
  - `OverlayMatch { direct: bool, via_software: bool }`
  - `OverlaySummary { concept_id, stix_id: Option<String>, attack_id: Option<String>, name: Option<String>, r#type: String /* serialized "type" */, direct: OverlayCounts, any: OverlayCounts }`
  - `OverlayCounts { techniques, covered, blind, unassessed, undetected: u64 }`
  - `pub(crate) async fn resolve_overlay(graph, id: &str) -> Result<OverlayTarget, DetectError>`
  - `pub(crate) async fn overlay_matches(graph, target: &OverlayTarget) -> Result<BTreeMap<String, OverlayMatch>, DetectError>`
- Errors: an unknown id → `DetectError::NotFound { resource: "overlay", id, message }`
  (`detect/error.rs:13`, mapped to `404` with that id; **not** `NotJudgeable`). A blank or
  padded id, a wrong type or a retired target → `InvalidInput { field: "overlay" }`. For a retired target, the message names each match
  found by `retired-attack-id` and its `revoked-by` replacement.

- [ ] **Step 1: Write the failing unit tests:**
  - `direct_and_via_software_can_both_hold`: a group uses T1 directly and through a tool;
    the match on T1 is `{true,true}`.
  - `via_software_needs_live_software`: a revoked tool's techniques are not matched.
  - `a_malware_overlay_matches_direct_only`.
  - `a_retired_technique_is_not_matched`.
  - `counts_split_direct_and_any_and_dedupe`: a multi-tactic technique counts once.
  - `a_stix_id_and_an_attack_id_resolve_the_same_target`.
  - `an_unknown_overlay_is_not_found`, asserting `resource == "overlay"` and the `id`.
  - `a_blank_overlay_is_invalid`.
  - `an_attack_pattern_overlay_is_invalid`.
  - `a_retired_attack_id_names_its_replacement`: two retired objects share an id, and both
    are named.
- [ ] **Step 2: Run** `cargo nextest run -p cyber-gecko overlay`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Write the failing live test** `matrix_overlay_marks_without_filtering`: seed
  `with_matrix_extras`, whose group uses one claimed technique. The cell count is unchanged, the
  matched cell carries `overlay`, and `overlay.direct.techniques == 1`.
- [ ] **Step 5: Run** the unit and live tests. Expected: PASS.
- [ ] **Step 6: Gates, commit** — `cyber: threat overlay on the matrix`.

### Task 9: Navigator layer

**Files:**
- Create: `extensions/cyber-gecko/src/detect/navigator.rs`
- Modify: `detect/mod.rs`, `gecko-runtime/src/ops/cyber.rs`, `gecko-runtime/src/lib.rs` (re-export `NavigatorLayer` and its types)

**Interfaces:**
- Produces:
  - `#[serde(rename_all = "camelCase")]` types: `NavigatorLayer { name, versions: NavigatorVersions, domain, description, #[serde(skip_serializing_if = "Option::is_none")] filters: Option<NavigatorFilters>, techniques: Vec<NavigatorTechnique>, legend_items: Vec<NavigatorLegendItem>, metadata: Vec<NavigatorMetadata> }`
  - `NavigatorVersions { #[serde(skip_serializing_if = "Option::is_none")] attack: Option<String>, navigator: String, layer: String }`
  - `NavigatorTechnique { #[serde(rename = "techniqueID")] technique_id: String, color: Option<String>, comment: Option<String>, enabled: bool, show_subtechniques: bool, metadata: Vec<NavigatorMetadata> }`
    (an `Option` is skipped when `None`)
  - `NavigatorFilters { platforms: Vec<String> }`, `NavigatorLegendItem { label, color }`, `NavigatorMetadata { name, value }`
  - `pub fn layer(database: &str, actor: &str, as_of: Option<DateTime<Utc>>, known_at: Option<DateTime<Utc>>, matrix: &Matrix) -> NavigatorLayer`
  - `Database::cyber_navigator(&self, opts: MatrixOpts) -> Result<NavigatorLayer, RuntimeError>`, which calls `cyber_matrix` and renders it
- Mapping and comment text are in the spec's Navigator table.

- [ ] **Step 1: Write the failing unit tests:**
  - `versions_are_pinned`: `navigator == "5.3.2"`, `layer == "4.5"`, and `attack` from the matrix.
  - `undetected_cells_are_omitted_without_an_overlay`.
  - `an_unclaimed_parent_of_a_listed_sub_technique_gets_a_minimal_entry`: T1059 undetected
    and T1059.001 covered give an entry `{techniqueID: "T1059", enabled: true, showSubtechniques: true}`
    with no `color` key in the JSON.
  - `cells_without_an_attack_id_are_skipped_and_counted`.
  - `overlay_scope_is_in_comment_and_metadata`: `used directly and via software` and `overlay: both`.
  - `every_technique_id_matches_the_attack_pattern`: `^T\d{4}(\.\d{3})?$`.
  - `domain_falls_back_to_enterprise_with_a_note` when there are 0 or 2 domains.
  - `colors_and_legend_follow_status`: covered `#2ECC81`, blind `#E89B25`, unassessed
    `#8A94A6`, and the legend lists each.
  - `platform_sets_filters`: `filters.platforms == [p]` only when `?platform=` is set.
  - `an_overlay_matched_undetected_cell_is_listed_in_gap_color` (`#5B6270`).
  - `the_json_uses_navigator_keys`: the serialized keys include `techniqueID`,
    `showSubtechniques` and `legendItems`, and no snake_case key appears.
- [ ] **Step 2: Run** `cargo nextest run -p cyber-gecko navigator`. Expected: FAIL.
- [ ] **Step 3: Implement** `layer` and the runtime op.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Gates, commit** — `cyber: ATT&CK Navigator layer export`.

### Task 10: HTTP routes for the matrix and Navigator

**Files:**
- Modify: `gecko-server/src/routes/cyber.rs`, `gecko-server/openapi.json` (regenerated), `gecko-server/src/openapi/contract_tests.rs` (fixtures for `MatrixOutcome`, every nested matrix and overlay type, and `NavigatorLayer` with its nested types)
- Test: `gecko-server/tests/cyber_test.rs`, the contract tests

**Interfaces:**
- Produces:
  - `#[derive(Deserialize, JsonSchema)] pub struct MatrixQuery { pub platform: Option<String>, pub overlay: Option<String>, pub as_of: Option<DateTime<Utc>>, pub known_at: Option<DateTime<Utc>> }`.
    No `view_as` and no `deny_unknown_fields`.
  - The matrix routes reuse `JUDGED_READ_ERRORS` (the same set), with its doc comment widened
    to cover an unknown overlay
  - op ids `cyberMatrix` (`/api/v0/db/{db}/cyber/matrix`) and `cyberMatrixNavigator`
    (`/api/v0/db/{db}/cyber/matrix/navigator`), both on `ReadDb` behind `CyberEnabled`. The
    actor is `view_as` or the configured one, as in the existing reads.

- [ ] **Step 1: Write the failing HTTP tests:**
  - `matrix_accepts_view_as_and_names_the_actor`.
  - `matrix_overlay_unknown_is_404_and_wrong_type_is_400`.
  - `matrix_bad_platform_is_400` and `matrix_blank_overlay_is_400`.
  - `navigator_body_is_the_layer_without_an_envelope`: top-level `versions.layer == "4.5"`,
    and no `database` key.
  - `matrix_routes_without_cyber_are_feature_disabled`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-server --no-default-features --features cyber matrix navigator -j 1`. Expected: FAIL.
- [ ] **Step 3: Implement** the routes, then run `just openapi`.
- [ ] **Step 4: Run** the step 2 command plus the openapi drift and contract tests. Expected: PASS.
- [ ] **Step 5: Gates, commit** the routes, `gecko-server/openapi.json` and `contract_tests.rs` — `server: GET /cyber/matrix and /cyber/matrix/navigator`.

### Task 11: Latency check, limitations and closing the ledger row

**Files:**
- Modify: `gecko-runtime/tests/cyber_test.rs` (new opt-in test, through `Database::sync_stix`, `sync_sensors` and `cyber_matrix`)
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/OWED-WORK-LEDGER.md`

- [ ] **Step 1: Write the opt-in test** `matrix_latency_on_a_full_bundle`. It skips unless
  `GECKO_ATTACK_BUNDLE` is set. It syncs the bundle and `extensions/cyber-gecko/sample-sensors.yaml`,
  then times `cyber_matrix` with 0 claims and after 50 claims on distinct techniques, each
  with and without an overlay on the first live intrusion-set. It asserts
  `domains == ["enterprise-attack"]` and 14 tactics, prints the times (with the
  collection read's own time, see Task 5), and asserts each is under 5 s.
- [ ] **Step 2: Run** it with the 20.1 bundle, downloaded from
  `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json`
  into the scratchpad. Record the times. Without the bundle, report that it was not run.
- [ ] **Step 3: Write** a new `KNOWN-LIMITATIONS.md` section, "cyber-gecko matrix and
  Navigator", covering:
  - what moves in time (`basis`);
  - the overlay scopes and that MITRE's pages are direct-only;
  - an empty sensor file answers `200`;
  - `?platform=` narrows the technique list;
  - stale links of types other than `uses` survive a re-sync;
  - the 20.1 timings for the matrix and re-sync.
- [ ] **Step 4: Close the ledger row.** Move N29a to *Landed since the review*, naming the
  spec and the pinning tests, and update the *Next up* prose.
- [ ] **Step 5: Run** the full suite and all gates. Expected: PASS.
- [ ] **Step 6: Commit** the named files — `docs: close N29a`.
