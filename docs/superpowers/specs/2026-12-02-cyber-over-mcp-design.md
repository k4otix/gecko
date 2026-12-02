# N23 — Cyber over MCP — Design

**Status:** Approved 2026-12-02
**Ledger:** N23 (`docs/refactor/OWED-WORK-LEDGER.md`)
**Implements:** the rest of Stage 2 of `2026-11-29-gecko-runtime-and-cli-json-design.md` (the
"runtime spec"): its gate is a live AI agent over MCP that recalls, derives and runs the cyber
detection analysis against TypeDB. Builds on N19 (`gecko-mcp`), N20 (recall), N21 (memory
writes over MCP and their entrenchment rules) and N22 (`TransactionReader`, the belief read
tools).

## Intent

An agent on `gecko-mcp` can recall, derive and inspect beliefs, but the cyber detection loop
(claim a detection, record a verdict, find coverage gaps, find blind detections, recommend log
sources, score precision) runs only inside playbooks, through `cyber_extension_callback`. N23
gives the agent that loop directly: six typed MCP tools over typed `gecko-runtime` operations,
backed by one typed detect API in `cyber-gecko` that the sandbox bridge also uses.

## Goals, non-goals, anti-goals

**Goals**
- A typed detect API in `cyber_gecko::detect`: request types validated once before any I/O,
  typed reports, a typed `DetectError`, all over `&dyn GraphReader`. The sandbox bridge parses
  JSON into the requests and serializes the reports, and its JSON stays the same.
- `gecko-runtime` operations: four reads on `Database`, each in one read transaction, and two
  writes on `MemSession`, so a claim or verdict citing evidence recalled earlier in the
  session is linked to that recall.
- Six MCP tools: the four reads offered whenever cyber is compiled in and enabled, the two
  writes only with `[mcp] allow_writes` as well, held to N21's MCP rules.
- A live stdio test that walks the Stage 2 gate: recall, derive, claim, disposition, then the
  four analyses, against TypeDB.

**Non-goals**
- Generic `(ext, func)` dispatch (Stage 3). CLI commands for these operations. Stage 3 routes.
- Separating human from agent verdicts in `precision` (see §6). The UI's planned
  "Human-Verified vs AI-Proposed" distinction is where that belongs.
- Making the detect reads respect `visible-to` (see §6).
- `assumes` on `disposition`. Over MCP a disposition records only the verdict; an agent that
  wants to record what it assumes calls `rests_on` afterwards, so a disposition never half
  commits.
- Filters or pagination on the cyber reads.

**Anti-goals** (a failure even if it works)
- Any cyber failure reaching the runtime as a `String` and classified by its wording.
  `TYPEDB_UNREACHABLE` and field-level `INVALID_INPUT` must survive.
- A change to the sandbox's JSON for these six functions (`gecko-bin/tests/cyber_detect_test.rs`
  asserts whole documents and stays green unchanged).
- An agent stamping `human-assertion` (the `user-stated` tier) through any of the six new
  tools. (MCP `run` can still do it through a playbook; that path is N25's, see §6.)
- `GeckoMcp::new` assembling extensions or touching TypeDB to decide which tools to list.
- An MCP result over 1 MiB turned into `INTERNAL`.

## Approaches

- **A. Six typed tools over a typed detect API — chosen.** `cyber-gecko`'s detect module gets
  typed requests, reports and errors; `gecko-runtime` adds typed operations; `gecko-mcp` adds a
  cyber-only tool router. Keeps typed errors end to end, gives agents a schema per tool and
  gives Stage 3 HTTP its DTOs without a second pass. Costs a refactor of `detect/mod.rs`.
- **B. One generic `cyber` tool (`{func, args}`) over today's JSON dispatcher.** Rejected:
  every failure stays a string (loses `TYPEDB_UNREACHABLE` and field names), agents get no
  input schema, writes are gated by function name at call time, and it is Stage 3's generic
  dispatch pulled forward.
- **C. Typed MCP tools over the unchanged JSON dispatcher.** Rejected: same string errors as B,
  for half of A's work.

## Design

### 1. The typed detect API (`extensions/cyber-gecko/src/detect/`)

`cyber-gecko` gains `serde` (with `derive`), allowed by `scripts/check-extension-deps.sh`.

**Requests**, each built by a constructor that runs every check that needs no I/O and returns
`DetectError::InvalidInput { field, .. }` on the first failure:

| Request | Fields | Checks before I/O |
|---|---|---|
| `ClaimRequest` | `logic_id`, `technique_id`, `method: DerivationMethod` (required), `confidence: f64`, `evidence: Vec<MemId>` | non-blank ids; non-blank evidence ids; `validation::confidence_refusal(Some(confidence), Some(method))` (covers range and the per-method cap); `validation::duplicate_refusal` on evidence |
| `DispositionRequest` | `logic_id`, `verdict: DetectionVerdict`, `method: DerivationMethod`, `evidence: Vec<MemId>` | non-blank `logic_id`; non-blank and distinct evidence |
| `PrecisionRequest` | `logic_id`, `window: PrecisionWindow` | non-blank `logic_id`; window in `1..=MAX_WINDOW_SECONDS` |

- `DetectionVerdict` is a kebab-case enum (`true-positive`, `false-positive`, `benign-true`)
  with `as_str`/`from_str` and serde, replacing `VERDICTS`. It matches the schema's
  `detection-verdict @values(...)`.
- `PrecisionWindow` wraps the seconds (`NonZeroU64`, at most the now-public
  `MAX_WINDOW_SECONDS`).
- The sandbox's JSON parsers keep today's rules: `claim`'s `method` is required and
  `disposition` always uses `DerivationMethod::HumanAssertion` (the sandbox runs a playbook an
  operator chose to run). The runtime and MCP choose the method (§3, §4).
- The sandbox gets the stricter pre-I/O checks too (blank ids, blank or duplicate evidence,
  the confidence cap). A playbook that passed one of these before failed later inside the
  writer or TypeDB, so no valid call changes. One call that succeeded now fails:
  `precision` with a whitespace-only `logic_id` returned zeros and is now refused, since a
  blank id names no detection and zeros would report success over bad input.
- The sandbox reads `claim`'s arguments in their documented order (`logic_id`,
  `technique_id`, `method`, `confidence`, `evidence`), so a call with several faults names
  the first.

**Reports** are `Serialize + Deserialize + PartialEq + Debug` structs whose serde form is
today's JSON exactly:
- `ClaimReply { belief_id, logic_id, technique_id }`,
  `DispositionReply { belief_id, logic_id, verdict }`.
- `CoverageGaps { undetected_techniques, by_tactic }`. A gap row's `sub_techniques` is
  `Option<SubTechniqueCount>` with `skip_serializing_if = "Option::is_none"`; its `attack_id`
  is `Option<String>` and serializes `null`.
- `Blinded { blinded_detections, stale_sensor_components }`. A row carries
  `#[serde(flatten)] retired: Option<RetiredTechnique>`, where
  `RetiredTechnique { retired_technique: String, replaced_by: Option<String> }`: a live
  technique's row has neither field, a retired one has both, `replaced_by` possibly `null`.
- `SourceRecommendation { steps, unfixable }`.
- `Precision { logic_id, window_seconds, true_positives, false_positives, precision: Option<f64> }`,
  `precision` always serialized (`null` when there are no positives).
- Field order follows today's `json!` order, so text comparisons stay equal too.

**Errors.** `DetectError` (`thiserror`), with messages kept word for word from today's
strings, except where a request uses a shared `validation` rule: its message is the shared
one (the confidence refusal reads "confidence must be a number in [0.0, 1.0], got …"; no
test asserts the old text), and a claim whose logic exists but whose technique does not
reads "no technique '…' in the graph" rather than naming both:

| Variant | Raised by | Runtime mapping |
|---|---|---|
| `InvalidInput { field, message }` | request constructors | `RuntimeError::InvalidInput { field, .. }` |
| `NotFound { resource, id, message }` | a missing logic (`resource: "detection-logic"`), technique (`"technique"`), or both (`"detection-logic"`, today's "no detection logic … or technique …" message); `disposition`'s missing concept (`"concept"`) | `RuntimeError::NotFound` |
| `RetiredTechnique { technique_id, message }` | a claim on a retired technique, naming its live replacements | `InvalidInput { field: "technique_id" }` |
| `NotJudgeable { resource, message }` | `require_judgeable`: no sensor file (`"sensor-file"`), no ATT&CK detection strategies (`"attack-detection-strategies"`) | `RuntimeError::NotFound` with `id` the database name (the data the check needs is absent from that database; `ErrorCode` has no precondition code, and `INVALID_INPUT` would blame the call) |
| `GraphChanged(String)` | the blind re-checks in `blinded`/`recommend_sources` | `RuntimeError::Internal`: the runtime reads one snapshot, so it cannot happen there |
| `Malformed(String)` | a row missing a field the query fetches (`row_str`) | `RuntimeError::Storage` |
| `Epistemic(EpistemicError)` | graph reads and the belief-edge writer | `RuntimeInner::epistemic_error` |

`a_missing_logic_on_a_live_technique_is_not_called_revoked` keeps passing: the missing-logic
case stays `NotFound` on `detection-logic`, never a retirement. `cyber_extension_callback`
converts a `DetectError` to its `Display` string at the sandbox boundary only.

**Functions** become `pub async fn` taking `&dyn GraphReader` (and, for the writes,
`&dyn BeliefEdgeWriter` and `&RunContext`), plus the typed request, and return
`Result<Report, DetectError>`. The reads take `now: DateTime<Utc>`. `precision` on a logic id
the graph does not hold returns zeros and `precision: null`, as today.

### 2. Snapshots

The runtime runs each cyber read against one `TransactionReader` (N22's `snapshot`, moved or
shared so `ops/cyber.rs` can use it), so `coverage_gaps` (3 reads) and `blinded` /
`recommend_sources` (6–7 reads) see one graph and `GraphChanged` cannot arise. The sandbox
bridge keeps passing its per-read store (`graph.as_ref()`), unchanged.

### 3. `gecko-runtime` operations (`gecko-runtime/src/ops/cyber.rs`, `#[cfg(feature = "cyber")]`)

**Gate.** Every operation first assembles extensions (`self.inner.extensions()?`) and calls
`require_cyber` (today in `ops/sync.rs`; shared), so a config without `"cyber"` gives
`CONFIG_ERROR` on `extensions.enabled`, never `INTERNAL`. Assembling here is allowed: these are
cyber operations, like `sync_stix`.

**Reads** on `Database`: `coverage_gaps()`, `blinded()`, `recommend_sources()`,
`precision(PrecisionOpts { logic_id, window: PrecisionWindow })`. Each opens one snapshot, calls
the detect function with `now = Utc::now()`, and returns an outcome DTO that flattens the
detect report next to `database`:

```rust
#[derive(Serialize, Deserialize, PartialEq, Debug)]
pub struct CoverageGapsOutcome { pub database: String, #[serde(flatten)] pub report: CoverageGaps }
```

Reads never open the semantic index, never take a run permit and never write.

**Writes** on `MemSession`: `claim(ClaimOpts)` and `disposition(DispositionOpts)`.
- `ClaimOpts { logic_id, technique_id, method: DerivationMethod, confidence, evidence: Vec<String>, source: ProvenanceSource }`.
- `DispositionOpts { logic_id, verdict: DetectionVerdict, method: DerivationMethod, evidence: Vec<String>, source: ProvenanceSource }`.
- Both accept any `DerivationMethod`. Policy lives in the consumer: `gecko-mcp` restricts it
  (§4), and a Stage 3 analyst UI will pass `HumanAssertion` with `ProvenanceSource::Manual`.
- The writer is `build_epistemic_writer(store, inner, inner.belief_edges()?, db, Reconcile::Skip)`:
  the registry with cyber's declared edges, where `indexed_writer` passes an empty one. The
  edge writer is `edge_writer_for("cyber-gecko")` (today's `cyber_bridge_handles`).
- The context is `self.context(opts.source)`: the session's `run_id` and retrieval scratch, so
  evidence recalled earlier in the session links to the recall (`assert_belief_with_edges`
  already does this).
- Hold the `RunIndex`, call `self.report(&run_index)` (an index change it could not save
  becomes `IndexNotSaved`), and return
  `ClaimOutcome { database, actor, run_id, #[serde(flatten)] reply: ClaimReply }` and likewise
  `DispositionOutcome`. The id field is `belief_id`, as in the playbooks.

**Errors** go through the §1 mapping in one `fn detect_error(&self, DetectError, doing: &str) -> RuntimeError`.
No substring matching.

**A database without the cyber schema** when `"cyber"` is enabled: `claim` fails in its
existence check, which matches the unknown `attack-pattern` type, as `STORAGE_ERROR`;
`disposition` checks only the core `concept` type and fails in `BoundEdgeWriter::live_check`
with `INVALID_INPUT` naming the edge; reads fail in TypeDB on the unknown function or type,
which `TransactionReader::op_error` turns into `EpistemicError::Storage`, so `STORAGE_ERROR`
(never `QUERY_ERROR`, which only `Database::query` raises). Both are what `run` reports today for a cyber playbook on such a database.
`gecko schema-init` with cyber enabled is the fix, and the KNOWN-LIMITATIONS entry says so.

### 4. MCP tools (`gecko-mcp`)

**Names.** All six carry the `cyber_` prefix: `cyber_claim`, `cyber_disposition`,
`cyber_coverage_gaps`, `cyber_blinded`, `cyber_recommend_sources`, `cyber_precision`. MCP tool
names are flat across every extension a server will ever expose, and `claim`, `precision` and
`blinded` read as generic verbs on their own; the prefix says which domain answers.

**Router.** A separate `#[cfg(feature = "cyber")] #[tool_router(router = cyber_tool_router)] impl GeckoMcp`
block, merged in `GeckoMcp::new` when the config enables cyber. Without the `cyber` feature it
does not exist, so the no-cyber build has no `cfg` inside the main `#[tool_router]` block and
no dead code. `CYBER_READ_TOOLS` and `CYBER_WRITE_TOOLS` constants sit beside `READ_TOOLS` /
`WRITE_TOOLS`.

**Enabled?** `GeckoMcp::new` stays synchronous and offline. It asks a new non-assembling
check, `Database::cyber_enabled() -> bool` (true when the `cyber` feature is compiled and
`[extensions] enabled` lists `"cyber"`), reading the config only. A typo elsewhere in
`enabled` does not break startup: it surfaces on the first cyber call as the `CONFIG_ERROR`
from §3, like `run` today.

**One source of truth for the tool list.** A single function (e.g.
`fn offered_tools(policy, cyber_enabled) -> Vec<&'static str>`) drives the router filtering in
`new`, `main.rs`'s startup log (`tool_names`) and `instructions()`, so the three cannot drift.
The instructions gain one sentence for the cyber reads, and one for the cyber writes when
writes are allowed.

**Inputs** (`deny_unknown_fields`, `JsonSchema`):
- `cyber_claim`: `logic_id`, `technique_id`, `confidence` (`0.0..=1.0`), `evidence` (optional
  list), `method` (optional; `llm-synthesis` or `external-tool`, default `llm-synthesis`).
- `cyber_disposition`: `logic_id`, `verdict`, `evidence` (optional), `method` (as above).
  `verdict` is a `String` with
  `#[schemars(extend("enum" = ["true-positive", "false-positive", "benign-true"]))]`, parsed
  in the handler with `DetectionVerdict::from_str`, as `DeriveInput` does for `method`: a bad
  verdict is `INVALID_INPUT` on `verdict`, not a serde error on `arguments`, and `schemars`
  stays out of `cyber-gecko`.
- `cyber_precision`: `logic_id`, `window` (whole seconds, advertised as an integer with
  `#[schemars(with = "u64", range(min = 1, max = MAX_WINDOW_SECONDS))]`, read with
  `PrecisionWindow::from_json` as the sandbox reads it, so a whole float is accepted and any
  refusal is `INVALID_INPUT` on `window`).
- The other three take `{}`.
- `method` goes through the existing `mcp_method` (N21), so `human-assertion` and the host-run
  methods are refused by name. The schema lists the accepted values. Source is
  `tool("cyber_claim")` / `tool("cyber_disposition")`.

**Results.**
- Writes: `CollectingObserver::new(NoteKind::Run)`, then `noted_ok_result` /
  `err_result(&e, obs.notes())`, as `derive` does.
- Reads, small by construction: `cyber_precision` uses `ok_result`.
- `cyber_coverage_gaps`, `cyber_blinded`, `cyber_recommend_sources` have no argument to narrow
  them, so over `MAX_RESULT_BYTES` they are cut, never `INTERNAL`. Following
  `blast_radius_result`, each keeps the leading entries of its main list that fit
  (`undetected_techniques`, `blinded_detections`, `steps`), adds `<list>_truncated: true`,
  `<list>_total` and a note naming how many were left out. If the result is still over the cap
  with the main list cut, the secondary list (`by_tactic`, `stale_sensor_components`,
  `unfixable`) is cut the same way, with its own `_truncated`/`_total` and note. When the
  result is over the cap even with the main list emptied, the secondary list is cut first,
  so a small main list (a few `steps`) stays whole beside an oversized one. A list that
  dropped nothing never reports `_truncated` (as `an_empty_preview_is_never_reported_as_cut`
  pins for `blast_radius`), and no cyber read ever reaches `ok_result`'s `INTERNAL`. Enterprise ATT&CK 20.1 fits far under the cap today, so this is a guard, not a feature.

**Annotations.** Reads: `read_only_hint = true, idempotent_hint = true`. Writes:
`read_only_hint = false, idempotent_hint = false, destructive_hint = false`.

### 5. Entrenchment over MCP

- `cyber_claim` and `cyber_disposition` accept only N21's MCP methods, so an agent's claim or
  verdict lands in the `llm` or `tool-derived` tier, never `user-stated`.
- They create beliefs and retract nothing, so `MCP_RETRACT_CAP` does not apply. An agent can
  `retract` its own claim or verdict with N21's `retract`, within that cap.

### 6. Accepted limitations (recorded in `KNOWN-LIMITATIONS.md`)

- **`precision` counts every verdict that holds now, whoever recorded it.** An agent's
  `llm`-tier verdict moves a detection's precision exactly as an analyst's does. A
  per-tier breakdown or a minimum-entrenchment filter would read `$bel`'s `entrenchment`
  (every belief owns one; a `derivation` exists only when there is evidence), and is left to
  the UI work that separates human from agent verdicts.
- **The detect reads ignore `visible-to`.** `coverage_gaps`, `blinded`, `recommend_sources` and
  `precision` count every actor's claims and verdicts, and claims and verdicts are written
  `private`. So in a multi-actor database actor B's analysis reflects actor A's private claims,
  while B's `beliefs`, `belief`, `provenance` and `retract` cannot see them (`NOT_FOUND`). Same
  behaviour as in the sandbox; the analysis is a team view of coverage.
- **The three big cyber reads take no filter**, and over 1 MiB the MCP result is cut (§4).
- **MCP `run` can still write `user-stated` beliefs.** `run` is offered without
  `allow_writes`, and a playbook decides its own methods: the sample `record_verdict` calls
  cyber's `disposition`, which stamps `human-assertion`, and `claim_detection` passes the
  agent's `method` through. The run context does not tell an MCP run from a CLI run, and
  silently downgrading inside a playbook or refusing would break those playbooks, so closing
  it is its own design: a new ledger row, **N25**, added in this PR.
- **Cyber enabled but no cyber schema** gives the errors in §3 until `gecko schema-init`.

## Testing

- **`cyber-gecko` unit tests** (a new scripted test `GraphReader` in `detect`; the crate has
  none today): each request constructor refuses blank ids, blank and duplicate evidence, the
  per-method confidence cap, a bad verdict or window, naming the field, before any read (the
  stub fails if read). `DetectError` variants for missing logic, technique, both, retired, not
  judgeable. Serde: a gap row with and without `sub_techniques`, a live and a retired
  `blinded` row (with `replaced_by` null and set), `precision: null`.
- **Sandbox parity:** `gecko-bin/tests/cyber_detect_test.rs` passes unchanged.
- **`gecko-runtime` integration tests** (live TypeDB, `cyber` feature): each read on a seeded
  detection graph; claim and disposition on a session link to an earlier `recall`
  (`retrieval-provenance`); unreachable TypeDB gives `TYPEDB_UNREACHABLE`; no `"cyber"` in
  `enabled` gives `CONFIG_ERROR` on `extensions.enabled`; missing logic gives `NOT_FOUND`.
- **`gecko-mcp`:** the tool list with and without cyber enabled and with and without
  `allow_writes` (one function drives router, log and instructions);
  `server_and_read_ops_never_assemble_extensions` and the offline-startup tests stay green;
  `method: "human-assertion"` refused on both writes; an oversized coverage report is cut, not
  `INTERNAL` (unit test on the result adapter).
- **Stage 2 gate (stdio, live TypeDB):** the test seeds the database through `gecko-runtime`
  before spawning the binary, as every `stdio_test.rs` test does: schema init with cyber, the
  walkthrough ATT&CK STIX bundle (built in Rust by `gecko-bin/tests/common/walkthrough.rs`,
  included with `#[path = "../../gecko-bin/tests/common/walkthrough.rs"]`, never copied; it
  depends only on `serde_json`), the sample cyber bundle and
  `extensions/cyber-gecko/sample-sensors.yaml`. Loading ATT&CK and
  sensors is operator ingestion, not the agent's loop, so MCP gets no loader for them. Then
  one session over the real `gecko-mcp` binary: `recall`, `derive`, `cyber_claim` citing the recalled
  id, `cyber_disposition`, then `cyber_coverage_gaps`, `cyber_blinded`,
  `cyber_recommend_sources`, `cyber_precision`, asserting the claim's recall link and a
  non-null precision.

## Docs

- `KNOWN-LIMITATIONS.md`: the §6 entries.
- `extensions/README.md`: the detect API is the reference for a typed extension surface
  shared by a host bridge and the runtime.
- `gecko-mcp` README (or its tool docs): the six tools and their gating; the `[mcp]` comments
  in `gecko-runtime/src/config.rs`'s sample config and `McpConfig::allow_writes`'s doc name
  the cyber tools.
- Ledger: N23 moves to "Landed since the review" in this PR, naming this doc and the pinning
  tests; Stage 2 closes. A new Next-up row **N25** owns capping the derivation method for runs
  started over MCP (the `run` path in §6).

## Left to the builder

- Module layout inside `detect/` (one file per function or a `types.rs`).
- Where `snapshot` and `require_cyber` move to so `ops/cyber.rs` can share them.
- Whether `Database::cyber_enabled` lives on `Database` or `GeckoConfig`.
