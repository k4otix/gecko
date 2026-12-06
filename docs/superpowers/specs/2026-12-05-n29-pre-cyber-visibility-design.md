# N29-pre: one visibility rule for cyber reads and writes

**Ledger item:** N29-pre (`docs/refactor/OWED-WORK-LEDGER.md`), ahead of N29a (sensors,
matrix, Navigator) and N29b (detections workbench). **Branch:** `n29-pre-cyber-visibility`.
**Supersedes:** the sentence "Cyber reads do not consult the actor and take no `view_as`" in
[`2026-12-03-gecko-server-design.md`](./2026-12-03-gecko-server-design.md) (§ on `view_as`).
`/cyber/sensors` (N29a) stays actor-free, because sensors carry no belief visibility.

## Intent

The cyber detect reads (`coverage_gaps`, `blinded`, `recommend_sources`, `precision`) count
every claim and verdict in the database, whoever wrote it and whatever its visibility. The
memory reads count only beliefs visible to the reading actor. The claim and verdict writes
always write `private`. Three things follow:

- Studio's cyber screens and memory screens disagree on one database. A user who sees
  another actor's private claim on a cyber screen and clicks through to its provenance,
  blast radius or retraction gets `404`, because the memory routes enforce `visible-to`.
- The N29a matrix and N29b workbench take `view_as` (the Studio debug filter). If they
  honour visibility while the four existing reads do not, adjacent screens disagree.
- Because every claim is private, a second actor never sees another's claims, so team
  detection engineering across actors is impossible. (By default the CLI, the server and
  MCP all run as the one `[identity] actor`, so this bites when hosts run under different
  actors, or when Studio reads with `view_as`.)

N29-pre puts the cyber reads under the memory rule and lets writers choose a visibility. It
changes no schema and adds no route, so N29a stays a read-only item.

## Goals

1. Every cyber detect read counts only claims and verdicts visible to the reading actor
   (`team` or `shared` visibility, or owned by the actor), the same rule as the memory reads.
2. The four HTTP cyber reads accept `?view_as=` (`ReadDb`) and their outcomes name the actor
   they were read as.
3. The claim and verdict writes take an optional `visibility` (`private`, `team`, `shared`)
   on every surface: the sandbox (`gecko.callExtension("cyber-gecko", "claim", …)`), the
   runtime (`ClaimOpts`, `DispositionOpts`), HTTP (`ClaimBody`, `DispositionBody`) and MCP
   (`cyber_claim`, `cyber_disposition` inputs). Absent means `private`, the visibility every
   belief write uses today. These are the first writes in the codebase that can publish a
   belief to other actors; no `mem.*` or memory-route write takes a visibility.
4. Blindness is evaluated by a shared Rust telemetry evaluator over the claimed techniques'
   live analytics and requirements and the live sensors, instead of the persisted
   `claim-platforms($now)` function. N29a's matrix and N29b's checklist reuse it.

## Non-goals

- No `as_of` / `known_at` on the cyber reads. They stay present-state; N29a adds the shared
  bitemporal point.
- No change to the persisted cyber TypeDB functions, so no schema migration and no
  `schema-init` for existing databases. `undetected-techniques($now)` and
  `claim-platforms($now)` stay defined, actor-free, and are no longer called by the detect
  reads (they remain available to `gecko query` and playbooks). Their `@doc` is unchanged,
  since editing it is a schema change.
- No new report fields beyond `actor` on the runtime outcomes. The report shapes
  (`CoverageGaps`, `Blinded`, `SourceRecommendation`, `Precision`) are unchanged on the wire,
  so the playbook-visible JSON does not change.
- No change to the default visibility: it stays `private`.

## Anti-goals

- **Visibility never fails open.** A fresh actor with no `agent` node still sees `team` and
  `shared` claims and nothing private (CLAUDE.md, "Visibility reads must work for an actor
  with no `agent` node"). Nothing in a read writes an `agent` node.
- **No fabricated visibility.** A `visibility` value that is not `private`, `team` or
  `shared` is an error on every surface, never a silent `private`: `INVALID_INPUT` naming
  `visibility` in the sandbox and MCP, and over HTTP `400 INVALID_JSON` from the body parser,
  as a bad `method` is refused today.
- **No second copy of the visibility fragment.** cyber-gecko and mem-gecko use one fragment.

## Approaches considered

- **A. Only the new N29 reads honour visibility.** Smallest change; adjacent screens
  disagree, and with private-only writes `view_as` can never see another actor's claims.
- **B. One visibility rule for every cyber read, and a writer-chosen visibility (chosen).**
  Every cyber and memory screen agrees, visibility never fails open, and team claims become
  possible. Done as its own PR so N29a stays read-only.
- **C. Cyber reads stay actor-free.** Matches the server spec as written, but a screen shows
  claims the memory routes then refuse with `404`, and `view_as` means nothing there.

The user chose B, as a separate N29-pre PR.

**Agent writes.** MCP writes run under `WritePolicy::Agent`, which limits methods and
entrenchment tiers but not visibility. The options were: agents write any visibility (A),
agents capped at `private` (B), or `team` but not `shared` (C). **The user chose A:** an MCP
agent may write `team` or `shared` claims and verdicts, and they appear in every actor's
cyber reads. Their `entrenchment` (`llm`, `tool-derived`) keeps them distinguishable from
human claims; no new `WritePolicy` rule.

## Design

### The visibility fragment, single-sourced

`visible_to_actor(var, tag)` (`core/mem-gecko/src/tql.rs`, the read-only `not { not { … } }`
form over the `$aid` string parameter) moves to `gecko-extension-api` as a public function
(e.g. `gecko_extension_api::visibility::visible_to_actor`), with its doc comment. The public
function takes the actor parameter's name as a `&'static str` (never caller input) instead
of hard-coding `$aid`, because cyber already uses `$aid` for analytic ids; cyber's queries
name it `$actor` (builder's call, recorded here). Its `not { not { … } }` form yields at
most one row per belief, even one both owned by the actor and team-visible. mem-gecko
calls it from there (its `pub(crate)` copy is deleted; `VISIBLE_TO_AID`, the other form, stays
in mem-gecko if only mem uses it). cyber-gecko may depend only on `gecko-extension-api`
(`scripts/check-extension-deps.sh` forbids `gecko-engine` and `typedb-driver`; cyber-gecko
does not depend on mem-gecko), so this is the one place both can reach.

### Detect read signatures

Each read takes the actor whose view it reads:

```rust
pub async fn coverage_gaps(graph: &dyn GraphReader, actor: &ActorId, now: DateTime<Utc>) -> …
pub async fn blinded(graph, actor, now) -> …
pub async fn recommend_sources(graph, actor, now) -> …
pub async fn precision(graph, actor, now, req) -> …
```

The sandbox bridge passes `ctx.actor` (host-stamped, unforgeable). `gecko-runtime` passes
`Database.actor` (the configured actor, or `view_as` through `Database::with_actor`). MCP's
cyber reads pass the MCP session's database actor, as today's memory reads do.

### The visible claims read

One query replaces `claim-platforms($now)` as the source of claims:

```
match technique-detection (detecting-logic: $d, detected-technique: $t, detection-claim: $b);
      true == holds-at($b, $now);
      <visible_to_actor("$b", "c")>
fetch { concept_id: $d.concept-id, technique_concept_id: $t.concept-id,
        technique: $t.attack-id, retired: $t.retired-attack-id, … }
```

Liveness of `$t` (`revoked`, `deprecated`, `retired-at`) is fetched, not filtered: a claim
on a dead technique is reported, unassessed on every declared platform, as today. STIX
import stores explicit `false` flags (`stix/mod.rs:353-359`), so a technique is live iff
`revoked != Some(true) && deprecated != Some(true) && retired_at.is_none()`, never by
`is_some()`. A sync-retired technique loses its `attack-id` and has no
`retired-attack-id` (`cyber_stix_sync_test.rs:564-574`); all three flags decide deadness,
while `BlindedDetection`'s retired fields stay keyed on `retired-attack-id` as today. Rows are
grouped by (detecting logic, technique) into `ClaimKey`, as `claim_statuses` groups them now.

`coverage_gaps` reads all live techniques (the existing liveness rule) and subtracts the
techniques of visible claims holding now; it no longer calls `undetected-techniques($now)`.
The sub-technique counts and `by_tactic` grouping are unchanged and follow from that gap
set.

`precision` adds `visible_to_actor("$bel", …)` to its disposition read. A verdict another
actor wrote privately does not count.

### The shared telemetry evaluator

A new cyber-gecko module (e.g. `detect/telemetry.rs`) evaluates (technique, platform) pairs
against the live sensors, in Rust, from batched reads (`read_rows`, as `analytic_readings`
does now):

1. **Declared platforms:** the union of `platform` over live `monitored-environment`s (there
   may be several sensor bundles).
2. **Live analytics** of each requested (technique, platform): live detection strategy →
   live analytic on that platform (today's first `analytic_readings` read). Status is
   evaluated over **every** live analytic, as `live-analytic` does; today's tie-break on
   duplicate attack-ids (keep the smaller concept id) applies only to what the report
   lists, never to the status (builder's call, recorded here).
3. **Requirements** of those analytics on live data components: requirement identity,
   `log-source-name`, `log-source-key`, channels, the component's concept id, title and
   `component-key`.
4. **Live sensors:** concept id, title, platforms, `log-source-key`s,
   `covered-component-key`s. Keys are compared as stored (both sides are already trimmed and
   lowercased at ingest); names and keys are never zipped by array index.

Evaluation, matching the persisted functions exactly:

- A requirement is satisfied on platform `p` when a live sensor on `p` has its
  `log-source-key` (collected) or has a `covered-component-key` equal to its component's
  `component-key` (fallback). Each requirement records which: `RequirementStatus::
  CollectedByLogSource { sensors } | CoveredByFallback { sensors } | Missing`, where `sensors`
  are sensor concept ids (collected wins when both hold).
- An analytic on `p` is **covered** when it has at least one live requirement and none is
  `Missing`; otherwise it is **blind** (an analytic with no live requirement is blind,
  `no-requirements`, as `cyber_functions.tql` has it).
- A (technique, platform) is **covered** when any of its analytics is covered, **blind**
  when it has analytics and none is covered, and **unassessed** when it has none or the
  technique is not live. This is `PlatformStatus`, an internal enum.

`blinded` and `recommend_sources` consume the evaluator's per-pair result instead of
`claim_statuses` + `analytic_readings` + the `analytic-gaps` read; their missing-log-source
lists come from the `Missing` requirements. The evaluator's output keeps what N29a and N29b
need (per-analytic requirement checklists with sensors), even where `blinded` uses less.
`require_judgeable` (no sensor file or no detection strategies → `NOT_FOUND`) and
`stale_sensor_components` are unchanged.

**Consistency (builder's call, recorded here).** In `gecko-runtime` every detect read runs on
one `TransactionReader` snapshot, so status and gaps cannot tear. The sandbox bridge's
`GraphReader` may give each read its own snapshot; today's `GraphChanged` checks exist only
because `claim-platforms` decided a status that later reads could contradict. With status
and checklist from the same batched reads those checks are tautologies and are removed; a
sync landing between two reads of one sandbox call can yield a stale-but-coherent answer
for that call, which `coverage_gaps` can already do today. Nothing else constructs
`DetectError::GraphChanged`, so the variant and its arm in `gecko-runtime/src/ops/cyber.rs`
are removed. `KNOWN-LIMITATIONS.md` records
it; one snapshot per sandbox detect call is out of scope.

**Parity pin:** a live-TypeDB test builds a fixture where every claim is `team`, runs the
evaluator over all claims, and asserts its (logic, technique, platform, status) set equals
`claim-platforms($now)`'s rows. It covers covered, blind (missing source, and no
requirements), unassessed (no analytic, and a retired technique), a sensor covering by
fallback, two sensor bundles, and two analytics on one platform where one is covered.

### Write visibility

- **cyber-gecko:** `ClaimRequest::new` and `DispositionRequest::new` take a `Visibility`;
  `claim`/`disposition` put it on the `BeliefDraft` instead of `Visibility::Private`. The
  sandbox parsers (`claim_request`, `disposition_request`) read an optional `"visibility"`
  string: absent or JSON `null` → `Private` (as `opt_method` treats `method`, and as HTTP and
  MCP treat an absent optional); any other non-string, or a string that is not one of the
  three kebab values → an error naming the field.
- **gecko-runtime:** `ClaimOpts.visibility` and `DispositionOpts.visibility`
  (`Visibility`, callers pass `Private` for the default).
- **gecko-server:** `ClaimBody.visibility` and `DispositionBody.visibility`, optional,
  `#[serde(default, with = "kebab::option")]` + `#[schemars(with = "Option<KebabVisibility>")]`;
  absent → `private`. `just openapi`, and the contract tests in
  `gecko-server/src/openapi/contract_tests.rs` gain the field.
- **gecko-mcp:** `CyberClaimInput.visibility` and `CyberDispositionInput.visibility`,
  optional strings parsed with the existing `kebab_value("visibility", …)` helper and the
  same `enum` schema extension the beliefs input uses.
- The sample playbooks `claim_detection.md` and `record_verdict.md` forward
  `gecko.args.visibility` when given.

The write path is unchanged otherwise. A claim's evidence is still checked visible to the
writer; a `team` claim's owner is still the writer.

### Read outcomes and routes

- `CoverageGapsOutcome`, `BlindedOutcome`, `SourceRecommendationOutcome` and
  `PrecisionOutcome` gain `actor: String`, the actor read as (the N22/N27/N28 outcome
  convention). This is an additive response change.
- The four HTTP routes take `ReadDb` instead of `PlainDb`. `PrecisionQuery` has no
  `deny_unknown_fields` already and declares no `view_as` (ReadDb owns it). `view_as` with an
  unknown actor reads as that actor (sees team/shared only), as on the memory reads.
- The server design's "Cyber reads do not consult the actor" sentence is superseded by this
  doc; the routes module doc in `gecko-server/src/routes/cyber.rs` is rewritten to match.

### Behaviour change, and where it is recorded

An actor now sees only its own private claims and verdicts plus every `team` and `shared`
one. Claims written before N29-pre are all private, so:

- a host running as the configured actor (by default the CLI, the server and MCP share
  one `[identity] actor`) still sees every claim written under it;
- claims written under another actor (a host with a different config) disappear from
  this actor's coverage, blindness, recommendations and precision until rewritten as
  `team`, or read with `view_as` that actor.

`KNOWN-LIMITATIONS.md` gains a cyber visibility section stating the rule, the default, this
upgrade consequence, that agents may publish `team`/`shared` claims, and that
`undetected-techniques`/`claim-platforms` remain actor-free. It also records:

- **Promotion is claim + retract, never supersede.** `supersede` writes a private
  replacement and carries no domain edge (`technique-detection`, `alert-disposition`), so
  superseding a claim would drop its edge and reopen the gap. To promote an agent's `team`
  claim to a human-verified one: `POST /cyber/claim` (`human-assertion`, `team`), then
  `POST /memory/retract` on the agent's claim (allowed: retract accepts another actor's
  visible belief). N29b and Studio must not wire promotion to `/memory/supersede`.
- **Cross-actor provenance.** A `team` claim citing the writer's private evidence succeeds;
  another actor reading its provenance sees no sources (the N22 rule). A private verdict by
  B that rests on A's `team` claim is not in A's retract blast radius.
The ledger replaces the combined N29 row with three: **N29-pre** (this doc, closed in this
PR), **N29a** (`/cyber/sensors`, `/cyber/matrix`, `/cyber/matrix/navigator`, the shared
bitemporal point, ATT&CK 20.1 latency check) and **N29b** (`/cyber/detections`,
`/cyber/detection?id=`, composed with N27's concept doc in one snapshot), carrying the
decisions already made for them: tactic order from the stored `x-mitre-matrix`
`tactic_refs` with an attack-id fallback; Navigator as a sibling route; the roll-up "any
platform blind ⇒ blind, else any covered ⇒ covered, else unassessed"; strength from
`entrenchment` + `confidence`, not `derivation-method`; `/cyber/sensors` on `PlainDb`.

## Tests (by what they pin)

- **Visibility of each read** (live TypeDB, `gecko-bin` or `gecko-runtime` integration):
  actor A writes a private claim and a private verdict; actor B (fresh, no `agent` node)
  sees the technique as a gap, no blinded entry, no recommendation step, and no verdict in
  precision; A sees all of them; a `team` claim by A is seen by B. No `agent` node is
  created by B's reads.
- **Parity** of the evaluator with `claim-platforms($now)` (above).
- **Write visibility** on each surface: absent → private; `team` round-trips (read back
  through `/memory/beliefs?visibility=team` or the belief detail); a bad value is
  an error naming `visibility` (sandbox error string, MCP `INVALID_INPUT`, HTTP `400 INVALID_JSON`).
- **HTTP:** each of the four reads accepts `view_as` and names the actor; `openapi.json`
  drift and wire-conformance tests pass with `--features cyber`.
- Unit tests of the evaluator over `MockGraph` (`detect/testing.rs`) for each status rule,
  including a technique with explicit `revoked: false` (live) and a sync-retired one.
- **Ripple:** the `actor` field touches the contract-test fixtures
  (`gecko-server/src/openapi/contract_tests.rs`) and the MCP cyber unit tests
  (`gecko-mcp/src/server/cyber.rs`); `PlainDb` may become unused in the cyber routes module;
  existing `gecko-bin/tests/cyber_detect_test.rs` tests that seed and read under different
  actors are updated to the new rule, not loosened.

## Left to the builder

- The module and type names (`telemetry.rs`, `RequirementStatus`, `PlatformStatus`) and how
  many batched reads the evaluator uses, provided it batches with `read_rows` and never reads
  per pair in a loop.
- Whether `VISIBLE_TO_AID` moves with `visible_to_actor` (move it only if cyber needs it).
- Exactly where each live-TypeDB test lives, following the existing cyber test files.
