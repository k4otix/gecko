# N55 — Reconcile the Studio specs against `gecko-server` `v0` (design)

**Date:** 2026-12-18 · **Ledger:** N55 · **Size:** S–M, docs only (no code, no `openapi.json` change)

## Intent

The two Nov 28 Studio specs (`2026-11-28-gecko-ui-architecture-and-ux-design.md`, the umbrella
direction, and `2026-11-28-gecko-studio-cyber-wireframe-spec.md`, the Cyber Walkthrough slice)
were written before `gecko-server` shipped and before bitemporality, N46–N54 and T316. Stage 4
(`gecko-studio`) is next, and it will be built from these two documents plus the generated
TypeScript client. They must describe the server that exists on `main` @65896db, so a Studio
builder never designs against a route, field or time axis that is not there.

**Goals:** both specs match `gecko-server/openapi.json` @65896db; both are committed; Stage 4
is broken into actionable ledger rows; the N55 ledger row's facts are corrected.
**Non-goals:** any code or API change (the one API addition, `allowed_roots` on `/health`,
lands in N56); Stage 5/6 detail beyond noting what the API now offers.
**Anti-goals:** a spec that promises a historical read the server cannot serve, or a dev
setup that weakens the server's Origin/bearer defenses.

## Approaches

1. **Edit both files in place (chosen).** Keep their paths and Nov 28 dates, add a
   "Reconciled 2026-12-18 against `openapi.json` @65896db" status line. They were never
   committed, so there is no history to preserve, and the ledger and other docs already cite
   these paths.
2. *New 2026-12-18 specs superseding the Nov 28 ones.* Two near-duplicate documents with
   no committed predecessor; dropped.
3. *A delta addendum next to the unchanged originals.* Leaves a builder to merge two documents
   in their head, which is the drift N55 exists to remove; dropped.

## Decisions (user rulings, 2026-12-18)

### D1 — History Snapshot semantics

- Default snapshot at T means "what we believed, as we knew it at T". On the wire and in the
  URL that is **`known_at=T` alone**: `BitemporalPoint::resolve(None, Some(T), now)`
  (`core/gecko-extension-api/src/bitemporal.rs`) reads it as `AsRecorded { valid_at: T,
  recorded_at: T }` on every two-axis route.
- An advanced control splits the axes: `as_of=W&known_at=T`, or `as_of=W` alone ("world time W
  under current knowledge").
- The timeline (`GET /memory/timeline`, no time filter; events carry recorded-time
  `created_at`) feeds the step-through bar; stepping sets `known_at`.
- Per route: `/cyber/matrix`, `/cyber/matrix/navigator`, `/cyber/detections`,
  `/cyber/detection`, `/cyber/stix/neighborhood`, `/memory/beliefs`, `/memory/recall` take both
  axes; `/memory/anomalies` takes `known_at` only (never send it `as_of`); `/memory/diff` takes
  `from`/`to` recorded times plus an optional `as_of` (omitting it evaluates each side at its
  own recorded time).
- Screen 2 reads precision from `/cyber/detection` (historical-capable), never from the
  live-only `/cyber/precision`.
- **Labeling.** A **"Live only"** badge marks every surface with no historical read when
  Snapshot mode is on: `/cyber/remediation` (`/cyber/blinded`, `/cyber/recommend-sources`,
  `/cyber/sensors`), the Run Page (`/runs/{run_id}`), and the Evidence & Impact Trace drawer
  (`/memory/belief`, `/memory/provenance`, `/memory/blast-radius`). Hybrid historical screens
  (matrix, detections, detection, neighborhood) render their `basis` split: claims (and
  verdicts) per `ClaimsBasis` (`current` | `as-of` | `as-recorded`); ATT&CK, documents and
  sensors per `ReferenceBasis` (`current` only) — e.g. *"Claims & verdicts as known at T ·
  ATT&CK, documents & sensors are live"*.

### D2 — Screen 0 learns sync state from `/health` (lands in N56)

- N56 adds `allowed_roots: Vec<String>` to `GET /api/v0/health`, populated from
  `state.roots` (`gecko-server/src/state.rs`; includes `--allow-root` flags, canonicalized),
  not `state.cfg.allowed_roots`. `/health` is already behind Host, Origin and bearer checks.
- Screen 0 treats an empty list as "sync disabled" (with the `[server] allowed_roots` /
  `--allow-root` remedy) and uses the list to show and prefill absolute root prefixes in the
  Sync modal (`~` is not expanded). Until N56 lands, the spec notes the fallback: a sync
  route answers `403 FEATURE_DISABLED`.

### D3 — Local dev handshake: Vite dev proxy

- The Vite dev proxy injects `Authorization: Bearer <token>`, so the token never enters the
  browser bundle or `localStorage`. Production token delivery (Tauri sidecar, served SPA)
  stays deferred to Stage 6.
- **`Origin` is forwarded intact** and the dev config adds `http://localhost:5173` to
  `[server] allowed_origins`, so `gecko-server`'s own Origin check stays the enforcer.
  Stripping `Origin` while injecting the token would let any page in the browser drive
  `typedb/down`, `schema-init`, `jobs/{id}/cancel` and other routes through the proxy without
  a CORS preflight. (A proxy that strips `Origin` must first reject any non-Vite `Origin` or
  `Sec-Fetch-Site: cross-site`; the spec names this as the only acceptable alternative.)
- `changeOrigin: true`, so `Host` becomes `127.0.0.1:<port>` (else `403 FORBIDDEN_HOST`);
  `/api/v0/jobs/*/events` proxied as SSE with no timeout or buffering.
- Token source: `GECKO_SERVER_TOKEN` set by the dev launcher, or
  `gecko-server --config $GECKO_CONFIG --print-token` (`--config` is required; `--print-token`
  refuses port 0).
- The Vite dev server stays bound to loopback (`server.host: "localhost"`; never `--host` or
  `0.0.0.0`). Bound wider, it is a LAN relay to `gecko-server`: a non-browser caller sends no
  `Origin`, and the proxy supplies a valid `Host` and the bearer token. `[server]
  allowed_origins` names the exact origin the browser opens (`http://localhost:5173`, or
  `http://127.0.0.1:5173` when opened by IP).
- Through the proxy the SPA's calls are same-origin, so the browser sends no CORS preflight;
  `Origin: http://localhost:5173` passes `require_origin`, and a foreign page's request
  carries its own `Origin` and is refused `403 FORBIDDEN_ORIGIN` before the injected token
  matters. The SSE stream (`fetch()`, not `EventSource`) gets the same injected header and can
  send `Last-Event-ID` on reconnect.

### D4 — Run Page vs. Job Record vs. client-only

- **Durable** — `GET /runs/{run_id}` (`RunView`): run id, kind, actor, `started_at`,
  `concept` (id/title/status/`retired_at`), MCP `tools`, and every visible memory write
  (beliefs, episodes, retrievals, supersessions, retractions, `rests_on`, contradictions).
  `GET /runs` lists them (filters `actor`, `concept_id`, `kind`).
- **Ephemeral** — `GET /jobs/{id}` and its SSE stream: `ExecutionOutcome` (`success`, `output`,
  `duration_ms`, `logs`, `logs_truncated`, `failure`), `RunOutcome.lifecycle` warnings, live
  `playbook_log` progress events; evicted by age/count/bytes.
- **Not stored** — submitted `args` (client-session only, when Studio launched the run) and
  the scopes a past run held (only the playbook's current `scopes` via `GET /playbook?id=`).
  The Run Page shows the job panels only while the job is still held, and says so otherwise.

## What each spec changes (builder's checklist)

**Umbrella (`…ui-architecture-and-ux-design.md`):** status/governance (Stages 1–3 shipped,
Stage 4 next; drop "after O7 and O3"); locked decision 3 (`.hnsw` lock) replaced by TypeDB 3.16
native vector search (embeddings derived data, invariant 8; `gecko index rebuild`); §2
"grounding" rewritten as what now exists; §3 crate tree as shipped (`gecko-runtime`,
`gecko-mcp`, `gecko-server`) plus the D3 dev handshake; §4 endpoint families rewritten from
`openapi.json` (drop `/ext/{ext}/{func}`; Navigator is `/cyber/matrix/navigator`; top-level
`POST /sync/okf`; `202` jobs + `/jobs`, `/jobs/{id}`, `/jobs/{id}/events`, `/jobs/{id}/cancel`;
`/model/fetch`, `/typedb/up` and `/typedb/down` are `202` jobs too; `GET /databases` returns
`{ databases: string[] }` only — readiness is per database (`/db/{db}/status` for bundles;
`/db/{db}/watermark` for change detection, which, like the cyber and memory reads, answers
`409 SCHEMA_MISSING` for a database with no schema), so drop the list's "readiness +
watermark" claim; `/runs`; `/playbooks`, `/playbook`; `/cyber/claim/promote`,
`/cyber/disposition/revise`, `/cyber/coverage-gaps`, `/cyber/precision`; `/db/{db}/status`;
`visibility` on writes; `max_entrenchment` on retract; error codes incl. `SCHEMA_MISSING` 409,
`NOT_CANCELLABLE`, `FEATURE_DISABLED`); §5 Global As-Of per D1; §6 sequencing with Stages 1–3
marked landed and Stage 4 split as in the ledger.

**Wireframe (`…studio-cyber-wireframe-spec.md`):** §1.1 copy table ("Human-Verified" =
entrenchment `user-stated`/`axiom`, as `MatrixCell.human_verified` and precision's
`human_verified` compute it; method stays in `Graph Details`); §2 URL contract (`known_at` and
`as_of` replace the single `as_of`); §3 shell (TypeDB 3.16 pill; snapshot bar per D1; job
tray for `202` jobs with cancel; the status pill's Start/Stop TypeDB are jobs); §4 Screen 0
per D2 and jobs (`[Start TypeDB]` streams the `typedb/up` job — `downloading_type_db`,
`bringing_up_type_db` — and re-runs `/doctor` when it ends; the stepper streams each sync
job; `SCHEMA_MISSING` → offer schema-init); §5 matrix fields as `MatrixOutcome` names
them, Navigator export route, basis label; §6 Screen 2 adds **Revise Mapping** (`promote`) and
**Revise Verdict** (`revise`), precision `human_verified` / `not_human_verified` /
`by_entrenchment` breakdown, `visibility` select; §7 Screen 3 "Live only", and its platform filter is client-side (`/cyber/blinded` and
`/cyber/recommend-sources` take no `platform` parameter; filter over each detection's blind
platforms, `steps[].platform` and the sensor rows); §8 drawer "Live
only" and `BeliefCard` fields; §9 modals add `visibility`, revise forms, retract
`max_entrenchment`, and the Log Alert Verdict modal is rewritten to `DispositionBody`: it
requires a `method` selector and has no `assumes` field (the body refuses unknown fields), so
linking a verdict to the rule's active claims is a second request, `POST /memory/rests-on`
`{ resting: <verdict belief_id>, assumptions: [<claim ids>] }`, sent after the verdict
commits; if it fails, the verdict stays committed and the modal says the link was not made
and offers to retry it (as `record_verdict_with_a_missing_assumption_keeps_the_verdict` in
`gecko-bin/tests/cyber_sample_test.rs` pins for the sandbox path); §10 Run Page per D4, plus a Playbook Runner note on N54 filters and
lifecycle warnings (Stage 5).

**Ledger:** fix the N55 row (no `known_at` on `/memory/timeline`; fold in the user's
`claims_basis`/`reference_basis` wording), mark N55 done when merged, and add Stage 4 rows
(the `gecko-studio` slice broken into scaffold + shell/onboarding, matrix, remediation,
detection workbench + write modals, Evidence & Impact drawer, Run Page/jobs, and the
walkthrough acceptance). The first row owns the generated client, the `202`/`fetch()` SSE job
client and the shell's job tray (with cancel), since Screen 0 already needs them for
`typedb/up` and the syncs; the Run Page row covers the Activity Log (`/runs`,
`/runs/{run_id}`) and attaches a job's ephemeral panels while the job is still held. The commit carries the user's uncommitted ledger edits too (the
`claims_basis`/`reference_basis` wording in the N55 row and the `BT-end`, `BT-entity-audit`
and `BT-record-history` deferred rows).

**Graph Explorer (wireframe §5.5, Screen 1B) moves to Stage 5** (implementer call; confirmed by
the user after review-spec-r1).
`the_readme_walkthrough_runs`, Stage 4's acceptance test, never needs it; its curated lenses
(actor → technique → rule → log source → sensor → verdict) join reads that no single route
serves today (`/cyber/stix/neighborhood` stops at claims and documents, with no sensor,
verdict or retrieval nodes), so scoping it is its own design question; and the umbrella §6
already places the STIX ego-graph in Stage 5. The wireframe keeps §5.5 under a "Stage 5"
heading, its `/db/:db/cyber/graph` route is marked Stage 5 in the URL contract, and the shell's
`[G]` nav entry and the matrix's `[View in Graph ->]` button are marked Stage 5.

## Left to the builder

Wording and layout of the ASCII wireframes, and the sizes of the Stage 4 rows.
