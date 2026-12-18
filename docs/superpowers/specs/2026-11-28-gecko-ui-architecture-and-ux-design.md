# GECKO UI, Runtime, and API — Architecture & UX Direction

**Status:** Reconciled 2026-12-18 against `gecko-server/openapi.json` @65896db (N55). Umbrella direction, checked against the code.  
**Date:** 2026-11-28  
**Governance:** This is an umbrella architectural and UX direction document, **not** a single ledger item. Stages 1–3 (`gecko-runtime` + CLI `--json`, `gecko-mcp`, the read models and `gecko-server` `v0`) have landed as N11–N30. Stage 4 (`gecko-studio`, the Cyber Walkthrough slice) is next, split into ledger rows N57–N63 after the pre-Studio contract check N56. Each row gets its own focused design doc. The design decisions that reconciled this document are in `2026-12-18-n55-studio-spec-reconciliation-design.md`.

---

## 1. Executive Summary & Locked-In Decisions

We are building a graphical workbench (**working name: GECKO Studio**) and shared programmatic runtime on top of **GECKO** (*Graph Execution of Contextual Knowledge Objects*). Rather than a generic force-directed graph viewer, the product is organized around **user jobs** backed by GECKO's strongly typed layers:

- **Detection Engineering & Threat Analysis (`cyber-gecko`):** STIX 2.1 / MITRE ATT&CK (v18–20.1 detection model) coverage, telemetry blindness, greedy log-source remediation, alert-disposition precision, and human-verified vs. AI-proposed claim strength.
- **Knowledge Management & Sandboxed Execution (OKF Core):** Markdown + YAML frontmatter bundles read by the OKF v0.3 consumer rules (provenance, `trust-tier`, `okf-status`, `stale-after`, `verification` events, `superseded_by`, `sources` and keyed footnotes), hierarchies, links, and Wasmtime-sandboxed JS playbooks.
- **Epistemic Memory & Audit (`mem-gecko`):** Always-on bitemporal `belief`s (world time and recorded time), `episode`s, `anomaly` contradiction hubs, `derivation` chains, `rests-on` assumption graphs with retraction blast-radius, and `retrieval-event` / `surfaced` / `informs-synthesis` provenance.

### Decisions Locked In (2026-11-28, reconciled 2026-12-18)

| # | Decision | Choice | Rationale |
| --- | --- | --- | --- |
| **1** | **Actor identity** | Default `"system"` + optional `[identity] actor` in `gecko.toml` (shown by `/health.actor`); the UI switcher is strictly a read-only **"View as"** debug lens, sent as the `view_as` query parameter on reads. | CLI, MCP and server share one actor and don't hide private beliefs from each other; supports `human:<id>` when configured; never treats a client-supplied value as write access control. |
| **2** | **UI write provenance** | Direct UI writes call shared runtime/extension functions with `ProvenanceSource::Manual`. | Avoids falsifying `ExecutableDoc` provenance via synthetic playbooks while keeping validation in one place (`cyber_gecko::detect` / `MemWriter`). Playbook execution keeps `ExecutableDoc`. |
| **3** | **Semantic index** | TypeDB 3.16 native vector search over a `belief-embedding` / `embedding-model` pair on each belief (`vector(1024, "float32") @index(hnsw:cosine)`), written in the belief's own transaction; `gecko index rebuild` is the recovery path. There is no sidecar index file and no cross-process persist lock. | The pair is derived, rebuildable data (invariant 8), so CLI, MCP and server write concurrently through TypeDB alone. Recall skips a belief whose `embedding-model` is not the configured one. |
| **4** | **Sequencing & second consumer** | O7 → O3 → `gecko-runtime` (+ CLI `--json`) → thin `gecko-mcp` → `gecko-server` (`v0`) have landed; next are N56 (contract smoke-check) and `gecko-studio` (Cyber Walkthrough slice first, N57–N63). | CLI `--json` proved `gecko-runtime`; MCP validated the read models and error envelope before `openapi.json` (`v0`) was frozen. |
| **5** | **Repository boundary** | **Two repos:** pure Rust engine, runtime, MCP, and `gecko-server` in `gecko`; React/TS SPA (+ eventual Tauri v2 sidecar wrapper) in `gecko-studio`, created now that `gecko-server` `v0` has shipped. | Keeps `gecko` 100% pure Rust (clean `Cargo.lock`, CI, `deny.toml`, `cargo audit`, releases). `openapi.json` is committed in `gecko` with a drift test, so API changes show in PR diffs. |
| **6** | **Local-first focus (defer SaaS & Tauri)** | Local-first `v0` HTTP API + browser SPA first; Tauri v2 sidecar and multi-tenant SaaS are explicitly deferred (Stage 6). | Avoids letting hypothetical SaaS/desktop constraints distort the alpha API, while keeping the clean HTTP/OpenAPI boundary that makes both straightforward later. |
| **7** | **Authoritative source of truth for authored files** | **Files on disk stay authoritative in alpha.** The UI syncs from allowed roots and never mutates `sensors.yaml` or OKF Markdown in-app. | Prevents silent divergence between git/disk files and TypeDB state. |
| **8** | **Theme & density** | **Follow system theme** (with manual Editorial Light / Tactical Dark override); **vary density per view** (`Comfortable` for reading, `Compact` for matrices/tables). No "Auto by Lens" theme flipping. | Eliminates jarring light↔dark flashes during cross-layer workflows (e.g., Cyber Detection Detail containing OKF prose + epistemic provenance). |

---

## 2. What Exists (2026-12-18)

The Studio builds against these facts about `main`:

1. **The read models are shipped.** `gecko-runtime` holds the read and write services; `gecko-server` serves them under `/api/v0` (§4). Belief listing and cards, provenance DAGs, anomaly lists, run pages, the ATT&CK matrix, detection workbenches and STIX neighborhoods are all routes, not plans.
2. **Blast-radius previews are visible-and-current.** The blast-radius route applies the same `visible-to` and current-state filter as `retract`, so a preview never leaks private belief ids.
3. **The concept read model is complete.** The concept route carries `generated_by`, `trust_tier`, `okf_status`, `stale_after`/`is_stale`, `superseded_by`/`supersedes`, `verifications`, `citations`/`cited_by`, links, hierarchy, `engine`/`scopes`/`timeout_ms`, `retired_at` and linked beliefs (O2, O4, O7, O3).
4. **Deferred memory types (`M1`, `M2`, `M3-r`):** `pivot`, `prediction-resolution`, and `resolution`/`resolves` have no production writers (`docs/refactor/OWED-WORK-LEDGER.md`). **Do not design UI screens for them.**
5. **Playbook `console.log` is captured and streamed.** A running playbook job emits `playbook_log` progress events on its SSE stream; its finished `ExecutionOutcome` carries `logs` and `logs_truncated`.
6. **Extension dependency boundary:** `extensions/*` (`cyber-gecko`) may depend *only* on `gecko-extension-api` (CI-enforced by `scripts/check-extension-deps.sh`). Only the Assembler layer composes core + extensions.
7. **IDs contain slashes:** Concept IDs (`playbooks/claim_detection`, `detections/encoded_powershell`) and memory IDs (`mem/bel/01...`) contain `/`. Because `axum` catch-all parameters must be the final path segment, a route shaped like `/concepts/{*id}/run` is invalid; every object-addressed route takes its id as the query parameter `?id=...`.
8. **Two time axes.** A belief's validity has a world-time axis (`as_of`) and a recorded-time axis (`known_at`); the reads that accept them are listed in §5. Synced reference data (ATT&CK, sensors, OKF documents) has one present state, which each historical response labels explicitly.

---

## 3. Repository & Crate Architecture

### Repository 1: `gecko` (Pure Rust — Engine, Runtime, CLI, MCP, and `v0` HTTP Server)

```text
gecko/
├── core/                        # Domain-agnostic engine + mem-gecko + semantic-index embedders
├── extensions/                  # cyber-gecko (check-extension-deps.sh stays green)
│
├── gecko-runtime/               # (lib) The Assembler & Read/Write Service Layer
│   ├── config, cache paths, TypeDB orchestrator (up/down), structured `doctor`
│   ├── extension registration (lazy) + host-bridge builder
│   ├── shared structured error type -> `{ code, field, message, details }`
│   ├── write services (sync_okf, sync_stix, sync_sensors, run_playbook, model fetch,
│   │   manual mem ops & cyber claim/disposition via `ProvenanceSource::Manual`)
│   └── read models: databases, bundles, concepts, playbooks, memory (beliefs, cards,
│       provenance, blast radius, timeline, diff, anomalies, recall), runs, cyber (matrix,
│       Navigator, coverage gaps, blinded, recommend-sources, detections, precision,
│       sensors, STIX catalog and neighborhood)
│
├── gecko-bin/                   # (bin `gecko`) thin CLI over `gecko-runtime`, with `--json`
├── gecko-mcp/                   # (bin) thin stdio MCP server over `gecko-runtime`
└── gecko-server/                # (bin + lib) thin `axum` HTTP + SSE API (`v0`)
                                 #   • 127.0.0.1 only, default port 7429
                                 #   • committed `openapi.json` with drift + wire-conformance tests
                                 #   • bearer token, Host/Origin/CORS checks, allowed roots
                                 #   • typed routes (no generic extension dispatch)
```

### Repository 2: `gecko-studio` (Stage 4)

```text
gecko-studio/
├── web/                         # React 19 + TypeScript + Vite SPA
│   ├── src/api/                 # Generated from `gecko`'s committed `openapi.json` (`v0`)
│   ├── src/jobs/                # `202` job client: fetch() SSE, Last-Event-ID resume, cancel
│   ├── src/theme/               # Editorial Light & Tactical Dark tokens + per-view density
│   ├── src/shell/               # First-run doctor onboarding, DB/URL state, job tray, Cmd+K, TypeQL admin drawer
│   ├── src/inspectors/          # Reusable "Why do we believe this?" Provenance & Blast-Radius drawer
│   └── src/views/               # Job-oriented workspaces (Cyber Walkthrough first, Knowledge, Memory Debugger, Run Page)
└── desktop/                     # Deferred (Stage 6): optional Tauri v2 wrapper spawning `gecko-server` sidecar
```

### Frontend Tech Stack (`gecko-studio/web`)
- **Framework:** React 19 + TypeScript + Vite
- **Data Fetching & Caching:** TanStack Query (manual refresh + mutation invalidation + cheap watermark polling)
- **Job streams:** `fetch()` with a streaming body parser for SSE (not `EventSource`, which cannot send the `Authorization` header or read an error envelope)
- **Styling & Primitives:** Tailwind CSS + Radix UI
- **Tables & Lists:** TanStack Table + TanStack Virtual (700+ ATT&CK techniques, large belief ledgers)
- **Structured DAGs:** React Flow (provenance, `retrieval-event` → `surfaced`, and retraction blast-radius trees)
- **Large Ego-Graphs (Stage 5):** Sigma.js (Graphology) for WebGL STIX neighborhood pivoting
- **Type Contract:** `openapi-typescript` generated from `gecko`'s committed `openapi.json` (smoke-checked in N56)

### Local Development Handshake

During development the SPA runs on Vite (`http://localhost:5173`) and reaches `gecko-server` through Vite's dev proxy:

- **Token source.** The dev launcher sets `GECKO_SERVER_TOKEN`, or runs `gecko-server --config $GECKO_CONFIG --print-token` (`--config` is required; `--print-token` refuses port 0). The proxy injects `Authorization: Bearer <token>` on every proxied `/api/v0/*` request, so the token never enters the browser bundle or `localStorage`.
- **`Origin` is forwarded intact.** The dev `gecko.toml` adds the exact origin the browser opens to `[server] allowed_origins` (`http://localhost:5173`, or `http://127.0.0.1:5173` when opened by IP), so `gecko-server`'s own Origin check stays the enforcer. Stripping `Origin` while injecting the token would let any page open in the browser drive `typedb/down`, `schema-init`, job cancels and other routes through the proxy without a CORS preflight; a proxy that strips `Origin` is acceptable only when it first rejects any foreign `Origin` or `Sec-Fetch-Site: cross-site`.
- **`changeOrigin: true`,** so the proxied `Host` is `127.0.0.1:<port>`; without it the server answers `403 FORBIDDEN_HOST`.
- **Same-origin calls.** Through the proxy the SPA's calls are same-origin, so the browser sends no CORS preflight; `Origin: http://localhost:5173` passes the Origin check, and a foreign page's request carries its own `Origin` and is refused `403 FORBIDDEN_ORIGIN` before the injected token matters.
- **SSE passthrough.** Job event streams (`/api/v0/jobs/{id}/events`) are proxied with no timeout and no buffering; the client reconnects with `Last-Event-ID`.
- **Loopback only, host check on.** The Vite dev server stays bound to loopback (`server.host: "localhost"`; never `--host` or `0.0.0.0`) and keeps its own `Host` check — pinned to a release whose host validation runs before the proxy (Vite ≥ 6.0.9, or ≥ 5.4.12 / 4.5.6), with `server.allowedHosts` unset (never `true`, no extra names) — since a GET carries no `Origin` and a DNS-rebinding page could otherwise read through the proxy with the injected token. Bound wider it would be a LAN relay to `gecko-server`: a non-browser caller sends no `Origin`, and the proxy supplies a valid `Host` and the token.
- **Production token delivery** (a Tauri sidecar, or an SPA served by `gecko-server`) is deferred to Stage 6.

---

## 4. `gecko-server` API (`v0`) & Security Posture

### Localhost Security Posture
Any website open in the user's browser can send requests to `127.0.0.1`, and GECKO exposes destructive and filesystem-reading operations (`DELETE` a database, `typedb/down`, syncs). `gecko-server` therefore enforces, on every `/api/v0/*` route:

1. **Loopback bind.** It listens on `127.0.0.1` only (default port 7429, `[server] port` or `--port`).
2. **Mandatory bearer token.** From `GECKO_SERVER_TOKEN`, else `[server] token_file`, else `<cache root>/server/<port>.token`; a missing or wrong token is `401 UNAUTHORIZED`.
3. **`Host` and `Origin` checks.** A DNS-rebinding `Host` is `403 FORBIDDEN_HOST`; a browser `Origin` not in `[server] allowed_origins` is `403 FORBIDDEN_ORIGIN`. CORS admits only those origins.
4. **Filesystem root allowlist.** `[server] allowed_roots` (absolute folders) merged with `--allow-root <dir>` flags. With no roots the sync routes answer `403 FEATURE_DISABLED`; with roots, a canonicalized path outside them is refused. Paths are absolute; `~` is not expanded.
5. **Admin TypeQL.** The query route is served only when `[server] allow_query = true` (else `403 FEATURE_DISABLED`); it runs in a **TypeDB read transaction** and is labeled an admin capability, because raw TypeQL bypasses `visible-to`.
6. **Strict input.** Every request body refuses unknown fields (`400 INVALID_JSON`), and any query key an operation does not document is `400 INVALID_INPUT`.
7. **Structured error envelope** (shared by `gecko-runtime`, CLI `--json`, MCP and HTTP):
   ```json
   {
     "error": {
       "code": "INVALID_INPUT",
       "field": "window",
       "message": "window must be an integer from 1 to 3155760000",
       "details": null
     }
   }
   ```
   `field` names the offending input when there is one; `details` is optional structured data. The codes a UI branches on:
   - input: `INVALID_INPUT`, `INVALID_JSON`;
   - lookup and state: `NOT_FOUND`, `DATABASE_NOT_FOUND`, `SCHEMA_MISSING` (`409`, the database has no GECKO schema — offer schema-init), `CONCEPT_RETIRED`, `CONCEPT_ID_COLLISION`, `ENTRENCHMENT_VIOLATION`, `TYPEDB_UNREACHABLE`;
   - security: `UNAUTHORIZED`, `FORBIDDEN_HOST`, `FORBIDDEN_ORIGIN`, `FEATURE_DISABLED`;
   - jobs and concurrency: `CONFLICT` (a per-database lock is held; the message lists the holders), `TOO_MANY_JOBS`, `NOT_CANCELLABLE`, `SHUTTING_DOWN`.

### Jobs
Long operations answer `202 Accepted` with a `JobRecord` (`id`, `kind`, `status`: `queued` | `running` | `succeeded` | `failed` | `cancelled`) instead of blocking: `typedb/up`, `typedb/down`, `model/fetch`, the three syncs and playbook runs. A client follows a job by streaming `GET /api/v0/jobs/{id}/events` (SSE frames `progress`, `state`, then exactly one of `result`, `error`, `cancelled`, each with a per-job `seq`; `204` when the job has finished and the client already has every frame, the terminal one included) or by polling `GET /api/v0/jobs/{id}`. `POST /api/v0/jobs/{id}/cancel` ends a queued job at once and stops a running playbook run at its next sandbox checkpoint; any other running job answers `409 NOT_CANCELLABLE`. The server keeps jobs in memory and evicts finished ones by age, count and result size, so a job record is ephemeral.

### Routing Convention (Slash-Safe IDs)
Object-scoped reads and actions take the id as a query parameter: `GET /api/v0/db/{db}/concept?id=playbooks/claim_detection`, `POST /api/v0/db/{db}/playbooks/run?id=playbooks/claim_detection`, `GET /api/v0/db/{db}/memory/provenance?id=mem/bel/...`.

### Endpoints (`v0`)

Each line is `METHOD path?query-parameters` → response type; a body type is named where the request has one. `view_as` (read-only visibility lens, §1 decision 1) appears on the reads that apply `visible-to`.

**System & Jobs**
- `GET /api/v0/health` → `Health`: `version`, `extensions`, `cyber_compiled`, `semantic_index_enabled`, `embedder` (`stub` | `candle`), `actor`, `allow_query`; needs no TypeDB. N56 adds `allowed_roots` (the merged, canonicalized roots; empty means sync is disabled) **(N56)**.
- `GET /api/v0/doctor` → `DoctorReport` (`ok`, `checks[]` of `name`, `status` `ok`/`warn`/`fail`, `detail`, `fix`).
- `POST /api/v0/typedb/up` → `202` job; progress events `downloading_type_db`, `bringing_up_type_db`.
- `POST /api/v0/typedb/down` → `202` job; refused while any database is held.
- `POST /api/v0/model/fetch` → `202` job staging the configured embedding model (`fetching_model`, `model_file_progress`, …).
- `GET /api/v0/jobs?database&status` → `JobList` (summaries, no results). N56 adds `JobSummary.run_id` **(N56)**, the run a succeeded playbook job produced, so the Run Page finds its job in one list call.
- `GET /api/v0/jobs/{id}` → `JobRecord`.
- `GET /api/v0/jobs/{id}/events` → SSE stream (`200`, or `204`).
- `POST /api/v0/jobs/{id}/cancel` → `JobRecord` (`200` when the job has ended — cancelled while queued, or already finished; `202` when a running playbook run stops at its next checkpoint, and its terminal frame follows on the stream).

**Databases**
- `GET /api/v0/databases` → `{ databases: string[] }`, names only. Readiness and bundles come per database from `GET /api/v0/db/{db}/status`; change detection from `GET /api/v0/db/{db}/watermark`, which, like the cyber and memory reads, answers `409 SCHEMA_MISSING` for a database with no schema.
- `POST /api/v0/databases/{db}/schema-init` → `200` (synchronous); creates the database if absent and applies the core and extension schemas.
- `DELETE /api/v0/databases/{db}` → `200`; the reserved `gecko` database is refused.
- `GET /api/v0/db/{db}/status` → `StatusOutcome` (the synced bundles).
- `GET /api/v0/db/{db}/watermark` → `{ database, token }`; equal tokens saw the same knowledge. The UI polls it for the "data changed" banner.
- `GET /api/v0/db/{db}/schema` → the live TypeQL schema with `@doc` annotations and functions.
- `POST /api/v0/db/{db}/query` → body `QueryBody` (`tql`, `limit`); admin, read transaction, only with `allow_query`.

**Knowledge & Playbooks**
- `POST /api/v0/sync/okf` → body `OkfSyncBody` (`path`, optional `database`; the database defaults to the bundle's name) → `202` job.
- `GET /api/v0/db/{db}/bundles` → bundles with their concept counts.
- `GET /api/v0/db/{db}/concepts?bundle&type&tag&trust_tier&okf_status&stale&has_program&retired&limit&cursor` → one page, no body or code.
- `GET /api/v0/db/{db}/concept?id&view_as` → `ConceptDetail` (§2 item 3).
- `GET /api/v0/db/{db}/playbooks?bundle&prefix&q&okf_status&stale&limit&cursor` → the playbooks `run` accepts.
- `GET /api/v0/db/{db}/playbook?id` → `PlaybookDetail` (markdown body, current `scopes`, lifecycle).
- `POST /api/v0/db/{db}/playbooks/run?id` → body `RunBody` (`args`) → `202` job. Its result is a `RunOutcome` (`run_id`, `execution`: `success`, `output`, `duration_ms`, `logs`, `logs_truncated`, `failure`; and `lifecycle` warnings for a deprecated, replaced or stale playbook, which never refuse the run). A playbook that ran and failed is a *succeeded* job whose `execution.success` is false.

**Epistemic Memory**
- `GET /api/v0/db/{db}/memory/beliefs?state&entrenchment&owner&visibility&contested&as_of&known_at&view_as&limit&cursor` → one page, newest first.
- `GET /api/v0/db/{db}/memory/belief?id&view_as` → `BeliefCard` (`state`, `entrenchment`, `confidence`, `visibility`, `owners`, `intervals`, `supersedes`/`superseded_by`, `retraction`, `rests_on`, `retrieval_provenance`, `domain_edges`, `contradictions`). Live only.
- `GET /api/v0/db/{db}/memory/provenance?id&max_depth&max_nodes&view_as` → derivations, origins and retrievals. Live only.
- `GET /api/v0/db/{db}/memory/blast-radius?id&view_as` → what retracting would undermine, visible-and-current. Live only.
- `GET /api/v0/db/{db}/memory/timeline?cursor&limit&view_as` → `supersede` and `retract` events, newest first by recorded time (`created_at`); it takes no time filter.
- `GET /api/v0/db/{db}/memory/diff?from&to&as_of&view_as` → beliefs added and removed between two recorded times (`from` and `to` required).
- `GET /api/v0/db/{db}/memory/anomalies?status&known_at&view_as&limit&cursor` → contradiction hubs (recorded time only; it never takes `as_of`).
- `POST /api/v0/db/{db}/memory/recall?view_as` → body `RecallBody` (`text`, `max_chunks`, `as_of`, `known_at`); the time fields are in the body, never the query. Two modes:
  - **present-state** (neither `as_of` nor `known_at`): semantic recall by `text` (required); it records a `retrieval-event` as the configured actor, so it is a write (disabled in a History Snapshot), and it refuses `view_as` (`400 INVALID_INPUT`);
  - **temporal** (`as_of` or `known_at` set): read-only, accepts `view_as`, returns the beliefs held at that point, and ignores `text`.
- Writes, all `ProvenanceSource::Manual`, all stamped with the configured actor:
  - `POST /api/v0/db/{db}/memory/episodes` → body `EpisodeBody` (`text`, `event_time`);
  - `POST /api/v0/db/{db}/memory/beliefs` → body `BeliefBody` (`text`, `method`, `confidence`, `evidence`, `valid_from`, `valid_to`, `visibility`);
  - `POST /api/v0/db/{db}/memory/supersede?id` → body `SupersedeBody` (`text`, `mode` `world-change` | `correction`, `confidence`, `entrenchment`, `reason`, `valid_from`, `valid_to`, `visibility`);
  - `POST /api/v0/db/{db}/memory/retract?id` → body `RetractBody` (`reason`, `max_entrenchment`), returning the current beliefs resting on it;
  - `POST /api/v0/db/{db}/memory/anomalies` → body `AnomalyBody` (`claims`);
  - `POST /api/v0/db/{db}/memory/rests-on` → body `RestsOnBody` (`resting`, `assumptions`).
- `visibility` (`private` | `team` | `shared`; `private` when absent) is on `ClaimBody`, `PromoteClaimBody`, `DispositionBody`, `ReviseDispositionBody`, `BeliefBody` and `SupersedeBody` only. `RetractBody`, `RestsOnBody`, `EpisodeBody` and `AnomalyBody` have no such field, and every body refuses unknown fields. A supersede, promote or revise with no `visibility` inherits the replaced belief's; giving a `team` or `shared` belief a `private` successor is refused (retract withdraws it instead).

**Runs**
- `GET /api/v0/db/{db}/runs?actor&concept_id&kind&limit&cursor&view_as` → `RunRow`s, newest first, with counts of what each wrote.
- `GET /api/v0/db/{db}/runs/{run_id}?view_as` → `RunDetail`: the durable **Run Page** (§5). Live only.

**Cyber-Gecko**
- `POST /api/v0/db/{db}/cyber/sync-stix` → body `StixSyncBody` (`path`, `bundle_name`) → `202` job; creates the database if absent. An ATT&CK domain collision fails the job with `CONCEPT_ID_COLLISION`.
- `POST /api/v0/db/{db}/cyber/sync-sensors` → body `SensorsSyncBody` (`path`, `bundle_name`) → `202` job; `sensor_notice` events name unused log sources and platforms.
- `GET /api/v0/db/{db}/cyber/sensors` → declared platforms, live sensors, stale fallback components. Live only.
- `GET /api/v0/db/{db}/cyber/matrix?platform&overlay&as_of&known_at&view_as` → `MatrixOutcome`: ordered tactics, every live technique and sub-technique as a `MatrixCell` (`status` `covered` | `blind` | `unassessed` | `undetected`, `strongest`, `claims`, `human_verified`, `rule_count`, `platforms`, `overlay`, `sub_techniques`), counts, overlay summary and `basis`.
- `GET /api/v0/db/{db}/cyber/matrix/navigator?platform&overlay&as_of&known_at&view_as` → an ATT&CK Navigator layer (format 4.5), no envelope.
- `GET /api/v0/db/{db}/cyber/coverage-gaps?view_as` → uncovered live techniques by tactic. Live only.
- `GET /api/v0/db/{db}/cyber/blinded?view_as` → blind or unassessed claims and stale sensor components. Live only.
- `GET /api/v0/db/{db}/cyber/recommend-sources?view_as` → ordered `steps` of log sources to add, plus `unfixable` claims. Live only. Neither this route nor `blinded` takes a `platform` filter.
- `GET /api/v0/db/{db}/cyber/detections?window&as_of&known_at&view_as` → every rule with status, holding claims and precision.
- `GET /api/v0/db/{db}/cyber/detection?id&window&as_of&known_at&view_as` → one rule in full: document, holding and ended claims, telemetry checklists, verdicts, precision (with `human_verified`, `not_human_verified`, `by_entrenchment`) and `basis`. The Detection workbench reads precision here.
- `GET /api/v0/db/{db}/cyber/precision?id&window&view_as` → one rule's precision, present state only (`window` required). Live only.
- `POST /api/v0/db/{db}/cyber/claim` → body `ClaimBody` (`logic_id`, `technique_id`, `method`, `confidence`, `evidence`, `visibility`).
- `POST /api/v0/db/{db}/cyber/claim/promote` → body `PromoteClaimBody` (`belief_id`, `method`, `confidence`, `reason` required and not blank, `evidence`, `visibility`): replaces a claim by a revised one.
- `POST /api/v0/db/{db}/cyber/disposition` → body `DispositionBody` (`logic_id`, `verdict`, `method` required, `evidence`, `visibility`; no `assumes`).
- `POST /api/v0/db/{db}/cyber/disposition/revise` → body `ReviseDispositionBody` (`belief_id`, `verdict`, `method`, `reason` required and not blank, `evidence`, `visibility`).
- `GET /api/v0/db/{db}/cyber/stix?type&q&platform&tactic&include_retired&limit&cursor` → the STIX catalog.
- `GET /api/v0/db/{db}/cyber/stix/neighborhood?id&hops&edges&max_nodes&max_edges&include_retired&as_of&known_at&view_as` → a 1–2 hop typed ego-graph of STIX/ATT&CK objects and concepts, with `technique-detection` claim edges and `basis`.

There is no generic extension-dispatch route: every extension read and write is a typed route above.

---

## 5. UX Architecture (Job-Oriented, Not Crate-Oriented)

### Global App Shell & Linkable URL State
- **One database per workspace.** The URL encodes `db`, selected object/view, and the History Snapshot parameters (e.g., `/db/attack/cyber/matrix?platform=Windows&known_at=2026-11-27T18:00:00Z`), so every view and historical snapshot is directly linkable.
- **First-Run Onboarding Home Screen:** When TypeDB is down or no databases exist, the home screen renders a `doctor`-driven setup flow (start TypeDB as a job, initialize schema, sync a sample bundle or STIX/sensors as jobs), with sync disabled and explained when no allowed roots are configured.
- **Job tray:** Every `202` job (TypeDB up/down, model fetch, syncs, playbook runs) appears in a shell tray with live progress from its SSE stream and a cancel button.
- **Global History Snapshot mode** (below).
- **Pervasive *"Why do we believe this?"* Provenance Inspector:** Any belief-backed value (a matrix cell, a detection claim, a precision verdict) has a one-click trigger that opens the slide-over **Provenance & Blast-Radius Inspector** (React Flow DAG) without leaving the task.
- **Non-intrusive Staleness Banner:** Watermark polling displays *"Graph updated externally — Refresh"* without yanking scroll position or open forms.
- **Theme & Density:** Follows OS system theme (with manual Editorial Light / Tactical Dark toggle); density adapts per view (`Comfortable` for OKF reading/onboarding, `Compact` for ATT&CK matrix/tables).

### History Snapshot (Two-Axis Bitemporal Reads)

A snapshot at instant T means **"what we believed, as we knew it at T"**.

- **Default: `known_at=T` alone.** On the wire and in the URL the snapshot sends only `known_at=T`; the server reads it as world time T as recorded at T (`BitemporalPoint::resolve(None, Some(T), now)` = `AsRecorded { valid_at: T, recorded_at: T }`).
- **Advanced: split the axes.** A disclosure control adds a world time: `as_of=W&known_at=T` (world time W as recorded at T), or `as_of=W` alone (world time W under current knowledge).
- **Stepping.** The snapshot bar lists the events of `GET /memory/timeline`, which takes no time filter; each event carries its recorded-time `created_at`.
- **Each step** sets the snapshot's recorded time (`known_at`) to the chosen event's `created_at`.
- **Read-only.** While a snapshot is active the app shows a top banner and disables every write trigger.
- **Which reads accept which axis:**

  | Read | `as_of` | `known_at` | Where |
  | --- | --- | --- | --- |
  | `/cyber/matrix`, `/cyber/matrix/navigator`, `/cyber/detections`, `/cyber/detection`, `/cyber/stix/neighborhood`, `/memory/beliefs` | yes | yes | query |
  | `/memory/recall` | yes | yes | JSON body (`RecallBody`), never the query; with either set it is a read-only temporal recall that ignores `text` (§4) |
  | `/memory/anomalies` | never | yes | query |
  | `/memory/diff` | optional (`from`/`to` are recorded times; without `as_of` each side is read at its own recorded time) | — | query |

- **"Live only" surfaces.** Reads with no historical form are labeled **Live only** in snapshot mode and show present state: Missing Logs (`/cyber/blinded`, `/cyber/recommend-sources`, `/cyber/sensors`, `/cyber/coverage-gaps`), `/cyber/precision`, the Activity Log and Run Page (`/runs`, `/runs/{run_id}`), and the Evidence & Impact drawer (`/memory/belief`, `/memory/provenance`, `/memory/blast-radius`).
- **Basis labels on hybrid screens.** Historical cyber reads join beliefs, which move in time, with synced reference data, which does not. Each response's `basis` says which is which: claims and verdicts carry a `ClaimsBasis` (`current` | `as-of` | `as-recorded`), while ATT&CK, documents and sensors carry a `ReferenceBasis` (always `current`). The matrix, detections, detection and neighborhood screens render it as a caption, e.g. *"Claims & verdicts as known at 2026-11-28 14:15Z · ATT&CK, documents & sensors are live"*.

### The Run Page and the Job Record

- **Durable — the Run Page** (`GET /runs/{run_id}`, `RunView`): run id, kind, actor, `started_at`, the concept (`id`, `title`, `status`, `retired_at`) for a playbook run, the tools an MCP session called, and every memory write of the run the reader can see (beliefs, episodes, retrievals, supersessions, retractions, `rests_on`, contradictions). `GET /runs` lists runs.
- **Ephemeral — the Job Record** (`GET /jobs/{id}` and its stream): the `ExecutionOutcome` (`success`, `output`, `duration_ms`, `logs`, `logs_truncated`, `failure`), `lifecycle` warnings and live `playbook_log` events. The server evicts it by age, count and size.
- **Not stored by the server:** the `args` a run was given (Studio can show them only for a run it launched in this session) and the scopes a past run held (only the playbook's *current* `scopes`, from `GET /concept?id=`, which answers for a retired concept too).
- The Run Page shows the job panels only while the job is still held, and otherwise says that its logs were not kept.

### First Vertical Slice (Stage 4): The Cyber README Walkthrough
The first UI slice implements `extensions/cyber-gecko/README.md`'s walkthrough end to end, matching the `the_readme_walkthrough_runs` acceptance test:

1. **Sync** the ATT&CK STIX bundle, `sample-sensors.yaml`, and `sample-bundle/` from allowed roots, as streamed jobs showing notices and counts.
2. **ATT&CK Coverage Matrix:**
   - Tactics as columns, expandable sub-techniques, raw **counts** (`covered / blind / undetected / live`) rather than misleading percentages.
   - **Non-color channel** (distinct icons/badges/border patterns) alongside color for `Covered`, `Blind`, `Unassessed`, and `Undetected`.
   - **Epistemic Strength Indicator:** distinguishes a **human-verified** claim (entrenchment `user-stated` or `axiom`, the API's `human_verified`) from an AI-proposed or low-confidence one — GECKO's core differentiator over a static ATT&CK Navigator layer.
   - Platform filter, threat-actor/malware overlay, and one-click **ATT&CK Navigator layer export** (`/cyber/matrix/navigator`).
3. **Missing Logs (Blindness & Telemetry Remediation):** ranked `recommend-sources` steps (log source, ATT&CK channels, unblinded rules), a cumulative unblinded step chart, unfixable and stale-sensor callouts; Live only.
4. **Detection Detail Workbench (cross-layer view):** the OKF detection doc (trust tier / status / staleness), holding and ended technique claims with an inline *"Why do we believe this?"* trigger, the platform telemetry checklist, a trailing **Precision** gauge with its human-verified breakdown, and inline forms for **Map Rule**, **Revise Mapping**, **Log Alert Verdict** (with an optional link to the rule's mappings via `rests-on`), **Revise Verdict**, and **Remove Mapping** (a **Visible Blast-Radius Preview** before `retract`).
5. **First-Class Run Page (`/db/{db}/runs/{run_id}`):** clicking any run badge from a claim, verdict, retraction, or playbook execution opens the audit page above.

### Subsequent Views (Stage 5, Built on the Same Shell)
- **Interactive Graph Explorer** (wireframe §5.5): curated threat → telemetry lenses. It needs sensor, verdict and retrieval nodes that `/cyber/stix/neighborhood` does not return, so its reads are scoped in Stage 5.
- **Knowledge Workspace (OKF):** Bundle tree, Markdown reader showing the O2/O4/O7/O3 fields (`trust-tier` badges, `okf-status`, `stale-after` warnings, `superseded_by` redirect banner, `verification` history, structured `sources` and footnote citations, `retired-at` indicators), an interactive **Playbook Runner** (playbook search with the `prefix`, `q`, `okf_status` and `stale` filters; S3 capability scope pills; a `gecko.args` JSON editor; streamed `console.log` output; lifecycle warnings, shown but never blocking; result viewer; link to the Run Page), and a live `@doc` Schema Explorer.
- **Memory Debugger (for agent developers):** full Belief Ledger, History Snapshot timeline + **Belief Diff** between two recorded times, contradiction (`anomaly`) queue, Semantic Recall sandbox (present-state recall without `view_as`; temporal recall in a snapshot), and a read-only `"View as"` visibility debugger. *(No `pivot` or `prediction-resolution` UI while M1/M2 remain deferred.)*
- **STIX Threat Neighborhood Explorer:** Searchable STIX catalog + WebGL 1–2 hop ego-graph (Sigma.js) with typed edge filters.
- **Admin TypeQL Drawer:** Collapsible bottom scratchpad, shown only when `/health.allow_query` is true, executing strictly inside TypeDB read transactions and clearly labeled as bypassing `visible-to`.

---

## 5.5. Locked-In Visual Language & Chromatic Gecko Brand System

Anchored directly in `assets/gecko_logo.png` (a 3-stop hexagonal graph mark: Ink `#01342E`, Edge `#0D6D70`, Active Node `#209F9A`), the aesthetic follows a **"Cartographic Instrument"** direction: crisp linework, calm neutral surfaces, tabular monospace telemetry (**IBM Plex Sans** + **IBM Plex Mono** with `tabular-nums`), and subtle per-plugin chromatic variation without ever washing the canvas in brand colors.

### Neutral Surfaces (System-Following; Density Varies by View)

| Role | Light (*Field Notes*) | Dark (*Instrument Night*) |
| --- | --- | --- |
| **Canvas** | `#F7F7F4` | `#0B1013` |
| **Surface / Panel** | `#FFFFFF` | `#11181D` |
| **Elevated / Well** | `#F0F1EC` | `#172127` |
| **Hairline / Strong Border** | `#E2E4DD` / `#C9CEC4` | `#213038` / `#324652` |
| **Primary / Secondary / Muted Ink** | `#102120` / `#435654` / `#6C7D7B` | `#E7EFEF` / `#9FB1B3` / `#6E8285` |

### Chromatic Gecko Plugin Family (3-Stop Logo Triad: Ink / Edge / Accent)

Plugin color appears strictly on the Gecko mark, 2–3px active rail/tab indicators, focus rings, and subtle plugin metadata chips—never as a background wash or status substitute.

| Plugin | Role | Light Triad (Ink · Edge · Accent) | Dark Triad (Ink · Edge · Accent) |
| --- | --- | --- | --- |
| **Core GECKO** | OKF Knowledge *(original logo)* | `#01342E` · `#0D6D70` · `#209F9A` | `#125750` · `#1F918C` · `#3ED2CC` |
| **Cyber-Gecko** | Detection Eng / SOC *(Tactical Ice-Cyan)* | `#062F44` · `#0D6A8A` · `#1CA3CC` | `#134B66` · `#1E8CB3` · `#38CCF2` |
| **Mem-Gecko** | Epistemic Substrate *(Archival Slate-Indigo)* | `#1E224F` · `#434DA1` · `#6674D9` | `#2F3573` · `#5866C4` · `#8896F7` |
| **Finance-Gecko** | Future *(Forest / Banknote Green)* | `#0B3620` · `#1B6E43` · `#2EA365` | `#165232` · `#288F5A` · `#47CC85` |
| **Governance / Legal-Gecko** | Future *(Burnished Brass)* | `#3A2909` · `#825E15` · `#BD8C24` | `#5C4312` · `#A67C23` · `#E0B24A` |
| **Intel-Gecko** | Future *(Mineral Amethyst)* | `#2E1947` · `#633A94` · `#8E60C7` | `#4A2A70` · `#7F52B8` · `#B286EB` |
| **Bio-Gecko** | Future *(Fluorescent Orchid)* | `#451535` · `#8C2C6C` · `#C44D9C` | `#6B2152` · `#B33E8B` · `#E675C0` |

### Semantic Status & Epistemic Strength (Always Paired with Non-Color Channels)

| State | Non-Color Channel | Light (Bar · Fg · Bg) | Dark (Bar · Fg · Bg) |
| --- | --- | --- | --- |
| **Covered** | `✓` glyph + solid left bar | `#198754` · `#136B42` · `#E7F6EE` | `#2ECC81` · `#5CE09F` · `#0D291D` |
| **Blind** | `▲` glyph + diagonal hatch | `#D97706` · `#9A5508` · `#FEF4E4` | `#E89B25` · `#F7B955` · `#2B1F0B` |
| **Unassessed** | `?` glyph + dashed border | `#C4CDD1` · `#4D5D63` · `#EFF2F3` | `#33454E` · `#9FB0B6` · `#162026` |
| **Undetected Gap** | `·` glyph + quiet surface | `#DFE3DE` · `#667376` · `#F5F6F3` | `#202C33` · `#72858B` · `#10171B` |
| **Retracted / Blast Radius** | `✕` glyph / strikethrough | `#D12F46` · `#A61E31` · `#FDECEF` | `#E5485E` · `#F97A8B` · `#2D1218` |
| **Human-Verified Claim** | `●` + solid confidence bar | `#167963` · `#0F4D3F` | `#2DC2A0` · `#6CE0C4` |
| **AI-Proposed Claim** | `◇` + segmented bar + numeric score | `#7C56C2` · `#5D3C99` · `#F3EEFC` | `#9A75E8` · `#C5A8FF` · `#201733` |

---

## 6. Phased Sequencing (Ledger Breakdown)

| Stage | Repo | Scope | Exit Criterion / Proof |
| --- | --- | --- | --- |
| **Prereq: O7 & O3** | `gecko` | OKF v0.3 reads and `sources` / keyed footnotes. | Landed. |
| **Stage 1: `gecko-runtime` + CLI `--json`** | `gecko` | Assembler orchestration in `gecko-runtime` with the structured error envelope and `[identity] actor`; `--json` on CLI commands. | Landed (N11). |
| **Stage 2: Read Models + `gecko-mcp`** | `gecko` | Read-model queries, playbook log capture, and a thin stdio `gecko-mcp`. Embeddings live in TypeDB (§1 decision 3), so no cross-process index lock exists. | Landed (closed with N23; N24–N25 followed). |
| **Stage 3: `gecko-server` (`v0`)** | `gecko` | Thin `axum` server over `gecko-runtime`: bearer token, `Host`/`Origin` checks, allowed roots, read-tx TypeQL, typed routes, `202` jobs with SSE and cancel, committed `openapi.json` (`v0`) + drift test. | Landed (N26a–N30; Studio-readiness follow-ups N48–N54). |
| **Pre-Stage 4: contract check (N56)** | `gecko` | `openapi-typescript` smoke-check, `allowed_roots` on `/health`, README fixes. | `openapi-typescript` generates cleanly; `just pre-review` green. |
| **Stage 4a: scaffold, shell & onboarding (N57)** | `gecko-studio` | Vite/React/TS SPA; generated client; dev proxy (§3); the `202`/`fetch()` SSE job client with `Last-Event-ID` resume and cancel; shell (DB picker, URL state, job tray, watermark banner, History Snapshot bar, theme/density); Screen 0 onboarding. | A fresh checkout reaches a synced database from Screen 0 with every step as a streamed job. |
| **Stage 4b: ATT&CK matrix (N58)** | `gecko-studio` | Matrix with counts, non-color channels, human-verified vs AI-proposed, platform filter, overlay, Navigator export, basis caption. | Matrix matches `/cyber/matrix` for the sample data, live and at a snapshot. |
| **Stage 4c: Missing Logs (N59)** | `gecko-studio` | `blinded`, `recommend-sources` and `sensors`, client-side platform filter, cumulative chart, Live only. | The sample's blind rules and recommended steps render with correct counts. |
| **Stage 4d: Detection workbench & write modals (N60)** | `gecko-studio` | Detection list + workbench via `/cyber/detection`; Map Rule, Revise Mapping, Log Alert Verdict (+ `rests-on`), Revise Verdict, Remove Mapping with blast-radius preview; inline error-envelope handling. | Every write round-trips against the sample; field errors render inline. |
| **Stage 4e: Evidence & Impact drawer (N61)** | `gecko-studio` | Belief card, provenance DAG, AI search context firewall, blast radius; Live only. | Opens from every belief-backed value in 4b–4d. |
| **Stage 4f: Activity Log & Run Page (N62)** | `gecko-studio` | `/runs` list and `/runs/{run_id}` page; job panels attached while the job is held (found by Studio's session map, else by matching `JobSummary.run_id` **(N56)** in `GET /jobs?database=<db>&status=succeeded`); a minimal playbook launcher (id + `args` JSON → `POST /playbooks/run`). | Every 4d write and a playbook run link to a correct Run Page. |
| **Stage 4g: Walkthrough acceptance (N63)** | `gecko-studio` | Scripted end-to-end run of the walkthrough through the UI: syncs via Screen 0, the seven playbook runs via the 4f launcher, inspection via 4b–4e. | The UI reproduces `the_readme_walkthrough_runs`. |
| **Stage 5: Knowledge Workspace, Memory Debugger, Graph Explorer & STIX Ego-Graph** | `gecko-studio` (+ `gecko` reads for Graph Explorer) | Full OKF reader, Playbook Runner, Memory Debugger (History Snapshot + diff + anomalies + `"View as"`), Graph Explorer (scoping the sensor/verdict/retrieval reads it needs), STIX Sigma.js ego-graph. | All workflows polished and URL-linkable. |
| **Stage 6 (Deferred): Tauri v2 Sidecar, token delivery & SaaS** | `gecko-studio` / `gecko` | Package `gecko-studio/desktop` spawning `gecko-server` as a sidecar with native file pickers and production token delivery; revisit multi-user auth and upload-based ingest only when a real SaaS user exists. | Native desktop bundle works without touching `gecko`'s `Cargo.lock`. |
