# GECKO Studio — Cyber Walkthrough Vertical Slice Wireframe & UX Spec

**Status:** Reconciled 2026-12-18 against `gecko-server/openapi.json` @65896db (N55). Draft wireframes for Stage 4 (ledger rows N57–N63), with the Graph Explorer and practitioner copy passes.  
**Date:** 2026-11-28  
**Parent Direction:** [2026-11-28-gecko-ui-architecture-and-ux-design.md](./2026-11-28-gecko-ui-architecture-and-ux-design.md) (API, History Snapshot semantics, Run Page vs Job Record, dev handshake)  
**Reconciliation decisions:** [2026-12-18-n55-studio-spec-reconciliation-design.md](./2026-12-18-n55-studio-spec-reconciliation-design.md)  
**Reference Walkthrough:** `extensions/cyber-gecko/README.md` (`the_readme_walkthrough_runs`)

---

## 1. Purpose & Scope

This specification defines the screen layouts, component anatomy, interaction flows, empty/error states, and URL contracts for **GECKO Studio's first vertical slice**: the Cyber-Gecko detection-engineering workflow, run interactively in the browser against `gecko-server` (`v0`).

The slice exercises every layer of GECKO in one practitioner journey:
1. First-run health check (`doctor`) and syncing ATT&CK STIX + `sensors.yaml` + OKF detection rules, each as a streamed job.
2. Inspecting the live **ATT&CK Coverage Matrix** (coverage gaps, blind rules, Human-Verified vs. AI-Proposed distinction, raw counts, threat-actor overlays).
3. *(Stage 5)* Pivoting visually across threat actors → techniques → rules → log sources → sensors → verdicts in the **Interactive Graph Explorer** (§5.5).
4. Drilling into the **Detection Rules Workbench** (`detections/encoded_powershell`, `detections/scheduled_task_persistence`, etc.) to map and revise rule mappings, inspect platform telemetry requirements, log and revise alert verdicts (optionally linked to the rule's mappings via `rests-on`), and track trailing precision.
5. Prioritizing telemetry onboarding in **Missing Logs** (recommended log sources + channels + cumulative ROI curve).
6. Tracing lineage via the pervasive **Evidence & Impact Trace** inspector and removing a rule mapping through the **Impact Preview Confirmation Modal** (visible-and-current blast radius).
7. Auditing any operation in the **Activity Log** (`run_id`) and stepping back through **History Snapshots** (as known at T).

All visual tokens follow the locked-in **Cartographic Instrument** palette in parent spec §5.5 (Core Verdigris Teal, Cyber Tactical Ice-Cyan `#062F44 / #0D6A8A / #1CA3CC` light · `#134B66 / #1E8CB3 / #38CCF2` dark, system-following Light *Field Notes* / Dark *Instrument Night*, per-view density, and IBM Plex Sans + IBM Plex Mono `tabular-nums`).

### 1.1 Practitioner-First Copy & Progressive Disclosure

To keep the product feeling like a daily operational SOC/detection-engineering workbench rather than an academic epistemology tool, **primary UI surfaces use crisp practitioner language**, while **exact GECKO graph primitives stay one hover or click away** inside tooltips, collapsible **`Graph Details`** disclosures, and the agent-developer Memory Debugger:

| Primary Practitioner Surface | Underlying GECKO Primitive (in Tooltips / `Graph Details`) |
| --- | --- |
| **Human-Verified (`● 80%`)** | A claim whose entrenchment is `user-stated` or `axiom` — the API's `human_verified` (`MatrixCell.human_verified`, precision's `human_verified`, `GraphEdge.human_verified`); the percentage is its `confidence` |
| **AI-Proposed (`◇ AI 72%`)** | A claim whose entrenchment is `llm` (the tier `llm-synthesis` writes); the matrix and rule list carry only `entrenchment` and `confidence` per claim, so the workbench's `Graph Details` is where `method` is shown |
| **Mapped ATT&CK Coverage** / **Detection Rules** | `technique-detection` belief edge + `concept` |
| **Alert Verdicts** / **Rule Precision** | `alert-disposition` belief edge + precision over a window (`human_verified`, `not_human_verified`, `by_entrenchment`) |
| **Missing Logs** | `blinded` + `recommend-sources` + `sensors` |
| **Trace Evidence & Impact** | `derivation` + origins + `informs-synthesis` + visible blast radius |
| **AI Search Context (not verified evidence)** | `retrieval-event` → `surfaced` (`similarity`, `was_used`) — Invariant 8 firewall |
| **Downstream Impact / Impact Preview** | `rests-on` + visible-and-current blast radius |
| **History Snapshot (Read-Only)** | `known_at` (recorded time; world time follows it unless split with an advanced `as_of`) |
| **Activity Log** | `run_id` (`/runs`), plus its job record while the server holds it |
| **Operator** (`View as` debug filter) | `[identity] actor` from `/health.actor`; `View as` is the read-only `view_as` query parameter |

---

## 2. URL & State Contract

Every view is linkable, bookmarkable, and refresh-safe. One database = one workspace. Because concept and belief IDs contain `/`, object IDs are passed as query parameters (never trailing wildcard path segments).

| Route | Query Params | Purpose |
| --- | --- | --- |
| `/onboarding` | — | Setup & Health (`doctor` + TypeDB / DB setup screen) |
| `/db/:db/cyber/matrix` | `platform`, `overlay`, `status`, `source`, `q`, `selected`, `known_at`, `as_of`, `view_as` | Live ATT&CK Coverage Matrix (Cyber home) |
| `/db/:db/cyber/remediation` | `platform`, `view_as` | Missing Logs & Telemetry ROI Planner + Sensors (Live only) |
| `/db/:db/cyber/detections` | `id`, `window`, `known_at`, `as_of`, `view_as` | Detection Rules catalog + Rule Workbench |
| `/db/:db/runs` | `actor`, `concept_id`, `kind`, `view_as` | Activity Log list (Live only) |
| `/db/:db/runs/:run_id` | `view_as` | First-class Run Page (Live only) |
| `/db/:db/cyber/graph` | `preset`, `nodes`, `edges`, `focus`, `known_at`, `as_of`, `view_as` | Interactive Graph Explorer (Stage 5) |
| `/db/:db/knowledge` | `id`, `bundle`, `status`, `trust` | OKF Bundle & Playbook Workspace (Stage 5) |
| `/db/:db/memory` | `id`, `state`, `known_at`, `as_of`, `view_as` | Agent Developer Memory Debugger (Stage 5) |

Global query params (`known_at`, `as_of`, `view_as`) persist across navigation within `/db/:db/*` until explicitly cleared. A Live-only screen ignores `known_at`/`as_of`, keeps them in the URL, and shows the **Live only** badge. History Snapshot semantics are defined in the parent spec §5 (*History Snapshot*): `known_at=T` alone by default, `as_of` only when the user splits the axes.

---

## 3. Global Application Shell

```text
+---------------------------------------------------------------------------------------------------+
| [GECKO Mark*]  [DB: attack-prod v]  [Operator: human:eddie v]  [Cmd+K Search...]  [⟳ Jobs 1] [◷ Live] [● TypeDB 3.16] ◐ |
+---------------------------------------------------------------------------------------------------+
| (Optional Banner A — Watermark Delta)                                                             |
|  i  Graph updated externally (CLI or MCP agent wrote to attack-prod).           [Refresh View]  x |
+---------------------------------------------------------------------------------------------------+
| (Optional Banner B — History Snapshot · Read-Only Mode)                                           |
|  ◷  AS KNOWN AT: 2026-11-28 14:15:00Z  [< Prev] [Mapping removed · enc_ps v] [Next >] [Split axes ▸]|
|     Read-only snapshot · claims & verdicts as known then · ATT&CK, docs & sensors live [Back to Live]|
+------+--------------------------------------------------------------------------------------------+
|      |  DETECTION OPS                                                                             |
|  [M] |  ATT&CK Matrix      (Cyber · Tactical Ice-Cyan 3px left pip when active)         [ 7 ]     |
|  [L] |  Missing Logs       (Blindness & Telemetry ROI Planner)                          [ 6 ]     |
|  [R] |  Detection Rules    (Coverage, Telemetry, Verdicts & Precision)                  [14 ]     |
|  [G] |  Graph Explorer     (Interactive Threat → Telemetry Canvas — Stage 5)                      |
|      |  AUDIT & SETUP                                                                             |
|  [A] |  Activity Log       (Run list + Run Pages)                                       [ 6 ]     |
|  [S] |  Setup & Health     (doctor checks & workspace onboarding)                                 |
|  --- |                                                                                            |
|  [K] |  Knowledge          (OKF Bundles & Playbooks — Stage 5 · Core Verdigris)                   |
|  [E] |  Memory Debugger    (Agent Developer Substrate View — Stage 5 · Mem Slate-Indigo)          |
|  ... |  TOOLS                                                                                     |
|  [+] |  Sync Files         (Modal: STIX / Sensors / OKF from allowed roots)                       |
|  [>_]|  TypeQL (Admin)     (Bottom drawer — only when /health.allow_query; read transaction only) |
+------+--------------------------------------------------------------------------------------------+
  * Top-left Gecko mark renders in the active workspace's 3-stop triad (Cyber Ice-Cyan on Cyber
    views, Core Verdigris on Setup/Knowledge, Mem Slate-Indigo inside Evidence & Impact drawer).
```

### Shell Behavioral Rules
- **Operator & `"View as"` Debugger Popover:** Displays the server-configured actor (`/health.actor`: default `"system"`, or `"human:<name>"`) as read-only for writes. Clicking opens a clearly labeled read-only **`View as`** visibility filter (the `view_as` query parameter) for testing `private` vs. `team`/`shared` visibility; it never enables write impersonation.
- **TypeDB Status Pill (`[● TypeDB 3.16]`):** Emerald dot when healthy; amber on warnings (e.g., stub embedder, from `/doctor`); crimson if unreachable. Clicking opens Setup & Health. **Start TypeDB** / **Stop TypeDB** start `POST /api/v0/typedb/up` / `POST /api/v0/typedb/down` jobs, which appear in the job tray; the pill re-reads `/doctor` when the job ends. `/health` has no run-mode field, so both buttons are always offered: in `compose` or `external` mode the job succeeds with `UpReport.mode` and `guidance` saying what the operator does instead, and the tray shows that guidance.
- **Job Tray (`[⟳ Jobs n]`):** Lists active and recently finished jobs from `GET /api/v0/jobs`, each streamed from `GET /api/v0/jobs/{id}/events` (`fetch()` SSE, resuming with `Last-Event-ID`) with its progress events, final status and a **Cancel** button (`POST /api/v0/jobs/{id}/cancel`). Cancel ends a queued job at once and stops a running playbook run at its next checkpoint; a running sync or TypeDB job answers `409 NOT_CANCELLABLE`, and the button is disabled with that explanation. A finished job stays listed until the server evicts it.
- **Theme Toggle (`◐`):** `System` (default) / `Field Notes (Light)` / `Instrument Night (Dark)`. Never auto-flips on navigation.
- **Density:** Automatically `Compact` on Matrix, Missing Logs table, and Rule sidebar; `Comfortable` on Setup & Health, Rule documentation prose, and Activity Log.
- **External Watermark Banner:** Polls `GET /api/v0/db/{db}/watermark` on window focus + gentle interval (e.g., 15s). Never auto-refreshes mid-edit; lets the user click **Refresh View** cleanly.
- **History Snapshot Bar (Banner B):** Lists the events of `GET /api/v0/db/{db}/memory/timeline` (supersedes and retracts, newest first by recorded time).
  - Choosing an event sets the URL's recorded-time parameter (`known_at`) to the event's `created_at`; `[`/`]` step between events. Recorded time is inclusive, so a step shows the state just after its event. The timeline holds only supersedes and retracts (a new claim is not a step) and is paged by `cursor`, so the bar shows the event, never an "n of total" count.
  - **Split axes ▸** reveals a world-time input that adds `as_of` (parent spec §5).
  - The bar's caption states the basis split (claims & verdicts as known then; ATT&CK, documents & sensors live).
  - Every write trigger (`Map Rule`, `Revise Mapping`, `Log Alert Verdict`, `Revise Verdict`, `Remove Mapping`, `Sync`, `Run Playbook`, `Start/Stop TypeDB`) is disabled with tooltip `"Unavailable in History Snapshot read-only mode"`.
  - Screens with no historical read keep showing present state under a **Live only** badge (Missing Logs, the Run Page, the Evidence & Impact drawer).

---

## 4. Screen 0 — Setup & Health / First-Run Onboarding (`/onboarding`)

Shown automatically when TypeDB is unreachable or the server has zero initialized databases. Comfortable density.

```text
+---------------------------------------------------------------------------------------------------+
|                           [ Recolored Core GECKO Mark — 96px ]                                    |
|                               GECKO Studio — Setup & Health                                       |
|              Local-first detection coverage, STIX graph exploration & audit trail                 |
+---------------------------------------------------------------------------------------------------+
|  1. ENVIRONMENT CHECKS (gecko doctor)                                            [Re-run Checks]  |
|  +---------------------------------------------------------------------------------------------+  |
|  | ✓  Config          gecko.toml loaded (extensions: ["cyber"], actor: human:eddie)            |  |
|  | ✗  TypeDB          Orchestrated TypeDB 3.16 not running at 127.0.0.1:1729  [Start TypeDB]   |  |
|  |                    ⟳ Downloading TypeDB 3.16 … (job running · not cancellable)               |  |
|  | ⚠  Semantic Search Stub embedder active (stage bge-large-en-v1.5 for semantic recall)       |  |
|  | ✓  Local Security  Bearer token active · allowed root: /Users/eddie/Documents/repos/gecko   |  |
|  +---------------------------------------------------------------------------------------------+  |
|                                                                                                   |
|  2. CREATE & POPULATE YOUR FIRST WORKSPACE  (enabled once TypeDB is ✓)                            |
|  +---------------------------------------------+ +---------------------------------------------+  |
|  |  [Cyber Gecko Mark]                         | |  [Core Gecko Mark]                          |  |
|  |  Cyber-Gecko Workbench                      | |  Sync Local Files                           |  |
|  |  Ordered 3-step setup: ATT&CK STIX 2.1 ->   | |  Sync an OKF Markdown bundle directory      |  |
|  |  sensors.yaml -> detection rules bundle     | |  from an allowed workspace root.            |  |
|  |                                             | |                                             |  |
|  |  [Start Cyber Guided Setup ->]              | |  [+ Sync Files]                             |  |
|  +---------------------------------------------+ +---------------------------------------------+  |
+---------------------------------------------------------------------------------------------------+
```

### Checks and Their Sources
- **Environment rows** render `GET /api/v0/doctor`'s `checks[]`: `status` (`ok` ✓ / `warn` ⚠ / `fail` ✗), `name`, `detail`, and `fix` as the remediation line.
- **Config and Semantic Search rows** also read `GET /api/v0/health` (`extensions`, `actor`, `embedder`, `semantic_index_enabled`, `version`).
- **[Start TypeDB]** starts a `POST /api/v0/typedb/up` job, shows its progress events inline (`downloading_type_db`, `bringing_up_type_db`) with Cancel disabled (not cancellable once running), and re-runs `/doctor` when the job ends.
- **Local Security row** shows the allowed roots from `/health.allowed_roots` **(N56)**. An empty list shows *"Sync is disabled: add folders to `[server] allowed_roots` or start `gecko-server` with `--allow-root <dir>`"* and disables both cards' sync actions. Until N56 lands, the same message is shown when a sync route answers `403 FEATURE_DISABLED`.
- **Databases:** `GET /api/v0/databases` lists names only; each database's readiness comes from `GET /api/v0/db/{db}/status`, and a `409 SCHEMA_MISSING` from its watermark or cyber reads offers **Initialize schema** (`POST /api/v0/databases/{db}/schema-init`).

### Guided Cyber Setup Stepper (Inline Drawer / Modal)
Guides the order-dependent sequence without letting the user hit avoidable errors. Each path is absolute and inside an allowed root (`~` is not expanded); the path field offers the allowed roots as prefixes **(N56)**.
1. **Database & STIX 2.1 Bundle:** Enter database name (e.g., `attack-prod`), bundle name (default `stix-sync`), and path → `POST /api/v0/databases/{db}/schema-init` (synchronous `200`), then a `POST /api/v0/db/{db}/cyber/sync-stix` job streamed to completion. The result shows `concepts_found`, `typed_relations` and `analytic_requirements`. An ATT&CK domain collision fails the job with `CONCEPT_ID_COLLISION`; its `message`/`details` become actionable guidance.
2. **Sensors YAML:** Disabled until Step 1's job succeeded. A `POST /api/v0/db/{db}/cyber/sync-sensors` job; its `sensor_notice` events list declared platforms and unused log-source / platform notices.
3. **Detection Rules Bundle:** Optional OKF bundle containing detection rules & playbooks, synced by a `POST /api/v0/sync/okf` job with `{ path, database }`. Displays the result's counts (`concepts_inserted`, `concepts_updated`, `concepts_retired`, `concepts_deleted`; link and citation counts are *attempted*, not created) and its `warnings` / `bundle_warning` events → CTA **Open ATT&CK Coverage Matrix**.

---

## 5. Screen 1A — ATT&CK Coverage Matrix (`/db/:db/cyber/matrix`)

Compact density. Sticky top toolbar and sticky tactic headers with horizontal scroll across tactics and vertical scroll per column (or virtualized rows). Reads `GET /api/v0/db/{db}/cyber/matrix?platform&overlay&known_at&as_of&view_as`.

```text
+---------------------------------------------------------------------------------------------------+
| ATT&CK Coverage Matrix · attack-prod                          [Export Navigator] [+ Map Rule]     |
+---------------------------------------------------------------------------------------------------+
| Platform: [All (Windows, Linux, macOS, AWS, Identity) v]  Threat Overlay: [None / Select... v]    |
| Source:   [All Rules] [● Human-Verified] [◇ AI-Proposed]  [Filter T-ID/name...]  [x] Sub-techs    |
| Status:   [All 706] [✓ Covered 7] [▲ Blind 6] [? Unassessed 0] [· Gaps 693]                       |
| Basis: claims as currently recorded · ATT&CK 20.1 & sensors live                                  |
+---------------------------------------------------------------------------------------------------+
| TA0001                | TA0002                  | TA0003                  | TA0006                |
| Initial Access        | Execution               | Persistence             | Credential Access     |
| 0 cov · 0 bld · 21 gp | 2 cov · 1 bld · 63 gap  | 1 cov · 2 bld · 110 gap | 1 cov · 2 bld · 65 gp |
+-----------------------+-------------------------+-------------------------+-----------------------+
| +-------------------+ | +---------------------+ | +---------------------+ | +-------------------+ |
| |· T1190            | | |· T1059              | | |▲ T1053.005    ● 85% | | |▲ T1003.006  ● 95% | |
| |  Exploit Public.. | | |  Command & Script.. | | |  Scheduled Task     | | |  DCSync           | |
| +-------------------+ | +---------------------+ | |  /// -1 log         | | |  /// -1 log       | |
|                       |   +-------------------+ | +---------------------+ | +-------------------+ |
| +-------------------+ |   |✓ T1059.001   ● 90%| |                         |                       |
| |· T1566.001        | |   |  PowerShell       | | +---------------------+ | +-------------------+ |
| |  Spearphishing    | |   |  [========= ] 1rl | | |✓ T1098.001    ● 92% | | |▲ T1558.003  ● 90% | |
| +-------------------+ |   +-------------------+ | |  Addl Cloud Creds   | | |  Kerberoasting    | |
|                       |   +-------------------+ | |  [========= ] 1rl   | | |  /// -1 log       | |
|                       |   |▲ T1059.004 ◇AI 68%| | +---------------------+ | +-------------------+ |
|                       |   |  Unix Shell       | |                         |                       |
|                       |   |  [== == == ] -1log| |                         | +-------------------+ |
|                       |   +-------------------+ |                         | |✓ T1621      ● 95% | |
|                       |   +-------------------+ |                         | |  MFA Request Gen  | |
|                       |   |✓ T1059.005 ◇AI 72%| |                         | |  [========= ] 1rl | |
|                       |   |  Visual Basic     | |                         | +-------------------+ |
|                       |   |  [== == == ] Revw | |                         |                       |
|                       |   +-------------------+ |                         |                       |
+-----------------------+-------------------------+-------------------------+-----------------------+
```

### Data Mapping
- **Columns** come from `MatrixOutcome.tactics`; **cells** from `techniques` (`MatrixCell`), sub-techniques nested by `sub_techniques`/`parent`.
- **Status pill counts** come from `totals` (`covered`, `blind`, `unassessed`, `undetected`, `live`); tactic headers count their cells.
- **Cell fields:** `status`, `strongest` (badge: confidence and source), `claims` (all holding claims, strongest first), `human_verified`, `rule_count`, `platforms` (per-platform status), `overlay` (match against the selected threat object).
- **Basis caption** renders `basis`: `claims` is a `ClaimsBasis` (`current` | `as-of` | `as-recorded`), and `attack` and `sensors` are always `current`. In a History Snapshot it reads *"Claims as known at T · ATT&CK & sensors live"*.
- **`notes`** (e.g., claims on retired techniques, `retired_claims`, `totals.claims_on_retired_techniques`) render as a dismissible callout above the grid.
- **Export Navigator** downloads `GET /api/v0/db/{db}/cyber/matrix/navigator` with the same `platform`, `overlay`, `known_at`, `as_of` and `view_as`.
- `[View in Graph ->]` joins the toolbar in Stage 5, with the Graph Explorer.

### Matrix Cell Visual Grammar (Two Orthogonal Axes)

Every cell encodes **Operational Coverage** (`status`) AND **Verification Source** (`strongest` + `human_verified`) simultaneously—never relying on color alone:

| Cell State | Visual Encoding | Exact Elements Inside Cell |
| --- | --- | --- |
| **Covered (Human-Verified)** | Solid 4px Emerald left bar (`#198754` / `#2ECC81`) + soft emerald tint | `✓` glyph · `T1059.001` (mono) · `● 90%` top-right · Title (2-line clamp) · solid confidence bar · rule count (`1 rule`) |
| **Covered (AI-Proposed Only)** | Solid 4px Emerald left bar + muted violet AI badge (`#7C56C2` / `#9A75E8`) | `✓` glyph · `T1059.005` · `◇ AI 72%` top-right · Title · **segmented confidence bar** + `Needs review` micro-tag *(impossible to confuse with human-verified)* |
| **Blind** | 4px Amber left bar (`#D97706` / `#E89B25`) + diagonal hatch fill | `▲` glyph · `T1053.005` · source badge (`● 85%` or `◇ AI 68%`) · Title · `−1 log` count |
| **Unassessed** | 4px Dashed Slate left bar + dashed 1px border | `?` glyph · `T1xxx` · source badge · Title · `no analytic` |
| **Undetected Gap** | Neutral surface, hairline border, muted ink | `·` glyph · `T1190` · Title (quiet so covered/blind cells pop) |

A claim that is neither human-verified nor AI-proposed (entrenchment `tool-derived`, `inferred`, or none) shows a neutral `◆ 70%` badge with its tier in the tooltip. Cells carry `ClaimCell` (`belief_id`, `logic_id`, `entrenchment`, `confidence`), not `method`.

### Key Matrix Interactions
- **Clicking any Technique Cell:** Opens a **Slide-Over Technique Panel** (470px wide, keeping the matrix visible):
  - Technique header (`T1059.001 — PowerShell`), typed platforms and STIX description, read from `GET /api/v0/db/{db}/cyber/stix?type=attack-pattern&q=<cell.attack_id>` and taking the `StixRow` whose `attack_id` equals the cell's (`q` matches substrings, so `T1059` also lists `T1059.001`). A `MatrixCell` carries only `name`, `attack_id` and per-platform status (`platforms` is empty when undetected), and `ConceptDetail` has `description` but no typed `platforms`.
  - **Mapped Detection Rules:** Rule title, `Human-Verified` / `AI-Proposed` pill, **Trace Evidence & Impact**, **Open Rule ->**, **Revise Mapping**, and **Remove Mapping**.
  - **Required Telemetry (ATT&CK Analytics):** For a **claimed** technique, the platform analytics (`ANxxxx`) and sensor checkmarks come from a mapped rule's workbench read, `GET /api/v0/db/{db}/cyber/detection?id=<logic_id>` (`telemetry`, which covers that rule's claimed techniques). For an **Undetected Gap** no `v0` route serves them, so the panel says *"Required telemetry is shown once a rule maps this technique"*; showing it for gaps needs a technique-keyed telemetry read (Stage 5).
- **Threat Overlay (`APT29`, `Scattered Spider`, `Volt Typhoon`, `Wizard Spider`, `Cobalt Strike`):**
  - Displays a slim **Adversary Overlay Strip** from `MatrixOutcome.overlay`: `Adversary Overlay: Scattered Spider (G1015) — 8 techniques · 3 covered · 2 blind · 3 gaps  [Clear Overlay]`.
  - Non-matching cells dim to `opacity: 0.20`; matching cells gain a 1px Cyber Ice-Cyan ring.
- **Counts, Never Percentages:** Tactic headers and filter pills display raw counts (`2 cov · 1 bld · 63 gap / 66`) rather than coverage percentages that hide denominator shifts across ATT&CK releases.

---

## 5.5. Screen 1B — Interactive Graph Explorer (`/db/:db/cyber/graph`) — Stage 5

**Not in the Stage 4 slice.** The walkthrough acceptance test never needs it, and its curated lenses join reads no route serves today: `/cyber/stix/neighborhood` returns STIX/ATT&CK objects and concepts with `technique-detection` claim edges only — no sensor, log-source, verdict or retrieval nodes. Stage 5 scopes those reads; the sketch below is the Stage 5 target.

Full-viewport interactive canvas (non-scrolling chrome, pan/zoom/drag inside stage). Solves visual pivoting across STIX, ATT&CK, detection rules, telemetry, sensors, alert verdicts, and AI context **without dumping the entire database into an unreadable hairball**.

```text
+---------------------------------------------------------------------------------------------------+
| Interactive Graph Explorer · attack-prod         Lens: [Full Enterprise Threat -> Telemetry v] [R]|
| Hover any node or link for details · drag nodes to arrange · click any node to inspect            |
+---------------------------------------------------------------------------------------------------+
| Nodes: [⬡ Threat Actors] [◎ Techniques] [🛡 Detection Rules] [⛁ Log Sources] [📡 Sensors]          |
|        [⚑ Verdicts] [✦ AI Context]                                                                |
| Links: [uses] [detects] [needs log] [collects] [depends on] [AI context]                          |
+---------------------------------------------------------------------------------------------------+
|  . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . . .  |
|                                                                                                   |
|  +----------------+   uses   +-----------------+  detects 90%  +---------------+    needs log     |
|  | [Actor] APT29  |--------->| [✓] PowerShell  |<--------------| [Rule] Enc PS |--------------->  |
|  |         G0016  |          |     T1059.001   |               +---------------+                  |
|  +----------------+          +-----------------+                       ^                          |
|          \                                                             | 5 depend on (dashed red) |
|           \ uses             +-----------------+  needs log    +-------+-------+    collects      |
|            \---------------->| [▲] Sched Task  |--MISSING----->| [⚠] Security  |  (no sensor!)    |
|                              |     T1053.005   |  (amber dash) | Windows·MISS  |                  |
|                              +-----------------+               +---------------+                  |
|                                      ^                                                            |
|                                      | detects 85%             +---------------+                  |
|                                      +-------------------------| [Rule] SchTsk |                  |
|                                                                +---------------+                  |
|                                                                                                   |
|  +------------------------------------------+   +----------------------------------------------+  |
|  | [+] [-] [Fit]   18 nodes · 24 links      |   | Legend: [Actor] [Tech] [Rule] [Log] [Sensor] |  |
|  +------------------------------------------+   +----------------------------------------------+  |
+---------------------------------------------------------------------------------------------------+
```

### Curated Starting Lenses (Preventing Hairballs)
1. **Full Enterprise Threat → Telemetry Map:** Left-to-right operational bands (`Threat Actors` → `ATT&CK Techniques` → `Detection Rules` → `Log Sources` → `Deployed Sensors` + `Alert Verdicts` & `AI Context`).
2. **Adversary Exposure Chain** (e.g., *APT29 Active Directory Exposure*): Ego-graph from one intrusion set through its techniques, rules, and missing DC Security logs.
3. **Cloud & Identity Path** (e.g., *Scattered Spider*): Okta MFA Fatigue, AWS IAM Keys, S3 Bulk Exfil (`AWS:CloudTrail:DataEvents` missing), RMM tools.
4. **AI Proposals & Alert Verdict Impact:** Spotlights AI-proposed rules (`llm-synthesis`), their dashed **AI Search Context** links (`informs-synthesis`), and crimson dashed **Impact Dependency** links (`rests-on`) from alert verdicts.
5. Custom seed-node pivot + **"Expand 1-hop neighbors"** over the STIX neighborhood read (WebGL Sigma.js for multi-hundred-node expansions).

### Node Icon Grammar (Crisp 16×16 Vector SVG Icons in Tinted Badges)
Every node renders a dedicated Lucide-style stroke icon on its left edge—repeated identically in the node filter chips, legend, and hover tooltips so node categories scan instantly even when zoomed out:

| Node Type | Vector Icon | Surface / Border Encoding |
| --- | --- | --- |
| **Threat Actor / Group** | Adversary silhouette + crosshair mark | Cyber Ice-Cyan tint + accent border |
| **ATT&CK Technique** | Target crosshair | Status-colored: Covered (Emerald), Blind (Amber), Gap (Neutral) |
| **Detection Rule** | Shield with checkmark | Core Verdigris tint + accent border |
| **Log Source** | Stacked telemetry database cylinder | Pill shape: Covered (Emerald) vs. Missing (Amber) |
| **Deployed Sensor** | Radar / antenna broadcast waves | Pill shape: Elevated slate + Cyber mid-edge border |
| **Alert Verdicts** | Flag | Mem Slate-Indigo tint + accent border (summarized per rule to avoid node clutter) |
| **AI Search Context** | 4-point spark | Dashed violet border + AI tint |

### Node & Edge Hover Tooltips & Interaction Rules
- **Generous Edge Hit-Targets:** Every edge overlays an invisible `16px`-wide hit path so hovering a link is effortless.
- **Hovering a Node:** Highlights the node and all directly connected edges/neighbors, dims unrelated elements (`opacity: 0.14–0.18`), and shows a viewport-clamped floating tooltip (icon, entity kind, title, key metadata, operational description).
- **Hovering an Edge:** Thickens the link, highlights its endpoints while dimming the rest of the graph, and shows a floating tooltip naming the exact relationship (e.g., `Rule Coverage · AI-Proposed · method=llm-synthesis · 72%`, `ATT&CK Telemetry · MISSING · EventCode=4698`, `Impact Dependency · rests-on`).
- **Edge Line Grammar:** Solid lines = authoritative/verified links (`uses`, human-verified `detects`, satisfied `requires`, `collects`); Dashed Amber = missing telemetry requirement; Dashed Violet = AI-proposed `detects` or episodic `AI context`; Dotted Crimson = `depends on` (`rests-on` impact dependency).
- **Direct Manipulation & Live Sync:** Smooth node dragging (updates attached curves live), background drag-to-pan, mouse-wheel + HUD zoom/fit, click any node to drill into its Technique Drawer / Rule Workbench / Evidence Trace / Missing Logs view.

---

## 6. Screen 2 — Detection Rules Workbench (`/db/:db/cyber/detections?id=...`)

Cross-layer job view uniting **Rule documentation + ATT&CK telemetry requirements + Sensor coverage + Alert Verdicts & Precision**. Split layout: filterable Rule List (left, 300px) + Rule Workbench (main).

- The **Rule List** reads `GET /api/v0/db/{db}/cyber/detections?window&known_at&as_of&view_as` (`rules[]`: status, `strongest`, `human_verified`, `claim_count`, `techniques`, `precision`, document fields).
- The **Workbench** reads `GET /api/v0/db/{db}/cyber/detection?id&window&known_at&as_of&view_as`: `rule` (document), `status`, `claims` (holding: `belief_id`, `technique`, `method`, `confidence`, `entrenchment`, `visibility`, `owners`, `run_id`, `valid_from`), `ended_claims` (with `valid_to`, `reason`, `ended_recorded_at`), `telemetry` (per-platform checklists), `dispositions`, `precision` and `basis`.
- Precision is always read from this response — it follows a History Snapshot — and never from the Live-only standalone precision route.

```text
+---------------------------------------------------------------------------------------------------+
| detections/encoded_powershell                                [+ Log Alert Verdict] [+ Map Rule]   |
| Encoded PowerShell command line                                                                   |
| [● Human-Reviewed Doc] [stable] [#windows] [#powershell] [#tier-1]                                |
| Basis: claims & verdicts as currently recorded · document, ATT&CK & sensors live                  |
+---------------------------------------------------------------------------------------------------+
| MAPPED ATT&CK COVERAGE (1)                                                       [Ended (2) ▸]    |
| +-----------------------------------------------------------------------------------------------+ |
| | T1059.001 · PowerShell                                             [ ● Human-Verified · 90% ] | |
| | [Trace Evidence & Impact]  [Activity AZG4N1]               [Revise Mapping] [Remove Mapping]  | |
| | ▸ Graph Details (belief id, method, entrenchment, visibility, valid_from)                     | |
| +-----------------------------------------------------------------------------------------------+ |
|                                                                                                   |
| REQUIRED TELEMETRY (ATT&CK 20.1)                        | RULE PRECISION & ALERT VERDICTS         |
| +-----------------------------------------------------+ | +-------------------------------------+ |
| | Windows · T1059.001 (AN0001)     ✓ Telemetry Ready  | | | Window: [Last 24h] [Last 7d] [30d]  | |
| |   ✓ CrowdStrike:ProcessRollup2         [collected]  | | |                                     | |
| |     Process Creation · ProcessRollup2               | | |        75%                          | |
| |   ✓ WinEventLog:PowerShell             [collected]  | | |   3 True Pos · 1 False Pos · 1 Ben. | |
| |     Script Execution · EventCode=4104               | | |   ● Human-verified: 2 TP · 0 FP     | |
| +-----------------------------------------------------+ | |   ◇ Other: 1 TP · 1 FP  [by tier ▸] | |
|                                                         | +-------------------------------------+ |
| (When viewing a blind rule like kerberoast_rc4_tgs:)    | | [true-positive]   14:21Z [Revise]   | |
| +-----------------------------------------------------+ | | Linked to rule mapping · [Trace ->] | |
| | Windows · T1558.003 (AN0077)             ▲ Blind    | | | [false-positive]  14:25Z [Revise]   | |
| |   ✗ WinEventLog:Security       [Fix Missing Log ->] | | | Not linked · [Trace ->]             | |
| |     AD Credential Request · EventCode=4769          | | +-------------------------------------+ |
| +-----------------------------------------------------+ |                                         |
|                                                                                                   |
| RULE DOCUMENTATION (Read-only from Disk · Comfortable Prose · rules/windows/encoded_powershell.md)|
| +-----------------------------------------------------------------------------------------------+ |
| | Alerts when `powershell.exe` or `pwsh.exe` executes with `-EncodedCommand` ...                | |
| +-----------------------------------------------------------------------------------------------+ |
+---------------------------------------------------------------------------------------------------+
```

### Edge Cases Handled Explicitly
- **Precision is `null` (0 TP and 0 FP):** Displays `—` with caption `"No TP/FP alerts in window"` (still showing `Benign` count separately since `benign-true` is excluded from the denominator).
- **Precision breakdown:** `human_verified` and `not_human_verified` each carry their own counts and precision; **[by tier ▸]** expands `by_entrenchment` (strongest tier first, untiered last).
- **Review Overdue (`is_stale`) & Retired Rule (`retired_at` set):** Surfaces advisory amber pill `◷ Review Overdue` and crimson banner `"Retired on <date> — kept because active records still reference it. Restore file on disk and re-sync to revive."`
- **Ended mappings:** **Ended (n) ▸** lists `ended_claims` (superseded or retracted, with reason and when the ending was recorded); `ended_claims_truncated` shows *"showing n of `ended_claims_total`"*. The same applies to `dispositions_truncated`.
- **File authority:** No in-app Markdown or YAML editing; shows file path on disk + Sync button.
- **Collapsible `Graph Details`:** Expanding reveals `belief_id`, `relation: technique-detection`, `method`, `entrenchment`, `visibility`, `owners` and `valid_from`.

---

## 7. Screen 3 — Missing Logs & Telemetry Remediation (`/db/:db/cyber/remediation`) — Live only

Compact density. Directly surfaces `GET /api/v0/db/{db}/cyber/blinded`, `GET /api/v0/db/{db}/cyber/recommend-sources` and `GET /api/v0/db/{db}/cyber/sensors` (Live only: none takes a time parameter, so a History Snapshot shows the **Live only** badge here).

- **Platform filter is client-side:** none of the three reads takes a `platform` parameter. Filter `blinded_detections` by `blind_platforms`/`unassessed_platforms`, `steps` by `platform`, `unfixable` by `platform`, and sensor rows by `platforms`.
- **KPI tiles:** blind (rule, platform) pairs from `blinded_detections`; log sources needed from `steps`; unfixable from `unfixable` (with `reason`); stale components from `stale_sensor_components`.
- **ROI curve and table** from `steps[]`: `platform`, `add` (`log_source`, `channels`), `unblinds`, `cumulative_unblinded`.

```text
+---------------------------------------------------------------------------------------------------+
| Missing Logs & Telemetry Remediation   [Live only]                            [Platform: All v]   |
+---------------------------------------------------------------------------------------------------+
|  [ 6 Blind (Rule, Platform) Pairs ]  [ 4 Log Sources Needed ]  [ 0 Unfixable ]  [ 1 Stale Comp ]  |
+---------------------------------------------------------------------------------------------------+
|  CUMULATIVE UNBLINDED ROI CURVE (Highest Impact First)                                            |
|  +---------------------------------------------------------------------------------------------+  |
|  |  6 |                                                      ●───● (#4 macOS:EndpointSecurity) |  |
|  |  5 |                                       ●──────────────┘     (#3 AWS:CloudTrail:Data)    |  |
|  |  4 |                       ●───────────────┘                    (#2 auditd:EXECVE)          |  |
|  |  3 |       ●───────────────┘                                    (#1 WinEventLog:Security)   |  |
|  |  0 +-------┴---------------┴---------------┴--------------┴-------------------------------  |  |
|  +---------------------------------------------------------------------------------------------+  |
|                                                                                                   |
|  RECOMMENDED LOG SOURCES                                                                          |
|  +------+----------+--------------------------+---------------------+---------------------+-----+ |
|  | Step | Platform | Log Source               | Event Channels      | Rules Unblinded     | Cum | |
|  +------+----------+--------------------------+---------------------+---------------------+-----+ |
|  | #1   | Windows  | WinEventLog:Security     | 4698, 4769, 4662    | ▲ T1053.005 (SchTsk)|  3  | |
|  |      |          |                          |                     | ▲ T1558.003 (Kerb)  |     | |
|  |      |          |                          |                     | ▲ T1003.006 (DCSync)|     | |
|  | #2   | Linux    | auditd:EXECVE            | execve, proctitle   | ▲ T1059.004 (RevSh) |  4  | |
|  | #3   | AWS      | AWS:CloudTrail:DataEvents| GetObject           | ▲ T1530     (S3Exf) |  5  | |
|  | #4   | macOS    | macOS:EndpointSecurity   | ES_EVENT_NOTIFY_... | ▲ T1543.004 (LnchD) |  6  | |
|  +------+----------+--------------------------+---------------------+---------------------+-----+ |
|                                                                                                   |
|  DEPLOYED SENSORS (Read-only from sensors.yaml)  | STALE SENSOR COMPONENTS (1)                    |
|  • crowdstrike-win     [Windows]                 | ⚠ linux-syslog-basic                           |
|  • aws-cloudtrail-mgmt [AWS]                     |   Fallback `Legacy Kernel Audit (deprecated)`  |
|  • okta-system-log     [Identity]                |   matches no live ATT&CK 20.1 data component.  |
|  • linux-syslog-basic  [Linux]                   |                                                |
+---------------------------------------------------------------------------------------------------+
```

### Empty / Error States
- **No sensors synced yet:** Displays an actionable empty state naming the database + **[+ Sync Files (sensors.yaml)]**.
- **`409 SCHEMA_MISSING`:** The database has no GECKO schema; offers **Initialize schema**.
- **All rules covered (0 blind):** Calm Emerald summary banner confirming 0 blind rules across declared platforms.

---

## 8. Component 4 — Pervasive *Evidence & Impact Trace* Inspector — Live only

A 780px slide-over drawer (expandable to full width) reachable from **any** coverage mapping, alert verdict, graph node, or activity record. Uses **Mem-Gecko Archival Slate-Indigo** (`#6674D9` / `#8896F7`) for its top accent stripe while keeping the canvas neutral.

Its reads are present-state only, so in a History Snapshot it shows the **Live only** badge and the belief as it stands now:
- the record from `GET /api/v0/db/{db}/memory/belief?id&view_as` (`BeliefCard`: `state`, `holds_now`, `entrenchment`, `confidence`, `visibility`, `owners`, `intervals`, `supersedes`/`superseded_by`, `retraction`, `rests_on`, `contradictions`, `retrieval_provenance`, `domain_edges`);
- the source column from `GET /api/v0/db/{db}/memory/provenance?id&max_depth&max_nodes&view_as` (`derivations`, `origins`, `retrievals` with `candidate_count`, `surfaced[]` `similarity`/`was_used`; `truncated` shows *"graph cut at the limit"*);
- the impact column from `GET /api/v0/db/{db}/memory/blast-radius?id&view_as` (visible-and-current dependents only).

```text
+---------------------------------------------------------------------------------------------------+
| [Mem Gecko Mark]  Evidence & Impact Trace · mem/bel/01M8AZG6K8QX1LLM  [Live only] [<- Back] [Close]|
| Active  ·  ◇ AI-Proposed · 72%  ·  Owner: human:eddie (team)                                      |
+---------------------------------------------------------------------------------------------------+
|  BACKED BY (Sources)              |  SELECTED RECORD               |  DOWNSTREAM IMPACT (0)       |
|                                   |                                |                              |
|  +-----------------------------+  |  +---------------------------+ |  +------------------------+  |
|  | Created By                  |  |  | [Active] [◇ AI-Prop 72%]  | |  | No active verdicts or  |  |
|  | AI agent proposed 2 rules   |->|  | vbscript_dropper_triage   | |  | rules depend on this   |  |
|  | Source: Tool · Nov 28 14:11 |  |  |   covers T1059.005        | |  | record.                |  |
|  | [Open Activity Log ->]      |  |  |                           | |  +------------------------+  |
|  +-----------------------------+  |  | ▸ Raw GECKO Metadata      | |                              |
|                                   |  |   id, edge, method,       | |  (When dependents exist,     |
|  +- - - - - - - - - - - - - - -+  |  |   entrenchment, intervals | |   renders crimson cards      |
|  | AI SEARCH CONTEXT           |  |  +---------------------------+ |   filtered to visible-to     |
|  | (not verified evidence)     |  |                                |   current items only)        |
|  | Semantic search checked 18: |  |                                |                              |
|  | • match 86% [used]          |  |                                |                              |
|  |   IR-2026-114: Wizard...    |  |                                |                              |
|  | • match 41% [ignored]       |  |                                |                              |
|  |   Legacy finance macro...   |  |                                |                              |
|  +- - - - - - - - - - - - - - -+  |                                |                              |
+---------------------------------------------------------------------------------------------------+
| Visibility filter: human:eddie                                                [Remove / Retract…] |
+---------------------------------------------------------------------------------------------------+
```

### Key UX Rules
- **Visual Firewall (Invariant 8):** Logical provenance (`Created By`, `Depends On` / `rests-on`, `Downstream Impact`) renders with **solid borders**; episodic retrieval (`informs-synthesis` → `retrieval-event` → `surfaced`) sits inside a **dashed box** explicitly labeled `"AI Search Context (not verified evidence)"`.
- **Click any node:** Re-centers the drawer on that record and pushes onto an internal **← Back** breadcrumb stack.

---

## 9. Component 5 — Write Modals & Impact Preview Confirmation

All write forms consume the shared structured error envelope (`{ error: { code, field, message, details } }`):
- Field-level errors (`field != null`) render **inline beneath the offending input** with Crimson border + error code/message.
- Request-level errors (`field == null`, e.g., a retired technique naming its live replacement, an `ENTRENCHMENT_VIOLATION`, a `CONFLICT` naming the lock holder) render in a structured alert box at the top of the modal.
- Every request body refuses unknown fields (`400 INVALID_JSON`), so each modal sends exactly the fields listed below.
- **Visibility:** Map Rule, Revise Mapping, Log Alert Verdict and Revise Verdict each have a `visibility` select (`private` | `team` | `shared`). A new write defaults to `private`; a revise defaults to the replaced belief's visibility and cannot make a `team` or `shared` belief `private` (retract withdraws it instead). Remove Mapping and the rests-on link have none, since their bodies have no such field.
- Footer on every modal: `operator=<configured actor> · Manual` · `[Cancel]` `[Save]`. Disabled in a History Snapshot.

### A. Map Detection Rule Modal (`POST /api/v0/db/{db}/cyber/claim`, `ClaimBody`)
- **Detection Rule (`logic_id`):** Pre-filled when opened from a rule; searchable selector otherwise.
- **ATT&CK Technique (`technique_id`):** Searchable ATT&CK ID selector (`T1059.001 — PowerShell`).
- **Verification Source (`method`):** Practitioner labels mapped to the API values: `Human-Verified` → `human-assertion`, `AI-Proposed` → `llm-synthesis`, `External Tool` → `external-tool`, plus the other derivation methods under Advanced: the provable `type-join`, `cardinality` and `functional-dependency`, and `type-db-function` (not provable).
- **Confidence (`confidence`):** Numeric `[0.0 .. 1.0]`. Enforces `< 1.0` inline for `AI-Proposed` (`llm-synthesis`, Invariant 7).
- **Evidence (`evidence`, optional):** memory ids the mapping derives from, each once.
- **Visibility (`visibility`).**

### B. Revise Rule Mapping Modal (`POST /api/v0/db/{db}/cyber/claim/promote`, `PromoteClaimBody`)
Opened from a mapping's **Revise Mapping**. Replaces a holding claim by a revised one (e.g., promoting an AI-proposed mapping to Human-Verified after review): `belief_id` (the claim being replaced, fixed), `method`, `confidence`, **`reason` (required, not blank)**, `evidence`, `visibility`. The old claim moves to **Ended**.

### C. Log Alert Verdict Modal (`POST /api/v0/db/{db}/cyber/disposition`, `DispositionBody`)
- **Alert Outcome (`verdict`):** `True Positive` (`true-positive`) | `False Positive` (`false-positive`) | `Benign True` (`benign-true`, annotated *"excluded from precision"*).
- **Verification Source (`method`, required):** same selector as Map Rule.
- **Evidence (`evidence`, optional)** and **Visibility (`visibility`).**
- **Link to Active Rule Mappings (optional):** Checkboxes pre-checked to the rule's holding mappings, explained simply: *"Tracks impact if this rule mapping is later removed."* The verdict body has no field for this. After the verdict commits (`200`, returning its `belief_id`), when at least one mapping is checked, the modal sends a second request, `POST /api/v0/db/{db}/memory/rests-on` with `{ resting: <verdict belief_id>, assumptions: [<checked mapping belief_ids>] }`. If that request fails, the verdict stays saved and the modal shows *"Verdict saved; link to rule mappings not made"* with **Retry link**. The link is sent only when at least one mapping is checked: `rests-on` refuses an empty `assumptions` list, so a rule with no holding mapping, or a user who unchecks all, saves the verdict alone.

### D. Revise Verdict Modal (`POST /api/v0/db/{db}/cyber/disposition/revise`, `ReviseDispositionBody`)
Opened from a verdict's **Revise**: `belief_id` (fixed), `verdict`, `method`, **`reason` (required, not blank)**, `evidence`, `visibility`.

### E. Remove Rule Mapping — Impact Preview Confirmation Modal (`POST /api/v0/db/{db}/memory/retract?id=...`, `RetractBody`)

Immediately calls `GET /api/v0/db/{db}/memory/blast-radius?id=...` (visible-and-current only) before enabling confirmation. The retract body is `{ reason, max_entrenchment }`: `reason` from the form; `max_entrenchment` set to the tier the preview's target shows (`BlastTarget.entrenchment`; omitted when that is null), so a mapping that became more entrenched since the preview is refused (`ENTRENCHMENT_VIOLATION`) with nothing written. The response lists the dependents that were current at the retract (`blast_radius`); a `blast_radius_error` is shown as a note beside a successful removal.

```text
+---------------------------------------------------------------------------------+
| ✕  Remove Rule Mapping · Impact Preview                                   [ x ] |
+---------------------------------------------------------------------------------+
| Removing coverage mapping:  encoded_powershell -> T1059.001                     |
|                                                                                 |
| +-----------------------------------------------------------------------------+ |
| | ✕  IMPACT: 5 ALERT VERDICTS DEPEND ON THIS MAPPING                          | |
| |                                                                             | |
| |   • true-positive (encoded_powershell)  ·  01PS1TP1                         | |
| |   • true-positive (encoded_powershell)  ·  02PS1TP2                         | |
| |   • false-positive (encoded_powershell) ·  04PS1FP1  (+2 more)              | |
| |                                                                             | |
| | Removing this mapping reopens T1059.001 as a coverage gap. Dependent        | |
| | verdicts above are FLAGGED FOR REVIEW, never auto-deleted.                  | |
| +-----------------------------------------------------------------------------+ |
|                                                                                 |
| Reason (optional):                                                              |
| [ noisy rule misfiring / replaced by EDR policy                               ] |
|                                                                                 |
| operator=human:eddie · Manual                     [Cancel]  [Remove Mapping]    |
+---------------------------------------------------------------------------------+
```

---

## 10. Screen 6 — Activity Log & Run Page (`/db/:db/runs`, `/db/:db/runs/:run_id`) — Live only

Comfortable density. Every manual UI write (`ProvenanceSource::Manual`), playbook execution (`ExecutableDoc`), and MCP agent session gets a linkable page.

- **Activity Log** lists `GET /api/v0/db/{db}/runs?actor&concept_id&kind&limit&cursor&view_as` (`RunRow`: `run_id`, `started_at`, `actor`, `kind`, `concept_id`, `tools`, `counts`), newest first.
- **The Run Page** reads `GET /api/v0/db/{db}/runs/{run_id}` and shows only what the server stores durably (`RunView`):
  - Header: `run_id`, provenance pill from `kind`, an open, nullable set (`manual` → `Manual Action`, `executable-doc` → `Playbook: playbooks/...`, `tool` → `MCP session` with its `tools`, `sync` → `Sync`, any other value or none → a generic `Run` pill), `actor`, `started_at`, and for a playbook run its concept (`title`, `status`, `retired_at`).
  - **Records Created or Changed:** the run's visible `beliefs`, `episodes`, `retrievals`, `superseded`, `retracted`, `rests_on` and `contradictions`, each with a one-click **Trace Evidence & Impact** trigger. Each section is capped and carries `has_more`; the page says so when it is set.
  - **[◷ As known when this run started]** opens a History Snapshot with `known_at` set to the run's `started_at`. The run's own writes are recorded after that instant, so the snapshot shows the state just before them, and the button's tooltip says so. When `started_at` is null (a run id that is not a ULID), the button is disabled.
- **Job panels (ephemeral).** A run id is known only once a `playbook_run` job succeeds (its `result.value.run_id`). Studio finds a run's job from its own session map (job id → run id, recorded when it launched the job), else — only for a run whose `kind` is `executable-doc` — by listing `GET /api/v0/jobs?database=<db>&status=succeeded` and matching `JobSummary.run_id` **(N56)**, then fetching that one job. Until N56 lands, the summaries carry no `run_id`, so the fallback reads each held `playbook_run` job's record for it (at most the server's held finished jobs; a failed or cancelled job has no `run_id` to match). When found, the page adds **Output & Captured Logs**: `execution.success`, `duration_ms`, `output`, `logs` (with a *"logs truncated"* note when `logs_truncated`), `failure`, and `lifecycle` warnings. When Studio launched the run as a job and the server no longer holds it, the page says *"Job record expired; logs are not kept."* Otherwise — manual writes, CLI and MCP runs, or a job launched by another client and since evicted — it says *"No job record held for this run."*
- **Not stored by the server:**
  - **Args:** shown only for a run Studio launched in this session, from its own memory, labelled "as submitted".
  - **Sandbox Permissions:** the playbook's *current* `scopes` from `GET /api/v0/db/{db}/concept?id=...` (which answers for a live or retired concept; `/playbook?id=` refuses a retired or non-executable one), labelled "current", and omitted when `concept.status` is `missing` — the scopes a past run held are not recorded.

**Playbook Launcher (Stage 4f).** The Activity Log has a minimal **Run Playbook** action: a playbook id picker over `GET /api/v0/db/{db}/playbooks`, an `args` JSON editor, and `POST /api/v0/db/{db}/playbooks/run?id=...` with `{ args }`. The run streams in the job tray, and the finished job opens its Run Page with the job panels attached. It is what the walkthrough's seven `gecko run playbooks/...` steps use in the Stage 4 UI; the full runner below is Stage 5.

**Playbook Runner (Stage 5).** The Knowledge workspace's runner searches playbooks with the list filters (`prefix`, `q`, `okf_status`, `stale`), starts a run as a job (`POST /api/v0/db/{db}/playbooks/run?id=...` with `{ args }`), streams `playbook_log` events live, offers Cancel, and shows the run's `lifecycle` warnings (deprecated, replaced or stale), which never block the run. The finished job links to the Run Page.

---

## 11. Keyboard, Accessibility & Motion Standards

- **Keyboard First:**
  - `⌘K` / `Ctrl+K` — Quick Jump (techniques, detection rules, threat overlays). Semantic recall joins it in Stage 5 with the Memory Debugger: semantic recall is live only (a present-state recall records a retrieval, so it is disabled in a History Snapshot, and it refuses `view_as`, so it never sends the global lens).
  - `Esc` — Closes top-most modal / slide-over drawer.
  - `[` / `]` — Step backward / forward through the timeline's events when History Snapshot mode is active.
  - Full focus management on slide-over drawers and modals (`<dialog>` / Radix focus trap) with visible plugin-accent focus rings (`2px` outline + offset).
- **Non-Color Redundancy:** Every coverage state (`✓` solid, `▲` diagonal hatch, `?` dashed, `·` neutral, `✕` crimson), verification source (`●` solid bar vs. `◇` segmented bar + `AI` text), and graph node type (dedicated vector SVG icon + distinct pill/rect/dashed contour) remains distinguishable in grayscale.
- **Restrained Motion:** `80–140ms` ease-out transitions for drawers, modals, and graph hover focus; zero staggered cell animations on the ATT&CK matrix; collapses cleanly under `prefers-reduced-motion: reduce`.
