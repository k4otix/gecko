# N55 Studio Spec Reconciliation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring the two Nov 28 Studio specs into line with `gecko-server/openapi.json` @65896db,
commit them, and break Stage 4 into ledger rows.

**Architecture:** Docs only. A throwaway checker script, never committed, cross-checks every API
route and query parameter the specs name against `openapi.json`. It serves as the "failing
test": it fails on today's drafts and must pass after the edits. Each spec is edited in place,
section by section, following the design's checklist. The ledger then closes N55, adds the
Stage 4 rows, and carries the user's uncommitted rows.

**Tech Stack:** Markdown; Python 3 standard library (`json`, `re`) for the checker; `just pre-review`.

**Spec:** `docs/superpowers/specs/2026-12-18-n55-studio-spec-reconciliation-design.md`
(approved; spec reviews `.superpowers/sdd/N55/review-spec-r1.md` and `review-spec-r2.md`).

## Global Constraints

- No code change and no `openapi.json` change. Anything the specs need from the server that is
  not there is marked **(N56)** (`allowed_roots` on `/health`) or deferred to a named stage.
- The source of truth is `gecko-server/openapi.json` at Base `65896db`, unchanged on this branch.
- Both specs keep their paths and the date `2026-11-28`. Each gets a status line:
  `**Status:** Reconciled 2026-12-18 against gecko-server/openapi.json @65896db (N55)` followed
  by its former status, reworded as the current state.
- Comments are greenfield (`CLAUDE.md`): the specs describe what exists and what is planned, with
  no "used to" or "now ships" phrasing. Ledger rows may say "landed".
- Stage named paths only. Never `git add -A <dir>`, because the user keeps untracked work under `docs/`.
  `.claude/settings.local.json.doctor-bak` stays untracked.
- The ledger commit includes **all** of the user's uncommitted ledger hunks:
  - the `claims_basis`/`reference_basis` wording in the N55 row;
  - the D-BT10 design note;
  - the `BT-end`, `BT-entity-audit` and `BT-record-history` rows.
- Every commit in this item is docs-only. `just lint` is replaced by the Task 1 checker plus
  the pre-commit `cargo fmt` hook. `just pre-review` runs in Task 5.
- Practitioner copy rule (wireframe §1.1): primary surfaces use practitioner words, and the
  GECKO primitives sit in tooltips and `Graph Details`.

## Review Focus

1. **A historical-time parameter named on a route that does not take it.** For example,
   `as_of` on `/memory/anomalies`, or any time parameter on `/cyber/blinded`,
   `/cyber/recommend-sources`, `/cyber/sensors`, `/runs/{run_id}`, `/memory/belief`,
   `/memory/provenance` or `/memory/blast-radius`. A builder would send it and get
   `400 INVALID_INPUT`, since an undocumented query key is refused. The Task 1 checker pins this.
2. **Request-body fields that do not exist**, such as `assumes` on a disposition, or a missing
   required `method`. `deny_unknown_fields` turns them into `400 INVALID_JSON`. Task 3 Step 7
   pins each modal's field list against `openapi.json` request schemas.
3. **"Human-Verified" defined by method instead of entrenchment.** The matrix would then show a
   human badge where the API's `human_verified` is false. Task 3 Step 2 pins it.
4. **A Run Page panel promising data the server never stores** (args, historical scopes), or
   the job panels shown after eviction. Task 3 Step 8 pins it.
5. **A route or field promised for Stage 4 that only N56 delivers** (`allowed_roots`), left
   unmarked. Tasks 2 and 3 search for it and require the **(N56)** tag.

**Commit the plan** (before Task 1, per the ledger workflow: "The plan is committed with the
design on the item's branch"):
`git add docs/superpowers/plans/2026-12-18-n55-studio-spec-reconciliation.md && git commit -m "docs(n55): implementation plan"`,
with the session's trailer.

---

### Task 1: The route checker (the failing test)

**Files:**
- Create: `.superpowers/sdd/N55/check_spec_routes.py` (git-ignored, never committed)

**Interfaces:**
- Produces: `python3 .superpowers/sdd/N55/check_spec_routes.py <spec.md>...`. It exits 0 when
  clean. Otherwise it exits 1 and prints one line per problem: `<file>:<line>: <problem>`.

- [ ] **Step 1: Write the checker.** Write it with no other changes, and get its behaviour from
  these rules:
  - **Spec model.** Load `gecko-server/openapi.json`, and build
    `{path: {method: set(query params)}}`.
  - **Two derived sets, never hand-listed.** `NO_AS_OF` holds the GET paths whose parameters
    lack `as_of`. `NO_KNOWN_AT` holds the GET paths whose parameters lack `known_at`.
    `/memory/recall` is a POST with its time fields in the body, so a query `?as_of`/`?known_at`
    on it is already an unknown query param.
  - **Tokens.** Split each line on whitespace and backticks first, then match each token
    against
    `^(?:(GET|POST|DELETE)\s+)?(/api/v0)?(/db/\{db\})?/([a-z][a-z0-9_\-]*)((?:/[a-z0-9_\-{}.]+)*)(\?\S*)?$`.
    Before stripping, carry an immediately preceding `GET`/`POST`/`DELETE` token into the match.
  - **What to skip.**
    - A token containing `/:` or `*`: SPA routes (`/db/:db/…`), axum wildcard prose
      (`{*id}`), and the D3 proxy glob `/api/v0/jobs/*/events`.
    - A token whose first segment is not an API family: `health`, `doctor`, `typedb`,
      `databases`, `jobs`, `model`, `sync`, `memory`, `cyber`, `runs`, `playbook`,
      `playbooks`, `concept`, `concepts`, `bundles`, `schema`, `query`, `status`,
      `watermark`, `ext`.
  - **Normalisation.** Strip trailing punctuation `.,;:)`. Prefix `/api/v0` when it is absent.
    Insert `/db/{db}` for every family except `health`, `doctor`, `typedb`, `databases`,
    `jobs`, `model` and `sync`.
  - **Bare SPA routes.** Accept, without checking, the SPA routes `/cyber/remediation` and
    `/cyber/graph`, which appear without `:db` in D1 prose.
  - **Route problems.**
    - Report `unknown route` when the path is not in `openapi.json`.
    - Report `unknown method` when a method is given and the path lacks it.
    - On a line containing `(N56)`, `Stage 5` or `Stage 6`, suppress `unknown route` only.
  - **Query problems.** For each parameter name in the mention's `?…` part, whether written
    `name=…` or bare `name`, separated by `&`: report `unknown query param <name>` when the
    operation does not document it. Use the given method, or, when none is given, the union
    over the path's methods.
  - **Time-axis problems.** For a mention whose path is in `NO_AS_OF` (or `NO_KNOWN_AT`), report
    `as_of on a route without it` (or `known_at on a route without it`) when that name appears
    on the same line after the mention and before the next mention. The exemption applies only
    when the line contains `never` or `Live only`. This catches the parenthesised lists
    `` (`state`, `as_of`) `` and query strings in a separate backtick span.
  - **Coverage.** With `--all-routes <file>`, also report every `openapi.json` (method, path)
    pair that the file never mentions with that method. Task 2 uses this to prove umbrella §4
    lists the whole API.

- [ ] **Step 2: Run it on the drafts and watch it fail**

  Run: `python3 .superpowers/sdd/N55/check_spec_routes.py docs/superpowers/specs/2026-11-28-gecko-ui-architecture-and-ux-design.md docs/superpowers/specs/2026-11-28-gecko-studio-cyber-wireframe-spec.md; echo exit=$?`
  Expected: `exit=1`.
  - The output **must include**:
    - `unknown route /api/v0/db/{db}/ext/{ext}/{func}`;
    - `unknown route /api/v0/db/{db}/sync/okf` (sync is top-level);
    - an `as_of on a route without it` for `/memory/timeline` (umbrella §4, wireframe §3);
    - one for the live-only `/cyber/remediation` row's neighbours (`/cyber/blinded` or
      `/cyber/recommend-sources`), if the drafts name them with `as_of`.
  - It **must not** report anything for `/db/:db/…` routes, `{*id}` prose,
    `/api/v0/databases/{db}/schema-init`, `/api/v0/db/{db}/memory/blast-radius` or
    `/api/v0/db/{db}/runs/{run_id}`. If it does, fix the tokeniser, not the spec.
  - Save the output to `.superpowers/sdd/N55/checker-before.log`.

  Sanity fixtures (scratch file, each line alone):
  - `` `GET /api/v0/db/{db}/cyber/matrix?known_at=T&platform=Windows` `` → exit 0.
  - `` `GET /api/v0/db/{db}/memory/anomalies?as_of=T` `` → exit 1, with `unknown query param as_of`
    and `as_of on a route without it`.
  - `` `/memory/timeline` (`known_at`) `` → exit 1.
  - `` `POST /memory/recall?known_at=T` `` → exit 1.
  - `` `/db/:db/runs/:run_id` `` → exit 0.

  All five behave as stated before moving on.

(No commit: the checker is git-ignored.)

### Task 2: Reconcile the umbrella spec

**Files:**
- Modify: `docs/superpowers/specs/2026-11-28-gecko-ui-architecture-and-ux-design.md` (whole file; section anchors below)

**Interfaces:**
- Consumes: the Task 1 checker.
- Produces: §6's Stage 4 sub-rows, named `4a`–`4g`, which Task 4's ledger rows cite by
  name: 4a scaffold + shell/onboarding + job client, 4b matrix, 4c Missing Logs, 4d detection
  workbench + write modals, 4e Evidence & Impact drawer, 4f Activity Log/Run Page, and
  4g walkthrough acceptance.

- [ ] **Step 1: Header and §1.** Rewrite the status line per Global Constraints. Governance
  says Stages 1–3 have landed (`gecko-runtime`, `gecko-mcp`, `gecko-server` `v0`) and Stage 4
  is next; drop "after O7 and O3" (both landed). Locked decision 3 becomes **"Semantic
  index"**: TypeDB 3.16 native vector search on `belief-embedding`/`embedding-model`, derived
  data (invariant 8), rebuilt with `gecko index rebuild`; no sidecar file and no cross-process
  lock. Decision 4's sequencing marks O7 → Stage 3 as landed. Decision 1 keeps "View as", now
  mapped to the `view_as` query parameter.
- [ ] **Step 2: §2 Grounding** is rewritten as "What exists (2026-12-18)", one bullet each:
  - the read models shipped in `gecko-runtime` and served by `gecko-server`;
  - blast-radius preview is visible-and-current (`/memory/blast-radius`);
  - O2/O4/O7/O3 concept fields are on `/concept`;
  - M1/M2/M3-r stay deferred, with no screens;
  - `console.log` is captured and streamed (`playbook_log` events, `ExecutionOutcome.logs`,
    `logs_truncated`);
  - the extension-deps boundary;
  - slash-safe ids (unchanged).
  Delete the line-number anchors that point at code that has since moved.
- [ ] **Step 3: §3 crate tree as shipped.** Show `gecko-runtime`, `gecko-mcp` and
  `gecko-server`, without the `.hnsw` bullet. Add a **"Local development handshake"**
  subsection carrying D3 verbatim in substance:
  - the token comes from `GECKO_SERVER_TOKEN` or `gecko-server --config $GECKO_CONFIG --print-token`;
  - the Vite proxy injects the bearer token and keeps `Origin` intact, with `allowed_origins`
    set to the exact dev origin;
  - `changeOrigin: true`;
  - SSE is passed through unbuffered, with `fetch()`, not `EventSource`, and `Last-Event-ID`;
  - Vite stays loopback-bound, never `--host`/`0.0.0.0`;
  - stripping `Origin` is allowed only behind a reject of foreign `Origin` or
    `Sec-Fetch-Site: cross-site`;
  - production token delivery is deferred to Stage 6.

  Keep the reasons:
  - the token never enters the browser bundle or `localStorage`;
  - without `changeOrigin` the server answers `403 FORBIDDEN_HOST`;
  - stripping `Origin` while injecting the token would let any page drive `typedb/down` and
    other routes through the proxy.
- [ ] **Step 4: §4 Security posture.** Bearer, Host, Origin and CORS as shipped:
  - `[server] allowed_origins`;
  - `allowed_roots`, with the `--allow-root` merge; when empty, the sync routes answer
    `403 FEATURE_DISABLED`;
  - `allow_query` gates `/query`;
  - the 127.0.0.1-only bind on default port 7429.
  The error envelope example uses the real shape,
  `{"error": {"code", "field", "message", "details"?}}`, where `details` is optional structured
  data. It lists the codes a UI branches on:
  - input: `INVALID_INPUT`, `INVALID_JSON`;
  - lookup and state: `NOT_FOUND`, `DATABASE_NOT_FOUND`, `SCHEMA_MISSING` (409),
    `CONCEPT_RETIRED`, `CONCEPT_ID_COLLISION`, `ENTRENCHMENT_VIOLATION`, `TYPEDB_UNREACHABLE`;
  - security: `UNAUTHORIZED`, `FORBIDDEN_HOST`, `FORBIDDEN_ORIGIN`, `FEATURE_DISABLED`;
  - jobs and concurrency: `CONFLICT`, `TOO_MANY_JOBS`, `NOT_CANCELLABLE`, `SHUTTING_DOWN`.
- [ ] **Step 5: §4 Endpoint families,** regenerated from `openapi.json`. Every path, grouped as
  System & Jobs / Databases / Knowledge & Playbooks / Memory / Runs / Cyber, with its query
  parameters as `openapi.json` lists them. Apply the design's §4 checklist exactly:
  - drop `/ext/{ext}/{func}`;
  - Navigator is `GET /cyber/matrix/navigator`;
  - `POST /sync/okf` is top-level;
  - `typedb/up`, `typedb/down`, `model/fetch`, the three syncs and `playbooks/run` answer `202`
    with a `JobRecord`;
  - `/jobs`, `/jobs/{id}`, `/jobs/{id}/events`, `/jobs/{id}/cancel`;
  - `GET /databases` is `{ databases: string[] }` only, with readiness from `/db/{db}/status`
    and change detection from `/db/{db}/watermark`, and `409 SCHEMA_MISSING` from
    `/watermark` and the cyber/memory reads;
  - `/cyber/claim/promote` and `/cyber/disposition/revise` take a required non-blank `reason`;
  - `visibility` is on `ClaimBody`, `PromoteClaimBody`, `DispositionBody`,
    `ReviseDispositionBody`, `BeliefBody` and `SupersedeBody` only; `RetractBody`,
    `RestsOnBody`, `EpisodeBody` and `AnomalyBody` have none, and every body refuses unknown
    fields;
  - `max_entrenchment` is on retract;
  - `/cyber/precision` is live-only.
  `/health` lists its seven fields, plus `allowed_roots` marked **(N56)**. Each operation is
  written on one line as `METHOD /api/v0/… ?param&param…`, so the checker sees every
  parameter. Generate the list with a short `python3` snippet over `openapi.json` (not
  committed), then add the prose. Verify with:
  `python3 .superpowers/sdd/N55/check_spec_routes.py --all-routes docs/superpowers/specs/2026-11-28-gecko-ui-architecture-and-ux-design.md; echo exit=$?`
  → `exit=0`.
- [ ] **Step 6: §5 Global As-Of → "History Snapshot",** per D1:
  - `known_at=T` alone by default, with the advanced split `as_of=W&known_at=T` or `as_of=W`;
  - the timeline steps set `known_at`;
  - the per-route time-parameter table from the design D1, with a **Where** column (query or
    body). `/memory/recall` takes `as_of`/`known_at` in its JSON body (`RecallBody`), never in
    the query. `/memory/anomalies` takes `known_at` only. `/memory/diff` requires `from` and
    `to`, with an optional `as_of`;
  - "Live only" surfaces;
  - basis labels (`ClaimsBasis` vs `ReferenceBasis`).
  §5's First Vertical Slice drops Graph Explorer, and Subsequent Views gains it. The Knowledge
  Workspace bullet adds the N54 playbook filters (`prefix`, `q`, `okf_status`, `stale`) and
  `RunOutcome.lifecycle` warnings.
- [ ] **Step 7: §6 sequencing.**
  - Stages 1–3 rows say "Landed (N11–N30)".
  - Stage 4 is split into sub-rows 4a–4g with the boundaries in Interfaces. 4a owns the
    generated client (`openapi-typescript`), the `202`/`fetch()` SSE job client, the job tray
    with cancel, and Screen 0. 4f is the Activity Log (`/runs`, `/runs/{run_id}`) plus job
    panels while the job is held. 4g's exit is "the UI reproduces `the_readme_walkthrough_runs`".
  - Stage 5 adds Graph Explorer (wireframe §5.5) and STIX ego-graph scoping, the latter noting
    that `/cyber/stix/neighborhood` has no sensor, verdict or retrieval nodes.
- [ ] **Step 8: Grep for leftovers.** Run
  `grep -nE 'hnsw|HNSW|3\.15|O7 and O3|after \*\*O7|reconcile_index|/ext/' docs/superpowers/specs/2026-11-28-gecko-ui-architecture-and-ux-design.md`.
  Expected: only the line in decision 3 that says no sidecar exists. Also run
  `grep -n allowed_roots …`: every `/health` mention of it carries `(N56)`.
- [ ] **Step 9: Run the checker on this file.** Run:
  `python3 .superpowers/sdd/N55/check_spec_routes.py docs/superpowers/specs/2026-11-28-gecko-ui-architecture-and-ux-design.md; echo exit=$?`
  Expected: `exit=0`.
- [ ] **Step 10: Commit**
  ```bash
  git add docs/superpowers/specs/2026-11-28-gecko-ui-architecture-and-ux-design.md
  git commit -m "docs(n55): reconcile the Studio architecture spec against gecko-server v0"
  ```
  (with the session's `Co-Authored-By` trailer).

### Task 3: Reconcile the Cyber Walkthrough wireframe spec

**Files:**
- Modify: `docs/superpowers/specs/2026-11-28-gecko-studio-cyber-wireframe-spec.md`

**Interfaces:**
- Consumes: the Task 1 checker; Task 2's §5 History Snapshot wording (cite it, don't repeat it).

- [ ] **Step 1: Header + §1.** Add the status line. In §1's journey list, step 3 (Graph
  Explorer) is marked *(Stage 5)*, and step 7 becomes "History Snapshots (as known at T)".
- [ ] **Step 2: §1.1 copy table.**
  - **Human-Verified** = entrenchment `user-stated` or `axiom` (`MatrixCell.human_verified`,
    precision's `human_verified`, `GraphEdge.human_verified`).
  - **AI-Proposed** = a claim that is not human-verified whose method is `llm-synthesis`.
  - The method and the `entrenchment` value sit in `Graph Details`.
  - **History Snapshot** = `known_at` (as recorded), with an advanced world-time `as_of`.
  - **Activity Log** = `run_id` (`/runs`), with its job record while held.
  - **Operator** = `[identity] actor` from `/health.actor`, and `View as` maps to `view_as`.
- [ ] **Step 3: §2 URL contract.**
  - The global parameters `known_at` (default) and `as_of` (advanced) replace `as_of` in the
    rows of historical screens (matrix, detections, memory).
  - Live-only screens (`remediation`, `runs`) list no time parameters. One rule under the table
    covers them: the global parameters persist in the URL across navigation, a live-only
    screen ignores them, and it shows the "Live only" badge.
  - `/db/:db/cyber/graph` is marked Stage 5.
  - Add `/db/:db/runs` for the Activity Log list, with `actor`, `concept_id` and `kind`.
  - Global params: `known_at`, `as_of`, `view_as`.
- [ ] **Step 4: §3 shell.**
  - The status pill reads `[● TypeDB 3.16]`, and its Start/Stop are `202` jobs streamed in the
    job tray.
  - Add a **job tray** to the header sketch, showing active jobs with progress and a cancel
    button (`POST /jobs/{id}/cancel`; `409 NOT_CANCELLABLE` greys the button for a running
    non-playbook job).
  - Banner B becomes the History Snapshot bar per D1 (sets `known_at`, axis-split control,
    "Live only" rule).
  - The `[G]` nav entry is marked Stage 5.
  - The watermark polling text is kept as is.
- [ ] **Step 5: §4 Screen 0.**
  - Doctor rows come from `DoctorReport.checks` (`name`, `status`, `detail`, `fix`).
  - `[Start TypeDB]` streams `typedb/up` (`downloading_type_db`, `bringing_up_type_db`), then
    re-runs `/doctor`.
  - The Local Security row shows `allowed_roots` **(N56)**. Until N56 it says sync is
    disabled when a sync route answers `403 FEATURE_DISABLED`, and names the
    `[server] allowed_roots`/`--allow-root` remedy.
  - The Semantic Search row comes from `/health.embedder` and `semantic_index_enabled`.
  - The stepper runs `schema-init` (synchronous, `200`) and then each sync as a `202` job
    streamed to completion.
  - ATT&CK collision guidance comes from the failed job's `error` (`code`
    `CONCEPT_ID_COLLISION`, plus its `message`/`details`).
  - The Sync modal shows the allowed roots **(N56)** and prefills a path from them.
  - `SCHEMA_MISSING` on a database offers schema-init.
  - The stepper's sync paths are absolute and inside an allowed root; `~` is not expanded.
- [ ] **Step 6: §5 matrix + §5.5.**
  - The cell grammar reads `MatrixCell` fields: `status`, `strongest`, `claims`,
    `human_verified`, `rule_count`, `platforms`, `overlay`, `sub_techniques`.
  - `Export Navigator` → `GET /cyber/matrix/navigator` with the same filters.
  - A basis label under the toolbar comes from `MatrixOutcome`'s `basis`, using the D1 wording.
  - `[View in Graph ->]` is marked Stage 5.
  - §5.5 is retitled "Interactive Graph Explorer (Stage 5)", with a lead paragraph stating why:
    `/cyber/stix/neighborhood` returns STIX/ATT&CK/concept nodes and claim edges only. The
    sketch is kept as the Stage 5 target.
- [ ] **Step 7: §6 Screen 2, §7 Screen 3, §8 drawer, §9 modals.** Each modal's field list
  matches its request schema in `openapi.json` exactly. Check each against
  `python3 -c "import json;print(json.load(open('gecko-server/openapi.json'))['components']['schemas']['<Body>']['properties'].keys())"`
  for `ClaimBody`, `PromoteClaimBody`, `DispositionBody`, `ReviseDispositionBody`, `RetractBody`
  and `RestsOnBody`, and paste the six key lists into the progress file.
  - Screen 2 reads `/cyber/detection` (with `window`, `known_at` and `as_of`) and never
    `/cyber/precision`. It shows the precision breakdown (`human_verified`,
    `not_human_verified`, `by_entrenchment`), the basis label, and **Revise Mapping**
    (promote) and **Revise Verdict** (revise) buttons.
  - Screen 3 is "Live only". Its platform filter runs client-side over blinded detections'
    platforms, `steps[].platform` and sensor rows, and the empty states are kept.
  - The §8 drawer is "Live only". Its fields come from `BeliefCard` (`state`, `entrenchment`,
    `confidence`, `visibility`, `owners`, `intervals`, `supersedes`/`superseded_by`,
    `retraction`, `rests_on`, `retrieval_provenance`, `domain_edges`), and provenance comes
    from `/memory/provenance` (`max_depth`, `max_nodes`).
  - §9:
    - Map Rule, Revise Mapping, Log Alert Verdict and Revise Verdict each have a `visibility`
      select (`private` by default; a revise defaults to the replaced belief's visibility);
      Remove Mapping and the rests-on link have none, since their bodies have no such field;
    - Map Rule = `ClaimBody`;
    - Revise Mapping = `PromoteClaimBody` (reason required);
    - Log Alert Verdict = `DispositionBody`, with a `method` selector and no `assumes`. After a
      `200`, `POST /memory/rests-on {resting, assumptions}`; if that fails, the verdict stays
      and the modal shows "verdict saved; link to rule mappings not made" with Retry;
    - Revise Verdict = `ReviseDispositionBody`;
    - Remove Mapping = `/memory/blast-radius` then `POST /memory/retract?id=` with
      `RetractBody` (`reason`, optional `max_entrenchment`).
- [ ] **Step 8: §10 Run Page** per D4:
  - the durable `RunView` sections;
  - job panels (logs, duration, output, failure, lifecycle) only while `/jobs/{id}` holds the
    job, otherwise the note "job record expired; logs are not kept";
  - args only when Studio launched the run in this session;
  - current scopes only, from `GET /playbook?id=`, labelled "current".
  Delete the "Inputs & Sandbox Permissions" claim of stored args. **[View Snapshot at This
  Run]** is relabelled **"As known when this run started"** and sets `known_at` to the run's
  `started_at`. The run's own writes are recorded after that instant, so the snapshot shows
  the state before them, and the label says so.
  - Add a Playbook Runner note (Stage 5): the N54 list filters (`prefix`, `q`, `okf_status`,
    `stale`) and the `RunOutcome.lifecycle` warnings, which a run shows but never refuses on.
- [ ] **Step 9: §11** keeps `[`/`]` stepping, now over timeline events.
- [ ] **Step 10: Grep for leftovers.** Run
  `grep -nE '3\.15|valid-from, valid-to|validity-time|validity time|assumes|derivation-method' docs/superpowers/specs/2026-11-28-gecko-studio-cyber-wireframe-spec.md`.
  Expected: `assumes` appears only in the sentence saying there is no such field, and
  `derivation-method` only inside `Graph Details` text.
- [ ] **Step 11: Run the checker on both specs.** Run:
  `python3 .superpowers/sdd/N55/check_spec_routes.py docs/superpowers/specs/2026-11-28-*-{ui-architecture-and-ux-design,studio-cyber-wireframe-spec}.md; echo exit=$?`
  Expected: `exit=0`.
- [ ] **Step 12: Commit** the wireframe spec alone, with the trailer.

### Task 4: Ledger: close N55, add Stage 4 rows, carry the user's rows

**Files:**
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (header blockquote; Next up prose and table; Landed since the review)

**Interfaces:**
- Consumes: Task 2's Stage 4 sub-rows 4a–4g.

- [ ] **Step 1: Back up the user's edits.** Run
  `git diff docs/refactor/OWED-WORK-LEDGER.md > .superpowers/sdd/N55/user-ledger.patch`. It
  must show the N55 wording hunk and the three `BT-*` rows.
- [ ] **Step 2: Rows N57–N63 in Next up,** one row per Stage 4 sub-row 4a–4g:
  - each row names the repo (`gecko-studio`), its owning spec sections (umbrella §6 4x,
    wireframe §n), and the routes it consumes;
  - each has a **Done when** clause and a size;
  - N57 (4a) depends on N56;
  - N63 (4g) is the walkthrough acceptance.
  Update the Next up prose paragraph: N55 has landed, N56 is next, then N57–N63 in
  `gecko-studio`.
- [ ] **Step 3: Move N55 to Landed since the review.**
  - Name the design doc and both specs, and give a one-sentence summary of D1–D4 and the
    Graph Explorer move.
  - "Pinned by: docs only; route/param cross-check against `openapi.json` @65896db".
  - Remove the N55 row from Next up. Its corrected content (no `known_at` on
    `/memory/timeline`; the user's basis wording) survives in the Landed row.
  - Update the header's "Last reconciled" line to 2026-12-18 (N55 landed; N56 next).
- [ ] **Step 4: KNOWN-LIMITATIONS check.** Run
  `grep -n -i 'studio\|2026-11-28-gecko' docs/refactor/KNOWN-LIMITATIONS.md`. Update only a
  line that states something N55 changed; when nothing matches, record "no K-L change" in the
  progress file.
- [ ] **Step 5: Verify, then commit everything in the ledger.** Run
  `git diff docs/refactor/OWED-WORK-LEDGER.md | grep -c '^+| \*\*BT-'` and expect `3`. Run
  `git diff docs/refactor/OWED-WORK-LEDGER.md | grep -c '^+| \*\*D-BT10'` and expect `1`.
  Then:
  ```bash
  git add docs/refactor/OWED-WORK-LEDGER.md
  git commit -m "docs(n55): close N55, add Stage 4 rows N57–N63, carry the BT deferred rows"
  ```

### Task 5: Gates and final review

- [ ] **Step 1:** Run `just pre-review > .superpowers/sdd/N55/final-pre-review.log 2>&1; echo exit=$?` and expect `exit=0`.
- [ ] **Step 2:** Run the Task 1 checker on both specs again and expect `exit=0`. Run
  `git status --short` and expect exactly one line, `?? .claude/settings.local.json.doctor-bak`.
  The plan is committed before Task 1 (see "Commit the plan" below).
- [ ] **Step 3:** Get a Fable whole-branch review (`git diff 65896db..HEAD`) against the design
  and `openapi.json`. Fix the findings that hold, then write
  `.superpowers/sdd/N55/handoff-code-r1.md` for the external review.
