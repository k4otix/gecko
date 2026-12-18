# N56 Pre-Studio Contract Check Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `gecko-server/openapi.json` generates a correct TypeScript client with `openapi-typescript`'s default settings, `/health` reports `allowed_roots`, `JobSummary` carries `run_id`, and `README.md` matches `main`.

**Architecture:** One normalization pass in the OpenAPI generator (`Schemas::into_components`) strips `default` from optional request-schema properties. Two additive response fields (`Health.allowed_roots`, `JobSummary.run_id`) are each pinned by a route/model test and by the wire-conformance samples. An opt-in `just openapi-ts` recipe runs the real generator plus `tsc --strict` and asserts optionality on the generated `.d.ts`.

**Tech Stack:** Rust (axum, schemars 1, aide-style `Op` registration in `gecko-server`), `jsonschema` contract tests, Node (`npx`) for `openapi-typescript@7.13.0` and `typescript@5.9.3`.

**Spec:** `docs/superpowers/specs/2026-12-18-n56-pre-studio-contract-check-design.md` (with spec review r1 folded in, `982dc92`).

## Global Constraints

- Fast path: every cargo command uses `--no-default-features` (plus `--features cyber` where a test needs it); `just openapi` regenerates `openapi.json`.
- Any route/request/response type change ships with the regenerated `gecko-server/openapi.json` (`just openapi`) in the same commit.
- Comments are greenfield (no `N56`, "now", "no longer"); doc comments are one accurate sentence.
- `just openapi-ts` is opt-in (like `just verify-models`), never added to `scripts/ci-checks.sh` or `.github/workflows/`, pins `openapi-typescript@7.13.0` and `typescript@5.9.3`, works in a `mktemp -d` dir and leaves the repo clean.
- `allowed_roots` comes from `state.roots` (`Arc<AllowedRoots>`, merged and canonicalized), never `state.cfg.allowed_roots`; each root rendered with `to_string_lossy`.
- `JobSummary.run_id` is `#[serde(skip_serializing_if = "Option::is_none")]`.
- Stage named paths only (`git add <file>…`), never `git add -A`.
- `just pre-review` green at the end.

## Review Focus

1. A write body sent with only its required fields (no `evidence`, no `visibility`) must still validate against the schema and deserialize — Task 1 pins it for all seven bodies.
2. `allowed_roots` must be the canonical path (macOS tempdirs live under the `/var` → `/private/var` symlink) and keep merge order (config roots, then `--allow-root` flags) — Task 2 pins both.
3. `run_id` must be absent for every non-succeeded `playbook_run` state (queued, running, failed, cancelled) and for every other kind's success — Task 3 pins it.
4. `just openapi-ts` must exit non-zero when the generator or `tsc` fails, and must catch the quirk it exists for — Task 4 proves it against Base's `openapi.json`.
5. A client following README's SSE paragraph must stop on a `cancelled` frame — Task 5 fixes the wording.

---

### Task 1: Strip `default` from optional request properties

**Files:**
- Modify: `gecko-server/src/openapi/document.rs` (`Schemas::into_components`, new fn beside `absent_not_null`)
- Modify: `gecko-server/src/routes/memory_write.rs:83` (`BeliefBody.evidence` doc)
- Modify: `gecko-server/src/routes/cyber.rs:225,246,267,290` (`ClaimBody`, `DispositionBody`, `PromoteClaimBody`, `ReviseDispositionBody` `evidence` docs)
- Test: `gecko-server/src/openapi/contract_tests.rs`
- Regenerate: `gecko-server/openapi.json`

**Interfaces:**
- Produces: `fn without_optional_defaults(schema: &mut Value)` (private to `document.rs`); test helper `fn request_body_schemas(doc: &Value) -> BTreeSet<String>` in `contract_tests.rs` (names of every component a `requestBody` `$ref`s).

- [ ] **Step 1: Write the failing tests** in `contract_tests.rs` (the module is `#[cfg(all(test, feature = "cyber"))]`, so these run only with `--features cyber`):

```rust
#[test]
fn no_optional_request_property_carries_a_default() {
    let doc = openapi().as_json().clone();
    let components = &doc["components"]["schemas"];
    let mut offenders = Vec::new();
    for name in request_body_schemas(&doc) {
        let schema = &components[&name];
        let required: BTreeSet<&str> = schema["required"].as_array().into_iter().flatten()
            .filter_map(Value::as_str).collect();
        for (prop, p) in schema["properties"].as_object().into_iter().flatten() {
            if !required.contains(prop.as_str()) && p.get("default").is_some() {
                offenders.push(format!("{name}.{prop}"));
            }
        }
    }
    assert!(offenders.is_empty(), "optional request properties with a default: {offenders:?}");
}

#[test]
fn every_write_body_accepts_its_required_fields_alone() {
    // For BeliefBody, SupersedeBody, RetractBody, ClaimBody, DispositionBody,
    // PromoteClaimBody, ReviseDispositionBody: take its `request_examples()` entry, drop
    // every key not in the component's `required`, and assert the result has no
    // `errors(&validator(..), ..)` and passes its `Deserializes` fn.
}
```

`request_body_schemas` walks `doc["paths"][*][*]["requestBody"]["content"]["application/json"]["schema"]["$ref"]` and strips `COMPONENTS_PATH`; assert it returns 16 names (today's count) so a body that stops being a `$ref` is noticed.

- [ ] **Step 2: Run to verify** — `cargo test -p gecko-server --no-default-features --features cyber --lib contract_tests` → `no_optional_request_property_carries_a_default` FAILS listing 13 offenders (`BeliefBody.evidence`, `BeliefBody.visibility`, …, `SupersedeBody.entrenchment`, `RetractBody.max_entrenchment`); `every_write_body_accepts_its_required_fields_alone` passes (the server already accepts it — it pins the wire, it is not the bug).

- [ ] **Step 3: Implement `without_optional_defaults(schema: &mut Value)`** — same recursive shape as `absent_not_null`: for each object, remove `"default"` from every property not in its `required`, then recurse into every value. Call it on each `requests` definition in `into_components` (`.into_iter().map(|(name, mut schema)| { without_optional_defaults(&mut schema); (name, schema) })`) before the equality loop. Doc comment: one sentence saying a request property's optionality is its absence from `required`, and the absent behavior lives in its description.

- [ ] **Step 4: Edit the five `evidence` docs** to end with "; empty when absent." (e.g. `/// The memory ids it is derived from, each named once; empty when absent.`).

- [ ] **Step 5: Regenerate and run** — `just openapi`, then `cargo test -p gecko-server --no-default-features --features cyber --lib contract_tests` → all PASS. `git diff --stat gecko-server/openapi.json` shows only the 13 `default` removals and 5 description edits (`git diff gecko-server/openapi.json | grep '^[-+]' | grep -v '"default"\|description\|^---\|^+++'` prints nothing but brace/comma churn).

- [ ] **Step 6: Commit**

```bash
git add gecko-server/src/openapi/document.rs gecko-server/src/openapi/contract_tests.rs gecko-server/src/routes/memory_write.rs gecko-server/src/routes/cyber.rs gecko-server/openapi.json
git commit -m "feat(server): optional request properties carry no default in openapi.json"
```

### Task 2: `Health.allowed_roots`

**Files:**
- Modify: `gecko-server/src/routes/system.rs:57-74` (`Health`), `:151-162` (`health`), tests module (add `use gecko_runtime::policy::AllowedRoots;`)
- Modify: `gecko-server/src/openapi/contract_tests.rs:1912-1923` (`Health` samples)
- Regenerate: `gecko-server/openapi.json`

**Interfaces:**
- Consumes: `AllowedRoots::roots(&self) -> &[PathBuf]`, `AllowedRoots::new(field, &[PathBuf])`, `AllowedRoots::merge`, `AppState::with_roots` (all existing).
- Produces: `Health.allowed_roots: Vec<String>`, serialized always (required in the schema).

- [ ] **Step 1: Write the failing tests** in `system.rs` tests:

```rust
#[tokio::test]
async fn health_lists_no_allowed_roots_by_default() {
    let a = send(state(), authed(Method::GET, "/api/v0/health")).await;
    assert_eq!(a.body["allowed_roots"], serde_json::json!([]));
}

#[tokio::test]
async fn health_lists_the_merged_canonical_roots() {
    // two tempfile::tempdir()s `first` and `second` (not `a`: `let a = send(..)` is the answer);
    // roots = AllowedRoots::new("server.allowed_roots", &[first]).unwrap()
    //   .merge(AllowedRoots::new("--allow-root", &[second, first]).unwrap())
    // let a = send(state().with_roots(roots), …); assert
    // a.body["allowed_roots"] == json!([canonicalize(first), canonicalize(second)]) as strings
}
```

Add `allowed_roots` to `health_answers_without_typedb`'s assertions too (`json!([])`).

- [ ] **Step 2: Run** — `cargo test -p gecko-server --no-default-features --lib routes::system` → the new tests FAIL (`allowed_roots` is `null`).

- [ ] **Step 3: Implement** — add to `Health`, after `allow_query`:
  `/// The directories sync routes may read from, canonicalized; empty when every sync route is refused.`
  `pub allowed_roots: Vec<String>,`
  and fill it in `health` from `state.roots.roots().iter().map(|r| r.to_string_lossy().into_owned())`.

- [ ] **Step 4: Update conformance samples** — in `contract_tests.rs`, keep the existing `Health` sample with `allowed_roots: vec![]` and add a second with `allowed_roots: strings(&["/srv/okf", "/srv/stix"])`.

- [ ] **Step 5: Regenerate and run** — `just openapi`; `cargo test -p gecko-server --no-default-features --features cyber --lib` → PASS.

- [ ] **Step 6: Commit**

```bash
git add gecko-server/src/routes/system.rs gecko-server/src/openapi/contract_tests.rs gecko-server/openapi.json
git commit -m "feat(server): /health lists allowed_roots"
```

### Task 3: `JobSummary.run_id`

**Files:**
- Modify: `gecko-server/src/jobs/model.rs:116-147` (`JobRecord::summary`, `JobSummary`), tests module
- Modify: `gecko-server/src/openapi/contract_tests.rs:~2808-2898` (job records)
- Regenerate: `gecko-server/openapi.json`

**Interfaces:**
- Consumes: `JobState::Succeeded { result: JobResult, .. }`, `JobResult::PlaybookRun(RunOutcome)`, `RunOutcome.run_id: String`.
- Produces: `JobSummary.run_id: Option<String>`, `#[serde(skip_serializing_if = "Option::is_none")]`.

- [ ] **Step 1: Write the failing tests** in `model.rs` tests:

```rust
#[test]
fn a_succeeded_playbook_run_summary_carries_its_run_id() {
    // JobRecord { kind: PlaybookRun, state: Succeeded { result: JobResult::PlaybookRun(run with run_id "run-1"), .. } }
    let s = record.summary();
    assert_eq!(s.run_id.as_deref(), Some("run-1"));
    assert_eq!(serde_json::to_value(&s).unwrap()["run_id"], "run-1");
}

#[test]
fn other_summaries_omit_run_id() {
    // playbook_run Queued, Running, Failed, Cancelled; and a succeeded sync_okf / model_fetch
    for r in records {
        assert_eq!(r.summary().run_id, None);
        assert!(serde_json::to_value(r.summary()).unwrap().get("run_id").is_none());
    }
}
```

Build the `RunOutcome` and other `JobResult` values with the smallest literal the types allow (see `contract_tests.rs` `run` at ~2740 for a `RunOutcome` shape; `ExecutionOutcome` fields are public).

- [ ] **Step 2: Run** — `cargo test -p gecko-server --no-default-features --lib jobs::model` → FAIL to compile (`no field run_id`).

- [ ] **Step 3: Implement** — add the field to `JobSummary` after `finished_at`:
  `/// The run a succeeded playbook run minted; absent for every other job.`
  and in `summary()` set it with `match &self.state { JobState::Succeeded { result: JobResult::PlaybookRun(run), .. } => Some(run.run_id.clone()), _ => None }`.

- [ ] **Step 4: Update conformance samples** — in `contract_tests.rs`'s job records, **append** (as the last element; the `JobFrame` fixtures at ~3002-3011 index `records[1]`, `[2]`, `[3]`, `[5]` by position) a `record(JobKind::PlaybookRun, Some(db()), JobState::Succeeded { …, result: results[6].clone() })` (`results[6]` is `JobResult::PlaybookRun(run)`), so the existing `add("JobSummary", v(r.summary()))` loop validates a summary with `run_id` serialized. `records` must be built after `results` for this; move it if needed.

- [ ] **Step 5: Regenerate and run** — `just openapi`; `cargo test -p gecko-server --no-default-features --features cyber --lib` → PASS. `grep -n '"run_id"' gecko-server/openapi.json` shows `JobSummary.run_id` not in its `required`.

- [ ] **Step 6: Commit**

```bash
git add gecko-server/src/jobs/model.rs gecko-server/src/openapi/contract_tests.rs gecko-server/openapi.json
git commit -m "feat(server): JobSummary carries a succeeded playbook run's run_id"
```

### Task 4: `just openapi-ts`

**Files:**
- Create: `scripts/openapi-ts.sh` (the recipe body)
- Create: `scripts/openapi-ts-optional.mjs` (writes the companion `.ts`)
- Modify: `justfile` (recipe beside `verify-models`)
- Modify: `CLAUDE.md` (the "Opt-in verification" block gains `just openapi-ts`)

**Interfaces:**
- Produces: `scripts/openapi-ts.sh [openapi.json path]` (default `gecko-server/openapi.json`), exit 0 only when generation, the optionality check and `tsc` all pass; `node scripts/openapi-ts-optional.mjs <openapi.json> <out.ts>`.

- [ ] **Step 1: Write `scripts/openapi-ts-optional.mjs`** — reads the document, collects every component named by a `requestBody` `$ref` plus every component those reach through `$ref`, and for each with `properties` writes one line per property not in `required`:

```ts
import type { components } from "./schema";
type Optional<S, K extends keyof S> = Record<never, never> extends Pick<S, K> ? true : false;
export const BeliefBody_evidence: Optional<components["schemas"]["BeliefBody"], "evidence"> = true;
```

It exits non-zero if it found no request bodies (a broken walk must not pass vacuously) and prints the count of assertions written.

- [ ] **Step 2: Write `scripts/openapi-ts.sh`** — `set -euo pipefail`; resolve the argument first, then the repo: `root=$(cd "$(dirname "$0")/.." && pwd)`; `spec=$(realpath "${1:-$root/gecko-server/openapi.json}")`; reference the helper as `"$root/scripts/openapi-ts-optional.mjs"` so the recipe works from any cwd; `dir=$(mktemp -d)`, `trap 'rm -rf "$dir"' EXIT`; run `npx --yes openapi-typescript@7.13.0 "$spec" -o "$dir/schema.d.ts" </dev/null`, `node scripts/openapi-ts-optional.mjs "$spec" "$dir/optional.ts"`, then `npx --yes -p typescript@5.9.3 tsc --strict --noEmit "$dir/schema.d.ts" "$dir/optional.ts"`; echo `openapi-ts: ok (<n> optional request properties)`. Justfile recipe with a one-line comment in the style of `verify-models`:

```
# the TypeScript client gecko-studio generates: openapi-typescript + tsc --strict, request optionality checked (Node)
openapi-ts:
    scripts/openapi-ts.sh
```

- [ ] **Step 3: Prove it catches the quirk** — `git show 86aabc5:gecko-server/openapi.json > "$SCRATCH/base-openapi.json" && scripts/openapi-ts.sh "$SCRATCH/base-openapi.json"` → exits non-zero with exactly 13 `error TS2322: Type 'true' is not assignable to type 'false'` lines in `optional.ts` (tsc reports positions, not names; each line of `optional.ts` is one assertion, so the line numbers map back to the 13 properties).

- [ ] **Step 4: Run against Head** — `just openapi-ts` → `openapi-ts: ok (…)`; `git status --short` is clean apart from the new files.

- [ ] **Step 5: Edit `CLAUDE.md`** — in the "Opt-in verification, never in per-push CI" block add `just openapi-ts     # the generated TypeScript client: openapi-typescript + tsc --strict (Node)`.

- [ ] **Step 6: Commit**

```bash
chmod +x scripts/openapi-ts.sh
git add scripts/openapi-ts.sh scripts/openapi-ts-optional.mjs justfile CLAUDE.md
git commit -m "build: just openapi-ts checks the generated TypeScript client"
```

### Task 5: README and ledger

**Files:**
- Modify: `README.md:36-47` (Repository Structure), the `[server]` paragraph after the config block (~line 191), `Jobs` (~195-199)
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (line 8 status, line ~149 Next-up prose, N56 row at line 160 → `Landed since the review` table)

- [ ] **Step 1: README Repository Structure** — drop "the A5.7" from the `core/mem-gecko/` line (→ "and the retrieval-provenance write path"); add, after `gecko-bin/`, bullets for `gecko-runtime/` (the operations every front end shares: sync, run, memory reads/writes, TypeDB orchestration), `gecko-mcp/` (the MCP server over `gecko-runtime`, stdio) and `gecko-server/` (the localhost HTTP API over `gecko-runtime`; contract in `gecko-server/openapi.json`). Check each one-liner against the crate's `lib.rs`/`Cargo.toml` description.

- [ ] **Step 2: README `[server]` and Jobs** — after "`--allow-root <dir>` (repeatable) adds to `allowed_roots`…" add that `GET /api/v0/health` lists the effective canonical `allowed_roots` (empty: sync disabled). In Jobs: job summaries also carry `run_id` for a succeeded playbook run; replace "There is no cancel route." with: `POST /api/v0/jobs/{id}/cancel` ends a queued job as `cancelled` (`200`) and stops a running playbook run at its next sandbox checkpoint (`202`; it ends `cancelled` unless its work returned first, then it keeps `succeeded` or `failed`); any other running job answers `409 NOT_CANCELLABLE`, and a finished job's record is returned unchanged (`200`) — per `gecko-server/src/routes/jobs.rs:140-182,208-215` and `gecko-server/CLAUDE.md`. In the SSE paragraph name the terminal frames as `result`, `error` or `cancelled`, in both "one terminal … frame" and "stop reconnecting once a … frame arrives", and replace "a finished job always replays its terminal frame, even when `Last-Event-ID` is that frame's own id" with: a finished job replays its terminal frame, except that `Last-Event-ID` equal to its last frame's id answers `204` (`jobs.rs:96-104`).

- [ ] **Step 3: Check** — `grep -nE "no cancel route|A5\.7|3\.15|HNSW sidecar|even when .Last-Event-ID" README.md` prints nothing.

- [ ] **Step 4: Ledger** — move N56 to `Landed since the review` (Item | What landed | Evidence), naming the design and plan, the 13 stripped defaults, `allowed_roots`, `run_id`, `just openapi-ts`, README; evidence: test names from Tasks 1–3, `just openapi-ts` ok on Head and failing on Base's `openapi.json`, `just pre-review` green, and `just test-counts -p gecko-server` output. Update the line-8 status and the ~149 prose so N56 reads landed and N57 is next.

- [ ] **Step 5: Gate** — `just pre-review` → exit 0; `just test-counts -p gecko-server` matches what the ledger quotes.

- [ ] **Step 6: Commit**

```bash
git add README.md docs/refactor/OWED-WORK-LEDGER.md
git commit -m "docs(n56): README matches main (crates, cancel route, run_id, allowed_roots); ledger"
```
