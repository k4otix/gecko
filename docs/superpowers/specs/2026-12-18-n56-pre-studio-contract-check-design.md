# N56 — Pre-Studio `gecko-server` contract smoke-check and docs polish

Ledger row: **N56** in [`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md). Branch `n56`
from `86aabc5`. No spec review: the row has no **Open:** clause and touches no TypeDB schema,
invariant or S-tier (`REVIEW-HANDOFF.md`).

## Intent

`gecko-studio` (N57) generates its TypeScript client from `gecko-server/openapi.json` with
`openapi-typescript`. Before it is scaffolded, the contract must generate a usable client with
default generator settings, `/health` must tell Screen 0 whether sync is enabled, and the job
list must let the Run Page (N62) find a playbook run's job in one call. The README must match
shipped `main`.

## What the smoke-check found

`openapi-typescript` 7.13.0 generates `openapi.json` @86aabc5 without error, and the output
passes `tsc --strict --noEmit`. The tagged unions (`JobRecord`/`JobState`, `JobEvent` including
the `text/event-stream` response, `TimelineEvent`) come out as discriminated unions, and every
`unknown` is arbitrary JSON (playbook output, metadata, args, error details).

One quirk: `openapi-typescript`'s default `defaultNonNullable` makes a property carrying
`default` **required**. Thirteen optional request-body properties carry one:

- `evidence` (`default: []`) on `BeliefBody`, `ClaimBody`, `DispositionBody`, `PromoteClaimBody`,
  `ReviseDispositionBody`;
- `visibility`, `entrenchment`, `max_entrenchment` (`default: null`) on those bodies plus
  `SupersedeBody`, `RetractBody`.

The `null` defaults are a serde/schemars artifact: `#[serde(with = "kebab::option")]` needs
`#[serde(default)]`, which schemars echoes as `"default": null`. Plain `Option<T>` fields
(`confidence`, `valid_from`, …) emit no default. `null` is not even the semantic default
(`BeliefBody.visibility` defaults to `private`; the supersede-shaped bodies inherit the old
belief's value). So the generated client would force Studio to send `evidence: []` and
`visibility: null` on every write.

## Approaches

- **A. Fix it in the contract (chosen by the user).** When `openapi.json` is built, strip
  `default` from every optional (non-`required`) property of the request (deserialize-contract)
  schemas, and state the absent behavior in the field's description. Every client generator gets
  consistent optionality with default settings. It mirrors the existing boundary normalization:
  `absent_not_null` (`gecko-server/src/openapi/document.rs`) on response schemas and
  `without_null` (`describe.rs`) already strips `"default": null` from query parameters. Cost:
  `evidence`'s `[]` default stops being machine-readable; it moves to prose.
- **B. Leave the contract; Studio passes `--default-non-nullable false`.** No change here, but
  every future client must know the flag, and the `null` defaults stay misleading.

## Design

1. **Request-default strip.** In `Schemas::into_components`, run a pass over the `requests`
   definitions (before the request/response equality check) that removes `default` from each
   property not in its object's `required`, nested objects included. None of the seven write
   bodies is shared with a response, and every response schema that carries a `default`
   (`BeliefCard`, `BeliefRow`, `ActiveClaim`, `ExecutionOutcome`, …) lists that property as
   required, so the equality guard is unaffected. The five `evidence` doc comments gain "empty
   when absent"; `visibility`, `entrenchment` and `max_entrenchment` already describe their
   absent behavior. A contract test pins that no optional request property carries `default`.
2. **`Health.allowed_roots: Vec<String>`**, from `state.roots` (the merged, canonicalized
   `[server] allowed_roots` + `--allow-root` set), not `state.cfg.allowed_roots`. Empty means
   every sync route is `403 FEATURE_DISABLED`; Screen 0 reads it as "sync disabled". Tests pin
   empty by default and the merged roots when set, and the wire-conformance samples in
   `gecko-server/src/openapi/contract_tests.rs` cover both an empty and a non-empty
   `allowed_roots`.
3. **`JobSummary.run_id: Option<String>`** with `skip_serializing_if = "Option::is_none"`
   (matching `database`/`started_at`/`finished_at`, so the client sees `run_id?: string`). Set in
   `JobRecord::summary` from a succeeded `playbook_run` job's `RunOutcome.run_id`; absent for
   every other kind and state. Tests pin both, and the `JobSummary` wire-conformance samples
   include a succeeded `playbook_run` record, so `run_id` is validated serialized as well as
   absent.
4. **Regenerate `openapi.json` once** (`just openapi`) for 1–3.
5. **`just openapi-ts`**: an opt-in recipe (Node, like `verify-models`; never in per-push CI)
   that runs a pinned `openapi-typescript` against `gecko-server/openapi.json` into a temp dir
   and `tsc --strict --noEmit` on the output, leaving the repo clean. It also fails if any
   optional request property is generated as required, checked against the generated `.d.ts`
   itself: a script writes a companion `.ts` into the temp dir that asserts, for every optional
   property `K` of every request-body schema `S` in `openapi.json`, that
   `Record<never, never> extends Pick<components["schemas"][S], K>`, and `tsc` checks it with
   the generated types. A check over `openapi.json` alone would only repeat item 1's contract
   test and miss a generator change.
6. **README.md.** `Repository Structure` gains `gecko-runtime`, `gecko-mcp`, `gecko-server`
   and drops the stray `A5.7` tag; `Jobs` describes the cancel route
   (`POST /api/v0/jobs/{id}/cancel`: a queued job ends `cancelled`, a running playbook run stops
   at its next checkpoint, any other running job is `409 NOT_CANCELLABLE`, a finished job is
   returned unchanged) in place of "There is no cancel route", and the SSE paragraph names `result`, `error` or `cancelled` as
   the terminal frames (a client that stops only on `result`/`error` reconnects forever to a
   cancelled job) and says a `Last-Event-ID` equal to a finished job's last frame answers
   `204` rather than replaying it; job summaries mention `run_id`; the `[server]` section mentions
   `/health`'s `allowed_roots`. No 3.15 or HNSW wording remains (checked).
7. **Ledger.** The N56 row moves to the done table with its evidence.

## Calls left to the builder

- Non-UTF-8 roots: `allowed_roots` renders each path with `to_string_lossy` (my call; roots are
  display-only to clients, and the server's own access checks use the `PathBuf`s).
- The language of the `just openapi-ts` companion-file script (Node, since the recipe already
  needs it, or Python).

Done when `openapi-typescript` generates cleanly with default settings and no manual patches,
`/health` carries `allowed_roots` and `JobSummary` carries `run_id` (each pinned by a test, with
`openapi.json` regenerated), `README.md` matches shipped `main`, and `just pre-review` is green.
