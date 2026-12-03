# The agent write policy for MCP runs (N25)

Ledger row: N25 in [`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md).

## Why

MCP's own write tools (`derive`, `supersede`, `retract`, `cyber_claim`, `cyber_disposition`)
enforce invariant 7 against the agent
([`2026-12-01-mcp-memory-writes-design.md`](2026-12-01-mcp-memory-writes-design.md),
"Entrenchment policy"): an agent may claim only `llm-synthesis` or `external-tool`, a
supersede takes the agent's tier rather than inheriting the old one, and a retract is capped
at `tool-derived`. MCP `run` bypasses all three. It is listed without `[mcp] allow_writes`,
and a playbook picks its own writes:

- the sample `record_verdict` calls cyber's sandbox `disposition`, which always stamps
  `human-assertion` (the `user-stated` tier);
- `claim_detection` passes the caller's `method` through, so `"human-assertion"` works;
- `mem.supersede` with no tier inherits the old belief's, so it can replace a `user-stated`
  belief with agent text that stays `user-stated`;
- `withdraw_claim` (`mem.retract`) can retract a human's belief.

Nothing in a run records that an agent started it (`run_playbook` mints
`ProvenanceSource::ExecutableDoc { concept_id }` for CLI and MCP alike), so the writer cannot
tell. N25 closes the back door: **an MCP-started run may write nothing an MCP agent could not
write directly.**

## Goals

- One policy, the MCP entrenchment policy, governs every belief write an MCP server causes:
  its direct tools and every run it starts.
- Enforced at the single write chokepoint (mem's `MemWriter`), so it also covers custom
  extensions registered through `GeckoRuntimeBuilder::with_extension` /
  `with_bridge_layer`, not only `mem.*` and cyber.
- A refused write is an explicit failure the playbook sees, never a silent downgrade.
- The CLI, and any library caller that does not opt in, behaves exactly as today.

## Non-goals

- Changing persisted provenance. `RunContext`, `ProvenanceSource` and TypeDB's `origin-kind`
  are untouched; an MCP-started run is still stored as `executable-doc`.
- Making `run` read-only when `allow_writes` is off. `run` stays listed under every policy,
  gated by each playbook's S3 scopes; N25 caps *what tier* it writes, not *whether* it writes.
- Capping `remember`, `contest`, `rests_on`, predictions: they carry no entrenchment (as in
  the MCP policy).
- A per-tier breakdown in cyber `precision` (stays in KNOWN-LIMITATIONS).

## Anti-goals

- A playbook asking for `human-assertion` over MCP and getting an `llm` belief instead.
- A policy that can be partially applied (method capped, supersede forgotten).
- An unreadable or unknown old tier treated as "unconstrained" (fail open).
- Breaking the CLI walkthrough (`the_readme_walkthrough_runs`, `gecko-bin/tests/cyber_sample_test.rs`).

## Approaches

- **(A) A write policy on mem's writer, scoped on the `Database` handle.** *Chosen.* A closed
  enum carried by `MemWriter`, set through `Database::with_write_policy` (like `with_actor`).
  `GeckoMcp::new` scopes its handle once, so every run and every session write gets it by
  construction. One chokepoint covers `mem.*`, cyber's edge writer and any custom extension.
- **(B) A guard on the run's host bridge** inspecting each `mem.*` / `cyber` call before
  dispatch. Rejected: it must understand every extension's payload, misses custom bridge
  layers' writes, and copies validation that must live in one place.
- **(C) An origin flag on `RunContext`.** Rejected: `RunContext` is a serialized provenance
  stamp also threaded through read paths; it would mix enforcement into provenance and the
  writer would still have to check it.

## Design

### `WritePolicy`

In `gecko-extension-api` (next to `Entrenchment`), re-exported by `gecko-runtime`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WritePolicy {
    /// The host, CLI or a human UI: invariant 7 as the writer always enforced it.
    #[default]
    Unrestricted,
    /// An agent: methods `llm-synthesis`/`external-tool`, no supersede inheritance,
    /// written tier and retract target capped at `tool-derived`.
    Agent,
}
```

with accessors the writer and `gecko-mcp` share (names are the builder's):

- `allows_method(DerivationMethod) -> bool` — `Agent`: `LlmSynthesis | ExternalTool`.
- `tier_cap() -> Option<Entrenchment>` — `Agent`: `Some(ToolDerived)`.
- `retract_cap() -> Option<Entrenchment>` — `Agent`: `Some(ToolDerived)`.
- `agent_methods()` (or a const) — the list `gecko-mcp`'s schema enum and error text use.

`gecko-mcp`'s `MCP_METHODS` and `MCP_RETRACT_CAP` are derived from `WritePolicy::Agent`
instead of defined there.

### Scoping

- `MemWriter::with_write_policy(policy)` builder; default `Unrestricted`.
- `Database` gains a `write_policy` field and `with_write_policy(&self, policy) -> Self`,
  preserved by `..self.clone()` like `actor`/`observer`. *(My call:)* it only tightens: the
  result is the stricter of the handle's policy and `policy`, so an `Agent` handle passed on
  cannot be widened back to `Unrestricted`.
- `build_epistemic_writer` takes the policy; every caller passes the handle's policy:
  `run_playbook` → `build_host_bridge` → the run's writer, and `MemSession`'s writes.
- `GeckoMcp::new` does `let db = db.with_write_policy(WritePolicy::Agent)` before creating
  the session and storing `db`.
- The CLI never calls it, so it stays `Unrestricted`.

### Enforcement in `MemWriter` (under `Agent`; `Unrestricted` unchanged)

All refusals are `EpistemicError::EntrenchmentViolation` (→ `ENTRENCHMENT_VIOLATION` for
runtime callers, `"entrenchment violation: …"` at the sandbox boundary), naming what was
refused and what is allowed. Policy checks that need no read run **before any I/O**.

- **`assert_belief`** and **`BoundEdgeWriter::assert_belief_with_edges`**: refuse a method
  `allows_method` rejects, and an explicit `draft.entrenchment` above `tier_cap`. The two
  paths share one pre-check helper on `MemWriter` (extracting what they duplicate today,
  `writer/edges.rs` vs `writer/beliefs.rs`), run before `live_check`/`read_entrenchment`.
  cyber's `claim`/`disposition` still run their read-only `ensure_*` existence checks first,
  so a missing `logic_id` reports `NotFound` before a forbidden method; that writes nothing.
- **`supersede`**:
  1. Pre-I/O: the new tier is `draft.entrenchment`, or `Llm` when it is `None` (no
     inheritance). Refuse a tier above `tier_cap`; validate `Llm` confidence (< 1.0) here.
  2. Read the old tier. `Ok(None)` (absent, or not visible to the actor) and `Ok(Some(raw))`
     that does not parse as an `Entrenchment` are refused (fail closed), as the retract cap
     does. `Err(Unreachable)` and other errors propagate unchanged. *(My call:)* so under
     `Agent` a supersede of a missing or invisible belief reports `ENTRENCHMENT_VIOLATION`
     ("its entrenchment is not readable as this actor") instead of today's "not a current
     belief visible to the caller", the same wording retract's cap already uses; no existing
     `gecko-mcp` test asserts the old error.
  3. The existing invariant-7 rank guard then refuses replacing a higher tier.
- **`retract`**: the cap moves into `MemWriter::retract_committed` as one check taking the
  stricter of `write_policy.retract_cap()` and a caller-given cap. `MemSession::retract`
  passes `opts.max_entrenchment` down instead of calling `cap_verdict` itself, so the tier is
  read once and `max_entrenchment: None` cannot loosen an `Agent` handle. `cap_verdict`
  (`gecko-runtime/src/ops/memory.rs`) moves to mem-gecko with its fail-closed semantics.

Under `Unrestricted`, `supersede` keeps inheriting and keeps today's behaviour on an
unreadable old tier; that is unchanged by this design.

### Sandbox surface

- **`mem.supersede` gains an optional `method`** (`opts.method`). The guest adds
  `("method", "method")` to `mem_supersede`'s `read_bag` (`core/js-sandbox/src/main.rs`);
  `just build-guest` and commit the regenerated `quickjs.wasm`. The host (`mem_host`'s
  supersede parse) validates it with the same parser `derive` uses (unknown or non-string →
  refused, never defaulted) and sets `entrenchment = Some(Entrenchment::for_method(m))`.
  Absent → `None` (so `Unrestricted` inherits, `Agent` takes `Llm`). Confidence is validated
  against that method as `derive` does.
  - **Builder-visible consequence (my call):** `supersede` persists a tier, not a method, so
    under `Agent` the check is on the *tier*. `type-join`, `cardinality`,
    `functional-dependency` and `type-db-function` map to `tool-derived` and are accepted by
    `mem.supersede` in an MCP run, while MCP's direct `supersede` refuses them by name. The
    stored belief is identical to an `external-tool` supersede, so nothing stronger is
    written; documented in KNOWN-LIMITATIONS rather than adding a method to the
    `EpistemicWriter::supersede` contract.
- **cyber's sandbox `disposition` gains an optional `method`** (`detect/mod.rs`,
  `disposition_request`): absent or `null` → `HumanAssertion` (the CLI walkthrough is
  unchanged); present and not a string, blank, or unknown → refused, never defaulted. Under
  `Agent` the writer then refuses `human-assertion`, so an agent passes
  `method: "llm-synthesis"` or `"external-tool"`.
- **`record_verdict.md`** reads `method` from `gecko.args` and passes it to `disposition`;
  its prose documents it (agents read it through the `playbook` tool).
  `claim_detection.md` already passes `method` through; its prose says what MCP accepts.

### Failure semantics

A refused write **fails the host call**: the bridge returns an error, the guest throws a JS
`Error`. Uncaught, the run fails as `FailureKind::Script` with its `run_id` and logs in the
`RunOutcome` (earlier writes in the run stay committed, as today). A playbook that catches it
gains nothing: every later write is checked again. This matches S3 scope denials and today's
invariant-7 supersede refusals; the N15 stop flag stays reserved for a lost server.

### `gecko-mcp`

- `GeckoMcp::new` scopes the handle (above). Direct tools keep their pre-I/O `mcp_method`
  check (now built from `WritePolicy::Agent`) so a bad `method` stays `INVALID_INPUT` on
  field `method`; the writer check behind it is defence in depth. Direct `retract` stops
  passing its own cap (the handle's policy supplies it) or keeps passing the same value;
  either gives one read.
- `instructions()` states the agent tier rule unconditionally (today only under
  `allow_writes`), including that it applies to `run`; `run`'s tool description says a run's
  belief writes are capped the same way and a refused one fails the call inside the playbook.

### Docs

- `KNOWN-LIMITATIONS.md`: replace "MCP `run` can still write `user-stated` beliefs" with the
  policy and the `mem.supersede` tier-only note; update the MCP-writes section that describes
  the agent policy to say it covers `run`.
- `extensions/cyber-gecko/README.md`: `disposition`'s argument table gains `method`.
- Ledger: N25 moves to done with its proving tests.

## Testing (what must be proved; names are the builder's)

- Writer unit tests (stub store), per write under `Agent`: `human-assertion` and the
  provable/host methods refused on `assert_belief` and `assert_belief_with_edges` with no
  store call; explicit `user-stated`/`axiom` tier refused pre-I/O; `supersede` with no tier
  writes `llm`; `supersede` refused on unreadable / unknown old tier; `Unreachable`
  propagates; retract above `tool-derived` refused; caller cap and policy cap combine to the
  stricter; `Unrestricted` unchanged in each case.
- `mem_host`: `mem.supersede` `method` parsed, unknown refused, absent **and `null`** →
  `None` (an optional helper, not `derivation_method`, which defaults to `llm-synthesis`).
- Handle scoping (`gecko-runtime/src/lib.rs` tests): `Agent` then
  `with_write_policy(Unrestricted)` stays `Agent`; `with_actor`/`with_observer` preserve
  `write_policy` in either order. The rustdoc of `with_write_policy` states it only tightens.
- `MemSession::retract` on an `Agent` handle: `max_entrenchment: None` still caps at
  `tool-derived`; `Some(Llm)` tightens further.
- cyber: `disposition` `method` absent → `human-assertion`; bad values refused.
- Guest test for `mem.supersede({ method })` after the rebuild.
- Integration (live TypeDB, `--test-threads=1`): an `Agent`-scoped `Database` running the
  sample bundle — `record_verdict` without `method` fails with an entrenchment violation and
  writes nothing; with `llm-synthesis` succeeds as `llm`; `claim_detection` with
  `human-assertion` refused; a playbook `mem.supersede` of a `user-stated` belief refused;
  `withdraw_claim` of a `user-stated` belief refused; an `external-tool` belief superseded
  with `method: "external-tool"` succeeds. The same runs on an unscoped handle behave as
  today.
- `gecko-mcp` stdio: `run` of `record_verdict` over MCP with `human-assertion` (default) is a
  failed execution naming the violation; with `llm-synthesis` it succeeds.

## Left to the builder

Accessor names on `WritePolicy`; where the shared pre-check helper lives; the exact error
wording; whether direct MCP `retract` keeps passing `max_entrenchment`; test names and
placement.
