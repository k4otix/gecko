# N46 Belief Write Visibility Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An optional `visibility` on `derive` and `supersede` on every surface. `derive` defaults to `private`. `supersede` inherits the old belief's visibility and refuses narrowing `team`/`shared` → `private`.

**Architecture:** `BeliefDraft.visibility` becomes `Option<Visibility>`, and `MemWriter` resolves it once: `private` on an assert, and the old belief's on a supersede, read in the same read as its tier. The persist and index helpers take the resolved `Visibility`. The surfaces (sandbox host and guest, `gecko-runtime`, MCP, HTTP) only carry the optional field.

**Tech Stack:** Rust workspace, TypeDB 3.15 (TypeQL), Boa guest on `wasm32-wasip1`, axum + schemars (OpenAPI), rmcp (MCP).

**Spec:** `docs/superpowers/specs/2026-12-13-n46-belief-write-visibility-design.md` (spec review: `.superpowers/sdd/N46/review-spec-r2.md`, approved).

## Global Constraints

- No schema change. `ownership owns visibility @card(0..1)` already holds `private`/`team`/`shared`.
- All TQL is parameterized (`Params`). The query text lives in `core/mem-gecko/src/tql.rs`.
- **Narrowing refusal:**
  - It is `EpistemicError::InvalidInput`, which surfaces as `RuntimeError::InvalidInput { field: "input" }`.
  - It is checked after the invariant-7 guard and before the commit-time link refusals, and nothing is committed.
  - The message names the old visibility, the requested one, and `retract`. It must stay true when the old belief is no longer current, for example: `cannot give a private successor to a team belief; withdraw it with retract instead`.
- **Bad value at parse time:** `INVALID_INPUT` on `visibility`, worded `argument 'visibility' must be one of ["private", "team", "shared"], got …` (as in cyber's `opt_visibility`).
- **Unchanged:** invariant-7 handling of a visible belief with no stored tier. `retract` keeps `read_entrenchment` / `entrenchment_of`.
- **Ownerships that disagree:** the widest wins (`shared`, then `team`, then `private`). Reuse `reads::widest_visibility` (`core/mem-gecko/src/reads/mod.rs:210`); don't copy it.
- The MCP agent write policy does not restrict `visibility`.
- **No CLI change:** `gecko-bin/src/main.rs` has no `derive`/`supersede` subcommand (checked at `76eaafb`).
- **Regenerated artifacts:**
  - After editing `core/js-sandbox/`, run `just build-guest` and commit `quickjs.wasm` and `quickjs.wasm.inputs`.
  - After changing an HTTP body, run `just openapi` and commit `gecko-server/openapi.json`.
- Comments are greenfield (no `N46`, no "now" or "no longer"). Stage named paths only.
- **Every commit leaves the suite green:** `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`, with TypeDB on `127.0.0.1:1729`. Never touch the `gecko` database.
- **A test that cannot fail first is labelled a regression test** in its doc comment.

## Review Focus

1. **Superseding one's own `private` belief with no visibility** stays private. Task 2: `supersede_of_a_private_belief_without_visibility_stays_private` (regression).
2. **`null` visibility on the guest, MCP and HTTP** means "omitted" (inherit or default), not a refusal. Task 3 (host parse) and Task 4 (MCP and HTTP `null`).
3. **A refused narrowing leaves no trace:** the old belief stays `asserted`, no successor is written, no supersession edge is added. Task 2: `narrowing_a_team_belief_is_refused_and_commits_nothing` asserts all three.
4. **A plain supersede of a `team` cyber claim** writes a `team` successor. Before this change every surface refused it. Task 2: `superseding_a_team_cyber_claim_keeps_team` in `belief_edge_integration.rs` (the edge loss stays N51's).
5. **Narrowing an already-superseded `team` belief** gets the narrowing `InvalidInput`, not a link refusal. Task 2: `narrowing_a_superseded_team_belief_is_refused_as_narrowing`.

---

### Task 1: `BeliefDraft.visibility` is optional; assert resolves it

**Files:**
- Modify: `core/gecko-extension-api/src/epistemic.rs:108-125` (`BeliefDraft`)
- Modify: `core/mem-gecko/src/writer/beliefs.rs:112-138,169-180,223-228` (`precheck_assert`, `belief_ops`, `CheckedAssert`)
- Modify: `core/mem-gecko/src/tql.rs:252-267` (`insert_belief_ops`)
- Modify: `core/mem-gecko/src/writer/index.rs:390-418` (`belief_meta`, `index_new_belief`)
- Modify: `core/mem-gecko/src/writer/edges.rs:84-118`
- Modify: `core/gecko-engine/src/sandbox/mem_host.rs:750-765`. `draft` sets `visibility: None`, which is inert under Task 1 and correct after Task 2. Task 3 threads the request field.
- Modify: `extensions/cyber-gecko/src/detect/mod.rs:360,412` (claim and disposition drafts: `Some(visibility)`)
- **Test constructors:**
  - Draft helpers that default to private pass `None`. Assert behaviour is identical: `writer_reader_integration/support.rs:123` `belief()`, `bitemporal_api_test.rs:142,154`, `semantic_index_integration.rs:99`, `belief_edge_integration.rs:410`, and any other helper the compiler names that hardcodes `Private`.
  - Helpers and tests that name a visibility (`belief_vis`, the oracle's `draft`) pass `Some(v)`.
- Test: `core/mem-gecko/src/writer/tests.rs`

**Interfaces:**
- **Produces:**
  - `BeliefDraft { visibility: Option<Visibility>, … }` with `#[serde(default)]`. Doc: "Visibility scope. `None` takes the writer's default: `private` on assert, the replaced belief's on supersede."
  - `CheckedAssert { entrenchment: Entrenchment, valid_from: DateTime, visibility: Visibility }`
  - `tql::insert_belief_ops(ctx: &RunContext, b: &BeliefDraft, id: &MemId, entrenchment: Entrenchment, visibility: Visibility, window: Option<(DateTime, Option<DateTime>)>) -> Vec<GraphWrite>`
  - `MemWriter::belief_meta(owner: &ActorId, b: &BeliefDraft, visibility: Visibility, valid_from: DateTime) -> FilterMeta`
  - `MemWriter::index_new_belief(&self, owner: &ActorId, id: &MemId, b: &BeliefDraft, visibility: Visibility, valid_from: DateTime, now: DateTime)`

- [ ] **Step 1: Write the tests** in `writer/tests.rs`, on `RecordingGraphStore`. Both are regression tests: they only fail to compile before the change.
  - `assert_without_visibility_writes_private`: `assert_belief` with `visibility: None`. The recorded belief op's `vis` parameter is `"private"`.
  - `assert_with_team_visibility_writes_team`: `Some(Visibility::Team)` gives `"team"`.
- [ ] **Step 2: Implement.**
  - Change the field.
  - `precheck_assert` sets `visibility: draft.visibility.unwrap_or(Visibility::Private)`.
  - `belief_ops` and `edges.rs` pass `checked.visibility`.
  - `belief_meta` uses its argument.
  - `supersede_with` passes `new.visibility.unwrap_or(Visibility::Private)` for now; Task 2 replaces this.
- [ ] **Step 3: Run** `cargo build --workspace --exclude js-sandbox --no-default-features --features cyber --tests` and fix every constructor. Then run the full suite command from Global Constraints and expect PASS.
- [ ] **Step 4: Commit** `refactor(mem): optional belief-draft visibility, resolved by the writer` (named paths).

### Task 2: Supersede inherits visibility and refuses narrowing; the oracle models it

Tasks 2 and 3 of the first draft are merged here. The oracle and the writer change in one commit, so no commit is red.

**Files:**
- Modify: `core/mem-gecko/src/tql.rs` (a new read next to `read_entrenchment_read:31`)
- Modify: `core/mem-gecko/src/writer/beliefs.rs:377-520` (`supersede_with`)
- Modify: `core/mem-gecko/src/reads/mod.rs:210` (make `widest_visibility` `pub(crate)` if it isn't reachable)
- **Oracle:**
  - `core/mem-gecko/tests/memory_oracle/model.rs` (`Op::Supersede` / `ResolvedOp::Supersede`, apply at `:632-695`, the unit test at `:1261-1275`)
  - `ops.rs` (`plain_supersede:538`, the general supersede strategy `:444-460`, the `successor` motif `:583-619` and its doc `:560-566`)
  - `harness.rs:283-298`
  - `check.rs:527-538`
  - `coverage.rs`
  - `main.rs:285-289`
- Test (new): `core/mem-gecko/tests/writer_reader_integration/gate_visibility.rs`, `semantic_index_integration.rs`, `belief_edge_integration.rs`
- Test (update): `gate_visibility.rs:318`, `reads_timeline.rs:219` (and its `supersede_at` helper at `:44`), `reads_runs.rs:360`, `reads_card.rs:120`, `bitemporal_api_test.rs:919`
- Test helper: `writer_reader_integration/support.rs`. `visibility_of(fx, id) -> String` reads the belief's ownership visibility, and returns `""` when it is absent.

**Interfaces:**
- **Consumes:** Task 1's signatures.
- **Produces:**
  - `tql::supersede_old_read(old: &MemId, actor: &ActorId) -> (String, Vec<String>, Vec<GraphValue>)`.
    - It matches only `$b isa belief, has concept-id $bc; $bc == $bid;` plus `visible_to_actor("$b", "b")`.
    - It fetches `"e": $b.entrenchment`. Keep the `"e":` key: the stubs at `writer/tests.rs:1881,3369,4109` key on it.
    - It also fetches `"vis": [ match $o isa ownership, links (owned: $b), has visibility $v; fetch { "v": $v }; ]` (the pattern at `reads/list.rs:253-257`).
  - Private to `writer/beliefs.rs`: `struct OldBelief { entrenchment: Option<Entrenchment>, visibility: Visibility }` and `async fn read_old_belief(&self, old: &MemId, actor: &ActorId) -> Result<Option<OldBelief>>`.
    - No row gives `None`.
    - A missing `"vis"` key, or no values, gives `Private`; several values give `widest_visibility`.
  - Oracle: `Op::Supersede { visibility: Option<Visibility>, … }` and the same on `ResolvedOp::Supersede`. `Trigger::NarrowingRefused` replaces `Trigger::HiddenSuccessorNotCurrent`, so `Trigger::ALL` stays at 21.

**Ruling:** `HiddenSuccessorNotCurrent` is retired.
- **Why it can't stay:** it needs a visible belief whose successor the reader cannot see. Through `MemWriter` that comes only from `team`/`shared` → `private`, which is now refused. The harness seeds beliefs, never supersessions.
- **What covers the shape instead:** the hand-made shapes in Step 5 pin it. The oracle's coverage of `refusal_reason`'s hidden-successor branch is lost, and this is accepted.
- **Cleanup:** delete the now-dead `Expected::NotCurrent` arm in `count_write` (`check.rs:531-538`).

- [ ] **Step 1: Write the failing writer tests** (live TypeDB, `gate_visibility.rs` unless named otherwise).
  - **Inheritance:**
    - `supersede_of_a_team_belief_without_visibility_inherits_team`: A asserts `team`; B supersedes it (`WorldChange`, `None`). Then `visibility_of(successor) == "team"`, A's `recall` returns the successor, and a timeline read as A lists the supersede.
    - `supersede_of_a_shared_belief_without_visibility_inherits_shared`: the same in `Correction`, giving `"shared"`.
  - **Narrowing refused:**
    - `narrowing_a_team_belief_is_refused_and_commits_nothing`: owner A, then separately actor B, supersede A's `team` belief with `Some(Private)`. Each gets `Err(EpistemicError::InvalidInput(m))` with `m` containing `"retract"`. Afterwards `belief_state(old) == "asserted"`, `supersessions_of(old) == 0`, and the count of beliefs is unchanged.
    - `narrowing_a_shared_belief_is_refused`: `shared` → `Some(Private)` gives `InvalidInput`.
    - `narrowing_a_superseded_team_belief_is_refused_as_narrowing`: a `team` belief already superseded (with `None`), superseded again with `Some(Private)`, gives `InvalidInput` and not `Storage`.
  - **Cyber:** `belief_edge_integration.rs` `superseding_a_team_cyber_claim_keeps_team`. A `team` belief written with an edge through `assert_belief_with_edges`, superseded with `None`, gives a `team` successor.
  - **Index:** `semantic_index_integration.rs` `an_inherited_team_successor_is_indexed_as_team`. The successor's `FilterMeta.visibility == Visibility::Team`.
  - **Regression tests,** labelled as such because the code already behaves this way:
    - `supersede_of_a_private_belief_without_visibility_stays_private`
    - `an_agent_barred_by_invariant_7_gets_entrenchment_not_narrowing`: an agent-policy writer supersedes a `user-stated` `team` belief with `Some(Private)` and gets `EntrenchmentViolation`.
    - `widening_and_team_shared_moves_are_allowed`: `private` → `Some(Team)` by its owner, `team` → `Some(Shared)`, and `shared` → `Some(Team)` each commit with the named visibility.
    - `a_belief_with_no_stored_visibility_supersedes_to_private`: `raw_seed` an owned belief whose ownership has no visibility; a supersede with `None` gives `"private"`.
    - `a_team_belief_with_no_stored_tier_inherits_team`: `raw_seed` a `team` belief with no tier. An unrestricted supersede with `None` gives `"team"` and fails first. The agent-policy half gets `EntrenchmentViolation` and is the regression half.
- [ ] **Step 2: Run the fail-first tests** and expect the inherit, narrowing, cyber and index tests to FAIL:
  - `cargo nextest run -p mem-gecko --no-default-features --features cyber -j 1 -E 'test(/inherit|narrowing|keeps_team|indexed_as_team|no_stored_tier/)'`
- [ ] **Step 3: Write the oracle model change.**
  - **The model rule:**
    - A supersede with `None` takes the old belief's model visibility.
    - When the old belief is visible to the actor and is `Team`/`Shared`, and the resolved visibility is `Private`, the model expects `Expected::InvalidInput`.
    - That check goes after the entrenchment refusal and immediately before `self.link_refusal(...)` (`model.rs:694`).
  - **Coverage:** `check.rs` counts `NarrowingRefused` only for an `InvalidInput` on a supersede whose `visibility` is `Some(Private)` and whose old belief is `Team`/`Shared`, mirroring `refused_by_full_confidence`. The `NotCurrent` arm is deleted.
  - **Generators:**
    - The general strategy draws `prop_oneof![Just(None), visibility().prop_map(Some)]`.
    - The `successor` motif draws `next_vis` from `prop_oneof![Just(None), Just(Some(Private)), shared().prop_map(Some)]`. Update the motif's doc comment.
  - **Existing tests and the harness:**
    - Rewrite the unit test at `model.rs:1261-1275` to expect the narrowing refusal.
    - Update the literals at `main.rs:285-289`.
    - The harness passes the `Option` through.
- [ ] **Step 4: Implement the writer.**
  - In `supersede_with`, `read_old_belief` replaces `read_entrenchment`.
  - `old_tier = old.as_ref().and_then(|o| o.entrenchment)`. The tier logic is unchanged from there.
  - After the invariant-7 guard, resolve `visibility = new.visibility.or(old.map(|o| o.visibility)).unwrap_or(Private)`, and refuse narrowing.
  - Pass `visibility` to `insert_belief_ops` and both `belief_meta` calls.
- [ ] **Step 5: Update the existing tests.**
  - `superseding_a_team_belief_of_another_agent_is_allowed`: the draft now carries `None` (Task 1's helper). Also assert `visibility_of(successor) == "team"`.
  - The hiding set keeps its assertions unchanged:
    - `a_supersede_with_a_private_successor_is_hidden`
    - `a_supersession_by_a_private_belief_is_hidden_from_others`
    - `card_filters_every_linked_item`
    - `a_refusal_never_names_a_successor_the_caller_cannot_see`
  - In the hiding set, supersede with `None`, then flip the successor to private with `raw_write`. This deviates from the spec's "seed the supersession by hand"; spec review r2 proposed it as simpler, and it reaches the same graph shape. The TQL to use:
    `match $b isa belief, has concept-id "<successor id>"; $o isa ownership, links (owned: $b); update $o has visibility "private";`
    The inline id is test-only.
  - `reads_timeline.rs`'s `supersede_at` helper takes a target `Visibility` and does the flip when it is `Private`.
- [ ] **Step 6: Run the mutation check.** Remove the writer's narrowing check temporarily, then run `cargo nextest run -p mem-gecko --no-default-features -j 1 --test memory_oracle`. Expect FAIL with a mismatch on `InvalidInput`. Restore the check.
- [ ] **Step 7: Run the full suite twice** with the command from Global Constraints. Expect PASS both times, with every `Trigger::ALL` counter hit. Refusals lower the supersede success rate, so a single green run is not enough. Grep `core/mem-gecko/tests` for any remaining supersede that names `Some(Private)` on a `team`/`shared` old belief; it must be in the hiding set or switch to `None`.
- [ ] **Step 8: Commit** `feat(mem): supersede inherits visibility and refuses narrowing`.

### Task 3: Sandbox host and guest carry `visibility`

**Files:**
- Modify: `core/gecko-engine/src/sandbox/mem_host.rs`:
  - `DeriveRequest:244`, `SupersedeRequest:286`
  - `allowed_keys:410-437`
  - `parse_derive:652`, `parse_supersede:665`
  - `draft:750`, `execute_derive`, `execute_supersede`
- Modify: `core/js-sandbox/src/main.rs:228-283` (`mem_derive`, `mem_supersede`: the bags, and the payload-key doc comments at `:228-229,255-256`)
- Regenerate: `core/gecko-engine/src/sandbox/quickjs.wasm`, `quickjs.wasm.inputs`
- Test: `mem_host.rs` unit tests, `core/gecko-engine/tests/wasm_tests.rs`, `gecko-bin/tests/mem_recall_e2e_test.rs`

**Interfaces:**
- **Produces:**
  - `DeriveRequest::new(text, evidence, method, confidence, valid_from, valid_to, visibility: Option<Visibility>) -> Input<Self>`
  - `SupersedeRequest::new(old, text, reason, confidence, valid_from, valid_to, mode, tier, visibility: Option<Visibility>) -> Input<Self>`
  - `fn opt_visibility(p: &Value) -> Input<Option<Visibility>>` in `mem_host.rs`. Absent or `null` gives `None`. Anything else that isn't one of the three values is refused on the field `visibility`, with the wording in Global Constraints.

- [ ] **Step 1: Write the failing tests.**
  - In `mem_host.rs`:
    - `derive_and_supersede_accept_visibility`: `"team"` reaches the recording writer's draft as `Some(Team)` for both calls.
    - `omitted_or_null_visibility_is_none`.
    - `a_bad_visibility_is_refused_by_name`: `"public"`, `1` and `true` each give an error naming `'visibility'`.
  - In `wasm_tests.rs`, `guest_forwards_visibility_on_derive_and_supersede`. A playbook calls `mem.derive("t", [], { visibility: "team" })` and `mem.supersede(id, "u", "r", { visibility: "shared" })`, with the scopes granted. The mock writer records `Some(Team)` and `Some(Shared)`.
  - In `gecko-bin/tests/mem_recall_e2e_test.rs`, the live end-to-end test `playbook_team_belief_is_shared_and_kept_team_on_supersede`. A playbook run as actor A derives with `{ visibility: "team" }`, then supersedes it with no visibility. A second run as actor B `recall`s the successor, and the successor's visibility is `team`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-engine -p gecko-bin --no-default-features -j 1 -E 'test(/visibility|team_belief_is_shared/)'` and expect FAIL: `check_payload` refuses the unknown key `visibility`.
- [ ] **Step 3: Implement** the fields, the `allowed_keys` entries, `opt_visibility`, and `draft(…, visibility)`. In the guest, add `("visibility", "visibility")` to both bags and `visibility?` to both doc comments. Run `just build-guest`.
- [ ] **Step 4: Check the result.**
  - The same command now PASSes.
  - `scripts/ci-checks.sh guest-stamp` reports OK.
  - `cargo clippy -p js-sandbox --target wasm32-wasip1` is clean.
- [ ] **Step 5: Commit** `feat(sandbox): mem.derive and mem.supersede take visibility`, including `quickjs.wasm` and `quickjs.wasm.inputs`.

### Task 4: Runtime, MCP and HTTP carry `visibility`

**Files:**
- Modify: `gecko-runtime/src/ops/memory.rs:37-79,364-405` (`DeriveOpts`, `SupersedeOpts`, building the requests)
- Modify: `gecko-mcp/src/server.rs:196-250` (`DeriveInput`, `SupersedeInput`, the mapping to opts)
- Modify: `gecko-server/src/routes/memory_write.rs:74-116` (`BeliefBody`, `SupersedeBody`, the mapping)
- Modify: every `DeriveOpts`/`SupersedeOpts` literal the compiler names, for example `gecko-runtime/tests/cyber_test.rs:1983` and `gecko-server/tests/audit_routes_test.rs:82`. Set `visibility: None`.
- Regenerate: `gecko-server/openapi.json` (`just openapi`)
- Test: `gecko-runtime/tests/memory_test.rs`, `gecko-mcp/tests/writes_test.rs`, `gecko-server/tests/memory_test.rs`

**Interfaces:**
- **Consumes:** Task 3's request constructors.
- **Produces:**
  - `DeriveOpts.visibility: Option<Visibility>` and `SupersedeOpts.visibility: Option<Visibility>`.
  - MCP: `visibility: Option<String>` with the schema enum `["private", "team", "shared", null]`, parsed like `method`.
  - HTTP: `visibility: Option<Visibility>`, with `#[serde(default, with = "kebab::option")]` and `#[schemars(with = "Option<KebabVisibility>")]`. `KebabVisibility` already exists in `gecko-runtime` (used in `memory_read.rs:45`).

- [ ] **Step 1: Write the failing tests.**
  - Runtime, `derive_and_supersede_carry_visibility`:
    - derive with `Some(Team)`; a second actor (`Database::with_actor`) recalls it;
    - a supersede with `None` keeps `team`;
    - a supersede with `Some(Private)` gives `RuntimeError::InvalidInput { field: "input", .. }`.
  - MCP, `derive_and_supersede_take_visibility`:
    - the tool-list schema of `derive` and `supersede` includes `visibility`;
    - `derive` with `"team"`, then `supersede` without it;
    - `null` is accepted, and `"public"` is refused as `INVALID_INPUT`.
  - HTTP, `belief_and_supersede_bodies_take_visibility`:
    - `POST /memory/beliefs` with `"visibility": "team"` gives 2xx;
    - `POST /memory/supersede?id=` with `"private"` on that team belief gives `400` `INVALID_INPUT`;
    - `"visibility": null` gives 2xx, and `"visibility": "public"` gives `400`.
- [ ] **Step 2: Run** `cargo nextest run -p gecko-runtime -p gecko-mcp -p gecko-server --no-default-features -j 1 -E 'test(/visibility/)'` and expect FAIL with "unknown field".
- [ ] **Step 3: Implement** the fields and mappings, then run `just openapi`.
- [ ] **Step 4: Run** the same command and expect PASS. `scripts/ci-checks.sh test-openapi-contract` reports OK.
- [ ] **Step 5: Commit** `feat(runtime,mcp,server): derive and supersede take visibility`, including `openapi.json`.

### Task 5: Docs and ledger

The ledger closes in this item's PR, per the ledger workflow's step 6.

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md`:
  - §Writes act only on what the caller can see (`:621`, last paragraph)
  - §Audit reads (`:928`, "A supersede whose successor the reader cannot see")
  - §Cyber claim and verdict visibility (`:773`, "Promote a claim…")
  - §Changing `[identity] actor` (`:982`, check only)
  - §MCP memory writes, if it lists the tools' arguments
- Modify: `README.md:231` (the `mem.*` paragraph)
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (move the N46 row to Landed since the review, naming the design doc and the pinning tests; update the header's "Last reconciled" line)

- [ ] **Step 1: Edit the docs** to the content of the design's §Docs, in greenfield wording. Name the pinning tests from Tasks 2–4.
- [ ] **Step 2: Run** `just test-counts -p mem-gecko -p gecko-engine -p gecko-bin -p gecko-runtime -p gecko-mcp -p gecko-server`. Any count the ledger quotes comes from this output.
- [ ] **Step 3: Run the gates.** `just pre-review` exits 0. With TypeDB up, `just pre-review-it` also exits 0.
- [ ] **Step 4: Commit** `docs: close N46, belief write visibility`.
