# N46: visibility on `derive` and `supersede`

- Ledger row: **N46** in [`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md)
- Spec review: `.superpowers/sdd/N46/` (r1 kickoff proposal and review)
- Limitations it changes: [`KNOWN-LIMITATIONS.md`](../../refactor/KNOWN-LIMITATIONS.md)
  §Writes act only on what the caller can see, §Audit reads, §Cyber claim and verdict
  visibility, §Changing `[identity] actor` hides the previous actor's private beliefs

## Intent

No general memory write can produce a `team` or `shared` belief, and superseding a
`team`/`shared` belief always writes a `private` successor owned by the superseder. Every
other actor then loses the belief from recall, and `/memory/timeline` hides the supersede
event (it lists one only when both beliefs are visible). Studio and agents need to share
beliefs and revise shared beliefs without hiding them from the team.

**Done when** `team`/`shared` beliefs can be derived and superseded from the sandbox, the
runtime, MCP and HTTP, and no supersede downgrades a shared belief to `private`.

## How it works today

- `mem_host::draft` (`core/gecko-engine/src/sandbox/mem_host.rs:750-765`) hardcodes
  `Visibility::Private` for `execute_derive` and `execute_supersede`. No request type
  carries a visibility: `DeriveRequest`, `SupersedeRequest`, `DeriveOpts`/`SupersedeOpts`
  (`gecko-runtime/src/ops/memory.rs`), MCP `DeriveInput`/`SupersedeInput`
  (`gecko-mcp/src/server.rs`), HTTP `BeliefBody`/`SupersedeBody`
  (`gecko-server/src/routes/memory_write.rs`), or the guest's `mem.derive`/`mem.supersede`
  option bags (`core/js-sandbox/src/main.rs`).
- `MemWriter` writes whatever `BeliefDraft.visibility` says into the new belief's
  `ownership` and the index `FilterMeta`. Cyber's `claim`/`disposition` already write
  `team`/`shared` this way (default `private`).
- `visible_to_actor` and the schema's `visible-to` admit `team` and `shared` to every actor,
  and `private` only to its owner. An ownership without a `visibility` counts as private.
- Visibility is immutable: only `tql::insert_belief_ops` writes one, and nothing updates it.

## Goals

- An optional `visibility` (`private` | `team` | `shared`) on `derive` and `supersede` on
  every surface: guest `mem.*`, `gecko-runtime` opts, MCP tools, HTTP bodies.
- `derive` without `visibility` writes `private`.
- `supersede` without `visibility` gives the successor the old belief's visibility.
- `supersede` never narrows: a `private` successor for a `team`/`shared` old belief is
  refused, for every caller, the old belief's owner included.

## Non-goals

- Team membership. `team` and `shared` stay equivalent for reads.
- Carrying or guarding cyber domain edges (`technique-detection`, `alert-disposition`) on
  `supersede`: that is **N51**. With inheritance, a plain `supersede` of a `team` claim now
  writes a `team` successor, still without the edge.
- Changing a belief's visibility in place. There is no such op, and none is added.
- Visibility on `remember`, `contest` or `rests_on`. Episodes and anomalies keep an
  ownership with no visibility.

## Anti-goals

- A rule copied into each surface. Visibility is resolved once, in the writer.
- A default that hides a shared belief when the caller forgets a field.
- A new error classification that parses message text (`gecko-runtime/src/error.rs`
  forbids it).

## Approaches

1. **Pass-through only, default `private` everywhere.** Smallest change, and it matches
   cyber's `claim`. Rejected: a caller who omits the field on `supersede` still hides a
   team belief and its lineage, so the bug stays the default.
2. **Inherit on supersede, resolved in the writer.** Picked. `BeliefDraft.visibility`
   becomes `Option<Visibility>`, as `BeliefDraft.entrenchment` already is: `None` means
   the writer's default, which is `private` for `assert_belief` and the old belief's
   visibility for `supersede_with`. Every `EpistemicWriter` caller gets the same rule,
   and the `EpistemicWriter` trait signatures stay as they are.
3. **Inherit on supersede, resolved per surface.** Rejected: four copies of one rule, and
   the read would sit outside the writer's visibility gate.

The spec review (r1) also weighed a separate `SupersedeVisibility { Inherit, Set }`
argument on `supersede_with`. It was rejected: it would leave `BeliefDraft.visibility` as a
field that `supersede` ignores.

## Decisions

### Narrowing is refused for every caller (user ruling, 2026-12-13)

A `supersede` naming `visibility: "private"` when the old belief is `team` or `shared` is
refused before anything is written. The message names `retract` as the way to withdraw a
shared belief. Retracting, then deriving a private belief, reaches the same end state with a
retract event every reader sees. The refusal reveals nothing: the caller can already see the
old belief. Allowed: `team` ↔ `shared`, `private` → `team`/`shared` (publishing a belief the
caller can see, which for a private belief means its own), and any visibility equal to the
old one.

### Errors

- A `visibility` that is not one of the three strings, or not a string, is refused when the
  request is parsed, as `INVALID_INPUT` on the field `visibility`. The wording matches
  cyber's `opt_visibility`: `argument 'visibility' must be one of ["private", "team",
  "shared"], got …`. On HTTP and MCP a bad enum value is refused by the request type's
  deserialisation, as other enum fields are today.
- A narrowing refusal comes from the writer as `EpistemicError::InvalidInput`. Every writer
  `InvalidInput` surfaces as `RuntimeError::InvalidInput { field: "input" }`
  (`RuntimeInner::epistemic_error`, `gecko-runtime/src/lib.rs:272`), which is the field the
  narrowing refusal carries on runtime, MCP and HTTP (`400`). Other writer refusals that
  depend on stored state already use `InvalidInput` (an inherited `llm` tier at confidence
  1.0, `core/mem-gecko/src/writer/beliefs.rs:443`). In the sandbox it throws like any other
  `mem.*` refusal.
- Order inside `supersede_with`: the write-policy and tier checks, the old-belief read, the
  invariant-7 guard, then the narrowing check. So an agent barred by invariant 7 gets
  `ENTRENCHMENT_VIOLATION`, not advice to retract.

### Reading the old belief

`supersede_with` reads the old belief's tier and visibility in one new read, with no second
round trip. It replaces its call to `read_entrenchment`. `retract`'s tier cap
(`entrenchment_of` → `read_entrenchment`) keeps the existing tier-only read unchanged. Both
attributes are optional in the schema (`belief owns entrenchment @card(0..1)`,
`ownership owns visibility @card(0..1)`), so the new read must not require either in its
`match`:

- requiring visibility would make a belief with no stored visibility return no row, and
  its tier would be lost with it. The invariant-7 guard would then be skipped on an
  unrestricted handle against a belief whose tier is stored;
- requiring the tier, as today's read does, would make a team belief with no stored tier
  return no row, and its successor would silently turn private.

**Invariant-7 behaviour does not change.** A visible belief with no stored tier is handled
exactly as today. On an unrestricted handle its absent tier ranks least, so the guard does
not block. On an agent handle the supersede is refused with "its entrenchment is not
readable as this actor". The new read only adds the visibility; its "visible, no tier" case
yields `entrenchment: None`, which `supersede_with` treats as today's missing tier.

So the read matches only the belief by id plus `visible_to_actor`, and projects both
attributes in `fetch`: the tier as an optional attribute, the visibility as a subquery over
the belief's ownerships (the pattern in `core/mem-gecko/src/reads/list.rs:253-257`). It
returns `Option<OldBelief { entrenchment: Option<Entrenchment>, visibility: Visibility }>`:
`None` is "missing or not visible to the caller", as today. A visible belief whose ownerships
carry no visibility has `Visibility::Private`. When its ownerships disagree (only a
hand-written graph can do this), the widest wins: `shared`, then `team`, then `private`,
which matches `visible_to_actor` admitting everyone when any ownership is `team` or
`shared`.

When the read returns `None`, today's behaviour stands. On an agent handle the supersede is
refused, and on an unrestricted handle the link op's visibility-gated `expecting(1)` refuses
it at commit. Inheritance then has nothing to inherit, so it falls back to `private`, and
that write never commits.

The pre-read is race-free for visibility because visibility is never changed after a write.
A concurrent supersede or retract of `old` is caught by the link op, as today.

### Resolved visibility is passed explicitly

The writer resolves the visibility once and passes a plain `Visibility` to everything that
persists or indexes the belief, so an unresolved `Option` cannot reach storage:

- `precheck_assert` resolves `draft.visibility.unwrap_or(Private)` into
  `CheckedAssert.visibility`, next to `entrenchment`;
- `supersede_with` resolves the inherited or explicit visibility after the old-belief read;
- `tql::insert_belief_ops`, `MemWriter::belief_meta` and `MemWriter::index_new_belief` take
  `visibility: Visibility`. This reaches `writer/index.rs` and the cyber seam in
  `writer/edges.rs` (`assert_belief_with_edges`).

### Surfaces

| Surface | Change |
|---|---|
| `gecko-extension-api` | `BeliefDraft.visibility: Option<Visibility>`. Cyber's constructors (`extensions/cyber-gecko/src/detect/mod.rs`, claim and disposition) pass `Some(v)` from `opt_visibility`, keeping their behaviour; the remaining constructors are tests, found by the compiler. |
| sandbox host (`mem_host.rs`) | `visibility: Option<Visibility>` on `DeriveRequest` and `SupersedeRequest`. `"visibility"` is added to the derive and supersede payload allowlists in `check_payload`, and parsed with cyber's wording. `draft` takes it. |
| guest (`js-sandbox/src/main.rs`) | `("visibility", "visibility")` in the `mem.derive` and `mem.supersede` option bags. `just build-guest`, then commit `quickjs.wasm` and `quickjs.wasm.inputs`. |
| `gecko-runtime` | `DeriveOpts.visibility` and `SupersedeOpts.visibility`, both `Option<Visibility>`, documented with the defaults above. |
| `gecko-mcp` | `visibility` on `DeriveInput` and `SupersedeInput`, with a schema enum `["private", "team", "shared", null]`. Agent policy does not restrict it: an MCP agent may write `team` or `shared`, as it already may for cyber claims. |
| `gecko-server` | `visibility` on `BeliefBody` and `SupersedeBody` (kebab enum, optional). `just openapi`, then commit `gecko-server/openapi.json`. |
| CLI | Out of scope unless `gecko` has a `derive`/`supersede` subcommand that builds these opts. If it does, it gets a `--visibility` flag. The builder checks. |

No schema change: `ownership owns visibility` already takes all three values.

## Tests

Each is watched failing first unless it is labelled a regression test.

**Writer (live TypeDB, `core/mem-gecko/tests/writer_reader_integration/`):**

- A `derive` with `team` is recalled by a fresh actor; a `derive` with no visibility is not.
- A `supersede` of A's `team` belief by B, with no visibility: the successor is `team`, A
  recalls it, and A's `/memory/timeline` read shows the supersede event.
- A `supersede` of a `shared` belief with no visibility writes `shared`.
- An explicit `private` on a `team` or `shared` old belief is refused with `InvalidInput`,
  commits nothing, and leaves the old belief asserted. This holds for its owner as well as
  for another actor.
- An agent-policy supersede that is barred by invariant 7 and also names `private` gets
  `EntrenchmentViolation`.
- Widening `private` → `team` by its owner, and `team` → `shared`, are allowed.
- Missing attributes, seeded with `raw_seed`: a visible belief whose ownership has no
  visibility, superseded with none, gives a `private` successor; a `team` belief with no
  entrenchment, superseded with none on an unrestricted handle, gives a `team` successor;
  both commit. On an agent handle the same no-tier `team` belief is still refused with
  `EntrenchmentViolation`, as today.
- Index meta: the inherited `team` successor's `FilterMeta` is `team`
  (`semantic_index_integration.rs`).

**Existing tests the narrowing refusal breaks (r1-F3):**

- `superseding_a_team_belief_of_another_agent_is_allowed` (`gate_visibility.rs:318`): it
  passes no visibility now and asserts the successor is `team`.
- `a_supersede_with_a_private_successor_is_hidden` (`reads_timeline.rs:219`),
  `a_supersession_by_a_private_belief_is_hidden_from_others` (`reads_runs.rs:360`),
  `card_filters_every_linked_item` (`reads_card.rs:120`) and
  `a_refusal_never_names_a_successor_the_caller_cannot_see`
  (`bitemporal_api_test.rs:919`): keep them as read-side defence in depth. They seed the
  `team` → `private` supersession by hand (`raw_seed`/`raw_write`) instead of through
  `MemWriter::supersede`, so they keep proving that readers and refusals hide a successor
  the caller cannot see, in a graph written before N46 or by hand. They must not be relaxed
  to `visibility: None`.
- Memory oracle (`core/mem-gecko/tests/memory_oracle/ops.rs`, `model.rs`, `harness.rs`):
  `Op::Supersede` carries `Option<Visibility>`. The model inherits on `None`, refuses
  narrowing, and expects nothing committed on a refusal. The `successor` motif keeps
  generating `shared` → `private`, now as an expected refusal. Mutation check: dropping the
  narrowing check in the writer makes the oracle fail.

**Host parse (`mem_host.rs` unit tests):** `visibility` is accepted on both calls; omitted or
`null` gives `None`; a non-string, or an unknown string, is refused naming `'visibility'`.

**Surfaces, one end to end each:**

- playbook: `mem.derive(t, [], { visibility: "team" })`, recalled by another actor, and
  `mem.supersede` without visibility keeping `team` (`gecko-bin/tests` or the engine's wasm
  tests);
- `gecko-runtime/tests/memory_test.rs`: opts round trip and a narrowing refusal mapped to
  `InvalidInput { field: "input" }`;
- MCP: the tool schema lists `visibility`, and a `team` derive followed by an inheriting
  supersede;
- HTTP: `POST /memory/beliefs` with `team`, `POST /memory/supersede` narrowing → `400`
  `INVALID_INPUT`; the OpenAPI contract test (`test-openapi-contract`) passes with the
  regenerated `openapi.json`.

## Docs

- `KNOWN-LIMITATIONS.md`:
  - §Writes act only on what the caller can see, last paragraph: a supersede keeps the old
    visibility and never narrows, and `retract` is how to withdraw a shared belief;
  - §Audit reads: a hidden supersede is now only possible in a graph written before N46 or
    by hand;
  - §Cyber claim and verdict visibility: drop "writes a private replacement", and keep that
    `supersede` carries no domain edge (N51);
  - §Changing `[identity] actor`: "written with no wider visibility" stays accurate.
- `README.md` `mem.*` paragraph: the `visibility` option and its defaults.
- Ledger: close N46 in its own PR, as the workflow says.

## Left to the builder

- Plan task order, and whether the oracle change is its own task.
- Exact refusal wording, within the content above: it names the old visibility, the
  requested one, and `retract`.
- Whether a CLI subcommand exists that needs the flag.
