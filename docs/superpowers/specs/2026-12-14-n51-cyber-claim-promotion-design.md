# N51: cyber claim promotion and the supersede guard on domain-edged beliefs

Ledger row: **N51** in `docs/refactor/OWED-WORK-LEDGER.md`. Spec review:
`.superpowers/sdd/N51/`.

## Problem

A cyber claim or verdict is a mem belief committed with a domain edge:
`technique-detection` (role `detection-claim`) or `alert-disposition` (role
`disposition-belief`), written in one transaction by `BeliefEdgeWriter::assert_belief_with_edges`
(`core/mem-gecko/src/writer/edges.rs`). Two things go wrong when one is replaced
(`KNOWN-LIMITATIONS.md` §Cyber claim and verdict visibility):

1. **Plain `supersede` drops the edge.** `EpistemicWriter::supersede_with`
   (`core/mem-gecko/src/writer/beliefs.rs:426`) writes the new belief with no domain edge.
   The old belief stops holding, so its edge stops counting: superseding a claim reopens
   the technique's coverage gap, and superseding a verdict takes it out of `precision`.
   This is reachable from every surface: `mem.supersede` in a playbook,
   `MemSession::supersede`, `POST /memory/supersede` and the MCP `supersede` tool. It is
   pinned today as accepted behaviour by `superseding_a_team_cyber_claim_keeps_team`
   (`core/mem-gecko/tests/belief_edge_integration.rs:1352`).
2. **Promotion and revision are two calls with no lineage.** Promoting an agent's `team`
   claim to an analyst's human claim is `POST /cyber/claim` and then `POST /memory/retract`.
   It is not atomic (a failed retract leaves both claims counting), no `supersession` edge
   links them, and a verdict revised this way restarts at `now`, so `held-since` moves it
   into a newer `precision` window.

## Goals

- No surface can make a domain-edged belief lose its edge through plain `supersede`.
- One atomic call promotes or revises a claim, and one revises a verdict. Each writes the
  new belief, its edge and the `supersession` lineage in one transaction.
- Available to playbooks, `MemSession` (the Rust API), the HTTP server and MCP.

## Non-goals

- Changing a claim's logic or technique. A claim on a different technique is a different
  claim: `claim` the new one and `retract` the old.
- Any schema change. The `supersession` relation and both edges already exist.
- Per-tier precision (N52) and the missing-cyber-schema error mapping (N53).

## Anti-goals

- Mem learning cyber. The guard and the new primitive name no cyber relation or
  operation (invariant 5).
- A guard that fails open when the edges' extension is disabled or compiled out.
- Copying an old belief's edges forward unasked. A revised verdict carries a new verdict,
  and a copied edge would record the old one.

## Approaches

Two questions, each with the option chosen in bold:

- **What plain `supersede` does with an edged belief.**
  - **(a) Refuse.** Chosen.
  - (b) Carry the edges forward. Rejected: it records a false verdict on revision and
    silently keeps a technique link that the new text may not assert.
- **How promotion works.**
  - **(A) Cyber operations over a new, generic `BeliefEdgeWriter` supersede primitive in
    mem.** Chosen: mem stays domain-free, plain `supersede` stays simple on every surface,
    and the domain checks stay in cyber-gecko: the edge's shape, the targets existing, the
    belief text.
  - (B) Plain `supersede` takes an optional `edges` field. Rejected: it puts the domain
    shape on every caller and widens four request types.

The user also ruled `revise_disposition` into scope. Once (a) lands, verdicts would
otherwise be left with only the non-atomic disposition-plus-retract path.

## Design

### 1. The supersede guard (mem-gecko)

`MemWriter::supersede_with` refuses when `old` takes part in a **domain edge**: a relation
instance in which the belief plays a role, whose relation type is neither one of mem's own
relations nor one of the relations the cuts removed. That is the classification
`reads/edges.rs` already uses (`MEM_RELATIONS`, `CUT_RELATIONS`,
`core/mem-gecko/src/reads/edges.rs:45-70,253`). The guard reads the graph and never consults
`MemWriter::belief_edges`. The reason: `MemSession::indexed_writer`
(`gecko-runtime/src/ops/memory.rs:287`) builds the writer with an empty registry, and
filling it there would assemble extensions on a direct memory write. That is forbidden
(`server_and_read_ops_never_assemble_extensions`), and the guard would still miss edges
whenever cyber is disabled or compiled out.

- **Where:** after the invariant-7 check and `successor_visibility`, so that a caller who
  may not see `old`, or is barred by entrenchment, is refused for that reason first. The
  read is scoped by actor visibility (`visible_to_actor` on `old`), so a belief the caller
  cannot see answers "no edge" and the write is then refused for its usual reason (the
  existing link-op refusal). The guard therefore never reveals whether a hidden belief
  carries an edge.
- **Only a current belief:** the read also requires `old` to be current (not superseded
  or retracted). A visible belief that no longer holds gets the usual `refusal_reason`
  ("already superseded by …"), never the edge refusal. (Builder check; my call.)
- **The read:** a dedicated query over the belief's relation instances. It never names a
  relation or role type, so an abstract relation or a role only a subtype plays cannot
  fail it (`reads/edges.rs:76-77`, `TYPEDB-NOTES.md:199-205`). It reads only each
  instance's type label, filtered by `belief-state "asserted"` and `visible_to_actor`:
  `match $b isa belief, has concept-id $bc, has belief-state "asserted"; $bc == $bid;
  <visible_to_actor>; $rel links ($brole: $b); $rel isa! $rt; let $rtl = label($rt);
  fetch { "rt": $rtl };`. `MEM_RELATIONS` and `CUT_RELATIONS` move to one shared place,
  which both this read and `reads/edges.rs` use (review r1, Q2).
- **No race:** edges are written only with the belief they belong to (in
  `assert_belief_with_edges`, or in the new primitive below). No path adds an edge to an
  existing belief, so a read before the write cannot go stale.
- **Refusal:** `EpistemicError::InvalidInput`, which becomes `INVALID_INPUT` on HTTP and
  MCP. The message names each relation found, sorted and deduplicated, and gives the
  remedy in domain-free terms, for example: *"cannot supersede mem/bel-…: it carries
  domain edge(s) `technique-detection`, which supersede would drop; revise it through the
  operation of the extension that owns the edge, or retract it"*. Nothing is written.
- **Factoring:** the shared supersede body moves into one internal function with a flag
  for the guard. The public `supersede_with` runs the guard; the primitive below runs its
  own edge check instead.

### 2. The primitive: `BeliefEdgeWriter::supersede_belief_with_edges` (gecko-extension-api, mem-gecko)

```rust
/// Supersedes `old` with a belief backed by `evidence` and written with `edges`, all
/// or nothing, recording the lineage and `reason`. Refused when `old` carries a domain
/// edge whose relation is not among `edges`.
async fn supersede_belief_with_edges(
    &self,
    ctx: &RunContext,
    old: MemId,
    draft: BeliefDraft,
    reason: &str,
    mode: SupersedeMode,
    method: DerivationMethod,
    evidence: &[MemId],
    edges: &[BeliefEdge],
) -> Result<Superseded, EpistemicError>;
```

`BoundEdgeWriter` implements it in one transaction:

1. Validate `edges` against the bound extension (`validate_edge`), as assertion does.
2. Before any graph read or `live_check`, refuse duplicate `evidence` ids with
   `InvalidInput` (`validate_evidence`, verb `supersede`), as `precheck_assert` does for
   an assertion. Blank ids are refused earlier by the cyber requests (`checked_evidence`)
   (review r1-F2). Then run every supersede check unchanged: the method's policy, tier
   and ceiling, the window, invariant 7, `successor_visibility`, and the world-change
   resolution.
3. Run the **edge-coverage check** in place of the guard: read `old`'s domain-edge
   relations (the same visibility-scoped read as §1). Refuse with `InvalidInput` when one
   is not among `edges`' relations, naming it. An extension cannot drop another
   extension's edge, or one of its own that it did not re-supply.
4. `live_check` each relation.
5. One write, in this order: the new belief's ops (the assertion's `belief_ops`, i.e.
   belief, provenance stamp, evidence and derivation, but with the supersede's validity
   rows), then the edge ops, then `supersession_ops`. Error rewriting covers each segment
   (`name_missing_evidence`, `name_missing_provenance`, `name_failing_edge`, and the
   supersede link-op refusal), keyed by each segment's first op index.
6. The same post-commit index hooks as `supersede_with`, best effort.

**Evidence: accepted.** Like assertion, a promotion or revision may cite beliefs or
episodes. Evidence the session recalled links to that recall in the same way: retrieval
provenance, `informs-synthesis`, `surfaced was-used`. An empty slice means no derivation.
The method is required, because every cyber write names one, so `supersede_with`'s
`Option` is not carried over.

### 3. Cyber operations (cyber-gecko)

Two typed requests, checked before any I/O, and two functions in `detect/mod.rs`:

- **`promote_claim(graph, edges, ctx, PromoteClaimRequest)`**. Request fields:
  `belief_id`, `method`, `confidence`, `evidence`, optional `visibility` (absent inherits),
  `reason`.
  1. Read `old`'s `technique-detection` edge as the reader (`visible_to_actor`), on a
     current belief. From the edge's own bound `$d` and `$t`, fetch `$d.concept-id`,
     `$t.concept-id`, `$t.attack-id`, `$t.retired-attack-id`, `$t.revoked`,
     `$t.deprecated` and `$t.retired-at`, as `visible_claims` does
     (`detect/mod.rs:734-760`). Zero edges means `old` is absent, hidden from the
     caller, or not a claim: `NotFound`. More than one edge is corrupt state that `claim`
     cannot produce: `DetectError::Malformed`, naming `belief_id` and the count
     (`STORAGE_ERROR`) (review r1-F3).
  2. Check that the edge's own `$t` is live. It is **not** checked through
     `ensure_logic_and_technique`, which looks the id up across the whole graph: a
     STIX-retired technique keeps only `retired-attack-id`, and ATT&CK reuses that id on
     a live successor, so a lookup by id could retarget the claim onto a different
     technique (review r1-F1).
     - When `$t` is revoked, deprecated, has `retired-at`, or owns no `attack-id`, refuse
       with `DetectError::RetiredTechnique`. Name its live replacements through
       `live_replacements(graph, &[t_concept_id], "attack-pattern")`, and show
       `retired-attack-id` when it has one, else its concept id.
     - When `$t` is live, the logic and technique are the edge's own players, and no
       further existence lookup is needed.
  3. Build the draft as `claim` does: same text format, the given confidence and
     visibility, no tier (the method sets it).
  4. Call `supersede_belief_with_edges` with mode **`Correction`** and the same edge.

  It returns `PromoteClaimReply { belief_id, superseded, logic_id, technique_id, mode }`.
  Invariant 7 lets a human tier supersede an `llm` one, and refuses a downgrade. An
  equal-tier revision is allowed, and follows the same visibility rules as plain
  `supersede` and `retract`. Authorship does not matter: the caller may revise any
  current `team` or `shared` claim it can see, or its own. So one analyst may revise
  another's claim, and one agent another agent's. The `supersession` lineage records the
  revising actor (user ruling).
  - An ownership lock on only these two operations would be a one-off rule. It also would
    not stop an overwrite, since retract and claim already can.
  - Keeping agent verdicts apart from human ones in `precision` is N52's job.
- **`revise_disposition(graph, edges, ctx, ReviseDispositionRequest)`**. Request fields:
  `belief_id`, `verdict`, `method`, `evidence`, optional `visibility`, `reason`.
  - Reads `old`'s `alert-disposition` edge in the same way, giving its logic and current
    verdict. Zero edges is `NotFound`; more than one is `Malformed` (review r1-F3).
  - `ensure_concept` on the logic.
  - The draft text is in `disposition`'s format, with the new verdict.
  - Mode **`Correction`**.
  - It returns `ReviseDispositionReply { belief_id, superseded, logic_id, verdict, mode }`.
  - A revision to the same verdict is allowed: it re-records the verdict at a different
    tier or visibility.
  - The same visibility rule as `promote_claim` applies: any current visible verdict may
    be revised, another actor's included, and the lineage records the reviser.

**Mode is `Correction`, not caller-selectable.** A correction with no explicit bounds
inherits the old belief's validity rows. So the revised verdict keeps its `held-since`
(`mem_functions.tql:207`) and stays in its `precision` window, and the promoted claim
still covers its technique from the time the agent's claim did. As-of reads at earlier
recorded times still show the old belief. A world-change revision has no use case here.

**`reason` is required and non-blank on `PromoteClaimRequest` and
`ReviseDispositionRequest`.** No default reason is made up. Plain `supersede` keeps its
optional `reason` (`mem_host.rs:849`) (review r1-F4).

### 4. Surfaces

| Surface | Promote a claim | Revise a verdict |
|---|---|---|
| Playbook bridge (`DETECT_FNS`, `detect_arg_names`, `decode_detect_call`, `CyberGecko::host_imports()`) | `cyber-gecko:promote_claim` | `cyber-gecko:revise_disposition` |
| `MemSession` (`gecko-runtime/src/ops/cyber.rs`) | `promote_claim(PromoteClaimOpts) -> PromoteClaimOutcome` | `revise_disposition(ReviseDispositionOpts) -> ReviseDispositionOutcome` |
| HTTP (`gecko-server/src/routes/cyber.rs`, `WRITE_ERRORS`) | `POST /api/v0/db/{db}/cyber/claim/promote` | `POST /api/v0/db/{db}/cyber/disposition/revise` |
| MCP (`gecko-mcp/src/server/cyber.rs`, behind `allow_writes`) | `cyber_promote_claim` | `cyber_revise_disposition` |

- Each surface accepts the same method set as its `claim`/`disposition` sibling. Over MCP
  that is `llm-synthesis` and `external-tool` only, so an MCP agent can revise any
  claim or verdict it can see whose tier is not above its own, but cannot promote one to the human tier. The Studio/HTTP path promotes.
- The bridge refuses unknown arguments, as `check_args` does, and both functions get the
  S3 scope gate.
- The Outcome types are stamped with `database`, `actor` and `run_id`, like
  `ClaimOutcome`.
- **Error lists.** A refused downgrade answers `ENTRENCHMENT_VIOLATION` (`DetectError::Epistemic`
  → `epistemic_error`, `gecko-runtime/src/ops/cyber.rs:728`), which the cyber
  `WRITE_ERRORS` (`gecko-server/src/routes/cyber.rs:58`) does not list. `claim` and
  `disposition` can already answer it (a method above the write policy), so the code is
  added to `WRITE_ERRORS` for all four cyber write routes (builder check; my call).
- **Field names in errors.** `DetectError::RetiredTechnique` maps to field `technique_id`
  (`gecko-runtime/src/ops/cyber.rs:707`); from `promote_claim` it names `belief_id`, the
  field the caller sent.
- `gecko-server/openapi.json` is regenerated (`just openapi`).

### 5. Tests (each watched failing first unless labelled)

- **Mem guard:**
  - Plain `supersede` of a domain-edged belief is refused, writes nothing, and names the
    relation. `superseding_a_team_cyber_claim_keeps_team` (which uses a generic probe edge)
    becomes this refusal test. Its pin that the successor keeps `team` moves to a primitive
    test that omits `visibility` and checks it is inherited.
  - A visible but already superseded edged belief gets the "already superseded" refusal,
    not the edge one.
  - The same for `alert-disposition`.
  - Superseding an edge-free belief is unchanged (regression).
  - The guard fires through `MemSession::supersede` built with an empty registry: the
    fail-open case.
  - A caller who cannot see an edged belief gets the usual not-visible refusal, not the
    edge refusal.
- **Primitive:**
  - New belief, edge and lineage are committed together.
  - A failing edge commits nothing (atomicity).
  - An edge of `old` that is not re-supplied is refused.
  - Evidence links to a recall.
  - Duplicate evidence is refused with `InvalidInput` before `live_check` or any read.
  - Invariant 7 refuses a downgrade.
- **Cyber:**
  - Promoting an agent `team` claim to `user-stated` keeps the technique out of
    `coverage_gaps`, and the old claim is superseded with lineage.
  - Promoting a non-claim, or a claim invisible to the caller, gives `NotFound`.
  - A belief with two edges gives `Malformed`, for both operations.
  - Promoting a claim whose technique has since been revoked (with `retired-attack-id`
    only) is refused with `RetiredTechnique`. If the fixture allows it, a live technique
    reusing the same id is not retargeted.
  - A revised verdict counts once in `precision` with its original `held-since`.
  - Bridge arg decoding, the scope gate, and the MCP method policy.
- **Surfaces:** a server route test for each new route, an MCP tool test for each new tool,
  and the decoder fuzz target extended to the new functions.

### 6. Docs

- `KNOWN-LIMITATIONS.md` §Cyber claim and verdict visibility: replace "promote with a new
  claim and a retract" with the guard and the two operations.
- `extensions/README.md`: the new `BeliefEdgeWriter` method and the guard's rule (an edged
  belief is revised only through its extension).
- The ledger row moves to Landed in the item's PR.

## Left to the builder

- The exact text of the guard and coverage refusals, within the constraints above.
- Test placement across `mem-gecko/tests`, `cyber-gecko` unit tests and the surface
  crates.
