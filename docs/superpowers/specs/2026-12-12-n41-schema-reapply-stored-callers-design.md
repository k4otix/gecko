# N41: schema re-apply and the stored callers of a changed signature

Owning row: **N41** in [`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md). Size: **S**.
Limitation: [`KNOWN-LIMITATIONS.md`](../../refactor/KNOWN-LIMITATIONS.md), *Schema constraints
and rebuilds*, first bullet.

Status: **draft for spec review r1.** The live probe ([Probe results](#probe-results)) ran on
TypeDB 3.15.0 on 2026-12-12 and settled the open question: TypeDB refuses every incompatible
case atomically at commit and accepts every compatible one, so the engine stays the arbiter.

## Intent

`schema_apply::plan_queries` (`core/gecko-engine/src/db/schema_apply.rs:223`) refuses a
function signature change only when the function sits in a strongly connected component of
*pending* (new or changed) functions with more than one member (`:262`). Three cases are
planned as a plain `redefine` and their outcome on TypeDB 3.15 is unknown:

| Case | Shape | Today's plan |
|---|---|---|
| C1 | `f` changes signature; a stored function `g` calls `f` and is **unchanged in the fragment** | `redefine f` |
| C2 | `f` changes signature; a stored `g` calls `f` and is **absent from the fragment** (another fragment's function, or one the fragment dropped) | `redefine f` |
| C3 | `f` changes signature and **calls itself** | `redefine f` |
| C1′ | C1 where `g` also calls back into `f` (the row's minimal case, `f0 ↔ f1`, `f1` unchanged) | `redefine f0` |

`plan_is_refused_iff_a_pending_cycle_changes_signature` (`:803`) pins today's behaviour; its
oracle builds the cycle relation from pending functions only (`pending_graph`, `:763`).

N41 settles each case against the live engine and makes the planner, its doc comment, the
property's oracle and `KNOWN-LIMITATIONS.md` agree with what TypeDB does.

### Why C2 is the case that matters in production

`apply_all_schemas` (`gecko-runtime/src/ops/mod.rs:178`) reads the database's schema once and
applies core, then mem, then each extension, **each in its own schema transaction**.
`stored_functions(current)` holds every function in the database, so the planner already sees
cross-fragment callers. Today cyber calls mem's `holds-at` (`cyber_functions.tql:13`, `:71`). If
mem changes `holds-at`'s signature, mem's transaction redefines it while cyber's stored callers
still use the old one; cyber's fragment, which would fix them, runs only after mem commits.

C1 with an *incompatible* change cannot arise from a self-consistent fragment (P2 and P6b
below confirm it: the same fragment is refused on a fresh database): an unchanged
caller that matched the old signature cannot also match an incompatible new one. C1 with a *compatible* change (a parameter type
widened to a supertype, say) is legitimate and should apply.

## Non-goals

- Type-checking TypeQL in the planner. "Compatible" is decided by TypeDB, never re-derived.
- Cross-fragment coordination (applying mem and cyber in one transaction). Under **D-ALPHA** a
  schema change that cannot reach a database is met by `gecko drop` and `schema-init`.
- Migrations, read-time shims, or any change to the shipped `.tql` files.

## Probe results

`gecko-bin/tests/schema_reapply_probe.rs` (Tier 2, one throwaway database per probe) applies a
"before" schema with one `thing` instance, re-applies an "after" fragment through the planner in
one schema transaction, and reads through the stored caller before and after. Observed on
TypeDB 3.15.0, 2026-12-12. Types: `entity base; entity thing sub base;`.

| Probe | Case | Change | Re-apply | Stored caller after | Fresh database |
|---|---|---|---|---|---|
| P1 | C1 | `f($x: thing)` → `f($x: base)`, caller `g` unchanged in fragment | accepted | runs | — |
| P2 | C1 | `f` gains a parameter, `g` unchanged in fragment | refused at commit, `[REP3]` | unchanged, runs | refused, `[REP3]` |
| P3 | C2 | `f` gains a parameter, `g` in another fragment | refused at commit, `[REP3]` | unchanged, runs | — |
| P4 | C2 | `f($x: thing)` → `f($x: base)`, `g` in another fragment | accepted | runs | — |
| P5 | C3 | self-recursive `r` gains a parameter | accepted | runs (new arity) | — |
| P6 | C1′ | `f0 ↔ f1`, `f0` widened, `f1` unchanged | accepted | runs | — |
| P6b | C1′ | `f0 ↔ f1`, `f0` gains a parameter, `f1` unchanged | refused at commit, `[REP3]` | unchanged, runs | refused, `[REP3]` |
| P7 | C2 | `h() -> { thing }` → `h() -> { thing, base }`, `k` in another fragment | refused at commit, `[REP2]` | unchanged, runs | — |

Every refusal comes at `commit` (`[SRV18]`/`[TSV6]` wrapping `[SCT5]` and the `[REP*]` cause),
not at the `redefine` query, and leaves the stored functions as they were. TypeDB's message
names the changed function (`Invalid call to function 'f'`), **never the stored caller** that
made the commit fail.

## Design

The engine is the arbiter; the planner neither duplicates nor second-guesses it.

1. **No new planner refusal.** `plan_queries` keeps refusing only what no sequence of
   `redefine`s can express: a multi-member pending cycle with a signature change (`[REP3]` on
   the first `redefine`, which is validated against the stored callee). C1, C2 and C3 stay
   plain `redefine`s. Refusing them in the planner would turn P1, P4, P5 and P6, all legitimate,
   into refusals, because the planner cannot tell a compatible signature change from an
   incompatible one. (C2′, `f0 ↔ f1` with `f1` absent from the fragment, sends TypeDB the same
   single `redefine f0` as C1′.)
2. **A refused commit names the stored callers.**
   - `plan_queries` returns a named struct instead of a bare `Vec<String>`:
     `SchemaPlan { queries: Vec<String>, unrewritten_callers: Vec<SignatureCallers> }`, with
     `SignatureCallers { function: String, callers: Vec<String> }`. Both fields come from the
     same `pending` set, so the list always describes the plan that ran.
   - An entry is a pending function whose signature differs from its stored one, paired with
     every stored function (from `stored`, which holds every function in the database, other
     fragments' included) whose code calls it (`FunctionDef::calls`, the rule the ordering
     already uses) and that the plan does not write. An entry with no such caller is omitted.
     Entries are sorted by function name and each `callers` list lexicographically, so the
     text is deterministic over the `HashMap`. Both fast paths (no stored function, explicit
     `redefine`/`undefine`) return an empty list.
   - `apply_schema_over` attaches the note **only to a `tx.commit()` error that classifies as
     `DbError::SchemaRefused`**. A `tx.query()` refusal (a changed type `@doc`, say, which fails
     before any `redefine` runs) and `Unreachable`/`Auth`/`ConnectionConfig` from either step
     are returned unchanged. Every stored-caller refusal the probes observed comes at commit.
   - The note is factual and leaves remedies to the layer that owns them. TypeDB's message is
     kept intact, then: `; stored functions not rewritten by this schema call functions whose
     signature it changes: f (called by g, h); k (called by m)`. It never mentions dropping the
     database: `gecko-runtime`'s `schema_failure` already appends `stale_schema_hint` (with the
     exact `gecko drop <db>` command and the reserved-`gecko` case) to every
     `DbError::SchemaRefused` on an existing database. It does not claim TypeDB's error names
     the function; the probes show both `[REP3]` (P2, P3, P6b) and `[REP2]` (P7) do
     (`Invalid call to function 'h', which returns '2' outputs…`), but the note does not
     depend on it.
   - An over-inclusive regex match can at worst name an extra candidate in a commit that has
     already failed; the note never decides an outcome.
3. **Comments and docs say why the non-cycle cases are safe.** The doc comment on
   `plan_queries` states that TypeDB re-checks every stored function at commit and refuses the
   transaction atomically, citing a new `TYPEDB-NOTES.md` entry with the table above.
   `KNOWN-LIMITATIONS.md` replaces the open question with the D-ALPHA consequence: a signature
   change that a stored function in a later fragment depends on (C2; today cyber calls mem's
   `holds-at`) cannot reach an existing database in place; the refusal names the callers, and
   the existing hint gives the drop and re-initialize command.
4. **The property's oracle stays pending-only for refusal.** The row's "Done when" asks for
   a whole-stored-graph oracle only if refusal were needed; it is not. A new property checks
   the caller list, and the generator gains `Status::StoredOnly` (in the database, absent from
   the fragment). The existing properties are adjusted so the new status keeps their meaning:
   - `fragment` omits a `StoredOnly` function from the schema and writes it to `stored`.
   - `pending_graph` treats only `New | ChangedSameSig | ChangedDiffSig` as pending (today it
     tests `!= Unchanged`, which would count `StoredOnly`).
   - `any_stored` in `plan_is_refused_iff_a_pending_cycle_changes_signature` and
     `plan_writes_callees_first` becomes "some *fragment* function is stored"
     (`Unchanged | ChangedSameSig | ChangedDiffSig`), matching the planner's fast path, which
     ignores stored functions the fragment omits.
   - `plan_writes_callees_first` treats `StoredOnly` like `Unchanged`: never written (today its
     `_ =>` arm would demand a `redefine`).
   - `fast_paths_return_the_fragment` also asserts an empty caller list, including for a case
     of only `New` and `StoredOnly` functions.
   - The new property: for each `ChangedDiffSig` function, the reported callers equal the
     stored functions the plan does not write (`Unchanged` and `StoredOnly`) that call it,
     sorted; no other function appears, and no entry has an empty caller list. Callers that
     are themselves pending (`ChangedSameSig`, `ChangedDiffSig`) are rewritten by the plan and
     never reported. Generated calls already sit in
     both the fragment and the stored text, so a `StoredOnly` caller is a C2 caller.

### Rejected alternative

Refuse in the planner any signature change with a stored caller the plan does not rewrite
(the row's "then the plan should refuse first"). The probes show it would refuse four
legitimate re-applies (P1, P4, P5, P6) to pre-empt refusals TypeDB already makes atomically.

## Tests

- `schema_reapply_probe.rs` becomes the regression pin. All eight probes are assertions:
  accepted ones (P1, P4, P5, P6) assert `Ok` and that the caller runs; refused ones (P2, P3,
  P6b, P7) assert a commit refusal carrying their `[REP*]` code, the stored functions unchanged,
  and the old caller still running; P2 and P6b also assert the fresh-database refusal. `Probe`
  gets separate `before_read` and `after_read` queries (P5 reads `r($t)` before and
  `r($t, $t)` after). A future TypeDB that flips either side fails CI. Tier 2,
  `--test-threads=1`. These pin engine behaviour and cannot fail first: they are regression
  tests.
- Planner unit tests, each watched failing first: C1 and C2 report `f → [g]`; C3 reports
  nothing; a body-only change reports nothing; a caller the plan also redefines is not
  reported; two changed functions with several callers come out sorted.
- The property changes and the new caller-list property in design item 4, the new property
  watched failing first against a stub that reports nothing.
- A unit test on `router.rs`'s note helper: a `SchemaRefused` with a non-empty list gains the
  note; a `SchemaRefused` with an empty list, and an `Unreachable`, are unchanged.
- Tier 2: a refused P3 apply's `DbError::SchemaRefused` contains TypeDB's `[REP3]` text and the
  note naming `g`; a P3 fragment that also changes a type `@doc` fails at the query, without
  the note; an accepted P4 apply returns `Ok`.

## Files

- `core/gecko-engine/src/db/schema_apply.rs`: `SchemaPlan`, the caller list, doc comment, unit
  tests, properties.
- `core/gecko-engine/src/db/router.rs`: `apply_schema_over` reads `SchemaPlan` and attaches the
  note on a refused commit.
- `gecko-bin/tests/schema_reapply_probe.rs`: the probes, as assertions.
- `docs/refactor/TYPEDB-NOTES.md`: the probe table, dated.
- `docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/OWED-WORK-LEDGER.md`: close N41.

## Settled in spec review r1

- The caller note is worth a named second return value (r1 answer 1).
- All eight probes are pinned in Tier 2, both sides (r1 answer 2).
- A possibly over-inclusive caller list in an error note is acceptable (r1 answer 3).
