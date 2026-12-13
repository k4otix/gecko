# N41 Schema Re-apply Stored Callers Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Pin TypeDB 3.15's handling of a re-applied function signature change that stored functions depend on, and make a refused commit name those stored callers.

**Architecture:** The planner (`schema_apply::plan_queries`) adds no refusal. It returns a `SchemaPlan` carrying its queries and, per changed-signature function, the stored functions that call it and that the plan does not rewrite. `TypeDbRouter::apply_schema_over` appends that list to a `DbError::SchemaRefused` raised by `tx.commit()` only. Live probes pin the engine behaviour the design rests on.

**Tech Stack:** Rust, `typedb-driver ~3.15`, `proptest`, `tokio`, TypeDB 3.15.0 for Tier 2.

**Spec:** `docs/superpowers/specs/2026-12-12-n41-schema-reapply-stored-callers-design.md` (approved after spec review r2, `.superpowers/sdd/N41/review-spec-r2.md`).

## Global Constraints

- Comments are greenfield: say what the code does now; no plan or item tags (`N41`, `r1-F2`) in code or doc comments. `invariant N`, `S1`–`S5`, `design §X.Y` stay allowed.
- No new planner refusal: `plan_queries` refuses only a multi-member pending cycle with a signature change, as today.
- The caller note never mentions dropping the database and never contains `D-ALPHA`; `gecko-runtime`'s `stale_schema_hint` owns the remedy.
- Note format, exact: TypeDB's message, then `; stored functions not rewritten by this schema call functions whose signature it changes: ` then entries joined by `; `, each `<function> (called by <caller>, <caller>)`.
- Entries sorted by function name; each caller list sorted lexicographically.
- The note attaches only to a `tx.commit()` error that classifies as `DbError::SchemaRefused`; every other error passes through unchanged.
- Tier 2 runs against TypeDB 3.15.0 on `localhost:1729` with `--test-threads=1`; never touch the database named `gecko`; never stop a TypeDB this session did not start.
- Gates before every commit: `just lint`; before review or push: `just pre-review` (check the exit code, never through a pipe). Run clippy on both the local stable toolchain and `+1.100.1`.
- Stage named paths only.
- Commit messages end with the executing session's attribution line.
- Test names, test strings, database prefixes and comments carry no probe or case labels (`P2`, `C1`) and no item tag (`N41`); the design's table labels stay in the design and the ledger.

## Review Focus

1. A stored function that mentions `f(` only in a comment or a string is not a caller (Task 2: `a_mention_in_a_comment_or_string_is_not_a_caller`).
2. A stored function calling a longer name that starts with `f` (`f-at(`) is not a caller of `f` (Task 2: `a_call_to_a_longer_name_is_not_a_caller`).
3. An explicit `redefine` fragment that changes a signature takes the fast path and reports no callers (Task 2: `fast_paths_report_no_callers`).
4. A fragment refused at a query (a changed type `@doc`) before any `redefine` runs carries no caller note, even though its plan lists callers (Task 3: `a_query_refusal_carries_no_caller_note`).
5. A connection failure at commit stays `DbError::Unreachable`, with no note (Task 3: `caller_note_leaves_other_errors_alone`).

---

### Task 1: The probes become regression assertions

**Files:**
- Modify: `gecko-bin/tests/schema_reapply_probe.rs` (uncommitted spike; rewrite in place)

**Interfaces:**
- Consumes: `gecko_engine::db::schema_apply::{plan_queries, stored_functions}` as they are on `main` (`plan_queries` returns `Result<Vec<String>, String>`); `common::TestDb`.
- Produces: helpers `setup`, `read_rows`, and `apply_outcome` that Task 3's Tier-2 note tests reuse in the same file; `PROBE_TYPES: &str = "define\n  entity base;\n  entity thing sub base;\n"`; the "before"/"after" schema constants of the caller-in-another-fragment arity probe (`F_ONE`, `G_CALLS_F`, `F_TWO_ARGS`) and of the widened-parameter one (`F_BASE`), named as such.

These pin engine behaviour and cannot fail first: they are regression tests, labelled as such in the file's module doc.

- [ ] **Step 1: Restructure the probe as assertions**

Keep the eight probes' TypeQL as in the spike; drop the spike's `name` field, its labelled module doc and its labelled database prefixes (`TestDb::new("gecko_test_schema_reapply")`). The module doc says these are regression tests of TypeDB's own behaviour. Replace the report with:

```rust
enum Outcome {
    Accepted,
    /// Refused at `tx.commit()`, with TypeDB's message.
    RefusedAtCommit(String),
}
```

`apply_outcome(db, fragment) -> Result<Outcome, String>` plans the fragment and runs each query in one schema transaction; a refused *query* is `Err` (no probe expects one). `read_rows(db, query) -> Result<usize, String>`: a query error, or any `Err` row in the stream, is `Err`. `Probe` gains `refused_with: Option<&'static str>` (`None` = accepted; `Some(code)` = refused at commit with `code` in the message) and `fresh_refused_with: Option<&'static str>` (the code a fresh database refuses with). `run_probe(p: &Probe)` asserts, in order:

- setup succeeds and `read_rows(before_read) == Ok(1)`;
- `apply_outcome(after)` matches `p.refused_with` explicitly: `None` needs `Ok(Accepted)`; `Some(code)` needs `Ok(RefusedAtCommit(msg))` with `msg.contains(code)`;
- `read_rows(after_read) == Ok(1)`;
- on a refusal, the stored `fun ` header lines equal the ones read before the apply;
- when `fresh_refused_with` is `Some(code)`, `apply_schema(after)` on a fresh database (after `PROBE_TYPES`) is `Err` containing `code`.

One `#[tokio::test]` per probe, each one line calling `run_probe`:

| Test (design probe) | refused_with | fresh_refused_with |
|---|---|---|
| `widened_parameter_with_an_unchanged_caller_is_accepted` (P1) | `None` | `None` |
| `arity_change_with_an_unchanged_caller_is_refused_at_commit` (P2) | `Some("[REP3]")` | `Some("[REP3]")` |
| `arity_change_with_a_caller_in_another_fragment_is_refused_at_commit` (P3) | `Some("[REP3]")` | `None` |
| `widened_parameter_with_a_caller_in_another_fragment_is_accepted` (P4) | `None` | `None` |
| `self_recursive_arity_change_is_accepted` (P5) | `None` | `None` |
| `widened_parameter_in_a_cycle_with_an_unchanged_caller_is_accepted` (P6) | `None` | `None` |
| `arity_change_in_a_cycle_with_an_unchanged_caller_is_refused_at_commit` (P6b) | `Some("[REP3]")` | `Some("[REP3]")` |
| `return_arity_change_with_a_caller_in_another_fragment_is_refused_at_commit` (P7) | `Some("[REP2]")` | `None` |

The parenthesised labels are for the reader of this plan only; they do not appear in the code.

- [ ] **Step 2: Run them**

Run: `cargo test -p gecko-bin --no-default-features --test schema_reapply_probe -- --test-threads=1`
Expected: `8 passed`.

- [ ] **Step 3: Gate and commit**

Run `just lint` (exit 0), then:

```bash
git add gecko-bin/tests/schema_reapply_probe.rs
git commit -m "test(schema): pin TypeDB's re-apply of a signature change stored callers depend on"
```

### Task 2: `SchemaPlan` reports the unrewritten stored callers

**Files:**
- Modify: `core/gecko-engine/src/db/schema_apply.rs` (`plan_queries` at `:223`, its doc comment, `mod tests`, `mod prop_tests`)
- Modify: `core/gecko-engine/src/db/router.rs:891-902` (read `plan.queries`; no behaviour change)
- Modify: `gecko-bin/tests/schema_reapply_probe.rs` (`apply_outcome` reads `.queries`)

**Interfaces:**
- Produces, in `schema_apply`:

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaPlan {
    pub queries: Vec<String>,
    pub unrewritten_callers: Vec<SignatureCallers>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureCallers {
    pub function: String,
    pub callers: Vec<String>,
}

pub fn plan_queries(schema: &str, stored: &HashMap<String, FunctionDef>) -> Result<SchemaPlan, String>;
```

Each type and field gets a one-sentence doc comment.

- [ ] **Step 1: Change the return type with an empty list**

`plan_queries` returns `SchemaPlan { queries, unrewritten_callers: Vec::new() }` on every path. Update the existing unit tests, the three properties, `router.rs` and the probe to read `.queries`. Run `cargo test -p gecko-engine --lib schema_apply --no-default-features`: all existing tests pass.

- [ ] **Step 2: Write the failing unit tests**

In `mod tests`, using the existing `stored(&[..])` helper and `thing` type (signature change = an added parameter, as in `a_callee_is_written_before_its_caller`):

- `an_unchanged_caller_in_the_fragment_is_reported`: stored `f($x)` and `g` calling `f($x)`; fragment `f($x, $z)` plus `g` unchanged → `unrewritten_callers == [SignatureCallers { function: "f", callers: ["g"] }]`.
- `a_caller_outside_the_fragment_is_reported`: same stored; fragment holds only the new `f` → same list.
Each "not a caller" case below also holds a real stored caller `h` (stored only, `match let $y in f($x);`-style call to the function under test), so it expects exactly `[f → ["h"]]` with the excluded function absent, and fails first against the empty stub:

- `a_self_recursive_signature_change_reports_only_other_callers`: `f` calls itself and gains a parameter → `[f → ["h"]]` (`f` not listed as its own caller).
- `a_body_only_change_reports_nothing`: `f` changes body, same signature, stored `g` calls it → empty. (Passes against the stub: labelled a smoke test in a comment; there is no list to get wrong without a signature change.)
- `a_caller_the_plan_rewrites_is_not_reported`: `f` gains a parameter, `g` changes its body to call the new form, stored-only `h` still calls `f` → `[f → ["h"]]`.
- `callers_are_sorted`: stored `c`, `b` and `a` all gain a parameter (source order `c`, `a`, `b`); stored-only callers `z`, `m`, `q` call `b`, `y`, `d` call `a`, and `k` calls `c` → `[("a", ["d", "y"]), ("b", ["m", "q", "z"]), ("c", ["k"])]`.
- `a_mention_in_a_comment_or_string_is_not_a_caller`: stored `g` has `# f($x)` and `"f($x)"` but no call → `[f → ["h"]]`.
- `a_call_to_a_longer_name_is_not_a_caller`: stored `g` calls `f-at($x)` only → `[f → ["h"]]`.
- `fast_paths_report_no_callers`: an explicit `redefine` fragment changing `f`'s signature, with stored `g` calling `f` → `queries == [fragment]`, empty list. (Passes against the stub: a smoke test.)

- [ ] **Step 3: Run them to watch them fail**

Run: `cargo test -p gecko-engine --lib schema_apply --no-default-features`
Expected: the seven tests that expect a non-empty list fail (`left: []`); `a_body_only_change_reports_nothing` and `fast_paths_report_no_callers` pass (smoke tests).

- [ ] **Step 4: Compute the list in `plan_queries`**

After the cycle check passes, for each pending `Change::Changed` function whose `signature()` differs from its stored one: callers = stored functions whose name is not the function's, not a pending name, and whose `calls()` contains the function's name; skip the entry if empty. Sort callers, then entries by `function`. Fast paths return the empty list. Rewrite the doc comment to say, in present tense: the plan refuses only a pending cycle with a signature change; any other signature change is a plain `redefine`, because TypeDB re-checks every stored function at commit and refuses the transaction atomically (see `docs/refactor/TYPEDB-NOTES.md`); `unrewritten_callers` lists the stored functions such a refusal would come from.

Run: `cargo test -p gecko-engine --lib schema_apply --no-default-features`. Expected: all pass.

- [ ] **Step 5: Adjust the properties for `Status::StoredOnly`**

In `mod prop_tests`:

- `Status` gains `StoredOnly`; the `funs()` strategy draws it like the others.
- `fragment`: a `StoredOnly` function is written to the stored text (variant `v1`, its own arity) and omitted from the schema.
- `pending_graph`: pending is `matches!(status, New | ChangedSameSig | ChangedDiffSig)`.
- `any_stored` in `plan_is_refused_iff_a_pending_cycle_changes_signature` and `plan_writes_callees_first`: some function with status `Unchanged | ChangedSameSig | ChangedDiffSig`.
- `plan_writes_callees_first`: `Unchanged | StoredOnly` must not be written; the `_ =>` arm becomes `ChangedSameSig | ChangedDiffSig`.
- `fast_paths_return_the_fragment`: compares the whole `SchemaPlan`, `unrewritten_callers` empty, and the no-keyword branch maps every status other than `StoredOnly` to `New` (so New + StoredOnly cases are drawn).

Run: `cargo test -p gecko-engine --lib schema_apply::prop_tests --no-default-features`
Expected: pass.

- [ ] **Step 6: Write the caller-list property and watch it fail**

`unrewritten_callers_match_the_stored_graph(funs in funs())`: when the plan is `Ok`, its list equals the oracle: for each `i` with `ChangedDiffSig`, in name order, the names `f{j}` (sorted) of every `j != i` with status `Unchanged | StoredOnly` and `i` in `funs[j].calls`; entries with no caller omitted. Temporarily make Step 4's computation return `Vec::new()`, run `cargo test -p gecko-engine --lib unrewritten_callers_match_the_stored_graph --no-default-features`, expect FAIL with a minimal counterexample; then a second mutation, dropping the "not a pending name" filter (the oracle catches it through a `ChangedSameSig` caller), expect FAIL; restore it and expect PASS.

- [ ] **Step 7: Gate and commit**

Run `just lint` (exit 0), then:

```bash
git add core/gecko-engine/src/db/schema_apply.rs core/gecko-engine/src/db/router.rs gecko-bin/tests/schema_reapply_probe.rs
git commit -m "feat(schema): plan_queries reports the stored callers of a changed signature"
```

### Task 3: A refused commit names the stored callers

**Files:**
- Modify: `core/gecko-engine/src/db/router.rs` (`apply_schema_over` at `:882`, its and `apply_schema`'s doc comments, `mod tests`)
- Modify: `gecko-bin/tests/schema_reapply_probe.rs` (three Tier-2 tests)

**Interfaces:**
- Consumes: `SchemaPlan`, `SignatureCallers` (Task 2); `setup`, `PROBE_TYPES` (Task 1).
- Produces: `fn with_caller_note(err: DbError, callers: &[SignatureCallers]) -> DbError` (private to `router.rs`).

- [ ] **Step 1: Write the failing unit tests**

In `router.rs` `mod tests`:

`DbError` derives only `Debug` and `Error`, so compare with `matches!` on the variant plus its `String`:

- `caller_note_is_added_to_a_refused_commit`: `with_caller_note(SchemaRefused("boom"), &[("f", ["g", "h"]), ("k", ["m"])])` matches `SchemaRefused(m)` with `m == "boom; stored functions not rewritten by this schema call functions whose signature it changes: f (called by g, h); k (called by m)"`.
- `caller_note_skips_an_empty_list`: `SchemaRefused("boom")` with `&[]` matches `SchemaRefused(m)` with `m == "boom"`.
- `caller_note_leaves_other_errors_alone`: `Unreachable("down")` with a non-empty list matches `Unreachable(m)` with `m == "down"`.

Run: `cargo test -p gecko-engine --lib caller_note --no-default-features`. Expected: FAIL to compile (`with_caller_note` not found).

- [ ] **Step 2: Write the Tier-2 refused-commit test and watch it fail**

In `schema_reapply_probe.rs`, `a_refused_commit_names_the_stored_caller`: the caller-in-another-fragment arity probe's setup and fragment through `TypeDbRouter::apply_schema` → `Err(DbError::SchemaRefused(msg))` with `msg` containing `[REP3]` and `f (called by g)`.

Run: `cargo test -p gecko-bin --no-default-features --test schema_reapply_probe a_refused_commit_names_the_stored_caller -- --test-threads=1`. Expected: FAIL on the missing `f (called by g)`.

- [ ] **Step 3: Implement `with_caller_note` and wire it to the commit only**

`apply_schema_over` keeps `tx.query` errors as they are and maps the commit error as `driver.failed(DbError::SchemaRefused)` then `with_caller_note(_, &plan.unrewritten_callers)`. The doc comments of `apply_schema` and `apply_schema_over` say that a refused commit names the stored callers of each changed signature.

The doc comment of `apply_schema_over` also says the list is computed from `current`, so a caller an earlier fragment of the same run rewrote can still be named.

Run: `cargo test -p gecko-engine --lib caller_note --no-default-features` and the Step 2 command. Expected: PASS.

- [ ] **Step 4: Write the remaining Tier-2 tests**

In `schema_reapply_probe.rs`, through `TypeDbRouter::apply_schema`:

- `a_query_refusal_carries_no_caller_note`: setup adds `entity tagged @doc("one");` to the types and the caller-in-another-fragment arity probe's `before`; the fragment is `define\n  entity tagged @doc("two");\n` followed by that probe's new `f`. First assert, against the stored functions, that `plan_queries(fragment, &stored)?.unrewritten_callers` is non-empty (so the test cannot pass vacuously). Then `apply_schema` → `Err(SchemaRefused(msg))` with `msg` containing `[DEX15]` and not containing `called by`.
- `an_accepted_apply_carries_no_note`: the widened-parameter probe with a caller in another fragment, through `apply_schema` → `Ok(())`.

Run: `cargo test -p gecko-bin --no-default-features --test schema_reapply_probe -- --test-threads=1`
Expected: `11 passed`. If `a_query_refusal_carries_no_caller_note` fails because the `@doc` change is accepted, or refused at commit rather than at the query, stop and report: the Review Focus case needs a different query-time refusal, chosen with the user.

- [ ] **Step 5: Gate and commit**

Run `just lint` (exit 0), then:

```bash
git add core/gecko-engine/src/db/router.rs gecko-bin/tests/schema_reapply_probe.rs
git commit -m "feat(schema): a refused schema commit names the stored callers of a changed signature"
```

### Task 4: Record the behaviour and close N41

**Files:**
- Modify: `docs/refactor/TYPEDB-NOTES.md` (new bullet after the "schema commit re-checks stored functions" note)
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md:98-102`
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (Next up table, Landed since the review, header reconciliation line)

- [ ] **Step 1: `TYPEDB-NOTES.md`**

A bullet with the design's Probe results table (its eight rows, with the case column, the change, the re-apply outcome, the caller after, and the fresh-database result), introduced by one sentence: a `redefine` that changes a function's signature is checked against every stored caller at commit, an incompatible change fails the commit (`[SRV18]`) and leaves every function as it was, and the error names the changed function, never the caller. Rows are described by shape, not by probe label. "Observed on 3.15.0, 2026-12-12 (`gecko-bin/tests/schema_reapply_probe.rs`)."

- [ ] **Step 2: `KNOWN-LIMITATIONS.md`**

Replace the N41 bullet with: a signature change that a stored function from another fragment depends on cannot reach an existing database in place (today cyber's functions call mem's `holds-at`): TypeDB refuses the commit, the error names the stored callers, and the database is dropped and re-initialized.

- [ ] **Step 3: Ledger**

Run `just test-counts -p gecko-engine` and `just test-counts -p gecko-bin`. Move N41 to **Landed since the review**, naming the design doc, this plan, and the pinning tests (the eight probe tests, the three Tier-2 note tests, `unrewritten_callers_match_the_stored_graph`, the router `caller_note_*` tests), with counts taken from that output. Empty the **Next up** table to "None queued" in the table's style and update the header's "Last reconciled" line to name N41.

- [ ] **Step 4: Gates and commit**

Run `just pre-review` (exit 0) and, with TypeDB up, `just pre-review-it` (exit 0). Then:

```bash
git add docs/refactor/TYPEDB-NOTES.md docs/refactor/KNOWN-LIMITATIONS.md docs/refactor/OWED-WORK-LEDGER.md
git commit -m "docs(ledger): N41 landed"
```
