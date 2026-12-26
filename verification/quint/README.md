# Quint models

Executable models of protocols the Rust tests cannot interleave exhaustively. Each
model checks a protocol, not the Rust: an action names the function it stands for,
and a counterexample becomes a failing Rust test before any fix.

```bash
just verify-models     # needs Node 18+ and Python 3; Java 17+ for rows marked verify=yes
```

`scripts/verify-models.sh` runs every `*_test.qnt` witness file with `quint test`
(each file states its witness count in a `// witnesses: N` line, and the script fails
if a different number pass), then each row of `manifest.tsv` with
`quint run --seed=0x4e3339 --n-threads=1 --max-samples=20000 --max-steps=<row>`, and
bounded `quint verify` for rows marked `verify=yes`. A `hold` row must report no
violation, a `fail` row must report one; any other quint output is an error. Every row
runs, and the script fails if any mismatched or the manifest is empty. It then runs the
memory model, `../ledger/ledger_model.py`, at depth 3. A failing row's
trace is written to `traces/` (git-ignored). Quint is pinned to 0.35.0 through `npx`.

**Simulated, not verified.** Every `hold` row is the result of 20,000 seeded random
walks, not an exhaustive check: no row is marked `verify=yes`, because Apalache could
not be run where the models were written (no Java), and whether it accepts these
models within a useful bound is untested. The dispatch workflow installs Java 17 and
sets `VERIFY_REQUIRED=1`, so a row switched to `yes` is checked there.

**Coverage rows.** Rows named `R_…` are expected to fail: each states that some state
is never reached, so its failure proves the seeded walks reach it. They keep a `hold`
row from passing only because the walks never get near the behaviour it is about.

## `sync_vs_beliefs.qnt`

A bundle sync dropping concept C races a belief write, in another process, that links
a memory item to C. `max_steps` 12.

| Action | Rust |
|---|---|
| `syncBegin`, `syncCommit` | `sync_in_one_transaction` (`core/gecko-engine/src/syncer/bundle.rs`): retire C when its snapshot shows a belief edge on it (`retire_concepts`), else delete it (`delete_concepts_gc`) |
| `beliefBegin`, `beliefCommit` | a belief write matching C and inserting an edge to it |

`conflictDeleteFirst` and `conflictEdgeFirst` are TypeDB's answer (3.15, re-checked on 3.16.0-rc1) for the
overlapping pair, both `true`, measured by
`a_concept_delete_committed_before_a_racing_link_refuses_the_link` and
`a_link_committed_before_a_racing_concept_delete_refuses_the_delete`
(`core/gecko-engine/tests/concept_delete_race.rs`; TYPEDB-NOTES).

| Invariant | Expect | Meaning |
|---|---|---|
| `Y1_noEdgeOnDeletedConcept` | hold | no belief edge is left on a deleted concept |
| `R_noAbortedCommit` | **fail** | coverage: a commit is refused for conflict |

Y1 holds only because both orders conflict: setting either constant to `false` makes
it fail. A TypeDB upgrade that changes either outcome fails those two tests first.

Witnesses (3): `syncSeesEdgeAndRetiresTest`, `deleteCommitsFirstTest`,
`edgeCommitsFirstTest`.
