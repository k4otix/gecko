# Review handoff

How the implementer (Claude Code) and the reviewer (Antigravity, through the
`/spec-review` and `/code-review` skills in `.agents/skills/`) pass work to each other
through files instead of the terminal. The item workflow it plugs into is in
[`OWED-WORK-LEDGER.md`](./OWED-WORK-LEDGER.md#the-workflow-for-each-item).

## The mailbox

Each ledger item has a directory, `.superpowers/sdd/<item>/` (for example
`.superpowers/sdd/N39/`), which git ignores. Files are numbered by round and never
overwritten:

| File | Written by | Read by |
|---|---|---|
| `handoff-spec-r<N>.md` | implementer | `/spec-review <item>` |
| `review-spec-r<N>.md` | reviewer | implementer |
| `handoff-code-r<N>.md` | implementer | `/code-review <item>` |
| `review-code-r<N>.md` | reviewer | implementer |

Round 1 is the first pass. Round `N+1` answers every finding of `review-*-r<N>.md`, so the
earlier rounds stay as the record of what was raised and how it was settled.

## When an item gets a spec review

Gate on the row's content, not its size column. An item gets a spec review when its ledger
row has an **Open:** clause, or the design touches a schema, an invariant in
[`INVARIANTS.md`](./INVARIANTS.md), or an S1–S5 security tier. Otherwise it goes from the
design straight to the plan, and only the code is reviewed.

## Handoff template (implementer)

```markdown
# Handoff: <item> <spec|code> r<N>

- Item: <item id>, ledger row in docs/refactor/OWED-WORK-LEDGER.md
- Branch: <branch>
- Base: <sha of main the branch is cut from>
- Head: <sha reviewed in this round>
- Design: docs/superpowers/specs/<file> | none yet (kickoff proposal below)
- Plan: docs/superpowers/plans/<file> (code reviews)

## What to review
<one paragraph; for round N+1, which commits answer which findings. A spec round 1 before
any design doc exists is a kickoff proposal: the approaches considered, the one proposed and
why, and the files it touches.>

## Gates
- `just pre-review`: pass | fail (<check>)
- `just pre-review-it`: pass | not run (<why>)
- Other: <e.g. `just build-guest`, `just openapi`, a seeded fuzz run>

## Test counts (`just test-counts <target>`)
<paste the output for each touched target>

## Rulings made
<each `Ruling:` from the SDD progress file, one line each>

## Open questions for the reviewer
<or "none">

## Deferred minors
<or "none">

## Previous round (round N+1 only)
| Finding | Outcome | Where / why |
|---|---|---|
| r1-F1 | fixed | <commit> |
| r1-F2 | declined | <reason the finding does not hold> |
| r1-F3 | needs the user's ruling | <the question> |
```

## Review template (reviewer)

```markdown
# Review: <item> <spec|code> r<N>

- Base: <sha>
- Head reviewed: <sha>
- Verdict: Approved (spec) | Ready to merge (code) | Changes needed | Needs the user's ruling

## Answers & triage
### Open questions
<each question from the handoff, answered; a choice that belongs to the user moves to
**Rulings for the user**>
### Rulings made
<each ruling: holds | does not hold (the assumption or risk that fails, with path:line)>
### Deferred minors (code reviews)
<each minor: Minor: fix in this item | Minor: defer (new ledger item) | Accept as-is, with
one line of reason>

## Findings
### r<N>-F1 [Blocking | Important | Minor: fix in this item | Minor: defer] <title>
- Where: <path:line>
- Claim: <what is wrong>
- Failure: <concrete input or state → wrong result>
- Fix: <suggested change>

## Rulings for the user
<decisions that belong to the user, not the implementer, or "none">

## Previous round (round N+1 only)
<for each earlier finding: resolved | still open (why) | decline accepted | decline disputed (why)>
```

## Rules for the implementer

- Before acting on a review, check that its **Head reviewed** is the branch's `HEAD`. If it
  is not, the review is stale: say so and ask for a new round.
- Verify each finding against the code before acting on it. A finding that does not hold is
  declined with the reason, not fixed to satisfy the reviewer.
- Show the user every *declined* and *needs ruling* row before pushing.
- A final review before merge is a fresh reviewer conversation. A resumed conversation is
  for checking fixes in round `N+1`.
