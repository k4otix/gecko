---
name: review-handoff
description: Use when a GECKO ledger item's design or branch is ready for the external reviewer, or when a reviewer's review-*.md file arrives in .superpowers/sdd/<item>/. Writes the handoff file and acts on the review per docs/refactor/REVIEW-HANDOFF.md.
---

# Review handoff

The protocol, file names and templates are in `docs/refactor/REVIEW-HANDOFF.md`. Read it.

## Writing a handoff (`handoff-{spec,code}-r<N>.md`)

1. Run `just pre-review` and check its exit code. For a code handoff, also
   `just pre-review-it` when a TypeDB is already up on `localhost:1729` (never start or stop
   one you did not start). Record each as pass, fail or not run, with the reason.
2. For a code handoff, run `just test-counts -p <crate>` for each touched crate and paste the
   output. Any test count quoted in a doc or ledger row must match it.
3. Fill every section of the template. Base is `git merge-base origin/main HEAD`; Head is
   `git rev-parse HEAD`, after the last commit.
4. Tell the user the file path and the command to run, e.g. `/code-review N39` in
   Antigravity.

## Acting on a review (`review-{spec,code}-r<N>.md`)

1. Check that **Head reviewed** equals `git rev-parse HEAD`. If not, the review is stale:
   say so and stop.
2. Verify each finding against the code (superpowers:receiving-code-review). Fix the ones
   that hold, each fix tested failing first. Decline the ones that don't, with the reason.
   Never fix something only to satisfy the reviewer.
3. Show the user every declined finding and every **Rulings for the user** item before
   pushing.
4. For another round, write `handoff-*-r<N+1>.md` with the **Previous round** table filled.
