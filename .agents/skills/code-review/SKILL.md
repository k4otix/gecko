---
name: code-review
description: Review a GECKO ledger item's branch before merge. Invoke as /code-review <item>, e.g. /code-review N39. Reads the implementer's handoff from .superpowers/sdd/<item>/ and writes the review there; never modifies the repository.
---

# Code review

You review an item's branch. You do not modify the repository: no `cargo fix`, no
`cargo fmt` without `--check`, no `just openapi` or `just build-guest`, no commits.

## 1. Find the handoff

- The item is the argument (e.g. `N39`). Read the highest-numbered
  `.superpowers/sdd/<item>/handoff-code-r<N>.md`. If there is none, stop and say so.
- Your review is `.superpowers/sdd/<item>/review-code-r<N>.md`, the same `N`. If that file
  already exists, stop and say so; never overwrite a review.
- Read `docs/refactor/REVIEW-HANDOFF.md` for the templates, and `.agents/AGENTS.md`.

## 2. Read the change

- The diff is `git diff <Base>...<Head>` from the handoff. Round 2 and later: read
  `git diff <previous round's Head>..<Head>` first, then check each earlier finding.
- The design and plan the handoff names, and the item's row in
  `docs/refactor/OWED-WORK-LEDGER.md`.
- `CLAUDE.md`, especially **Code-quality conventions**.

The handoff's **Gates** section says which checks the implementer ran. Don't spend the
review re-running fmt or clippy; if a gate shows "not run", say whether the change needs it.

## 3. What to look for, in order

1. **Correctness.** Logic errors, wrong error handling, a stream loop that drops
   `Some(Err(_))`, a lock held across `.await`, blocking work in an `async fn`, lock
   poisoning handled with `.unwrap()` on a best-effort or `Drop` path.
2. **Untrusted input and security.** Guest-supplied lengths capped before allocating; S3
   scope checked before anything else; TQL parameterized; visibility checked by actor id
   without an `agent` node; nothing written before a refusal.
3. **Never fabricating success.** Missing or invalid input returns an error rather than a
   default; a committed write is never reported as an error; counts named as attempted are
   not relabelled as created.
4. **Idiomatic Rust.** Types that make invalid states unrepresentable instead of runtime
   checks; no `panic!`, `unwrap`, `expect` or slice indexing on a path untrusted or runtime
   input can reach in non-test code; errors propagated with `?` and typed errors rather
   than stringified early; no needless `clone`s or allocations on hot paths; lifetimes no
   more complex than the borrow needs. This is about correctness and clarity, not
   `clippy::pedantic`.
5. **Tests.** Each new behaviour has a test that would fail without the change. Say which
   tests could not fail (a mutation that leaves them green) and how to make them falsifiable.
   Flag a test or oracle that restates the code under test, or calls the same function or
   helper it is checking, as its own oracle; and error or edge branches that no test reaches.
6. **Contract and docs.** The ledger row's **Done when** is met. Counts quoted in docs or the
   ledger match the handoff's `just test-counts` output. `gecko-server/openapi.json` is
   committed with any route or wire-type change; `quickjs.wasm` with any
   `core/js-sandbox/src/main.rs` change; `CLAUDE.md` with any change that makes it wrong.
   Comments are greenfield (no plan tags or changelog phrasing).
7. **Scope.** Changes outside the item, and drive-by edits to ratified or historical
   documents or frozen fixtures.

Do not report `clippy::pedantic` lints or style preferences. Grade severity by what a person
using the software would get: **Blocking** (wrong result, data loss, security hole),
**Important** (a real bug in a less common path, or a test that cannot fail), **Minor: fix in
this item**, **Minor: defer**.

## 4. Answer the handoff

Under **Answers & triage** in the review:

- **Open questions for the reviewer:** answer every one. A choice that belongs to the user
  goes to **Rulings for the user** with your recommendation.
- **Rulings made:** audit each against the code. Flag any whose stated risk or assumption
  does not hold, with `path:line`.
- **Deferred minors:** triage every one as **Minor: fix in this item**, **Minor: defer (new
  ledger item)**, or **Accept as-is**. Default to fix in this item unless the fix is large
  enough to need its own ledger row.

## 5. Write the review

The verdict is **Ready to merge**, **Changes needed**, or **Needs the user's ruling**.
Use the review template in `docs/refactor/REVIEW-HANDOFF.md`. Number findings
`r<N>-F1`, `r<N>-F2`, …, each with `path:line`, the claim, a concrete failure scenario and a
suggested fix. For round 2 and later, answer every row of the handoff's **Previous round**
table: a decline you accept, and a decline you dispute with the reason.

Then print only the verdict, the count of findings by severity, and the path of the review
file.
