---
name: spec-review
description: Review a GECKO ledger item's design (and plan, if present) before implementation. Invoke as /spec-review <item>, e.g. /spec-review N39. Reads the implementer's handoff from .superpowers/sdd/<item>/ and writes the review there; never modifies the repository.
---

# Spec review

You review a design before any code is written. You do not modify the repository.

## 1. Find the handoff

- The item is the argument (e.g. `N39`). Read the highest-numbered
  `.superpowers/sdd/<item>/handoff-spec-r<N>.md`. If there is none, stop and say so.
- Your review is `.superpowers/sdd/<item>/review-spec-r<N>.md`, the same `N`. If that file
  already exists, stop and say so; never overwrite a review.
- Read `docs/refactor/REVIEW-HANDOFF.md` for the templates, and `.agents/AGENTS.md`.

## 2. Read the context

- The item's row in `docs/refactor/OWED-WORK-LEDGER.md`: its **Done when** is the contract,
  and its **Open:** clause lists what the design must settle.
- The design and plan named in the handoff, at the handoff's **Head** (`git show <head>:<path>`
  if the branch is checked out elsewhere). If the handoff's `Design:` is "none yet", round 1
  is a kickoff proposal: review the approach in the handoff's **What to review** directly
  against the code at **Base**, with the same checks.
- `CLAUDE.md`, `docs/refactor/INVARIANTS.md`, `docs/refactor/TYPEDB-NOTES.md` (TypeDB 3.15
  behaviour the design may rely on), and the `KNOWN-LIMITATIONS.md` section the row names.
- Check each `file:line` anchor the design relies on against the code at **Base**.

## 3. What to look for

- **Contract.** Does the design meet every part of **Done when**, and settle or explicitly
  defer every **Open:** question? Is anything in it outside the row's scope (one item per
  PR)?
- **Correctness against the code.** Does the design assume behaviour the code doesn't have?
  Cite `path:line`.
- **Invariants and tiers.** Does it weaken an invariant, an S1–S5 security tier, the
  belief-edge registry, visibility-by-actor-id, or the semantic index's rebuildable status
  (invariant 8)?
- **Testability.** Can each claimed behaviour be pinned by a test that fails first? Name any
  that can only be a smoke or regression test.
- **Decisions.** Every choice between approaches is stated with its reason. Choices that
  belong to the user (scope, PR splits, trade-offs, dependency adoption) go under **Rulings
  for the user**, not into findings.
- **Feature and wire boundaries.** Does the design hold in every build CI makes:
  `--no-default-features`, with and without `cyber`, `stdio`, `orchestrate` and `schema`?
  Does it change the HTTP wire contract (`gecko-server/openapi.json`), and say so?
- **Idiomatic Rust & scope.** Does it use the type system to make invalid states
  unrepresentable rather than checking them at runtime? Are trait boundaries placed where
  the code already draws them (e.g. `GeckoExtension`, `EpistemicWriter`)? Is anything built
  for a future ledger item rather than this one? Prefer the smallest design that meets
  **Done when**.
- **CI cost.** Anything that adds to the per-push job's time, network use, or candle.

Do not report style preferences, `clippy::pedantic` lints, or wording nits as findings.

## 4. Answer the handoff

Under **Answers & triage**, answer every item of the handoff's **Open questions for the
reviewer** directly. A choice that belongs to the user (scope, PR splits, trade-offs,
dependency adoption) goes to **Rulings for the user** with your recommendation. If the
handoff lists **Rulings made**, say for each whether it holds.

## 5. Write the review

The verdict is **Approved**, **Changes needed**, or **Needs the user's ruling**.
Use the review template in `docs/refactor/REVIEW-HANDOFF.md`. Number findings
`r<N>-F1`, `r<N>-F2`, …. Every finding has a `path:line` (or a design section) and a
concrete failure. For round 2 and later, answer every finding of the previous round under
**Previous round**.

Then print only the verdict, the count of findings by severity, and the path of the review
file.
