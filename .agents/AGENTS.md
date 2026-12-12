# Agent Instructions for Gecko

`CLAUDE.md` at the repository root is the single source for how to build, test and lint
this workspace, and for its code conventions. Read it first; where anything here seems to
disagree with it, `CLAUDE.md` wins. The work queue and the per-item workflow are in
`docs/refactor/OWED-WORK-LEDGER.md`.

## Checks

- **`just pre-review`** runs every check CI's per-push job runs that needs no service: fmt,
  each clippy configuration, the structural guards, and every serviceless test. Each check
  is a function in `scripts/ci-checks.sh`, which CI calls too, so the list cannot drift.
- **`just pre-review-it`** adds CI's TypeDB tests. It needs a TypeDB already running on
  `localhost:1729`; never start or stop a TypeDB you did not start, and never touch the
  database named `gecko`.
- **`just pre-review-extra`** runs `cargo audit`, `cargo deny` (both use the network) and
  the candle compile check.
- Build and test with `--no-default-features`, as `CLAUDE.md` describes. A default-features
  build compiles candle, and `js-sandbox` cannot build for the host.
- CI's lint bar is `clippy -D warnings`. `clippy::pedantic` is not part of it: don't apply
  it, and don't report its lints as findings.

## Reviewers

A reviewer agent never modifies the repository. It does not run `cargo fix`, `cargo fmt`
(without `--check`), `just openapi`, `just build-guest`, or any command that writes to a
tracked file, commits, or pushes. Its only write is its review file in
`.superpowers/sdd/` (see `.agents/skills/spec-review` and `.agents/skills/code-review`).
