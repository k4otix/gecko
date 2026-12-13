# N45: compile-cache ancestors, guest stamp, KNOWN-LIMITATIONS reconciliation — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The host trusts a compile-cache path only when no one but root or the user can change any component of it; CI fails when `quickjs.wasm` is stale against its sources; `KNOWN-LIMITATIONS.md` matches `main`.

**Architecture:** The cache check moves to its own module, `core/gecko-engine/src/sandbox/cache_dir.rs`, and on Unix walks the path from `/` with `lstat`, verifying each directory and symlink before creating anything and returning the canonical path. gecko-runtime creates its cache root `0o755` whatever the umask. A POSIX `scripts/guest-stamp.sh` writes and checks a committed hash list of the guest's inputs and the wasm; `ci-checks.sh` runs it in `STATIC`. The doc pass is edits to `KNOWN-LIMITATIONS.md`.

**Tech Stack:** Rust (std, `libc`), POSIX `sh`, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-13-n45-cache-ancestors-guest-stamp-design.md` (spec review approved at r2; `.superpowers/sdd/N45/`). Deviation recorded for the code handoff: the spec's §Tests and §Files name `wasm_executor.rs`; the code and its tests move to `sandbox/cache_dir.rs` (Task 1).

## Global Constraints

- Canonicalization and the ancestor walk are `#[cfg(unix)]` only; other platforms keep today's checks.
- A directory on the way passes when owned by `0` or the euid and either `mode & 0o022 == 0` or `mode & 0o1000 != 0`.
- A symlink on the way passes when owned by `0` or the euid; its mode is never checked.
- The leaf: not a symlink, a directory, owned by the euid, `mode & 0o022 == 0`, no sticky exemption. Leaf error strings stay exactly: `"it is a symlink"`, `"it is not a directory"`, `"it is not owned by the effective user"`, `"it is writable by group or others (mode {:o})"`.
- At most 40 symlinks are followed (`MAX_CACHE_SYMLINKS = 40`). `..` at `/` stays at `/`.
- A refused path creates nothing below a verified directory.
- R5: the rule stays strict under umask `002`; gecko creates its cache root `0o755`.
- The stamp excludes `Cargo.lock` (R2).
- Comments and test names are greenfield (CLAUDE.md §Code-quality conventions): no `N45`, no "now", "no longer", "used to".
- `just lint` before every commit, exit code checked directly. Stage named paths only, never `git add -A <dir>`. zsh does not word-split an unquoted `$VAR`.
- `docs/refactor/LEDGER-HISTORY.md`, ratified docs and landed design docs are never edited.

## Review Focus

1. A cache under macOS's `/var` or `/tmp` (root-owned symlinks to `/private/...`) must be accepted, or every Mac compiles in memory → `a_cache_under_the_system_temp_dir_is_accepted` (Task 2).
2. A relative symlink target with `..`, including one that climbs above `/`, must resolve without a panic → `a_relative_symlink_with_dot_dot_is_followed`, `a_symlink_climbing_above_the_root_stays_at_the_root` (Task 2).
3. The configured test cache (`GECKO_WASMTIME_CACHE_DIR`, `target/wasmtime-cache` via `.cargo/config.toml`) must still be accepted, or the suite silently compiles per process → `the_configured_test_cache_is_accepted` (Task 2).
4. A refusal must name the component that failed, so the user can fix the warning → every refusal test in Task 2 asserts the path appears in the message.
5. On a umask-`002` machine gecko's own cache root must not make the default cache refuse → `the_cache_root_is_created_without_group_write_under_umask_002` (Task 3).

---

### Task 0: Commit the queued ledger rows, the design, the plan, and the CLAUDE.md split

**Files:** `docs/refactor/OWED-WORK-LEDGER.md` (the N45–N54 queue, already in the working tree), the spec, this plan, `CLAUDE.md`, `gecko-server/CLAUDE.md` (new).

- [ ] **Step 1:** `just lint`; expect exit 0.
- [ ] **Step 2: Commit, three commits, named paths** (each message ends with the session's `Co-Authored-By` line)

```bash
git add docs/refactor/OWED-WORK-LEDGER.md
git commit -m "docs(ledger): queue N45–N54 from the KNOWN-LIMITATIONS audit"
git add docs/superpowers/specs/2026-12-13-n45-cache-ancestors-guest-stamp-design.md docs/superpowers/plans/2026-12-13-n45-cache-ancestors-guest-stamp.md
git commit -m "docs(n45): design and plan"
git add CLAUDE.md gecko-server/CLAUDE.md
git commit -m "docs: gecko-server guidance moves to gecko-server/CLAUDE.md"
```

### Task 1: Move the cache check to `sandbox/cache_dir.rs` (no behavior change)

**Files:**
- Create: `core/gecko-engine/src/sandbox/cache_dir.rs`
- Modify: `core/gecko-engine/src/sandbox/mod.rs` (add `mod cache_dir;`), `core/gecko-engine/src/sandbox/wasm_executor.rs` (remove `check_cache_dir`, `create_private_dir` and the tests that call only them; `open_cache` calls `cache_dir::check_cache_dir` and its doc link becomes [`cache_dir::check_cache_dir`]; drop the `Component` import if it is left unused)

**Interfaces:**
- Produces: `pub(super) fn check_cache_dir(dir: &Path) -> Result<PathBuf, String>`, `pub(super) fn create_private_dir(dir: &Path) -> std::io::Result<()>` in `sandbox::cache_dir`. Tests that build an executor (`a_compile_fills_its_cache_directory`, `an_unusable_cache_directory_compiles_in_memory`) stay in `wasm_executor.rs`.

- [ ] **Step 1:** Record `cargo nextest run -p gecko-engine --no-default-features --lib sandbox::` pass count. Move the two functions, their doc comments and their tests; nothing else changes.
- [ ] **Step 2:** Same command — same pass count.
- [ ] **Step 3:** `just lint`, then commit `refactor(sandbox): the compile-cache check gets its own module`.

### Task 2: Walk the cache path from `/` (Part 1)

**Files:**
- Modify: `core/gecko-engine/src/sandbox/cache_dir.rs`
- Modify: `docs/refactor/guest-wasm.md:86-91` (the cache paragraph), `docs/refactor/KNOWN-LIMITATIONS.md:410-417` (§The sandbox guest's compile cache)

**Interfaces:**
- Consumes: Task 1's module.
- Produces (all `#[cfg(unix)]` except the first):
  - `pub(super) fn check_cache_dir(dir: &Path) -> Result<PathBuf, String>` — on Unix returns the canonical path.
  - `const MAX_CACHE_SYMLINKS: usize = 40;`
  - `fn ancestor_verdict(mode: u32, uid: u32, euid: u32) -> Result<(), String>` — `Err(format!("is owned by uid {uid}"))` or `Err(format!("is writable by group or others (mode {:o})", mode & 0o777))`.
  - `fn symlink_verdict(uid: u32, euid: u32) -> Result<(), String>` — `Err(format!("is owned by uid {uid}"))`.
  - `fn resolve_existing(parent: &Path, euid: u32) -> Result<(PathBuf, Vec<OsString>), String>` — `(existing, missing)`.

- [ ] **Step 1: Verdict tests against stubs.** Add `ancestor_verdict` and `symlink_verdict` with the signatures above and bodies `Ok(())`, and their table tests:

```rust
#[cfg(unix)] #[test]
fn ancestor_verdict_accepts_only_root_or_euid_and_no_group_write_unless_sticky() {
    let me = 501;
    for (mode, uid, ok) in [
        (0o755, 0, true), (0o755, me, true), (0o700, me, true),
        (0o1777, 0, true), (0o1775, me, true),
        (0o775, me, false), (0o757, 0, false), (0o777, 0, false),
        (0o755, 777, false), (0o700, 777, false), (0o1777, 777, false),
    ] {
        assert_eq!(ancestor_verdict(mode, uid, me).is_ok(), ok, "mode {mode:o} uid {uid}");
    }
}

#[cfg(unix)] #[test]
fn symlink_verdict_accepts_only_root_or_euid() {
    assert!(symlink_verdict(0, 501).is_ok());
    assert!(symlink_verdict(501, 501).is_ok());
    assert_eq!(symlink_verdict(777, 501).unwrap_err(), "is owned by uid 777");
}
```

`cargo nextest run -p gecko-engine --no-default-features --lib cache_dir::` — both fail. Implement the two verdicts; both pass.

- [ ] **Step 2: Walk tests** (`euid` from `libc::geteuid()`; tempdirs via `tempfile`; a test writing outside a tempdir removes its directory with a drop guard so a failed assertion leaks nothing). Each refusal test asserts the named path is in the message.

```text
// fail first: today's check creates the path or accepts it
a_missing_cache_under_a_group_writable_parent_is_refused_and_nothing_is_created
    parent chmod 0o775; dir = parent/sub/wasmtime → err contains canonical parent path and
    "writable by group or others"; !parent.join("sub").exists()
a_symlink_in_a_group_writable_parent_is_refused
    bad (chmod 0o775) holds link -> <t>/good; <t>/good/wasmtime exists (0o700, the euid's);
    dir = bad/link/wasmtime → err contains canonical bad path and "writable by group or others"
    (today's check accepts it: only the leaf is examined, through the link)
a_cache_path_through_a_symlink_returns_the_canonical_path
    <t>/real 0o700, <t>/link -> <t>/real; dir = <t>/link/wasmtime
    → Ok(canonicalize(<t>/real).join("wasmtime")); no component of it is a symlink
a_relative_symlink_with_dot_dot_is_followed
    <t>/a/link -> ../real; dir = <t>/a/link/wasmtime → Ok(canonicalize(<t>/real).join("wasmtime"))
a_symlink_climbing_above_the_root_stays_at_the_root
    <t>/link -> "../" × (components of canonical <t> + 3) + canonical(<t>/real) without its leading "/"
    → Ok(canonicalize(<t>/real).join("wasmtime"))
a_symlink_loop_in_the_cache_path_is_refused
    <t>/x -> <t>/y, <t>/y -> <t>/x; dir = <t>/x/wasmtime → err contains "more than 40 symlinks"
a_dangling_symlink_through_a_missing_directory_and_dot_dot_is_refused
    <t>/link -> <t>/missing/../other; dir = <t>/link/wasmtime
    → err contains "leads through a missing directory"; !<t>/missing.exists(); !<t>/other.exists()
a_cache_path_is_used_without_its_trailing_slash   (updated)
    on Unix expects canonicalize(root).join("cache") — fails on macOS today

// regression guards: pass before and after; labelled so in a comment
a_cache_under_a_sticky_world_writable_parent_is_accepted
    parent (the euid's) chmod 0o1777; dir = parent/wasmtime → Ok(p), p.is_dir()
a_cache_under_the_system_temp_dir_is_accepted
    dir = /tmp/gecko-cache-probe-<uuid> → Ok(p); on macOS p starts with "/private/tmp"
the_configured_test_cache_is_accepted
    dir = env GECKO_WASMTIME_CACHE_DIR (set by .cargo/config.toml) → Ok(_); if a parent is
    group-writable the test prints the refusal and returns (a checkout under umask 002, R5)
```

`a_symlink_in_a_group_writable_parent_is_refused` pins the r1-F1 redirection: an existing, valid cache reached through a link in an unsafe directory is refused, never canonicalized and accepted. `symlink_verdict` is reached through the walk only by symlinks the euid or root owns (`a_cache_path_through_a_symlink…`, the macOS temp test); a symlink another user owns can't be built unprivileged, so the table test is its only refusal pin. `a_file_is_not_a_cache_directory` and `a_symlinked_cache_directory_is_refused` keep their exact strings.

Run `cargo nextest run -p gecko-engine --no-default-features --lib cache_dir::` — the "fail first" group fails, the regression group passes.

- [ ] **Step 3: Implement.** `check_cache_dir` keeps its normalization, then on Unix:

```text
(existing, missing) = resolve_existing(dir.parent(), euid)?
leaf = existing ⊕ missing ⊕ dir.file_name()
if !missing.is_empty() || lstat(leaf) is NotFound: create_private_dir(leaf)  -- map_err "cannot create it: {e}"
for each prefix existing ⊕ missing[..=i]: lstat → must be a dir (not a symlink) and pass ancestor_verdict
leaf checks as today (lstat; symlink / not dir / uid / 0o022)
Ok(leaf)
```

`resolve_existing`:

```text
cur = "/"; lstat("/") must pass ancestor_verdict
queue = parent's components after RootDir; hops = 0
while let Some(c) = queue.pop_front():
    CurDir    → continue
    ParentDir → cur = cur.parent().unwrap_or("/"); continue     (cur is canonical and verified)
    RootDir   → cur = "/"; continue
    Normal(name):
      next = cur/name
      match lstat(next):
        NotFound → if queue holds a ParentDir or RootDir: Err("{next} leads through a missing directory")
                   else return (cur, [name] + the remaining Normal names, CurDir skipped)
        Err(e)   → Err("cannot read {next}: {e}")
        symlink  → symlink_verdict(uid, euid) else Err("symlink {next} {why}")
                   hops += 1; hops > MAX_CACHE_SYMLINKS → Err("more than 40 symlinks")
                   target = read_link(next) else Err("cannot read {next}: {e}")
                   push target's components on the FRONT of the queue (an absolute target starts with RootDir)
        dir      → ancestor_verdict(mode, uid, euid) else Err("ancestor {next} {why}"); cur = next
        other    → Err("{next} is not a directory")
return (cur, [])
```

Outside Unix `check_cache_dir` keeps today's body. Doc comment: one paragraph with the rule from the spec §The rule.

- [ ] **Step 4:** Same command — all pass. Then `cargo nextest run -p gecko-engine --no-default-features` — all pass.
- [ ] **Step 5: Docs.** `guest-wasm.md`: replace "Only the directory itself is checked, not its parents: keep it under a directory only you can write to." with the walk rule (each component from `/`: directories owned by root or you and not group/other-writable unless sticky; symlinks owned by root or you, at most 40; checked before anything is created; the resolved path is the one used). `KNOWN-LIMITATIONS.md` §compile cache: the rule, then every residual in the spec's §Residuals except the stamp one.
- [ ] **Step 6:** `just lint`; commit `feat(sandbox): the compile cache is trusted only when no one else can change a component of its path`.

### Task 3: gecko creates its cache root without group write (R5)

**Files:**
- Modify: `gecko-runtime/src/config/paths.rs` (new helper; the `create_dir_all` at :162), the cache-root creation sites in `gecko-runtime/src/orchestrator.rs` (:290, :349, :837, :995) and any other non-test `create_dir_all` under the cache root found by `grep -rn "create_dir_all" gecko-runtime/src core/gecko-semantic-index/src | grep -v test` (record each in the handoff)
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` §compile cache (the `chmod g-w` line, if Task 2 has not already written it)
- Create: `gecko-runtime/tests/cache_root_umask_test.rs`

**Interfaces:**
- Produces: `#[doc(hidden)] pub fn ensure_cache_root(root: &Path) -> std::io::Result<()>` in `gecko-runtime/src/config/paths.rs`, re-exported from `gecko_runtime::config` (hidden, for the integration test): `DirBuilder::new().recursive(true)` with, on Unix, `DirBuilderExt::mode(0o755)`, the pattern of `create_private_dir` in `core/gecko-engine/src/sandbox/cache_dir.rs`. The mode is set at `mkdir` and the umask only clears bits, so umask `002` gives `0o755` and a stricter `077` still gives `0o700`; an existing directory is left as it is.

- [ ] **Step 1: Failing test** in its own integration binary, `gecko-runtime/tests/cache_root_umask_test.rs`, holding only this test (`#[cfg(unix)]`). Changing the umask is process-wide and `just test` runs a crate's lib tests concurrently in one process, so the test must not live in `src/`; a binary with one test shares its process with nothing.

```rust
#[cfg(unix)]
#[test]
fn the_cache_root_is_created_without_group_write_under_umask_002() {
    use std::os::unix::fs::PermissionsExt;
    unsafe { libc::umask(0o002) };
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("a").join("gecko");
    gecko_runtime::config::ensure_cache_root(&root).unwrap();
    for d in [t.path().join("a"), root] {
        assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o755, "{}", d.display());
    }
}
```

Stub `ensure_cache_root` as `std::fs::create_dir_all(root)`; run `cargo nextest run -p gecko-runtime --no-default-features --test cache_root_umask_test` — fails (`0o775`).
- [ ] **Step 2:** Implement; the test passes. Each creation site under the cache root calls `ensure_cache_root(<cache root>)` before its own `create_dir_all`. `libc` is already a `gecko-runtime` dependency; add `tempfile` to its dev-dependencies if missing.
- [ ] **Step 3:** `cargo nextest run -p gecko-runtime --no-default-features --lib --test cache_root_umask_test` — all pass. `just lint`; commit `fix(runtime): the cache root is created without group write whatever the umask`.

### Task 4: The guest stamp (Part 2)

**Files:**
- Create: `scripts/guest-stamp.sh`, `scripts/test-guest-stamp.sh`, `core/gecko-engine/src/sandbox/quickjs.wasm.inputs` (generated)
- Modify: `scripts/ci-checks.sh` (two functions; append `guest-stamp test-guest-stamp` to `STATIC` after `model-pin-decls`), `justfile` (`build-guest`: run `sh scripts/guest-stamp.sh --write` after the `cp`; the echo names both files), `.github/workflows/ci.yml` (two steps after "Model pin extraction" in `build-and-test`), `docs/refactor/guest-wasm.md` (rebuild steps: commit the stamp; §Reproducibility scope: what the stamp proves and its residual — `Cargo.lock`, root `Cargo.toml` workspace dependencies and profiles, `rust-toolchain.toml`), `CLAUDE.md` (§The WASM guest is prebuilt: "commit the regenerated `quickjs.wasm` and `quickjs.wasm.inputs`; `scripts/ci-checks.sh guest-stamp` fails when they don't match the guest's sources"), `docs/refactor/KNOWN-LIMITATIONS.md:41-47` (the stale-binary bullet: the stamp catches a source edit without a rebuild; the residual above is not caught)

**Interfaces:**
- Produces: `scripts/guest-stamp.sh --write|--check [ROOT]` — exit 0 on match / after writing; exit 1 with the `diff -u` of stamp vs computed and the line `run \`just build-guest\` and commit quickjs.wasm and quickjs.wasm.inputs`; a missing stamp exits 1 with `no stamp at <path>` and the same line; exit 2 on bad usage. ROOT defaults to the script's repository; the script `cd`s into ROOT.
- File list: when ROOT is a git work tree, `git ls-files -co --exclude-standard -- core/js-sandbox/src` (tracked and untracked, never ignored); otherwise `find core/js-sandbox/src -type f`. Plus `core/js-sandbox/Cargo.toml`, `core/js-sandbox/build.rs` if present, and `core/gecko-engine/src/sandbox/quickjs.wasm`. The whole list is sorted with `LC_ALL=C sort` once.
- Lines: `<sha256>  <relative path>` from `sha256sum`, else `shasum -a 256` (identical format). The computed list goes to a `mktemp` file removed by a trap (POSIX `sh` has no process substitution). The comparison is `if ! diff -u "$stamp" "$tmp"; then …; exit 1; fi` so `set -e` cannot skip the hint.
- `ci-checks.sh`: `guest-stamp() { sh scripts/guest-stamp.sh --check; }`, `test-guest-stamp() { sh scripts/test-guest-stamp.sh; }`.

- [ ] **Step 1: Failing test script** in the style of `scripts/test-model-pin-decls.sh` (`set -eu`, `TMP=$(mktemp -d)`, trap cleanup, `ok`/`FAIL` lines, exit 1 if any failed). A `fresh <case>` helper copies `core/js-sandbox/src`, `core/js-sandbox/Cargo.toml` and `core/gecko-engine/src/sandbox/quickjs.wasm` into `$TMP/<case>/` keeping those repo-relative paths (no `.git`, so the `find` branch runs) and runs `--write` there. Cases, each on a fresh copy:

| Case | Mutation | Expect |
|---|---|---|
| `unchanged` | none | `--check` exit 0 |
| `edited-source` | append a line to `main.rs` | exit 1, output contains `core/js-sandbox/src/main.rs` and `just build-guest` |
| `added-file` | create `src/extra.rs` | exit 1, output contains `src/extra.rs` |
| `removed-file` | add `src/extra.rs`, `--write`, then delete it | exit 1, output contains `src/extra.rs` |
| `replaced-wasm` | append a byte to `quickjs.wasm` | exit 1, output contains `quickjs.wasm` |
| `manifest` | append a line to `Cargo.toml` | exit 1, output contains `core/js-sandbox/Cargo.toml` |
| `missing-stamp` | delete the stamp | exit 1, output contains `no stamp` |
| `ignored-file` | `git init -q` in the copy, add `.gitignore` with `*.swp`, `--write`, then create `src/x.swp` | `--check` exit 0 |

- [ ] **Step 2:** `sh scripts/test-guest-stamp.sh` — fails (no `guest-stamp.sh`).
- [ ] **Step 3:** Write `scripts/guest-stamp.sh` per the Interfaces block.
- [ ] **Step 4:** `sh scripts/test-guest-stamp.sh` — every case `ok`, exit 0.
- [ ] **Step 5:** Wire `ci-checks.sh`, `justfile`, `ci.yml`; update the three docs and `CLAUDE.md`. `scripts/ci-checks.sh list` shows both checks.
- [ ] **Step 6:** `sh scripts/guest-stamp.sh --write` in the repository (the committed wasm is current: `9eb321f` is the last commit touching guest source or binary), then `scripts/ci-checks.sh guest-stamp test-guest-stamp` — exit 0.
- [ ] **Step 7:** `just lint` (it runs both); commit `ci: a committed stamp ties quickjs.wasm to the guest's sources` with every file above.

### Task 5: `KNOWN-LIMITATIONS.md` reconciliation (Part 3)

**Files:** `docs/refactor/KNOWN-LIMITATIONS.md`

- [ ] **Step 1:** Apply every row of the spec's §Part 3 table except 41-47 and 410-417 (Tasks 2–4). Line numbers there are at `89d7e17`; find each passage by its text. For 385-387, look for a current watermark timing in `docs/refactor/TYPEDB-NOTES.md`; if none matches the four-measure read, drop the "27 ms" figure.
- [ ] **Step 2:** Sweep: `grep -n -i -E "upgrad|used to|no longer|as before|before .* was (stored|written)|it used|after upgrading" docs/refactor/KNOWN-LIMITATIONS.md`. Cut a hit that describes a database or behavior from before D-ALPHA; rephrase one that states a live rule in changelog wording. Record each edit (line, before → after) for the code handoff.
- [ ] **Step 3:** Check each claim the new text makes about code against the cited file (`run.rs:364`, `tql.rs:802`, `beliefs.rs:689`, `mem_types.tql:40`, `parser.rs:169`).
- [ ] **Step 4:** `just lint`; commit `docs(known-limitations): match main`.

### Task 6: Close the ledger row and hand off the code

**Files:** `docs/refactor/OWED-WORK-LEDGER.md`; `.superpowers/sdd/N45/handoff-code-r1.md`

- [ ] **Step 1:** `just test-counts -p gecko-engine` and `just test-counts -p gecko-runtime`; quote the counts from that output only.
- [ ] **Step 2:** Move N45 from Next up to Landed since the review: the design doc, rulings R1–R5, and the pinning tests (Task 2's and Task 3's test names, `scripts/test-guest-stamp.sh`'s cases, the `guest-stamp` check). Update the header's "Last reconciled" line. Commit `docs(ledger): N45 landed`.
- [ ] **Step 3:** `just pre-review` — exit 0. `just pre-review-it` if a TypeDB is already up on `localhost:1729` (never start or stop one this session did not start); otherwise record "not run" and why.
- [ ] **Step 4:** Write `.superpowers/sdd/N45/handoff-code-r1.md` with the review-handoff skill: both gates, the test counts, R1–R5, the Task 1 deviation, the creation sites Task 3 changed, and Task 5's sweep edits.
