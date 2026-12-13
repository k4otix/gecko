# N45: compile-cache ancestors, the guest stamp, and `KNOWN-LIMITATIONS.md` reconciliation

- Ledger row: N45 in [`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md#next-up)
- Spec review: `.superpowers/sdd/N45/` (r1 kickoff, r2 approved with two minors, folded in)
- Size: S. Three independent parts, one branch (`n45`).

## Rulings

- **R1.** The stale-guest guard is a committed input stamp checked by `scripts/ci-checks.sh`
  on every push and locally, not a PR path-diff gate (the user, 2026-12-13).
- **R2.** The stamp covers the guest's own files and the wasm, not the resolved `Cargo.lock`
  dependencies. A lockfile-only bump to a guest dependency is a documented residual (the
  user, 2026-12-13).
- **R3.** An ancestor of the cache owned by a non-root user other than the effective user is
  refused even when it grants no write bits: its owner can `chmod` it later (spec review r1,
  open question 2).
- **R4.** The cache check walks the configured path from `/` and checks each existing
  component before creating anything, so a refused path leaves nothing on disk (r1-F1).
- **R5.** The rule stays strict under a umask of `002` (Ubuntu and Fedora user-private
  groups). gecko creates its cache root without group or other write whatever the umask
  (`0o755`), so the default `~/.cache/gecko/wasmtime` passes unless `~/.cache` itself is
  group-writable; a root an older gecko created `775` is named in `KNOWN-LIMITATIONS.md` with
  the `chmod g-w` fix (the user, 2026-12-13, after the plan review).

## Part 1: the compile cache's ancestors

### Threat

The host loads the compiled guest from the cache directory without re-checking it, so whoever
can replace that directory, or any directory or symlink on the way to it, can run native code
as the user. `check_cache_dir` (`core/gecko-engine/src/sandbox/wasm_executor.rs:415-455`)
checks only the leaf, and creates a missing path (`create_private_dir`) before checking
anything, following whatever symlinks the path holds.

### The rule (Unix)

A cache path is accepted when every component from `/` to the leaf is one that only root or
the effective user can change:

- **A directory on the way** (`ancestor_verdict(mode, uid, euid)`): owned by `0` or the euid,
  and either free of `0o022` or carrying the sticky bit (`0o1000`). A sticky directory such
  as `/tmp` (`1777 root`) is accepted because no one else can rename or remove an entry in it
  that they don't own, and the next component must itself pass.
- **A symlink on the way** (`symlink_verdict(uid, euid)`): owned by `0` or the euid. Its mode
  is not checked (always `0o777` on Linux); the directory holding it has just passed, so no
  other user can replace it. Its target is walked by the same rules, from `/` for an
  absolute target or from the current directory for a relative one; a `..` in a target steps
  back to the already-verified parent. At most 40 symlinks are followed.
- **The leaf**: not a symlink, a directory, owned by the euid, and free of `0o022`, with no
  sticky exemption (as today).

This is OpenSSH's `safe_path` rule plus Linux's `protected_symlinks` rule for symlinks in
sticky directories.

### The walk

`check_cache_dir` keeps its current normalization (absolute, no `..`, not `/`, trailing `/`
and `.` dropped). Then, on Unix:

1. **Resolve** the leaf's parent from `/`, one component at a time with `lstat`, applying the
   rule above. The walk ends at the first component that does not exist, giving
   `(existing, missing)`: the canonical, verified deepest existing directory and the
   components still to create. A component that exists and is neither a directory nor a
   symlink is refused (`"<path> is not a directory"`). A `.` inside a symlink target is
   skipped. When the walk stops at a missing component and a `..` (or a root) is still
   queued behind it, as in a dangling `link -> missing/../other`, the path is refused
   (`"<path> leads through a missing directory"`): `missing` only ever holds plain names.
2. **Create** only when something is missing: when `missing` is non-empty, or when `lstat`
   of `existing/leaf` is `NotFound`, `create_private_dir(existing/missing…/leaf)` (`0o700`)
   runs, after step 1 passed. Creation happens below a verified canonical directory, through
   no symlink. A leaf that exists as a file or a symlink is not created over, so it keeps its
   own error (`"it is not a directory"`, `"it is a symlink"`).
3. **Recheck** each `missing` component with `lstat`: a directory (not a symlink) passing
   `ancestor_verdict`, so a component another process created in the race between steps 1
   and 2 cannot slip a symlink or a bad directory through. Then `lstat` the leaf by the leaf
   rule.
4. **Return** the canonical path, which goes to `CacheConfig::with_directory`. Every
   component of that path passed the rule, and no other user can change one, so wasmtime's
   later opens through it are safe.

A refusal names the first failing component and why (`"ancestor /a/b is writable by group or
others (mode 775)"`, `"ancestor /a/b is owned by uid 501"`, `"symlink /a/l is owned by uid
501"`, `"more than 40 symlinks"`), is logged, and the guest compiles in memory, as now. The
cache is best-effort, so a strict refusal costs one compile, never a run.

### Other platforms

Outside Unix the path is not canonicalized (Windows would return a `\\?\` verbatim path) and
only today's checks run: absolute, no `..`, not the root, the leaf not a symlink and a
directory. `KNOWN-LIMITATIONS.md` says so.

### Residuals (to state in `KNOWN-LIMITATIONS.md`)

- Root can replace any component.
- A layout where a parent belongs to another non-root user (an admin's `/opt/shared`, another
  user's mounted volume) is refused, and the guest compiles in memory with a warning naming
  it.
- A group-writable parent left by a `002` umask (`~/.cache`, or a cache root an older gecko
  created) is refused the same way; `chmod g-w <dir>` fixes it (R5).
- In a sticky parent, a symlink another user plants between the walk and the creation can
  redirect `create_dir_all` before the recheck refuses the path: nothing is created below a
  verified directory, but something may be created where that symlink points.
- `Cargo.lock`, a root `Cargo.toml` workspace dependency or profile change (the guest's
  `serde_json.workspace = true`), and a `rust-toolchain.toml` bump all change the guest
  without tripping the stamp (Part 2, R2).

### Tests (`wasm_executor.rs`, each watched failing first)

| Test | Pins |
|---|---|
| `a_missing_cache_under_a_group_writable_parent_is_refused_and_nothing_is_created` | R4; refusal before creation |
| `a_symlink_in_a_group_writable_parent_is_refused` | a symlink reached through an unsafe directory |
| `a_cache_under_a_sticky_world_writable_parent_is_accepted` | the sticky exemption (`chmod 1777` on a tempdir the euid owns) |
| `a_cache_path_through_a_symlink_returns_the_canonical_path` | symlink followed once; the returned path holds no symlink |
| `a_symlink_loop_in_the_cache_path_is_refused` | the 40-hop limit |
| `a_dangling_symlink_through_a_missing_directory_and_dot_dot_is_refused` | `missing` never holds `..` (r2-F2) |
| `ancestor_verdict_accepts_only_root_or_euid_and_no_group_write_unless_sticky` | table over mode, uid, euid (R3; other owners can't be built unprivileged) |
| `symlink_verdict_accepts_only_root_or_euid` | table over uid, euid |
| `a_cache_path_is_used_without_its_trailing_slash` (updated) | on Unix it expects the canonical path (`/private/var/...` on macOS) (r1-F4) |

The existing tests stay: the symlinked leaf, the group/other-writable leaf, `..`, the root,
a file (`a_file_is_not_a_cache_directory` keeps `"it is not a directory"`, r2-F1), and a
missing leaf created `0o700`.

### Files

`core/gecko-engine/src/sandbox/wasm_executor.rs`; `docs/refactor/guest-wasm.md` (cache
section); `docs/refactor/KNOWN-LIMITATIONS.md` §The sandbox guest's compile cache.

## Part 2: the guest stamp

### What is stamped

`core/gecko-engine/src/sandbox/quickjs.wasm.inputs`, committed, holds one
`<sha256>  <path>` line (the `sha256sum` format) for each of, in `LC_ALL=C` order:

- every file under `core/js-sandbox/src/`;
- `core/js-sandbox/Cargo.toml`, and `core/js-sandbox/build.rs` when present;
- `core/gecko-engine/src/sandbox/quickjs.wasm`.

The stamp cannot prove the wasm was built from those inputs (the build is not reproducible,
`guest-wasm.md` §Reproducibility scope). It proves that whoever last ran `just build-guest`
ran it on these inputs and committed that wasm.

### One script

`scripts/guest-stamp.sh` takes `--write` or `--check`, and an optional repository root
(default: the script's repository), so its test can run it on a temporary copy. It hashes with
`sha256sum`, or `shasum -a 256` where that is missing (stock macOS).

- `--write` writes the stamp. `just build-guest` calls it after copying the wasm.
- `--check` recomputes the lines and compares them with the stamp. On a difference it prints
  the added, removed or changed lines and `run \`just build-guest\` and commit quickjs.wasm and
  quickjs.wasm.inputs`, and exits 1. A missing stamp fails the same way.

### Wiring

- `scripts/ci-checks.sh`: checks `guest-stamp` (`scripts/guest-stamp.sh --check`) and
  `test-guest-stamp` (`scripts/test-guest-stamp.sh`), both in `STATIC`, so `just lint`,
  `just pre-review` and CI all run them.
- `.github/workflows/ci.yml`: one step each in the `build-and-test` job, next to
  `model-pin-decls`. No new required check.

### Tests (`scripts/test-guest-stamp.sh`, in the style of `scripts/test-model-pin-decls.sh`)

On a temporary copy of the stamped paths: a fresh `--write` then `--check` passes; an edited
`main.rs` fails naming it; an added `.rs` under `src/` fails naming it; a replaced wasm fails
naming it; a missing stamp fails. The "fails on a simulated source-only edit" in the row's
**Done when** is the second case.

### Residual (R2, written in `guest-wasm.md`)

A `Cargo.lock`-only change to a guest dependency (Dependabot's grouped minor/patch bumps)
does not trip the stamp, and the committed guest keeps the older dependency until the next
`just build-guest`. A deliberate `boa_engine` bump edits `core/js-sandbox/Cargo.toml` and
trips it.

### The first stamp

The committed `quickjs.wasm` is current: `9eb321f` is the last commit touching the guest
source or the binary. The first stamp is written from the tree as it is, with no rebuild.

### Files

`scripts/guest-stamp.sh` (new), `scripts/test-guest-stamp.sh` (new), `scripts/ci-checks.sh`,
`justfile` (`build-guest`), `.github/workflows/ci.yml`,
`core/gecko-engine/src/sandbox/quickjs.wasm.inputs` (new), `docs/refactor/guest-wasm.md`,
`CLAUDE.md` (§The WASM guest is prebuilt: commit the stamp with the wasm),
`docs/refactor/KNOWN-LIMITATIONS.md` §`mem.*` residual caveats.

## Part 3: `KNOWN-LIMITATIONS.md` reconciliation

Line numbers are at `89d7e17`. Under D-ALPHA (L105-112) a database from before a schema change
is rebuilt, never upgraded, so prose about such databases goes.

| Lines | Section | Change |
|---|---|---|
| 69-72 | Sync guard | Keep "a library caller of `sync_bundle` must apply the current schema first"; cut "a database without `retired-at` cannot retire a concept" and "`gecko run` works on a database without `retired-at`" (`run` fetches `retired-at` unconditionally, `gecko-runtime/src/ops/run.rs:364`) |
| 113-117 | Schema constraints | Cut the pre-`supersession-mode` rebuild bullet; the D-ALPHA bullet covers it |
| 152-156 | Playbook frontmatter | Cut the whole bullet: `OKF_READ_VERSION` (`core/gecko-engine/src/okf/parser.rs:169`) salts every file hash, so a parser change re-reads each file, and no current database holds a file synced before `timeout-ms`, `consumes` or `produces` were stored |
| 159-160 | Playbook frontmatter | Cut "A bundle that synced while the old parser ignored such a value no longer syncs until it is fixed." |
| 165-166 | Playbook frontmatter | Cut "A bundle that synced while such a concept was silently treated as documentation no longer syncs until the file is fixed." and "as before" |
| 316 | OKF frontmatter | Cut "The first sync after upgrading collects every orphan already there." |
| 367-368 | Semantic index files | Cut "`gecko-server` answers synchronously and serves no long-running operation …"; jobs are §`gecko-server` jobs |
| 368-372 | Semantic index files | Move the `gecko-mcp` closed-stdin sentences to §MCP memory writes |
| 385-387 | Semantic index files | The watermark is the four `belief-validity` measures (`index_watermark_read`, `core/mem-gecko/src/tql.rs:802`); drop "non-retrieval episodes"; re-time the 27 ms figure or drop it |
| 403-405 | Semantic index files | A correction reads its inherited rows and is indexed only when one is still open (`inherited_index_start`, `core/mem-gecko/src/writer/beliefs.rs:689`; `a_correction_inheriting_only_ended_rows_is_not_indexed`, `a_correction_inheriting_an_open_row_is_indexed_from_its_start`) |
| 410-417 | The sandbox guest's compile cache | Rewrite for Part 1 |
| 41-47 | `mem.*` residual caveats | Rewrite the stale-binary bullet for Part 2, with R2's residual |
| 489-491 | Bitemporal recall | Keep the rule ("a retracted belief is not returned for times before its retraction"), drop "changed" and "it used to be" |
| 716-717 | MCP memory writes | Cut "The tool name is not stored"; a run records each tool an MCP session called (`run-tool`, `core/mem-gecko/schema/mem_types.tql:40`), returned by `GET /runs/{run_id}` |
| 785-789 | Cyber claim and verdict visibility | Cut the "Existing claims are private" bullet (pre-N29-pre); L780 states the default and §Changing `[identity] actor` covers actor switches |

The implementation greps the file once more for upgrade and changelog phrasing ("before …
was", "upgrad", "used to", "no longer", "as before") and lists each further cut in the code
handoff.

## Done when

- The Part 1 tests pass, and a refused path leaves nothing on disk.
- `scripts/ci-checks.sh guest-stamp` passes on the branch, and `test-guest-stamp` shows it
  failing on a source-only edit.
- `KNOWN-LIMITATIONS.md` matches `main`: every row above applied, the ledger row moved to
  Landed with its pinning tests.
