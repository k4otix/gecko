#!/usr/bin/env bash
# Frees the build artifacts Cargo never deletes, and lists the rest.
#
#   scripts/gc.sh   (or `just gc`)
#
# Every manifest or lockfile change gives each workspace crate new artifacts beside the old
# ones. This deletes this checkout's workspace artifacts of the dev profile (which tests
# share) and keeps the compiled dependencies. It leaves target/release alone: programs that
# are in use may run from there. Merged worktrees and target directories of scratch clones
# are only listed, never deleted.
set -euo pipefail
cd "$(dirname "$0")/.."

if command -v lsof >/dev/null && lsof -t target/debug/.cargo-lock target/debug/.cargo-build-lock >/dev/null 2>&1; then
  echo "gc: a cargo build is using target/debug; run this again when it is done" >&2
  exit 1
fi
cargo clean --workspace --profile dev

echo
echo "Clean worktrees whose commit is in origin/main (as last fetched):"
main_root="$(cd "$(git rev-parse --git-common-dir)/.." && pwd -P)"
git worktree list --porcelain | sed -n 's/^worktree //p' | while IFS= read -r tree; do
  [ "$tree" != "$main_root" ] && [ -d "$tree" ] || continue
  # A branch with no commit of its own yet is also in origin/main: say so by its age.
  if git -C "$tree" merge-base --is-ancestor HEAD origin/main && [ -z "$(git -C "$tree" status --porcelain)" ]; then
    printf '  %s  %s  (%s)\n' "$(du -sh "$tree" | cut -f1)" "$tree" "$(git -C "$tree" log -1 --format='last commit %cr')"
  fi
done
echo "  Check that nobody is working in one, then: git worktree remove <path>"

echo
echo "Cargo target directories under /tmp (sizes count blocks that APFS clones share):"
find /tmp/ -maxdepth 9 -type d \( -name node_modules -o -name .git \) -prune -o \
  -type d -name target -print -prune 2>/dev/null | while IFS= read -r dir; do
  [ -f "$dir/CACHEDIR.TAG" ] || [ -d "$dir/debug" ] || continue
  printf '  %s  %s\n' "$(du -sh "$dir" 2>/dev/null | cut -f1)" "$dir"
done
