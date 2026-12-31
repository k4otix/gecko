#!/usr/bin/env bash
# Makes a worktree whose first build does not compile the dependencies.
#
#   scripts/new-worktree.sh <name> [<base>]   (or `just worktree <name> [<base>]`)
#
# Adds .worktrees/<name> on a new branch <name> from <base> (origin/main by default), and
# gives it a copy-on-write copy of the main checkout's dev artifacts, less those of the
# workspace's own crates. The copy takes almost no disk until a build changes it.
set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  echo "usage: $0 <name> [<base>]" >&2
  exit 2
fi
cd "$(dirname "$0")/.."
main_root="$(cd "$(git rev-parse --git-common-dir)/.." && pwd -P)"
tree="$main_root/.worktrees/$1"
source="$main_root/target/debug"

git worktree add -b "$1" "$tree" "${2:-origin/main}"

if [ ! -d "$source" ]; then
  echo "no $source to copy: the first build compiles everything"
  exit 0
fi
# A build in progress would be copied half-written.
if command -v lsof >/dev/null && lsof -t "$source/.cargo-lock" "$source/.cargo-build-lock" >/dev/null 2>&1; then
  echo "a cargo build is using $source: not copied, so the first build compiles everything"
  exit 0
fi
case "$(uname -s)" in
  Darwin) clone=(/bin/cp -Rc) ;;
  *) clone=(cp -R --reflink=always) ;;
esac
mkdir -p "$tree/target/debug"
for entry in "$source"/* "$source"/.fingerprint; do
  if [ ! -e "$entry" ] || [ "$(basename "$entry")" = incremental ]; then continue; fi
  if ! "${clone[@]}" "$entry" "$tree/target/debug/"; then
    rm -rf "$tree/target"
    echo "this filesystem cannot copy on write: the first build compiles everything"
    exit 0
  fi
done
(cd "$tree" && cargo clean --quiet --workspace --profile dev)
echo "ready: $tree"
