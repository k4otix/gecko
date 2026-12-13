#!/bin/sh
# Writes or checks core/gecko-engine/src/sandbox/quickjs.wasm.inputs: the SHA-256 of each
# of the sandbox guest's inputs (every file under core/js-sandbox/src/, the guest's
# Cargo.toml and build.rs) and of the committed quickjs.wasm. `just build-guest` writes it,
# and `--check` fails when an input or the wasm no longer matches it, which is how a guest
# edit committed without a rebuild shows. The build is not reproducible, so the stamp
# records that the last `just build-guest` ran on these inputs, not that the wasm was
# built from them. Cargo.lock, the root Cargo.toml's workspace dependencies and profiles,
# and the toolchain are not stamped.
#
# usage: guest-stamp.sh --write|--check [ROOT]   (ROOT: the repository, by default this one)
set -eu

usage() {
    echo "usage: $0 --write|--check [ROOT]" >&2
    exit 2
}
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || usage
mode="$1"
case "$mode" in
    --write | --check) ;;
    *) usage ;;
esac
if [ "$#" -eq 2 ]; then
    cd "$2"
else
    cd "$(dirname "$0")/.."
fi
ROOT="$(pwd -P)"

SRC=core/js-sandbox/src
STAMP=core/gecko-engine/src/sandbox/quickjs.wasm.inputs
WASM=core/gecko-engine/src/sandbox/quickjs.wasm

if command -v sha256sum > /dev/null 2>&1; then
    sha256() { sha256sum "$1"; }
elif command -v shasum > /dev/null 2>&1; then
    sha256() { shasum -a 256 "$1"; }
else
    echo "neither sha256sum nor shasum is on PATH" >&2
    exit 2
fi

# The inputs, one ROOT-relative path a line. Inside a git work tree ignored files
# (editor swap files, .DS_Store) are left out, so a clean checkout computes the same list.
inputs() {
    if [ "$(git rev-parse --is-inside-work-tree 2> /dev/null || true)" = true ]; then
        git ls-files -co --exclude-standard -- "$SRC"
    else
        find "$SRC" -type f
    fi
    echo core/js-sandbox/Cargo.toml
    echo core/js-sandbox/build.rs
    echo "$WASM"
}

COMPUTED="$(mktemp)"
trap 'rm -f "$COMPUTED"' EXIT
inputs | while IFS= read -r f; do
    if [ -f "$f" ]; then printf '%s\n' "$f"; fi
done | LC_ALL=C sort -u | while IFS= read -r f; do
    sha256 "$f"
done > "$COMPUTED"

hint() {
    echo "run \`just build-guest\` and commit quickjs.wasm and quickjs.wasm.inputs" \
        "(a \`--write\` without the rebuild only hides the stale guest)"
}

if [ "$mode" = --write ]; then
    cp "$COMPUTED" "$STAMP"
    echo "wrote $STAMP"
    exit 0
fi

if [ ! -f "$STAMP" ]; then
    echo "no stamp at $STAMP"
    hint
    exit 1
fi
if ! diff -u "$STAMP" "$COMPUTED"; then
    echo "quickjs.wasm or the guest's sources changed since the stamp was written:"
    hint
    exit 1
fi
echo "ok: $STAMP matches the guest's sources and quickjs.wasm"
