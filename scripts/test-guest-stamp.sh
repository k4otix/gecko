#!/bin/sh
# Checks scripts/guest-stamp.sh against edited copies of the sandbox guest's inputs: an
# edited, added or removed source file, an edited manifest, a replaced wasm and a missing
# stamp each fail the check, and an ignored file in a git work tree (at its top or below
# it) does not.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAMP_SH="$ROOT/scripts/guest-stamp.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
failed=0

SRC=core/js-sandbox/src
STAMP=core/gecko-engine/src/sandbox/quickjs.wasm.inputs
WASM=core/gecko-engine/src/sandbox/quickjs.wasm

# fresh <case>: a copy of the guest's inputs at their repository paths, stamped.
fresh() {
    d="$TMP/$1"
    mkdir -p "$d/core/js-sandbox" "$d/core/gecko-engine/src/sandbox"
    cp -R "$ROOT/$SRC" "$d/$SRC"
    cp "$ROOT/core/js-sandbox/Cargo.toml" "$d/core/js-sandbox/Cargo.toml"
    cp "$ROOT/$WASM" "$d/$WASM"
    sh "$STAMP_SH" --write "$d" > /dev/null
}

# check <case>: runs --check on the copy, leaving its exit code in `rc`.
check() {
    set +e
    sh "$STAMP_SH" --check "$TMP/$1" > "$TMP/$1.out" 2>&1
    rc=$?
    set -e
}

# expect_pass <case>: --check exits 0.
expect_pass() {
    check "$1"
    if [ "$rc" -eq 0 ]; then
        echo "ok $1"
    else
        echo "FAIL $1: exit $rc, expected 0"; sed 's/^/    /' "$TMP/$1.out"; failed=1
    fi
}

# expect_fail <case> <text>...: --check exits 1 and its output holds every <text>.
expect_fail() {
    case_name="$1"; shift
    check "$case_name"
    if [ "$rc" -ne 1 ]; then
        echo "FAIL $case_name: exit $rc, expected 1"; sed 's/^/    /' "$TMP/$case_name.out"; failed=1
        return
    fi
    for text in "$@"; do
        if ! grep -qF -- "$text" "$TMP/$case_name.out"; then
            echo "FAIL $case_name: the output does not name $text"
            sed 's/^/    /' "$TMP/$case_name.out"; failed=1
            return
        fi
    done
    echo "ok $case_name"
}

fresh unchanged
expect_pass unchanged

fresh edited-source
echo "// an edit" >> "$TMP/edited-source/$SRC/main.rs"
expect_fail edited-source "$SRC/main.rs" "just build-guest"

fresh added-file
echo "// a new module" > "$TMP/added-file/$SRC/extra.rs"
expect_fail added-file "$SRC/extra.rs"

fresh removed-file
echo "// a module" > "$TMP/removed-file/$SRC/extra.rs"
sh "$STAMP_SH" --write "$TMP/removed-file" > /dev/null
rm "$TMP/removed-file/$SRC/extra.rs"
expect_fail removed-file "$SRC/extra.rs"

fresh replaced-wasm
printf 'x' >> "$TMP/replaced-wasm/$WASM"
expect_fail replaced-wasm "$WASM"

fresh manifest
echo "# an edit" >> "$TMP/manifest/core/js-sandbox/Cargo.toml"
expect_fail manifest "core/js-sandbox/Cargo.toml"

fresh missing-stamp
rm "$TMP/missing-stamp/$STAMP"
expect_fail missing-stamp "no stamp"

fresh ignored-file
git -C "$TMP/ignored-file" init -q
echo "*.swp" > "$TMP/ignored-file/.gitignore"
echo "swap" > "$TMP/ignored-file/$SRC/main.rs.swp"
expect_pass ignored-file

# A copy below the top of a git work tree still leaves ignored files out.
mkdir -p "$TMP/outer"
git -C "$TMP/outer" init -q
echo "*.swp" > "$TMP/outer/.gitignore"
fresh outer/nested
echo "swap" > "$TMP/outer/nested/$SRC/main.rs.swp"
expect_pass outer/nested

exit "$failed"
