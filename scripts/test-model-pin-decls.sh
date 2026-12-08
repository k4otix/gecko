#!/bin/sh
# Checks scripts/model-pin-decls.sh against edited copies of fetch.rs: an edit to the
# pinned revision or its checksum table changes the extracted declarations, an
# unrelated edit does not, and a renamed declaration is refused.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FETCH="${MODEL_PIN_FETCH_RS:-$ROOT/core/gecko-semantic-index/src/fetch.rs}"
DECLS="$ROOT/scripts/model-pin-decls.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

sh "$DECLS" < "$FETCH" > "$TMP/base.out"
failed=0

# expect_diff <case> <sed program>: the edited copy's declarations differ.
expect_diff() {
    sed "$2" < "$FETCH" > "$TMP/$1.rs"
    if sh "$DECLS" < "$TMP/$1.rs" > "$TMP/$1.out" && ! cmp -s "$TMP/base.out" "$TMP/$1.out"; then
        echo "ok $1"
    else
        echo "FAIL $1: the declarations did not change"; failed=1
    fi
}

# expect_same <case> <sed program>: the edited copy's declarations are unchanged.
expect_same() {
    sed "$2" < "$FETCH" > "$TMP/$1.rs"
    if ! cmp -s "$FETCH" "$TMP/$1.rs" && sh "$DECLS" < "$TMP/$1.rs" > "$TMP/$1.out" \
        && cmp -s "$TMP/base.out" "$TMP/$1.out"; then
        echo "ok $1"
    else
        echo "FAIL $1: an unrelated edit changed the declarations"; failed=1
    fi
}

expect_diff revision 's/^\(pub const PINNED_MODEL_REVISION: &str = "\)[0-9a-f]*/\1ffffffffffffffffffffffffffffffffffffffff/'
# The digest on the line after `"model.safetensors",`, whatever it currently is, so a
# real model bump doesn't turn these cases into no-ops.
DIGEST_EDIT='/"model.safetensors",/{
n
s/"[0-9a-f]*"/"0000000000000000000000000000000000000000000000000000000000000000"/
}'
expect_diff safetensors_digest "$DIGEST_EDIT"
expect_diff two_hunks "1s/^/\/\/ an unrelated first line /
$DIGEST_EDIT"
expect_same unrelated 's/^fn download_file(/fn download_file_renamed(/'

# renamed: a missing declaration exits exactly 1.
sed 's/PINNED_MODEL_REVISION/PINNED_REVISION/g' < "$FETCH" > "$TMP/renamed.rs"
set +e
sh "$DECLS" < "$TMP/renamed.rs" > /dev/null 2>&1
status=$?
set -e
if [ "$status" -eq 1 ]; then
    echo "ok renamed"
else
    echo "FAIL renamed: exit $status, expected 1"; failed=1
fi

# missing_checksums: a missing checksum table exits exactly 1 and prints nothing, so a
# caller never mistakes a partial extraction for the declarations.
sed 's/BGE_LARGE_EN_V15_CHECKSUMS/BGE_SUMS/g' < "$FETCH" > "$TMP/missing_checksums.rs"
set +e
sh "$DECLS" < "$TMP/missing_checksums.rs" > "$TMP/missing_checksums.out" 2> /dev/null
status=$?
set -e
if [ "$status" -eq 1 ] && [ ! -s "$TMP/missing_checksums.out" ]; then
    echo "ok missing_checksums"
else
    echo "FAIL missing_checksums: exit $status, stdout: $(cat "$TMP/missing_checksums.out")"; failed=1
fi

exit "$failed"
