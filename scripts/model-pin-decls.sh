#!/bin/sh
# Prints the pinned embedding-model declarations of fetch.rs, read from stdin: the
# `PINNED_MODEL_REVISION` const and the `BGE_LARGE_EN_V15_CHECKSUMS` table. The
# model-bump gate compares this output between a PR's base and head. When either is
# missing it prints nothing and exits 1, naming the declaration on stderr.
set -eu

awk '
    /^pub const PINNED_MODEL_REVISION/ { in_rev = 1; found_rev = 1 }
    in_rev { out = out $0 "\n"; if (/;[ \t]*$/) in_rev = 0; next }
    /^const BGE_LARGE_EN_V15_CHECKSUMS/ { in_sums = 1; found_sums = 1 }
    in_sums { out = out $0 "\n"; if (/^\];/) in_sums = 0; next }
    END {
        if (!found_rev) { print "model-pin-decls: PINNED_MODEL_REVISION not found" > "/dev/stderr"; exit 1 }
        if (!found_sums) { print "model-pin-decls: BGE_LARGE_EN_V15_CHECKSUMS not found" > "/dev/stderr"; exit 1 }
        printf "%s", out
    }
'
