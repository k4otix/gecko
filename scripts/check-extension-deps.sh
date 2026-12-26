#!/usr/bin/env bash
# Fails unless every workspace crate under extensions/ is free of gecko-engine
# and typedb-driver in its normal, build and dev dependency trees, so extensions
# reach the host only through gecko-extension-api. gecko-ledger is held to the same in
# its normal and build trees, and there to be free of mem-gecko too; its tests run on the
# engine's store. gecko-ledger-import writes past the ledger's authority rules, so no crate
# may depend on it, and it must not need mem-gecko, whose databases it reads, outside its
# tests. gecko-runtime, gecko-bin, gecko-server and gecko-mcp keep memory in the ledger alone,
# so they must not need mem-gecko outside their tests either.
set -euo pipefail

meta=$(cargo metadata --no-deps --format-version 1 --locked)
root=$(printf '%s' "$meta" | jq -r .workspace_root)
crates=$(printf '%s' "$meta" | jq -r --arg dir "$root/extensions/" \
  '.packages[] | select(.manifest_path | startswith($dir)) | .name')

if [ -z "$crates" ]; then
  echo "::error::no workspace crate found under extensions/"
  exit 1
fi

failed=0

# check <crate> <edge kinds> <forbidden crates, as an alternation>
check() {
  c=$1
  tree=$(cargo tree -p "$c" --all-features --target all -e "$2" --prefix none --locked)
  first=${tree%%$'\n'*}
  case "$first" in
    "$c v"*) ;;
    *)
      echo "::error::cargo tree for $c printed no tree"
      exit 1
      ;;
  esac
  # grep exits 0 on a match, 1 on none, and 2 or higher on its own failure.
  rc=0
  bad=$(printf '%s\n' "$tree" | grep -E "^($3) ") || rc=$?
  case "$rc" in
    0)
      while IFS= read -r line; do
        echo "::error::$c depends on $line"
      done <<EOF
$(printf '%s\n' "$bad" | sort -u)
EOF
      failed=1
      ;;
    1) ;;
    *)
      echo "::error::grep failed with status $rc while checking $c"
      exit 1
      ;;
  esac
}

for c in $crates; do
  check "$c" normal,build,dev 'gecko-engine|typedb-driver'
done
check gecko-ledger normal,build 'gecko-engine|typedb-driver|mem-gecko'
for c in gecko-ledger-import gecko-runtime gecko-bin gecko-server gecko-mcp; do
  check "$c" normal,build 'mem-gecko'
done

for c in $(printf '%s' "$meta" | jq -r '.packages[]
  | select(any(.dependencies[]; .name == "gecko-ledger-import")) | .name'); do
  echo "::error::$c depends on gecko-ledger-import"
  failed=1
done

if [ "$failed" -ne 0 ]; then
  exit 1
fi

echo "OK: $(printf '%s' "$crates" | tr '\n' ' ' | sed 's/ $//') and gecko-ledger depend on neither gecko-engine nor typedb-driver."
echo "OK: no crate depends on gecko-ledger-import, and no production crate depends on mem-gecko."
