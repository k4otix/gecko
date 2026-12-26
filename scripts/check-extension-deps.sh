#!/usr/bin/env bash
# Fails unless every workspace crate under extensions/ is free of gecko-engine
# and typedb-driver in its normal, build and dev dependency trees, so extensions
# reach the host only through gecko-extension-api. gecko-ledger is held to the same in
# its normal and build trees, and there to be free of mem-gecko too; its tests run on the
# engine's store.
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

if [ "$failed" -ne 0 ]; then
  exit 1
fi

echo "OK: $(printf '%s' "$crates" | tr '\n' ' ' | sed 's/ $//') and gecko-ledger depend on neither gecko-engine nor typedb-driver."
