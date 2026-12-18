#!/usr/bin/env bash
# Generates the TypeScript types gecko-studio builds its client from, with
# openapi-typescript's default settings, and type-checks them with `tsc --strict`,
# together with an assertion that every optional request property is optional in the
# generated types. Works in a temporary directory and leaves the repository unchanged.
# Usage: scripts/openapi-ts.sh [openapi.json]   (default: gecko-server/openapi.json)
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
spec=$(realpath "${1:-$root/gecko-server/openapi.json}")
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

npx --yes openapi-typescript@7.13.0 "$spec" -o "$dir/schema.d.ts" </dev/null
count=$(node "$root/scripts/openapi-ts-optional.mjs" "$spec" "$dir/optional.ts")
npx --yes -p typescript@5.9.3 tsc --strict --noEmit "$dir/schema.d.ts" "$dir/optional.ts" </dev/null
echo "openapi-ts: ok ($count optional request properties)"
