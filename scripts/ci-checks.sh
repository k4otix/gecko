#!/usr/bin/env bash
# The per-push CI checks, by name. `.github/workflows/ci.yml` runs each one as
# its own step, and `just pre-review` runs the same functions locally, so the
# two cannot drift.
#
#   scripts/ci-checks.sh <check>...   run the named checks in order
#   scripts/ci-checks.sh list         print every check name
#
# Groups:
#   static       fmt, every clippy configuration, and the structural guards
#   serviceless  static, plus the tests that need no TypeDB
#   typedb       the tests that need a TypeDB on localhost:1729
#   network      cargo audit and cargo deny (fetch the advisory database / index), and the
#                skills' tests that need a package from PyPI
#   candle       the real-embedder compile check (CI's separate job)
set -euo pipefail

cd "$(dirname "$0")/.."

fmt() { cargo fmt --all -- --check; }

clippy-workspace() {
  cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets --locked -- -D warnings
}
clippy-workspace-cyber() {
  cargo clippy --workspace --exclude js-sandbox --no-default-features --features cyber --all-targets --locked -- -D warnings
}
# The prebuilt guest is never rebuilt in CI; its source is linted for the
# target it ships on.
clippy-guest() { cargo clippy -p js-sandbox --target wasm32-wasip1 --locked -- -D warnings; }
# The workspace build unifies `orchestrate` on through gecko-bin; this is the
# only build of gecko-runtime without it.
clippy-runtime-no-orchestrate() {
  cargo clippy -p gecko-runtime --no-default-features --all-targets --locked -- -D warnings
}
# gecko-server alone, so a feature missing on its gecko-runtime dependency fails.
clippy-server-alone() {
  cargo clippy -p gecko-server --no-default-features --all-targets --locked -- -D warnings
}
# gecko-bin alone, as `cargo install --path gecko-bin` builds it, so a feature missing
# on its gecko-runtime dependency fails.
clippy-bin-alone() {
  cargo clippy -p gecko-bin --no-default-features --all-targets --locked -- -D warnings
}
# The workspace build drops `stdio`; these lint the gecko-mcp binary and its
# subprocess test, and the library built without it.
clippy-mcp-stdio() {
  cargo clippy -p gecko-mcp --no-default-features --features stdio,cyber --all-targets --locked -- -D warnings
}
clippy-mcp-lib() { cargo clippy -p gecko-mcp --no-default-features --all-targets --locked -- -D warnings; }

model-pin-decls() { sh scripts/test-model-pin-decls.sh; }
guest-stamp() { sh scripts/guest-stamp.sh --check; }
test-guest-stamp() { sh scripts/test-guest-stamp.sh; }
extension-deps() { scripts/check-extension-deps.sh; }
no-candle() {
  if cargo tree --workspace --exclude js-sandbox --no-default-features | grep -qi candle; then
    echo "::error::candle appears in the --no-default-features dependency tree — the per-push job must stay candle-free."
    return 1
  fi
  echo "OK: no candle in the --no-default-features tree."
}

# The tests gated on `cfg(not(feature = "orchestrate"))` run only in this build.
test-runtime-no-orchestrate() { cargo nextest run -p gecko-runtime --no-default-features --lib --locked; }
# The openapi.json drift and wire-conformance tests (serviceless lib tests).
test-openapi-contract() {
  cargo nextest run -p gecko-server --no-default-features --features cyber --lib --locked contract_tests
}
# Every lib and bin test of the CI workspace build; none of them reach TypeDB.
test-serviceless() {
  cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber --lib --bins --locked
}

# The scripts of the skills, against stand-ins for `claude` and `gecko`. Needs Python 3.11.
SKILL=extensions/cyber-gecko/skills/draft-hunts
test-skills() { python3 "$SKILL/tests/test_draft_hunts.py"; }
# The same with `pypdf`, which the network gives, for the tests of PDFs. The environment is not in `target/`: CI
# caches that folder and restores parts of it, and `venv` does not mend an environment that lacks files.
test-skills-pdf() (
  env=$(mktemp -d) && trap 'rm -rf "$env"' EXIT &&
    python3 -m venv "$env" &&
    "$env/bin/pip" install --quiet --disable-pip-version-check -r "$SKILL/requirements-pdf.txt" &&
    "$env/bin/python" "$SKILL/tests/test_draft_hunts.py" Extract
)

# The gecko-mcp subprocess test needs the `stdio` binary and TypeDB.
test-mcp-stdio() { cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber --locked; }
# Tier 1 + Tier 2: the whole candle-free, cyber-on suite against TypeDB, or the part of it
# that TEST_PARTITION names (nextest's `--partition`, e.g. `hash:1/2`).
test-workspace() {
  cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber --locked \
    ${TEST_PARTITION:+--partition "$TEST_PARTITION"}
}

# Compiles the candle-backed real-embedder surface (slow; no model download).
check-real-embedder() { cargo check --workspace --exclude js-sandbox --features real-embedder --locked; }

audit() { cargo audit; }
deny() { cargo deny check licenses bans sources; }

STATIC=(fmt clippy-workspace clippy-workspace-cyber clippy-guest clippy-runtime-no-orchestrate
  clippy-server-alone clippy-bin-alone clippy-mcp-stdio clippy-mcp-lib model-pin-decls guest-stamp test-guest-stamp
  extension-deps no-candle)
SERVICELESS=("${STATIC[@]}" test-runtime-no-orchestrate test-openapi-contract test-serviceless
  test-skills)
TYPEDB=(test-mcp-stdio test-workspace)
NETWORK=(audit deny test-skills-pdf)
CANDLE=(check-real-embedder)

expand() {
  case "$1" in
    static) printf '%s\n' "${STATIC[@]}" ;;
    serviceless) printf '%s\n' "${SERVICELESS[@]}" ;;
    typedb) printf '%s\n' "${TYPEDB[@]}" ;;
    network) printf '%s\n' "${NETWORK[@]}" ;;
    candle) printf '%s\n' "${CANDLE[@]}" ;;
    *) printf '%s\n' "$1" ;;
  esac
}

if [ "$#" -eq 0 ]; then
  echo "usage: $0 <check|group>... (or: $0 list)" >&2
  exit 2
fi

if [ "$1" = list ]; then
  printf 'groups: static serviceless typedb network candle\n'
  printf '%s\n' "${SERVICELESS[@]}" "${TYPEDB[@]}" "${NETWORK[@]}" "${CANDLE[@]}"
  exit 0
fi

checks=()
for arg in "$@"; do
  while IFS= read -r c; do checks+=("$c"); done < <(expand "$arg")
done

for c in "${checks[@]}"; do
  if [ "$(type -t "$c")" != function ]; then
    echo "unknown check: $c (run: $0 list)" >&2
    exit 2
  fi
done

for c in "${checks[@]}"; do
  echo "==> $c"
  if ! "$c"; then
    echo "FAILED: $c" >&2
    exit 1
  fi
done
echo "OK: ${checks[*]}"
