# GECKO — task interface.  Run `just` with no arguments to list recipes.
#
# Philosophy: fast & hermetic by DEFAULT; opt IN to the live 1.3GB model.
#   just test        → Tier 1: stub model, no candle, no network        (every-commit speed)
#   just test-it     → Tier 2: real TypeDB, STILL stub model
#   just test-model  → Tier 3: real 1.3GB model  (OPT-IN; first run fetches it)
#
# All `gecko` subcommands run via `cargo run` so the repo is self-sufficient —
# no install step needed for development.

set shell := ["bash", "-uc"]

# gecko invoked from source (stub build is fine for up/sync/doctor/model-fetch — none load the model)
gecko := "cargo run --quiet --no-default-features --bin gecko --"

# default: show the recipe list
default:
    @just --list --unsorted

# ---------- build ----------

# fast dev build: stub embedder, candle NOT compiled
build:
    cargo build --no-default-features

# shipped binary: working (candle) embedder
build-release:
    cargo build --release --features real-embedder

# regenerate the checked-in sandbox guest wasm (Boa JS engine) from core/js-sandbox.
# The guest is intentionally OUTSIDE CI (never rebuilt there); run this by hand after
# editing core/js-sandbox/src/main.rs, then commit the updated binary. Goal is a
# working guest (existing guest tests green), not a bit-identical rebuild.
build-guest:
    rustup target add wasm32-wasip1
    cargo build -p js-sandbox --target wasm32-wasip1 --release
    cp target/wasm32-wasip1/release/js-sandbox.wasm core/gecko-engine/src/sandbox/quickjs.wasm
    sh scripts/guest-stamp.sh --write
    @echo "regenerated core/gecko-engine/src/sandbox/quickjs.wasm and quickjs.wasm.inputs — run the guest tests, then commit both"

# ---------- test tiers ----------

# Tier 1 — fast, serviceless, stub embedder. No candle, no model, no network.
test:
    cargo test --lib --bins --no-default-features

# Tier 2 — integration against a real TypeDB, but STILL the stub embedder (no 1.3GB).
test-it: up
    cargo test --workspace --exclude js-sandbox --exclude gecko-mcp --test '*' --no-default-features --features cyber -- --test-threads=1
    cargo test -p gecko-mcp --no-default-features --features stdio,cyber --test '*' -- --test-threads=1

# Tier 3 — OPT-IN. Real bge-large model (first run downloads ~1.3GB) + real TypeDB.
test-model: up
    cargo test --features integration-model -- --test-threads=1

# everything (slow; pulls the model)
test-all: test test-it test-model

# regenerate gecko-server/openapi.json, the contract gecko-studio generates its types from
# (its drift and conformance tests are lib tests behind `--features cyber`: CI's nextest runs them, `just test` and `just test-it` do not)
openapi:
    UPDATE_OPENAPI=1 cargo test -p gecko-server --no-default-features --features cyber --lib contract_tests

# ---------- run / orchestrate ----------

# start the orchestrated TypeDB (idempotent: no-op if already running)
up:
    {{gecko}} up

# stop the orchestrated TypeDB
down:
    {{gecko}} down

# ingest a bundle (defaults to the sample)
sync bundle="sample-bundle":
    {{gecko}} sync {{bundle}}

# ---------- setup / health ----------

# first-run bootstrap (prereq checks + TypeDB-mode choice + delegate to subcommands)
setup:
    ./scripts/setup.sh

# write a default gecko.toml if absent (never clobbers)
init:
    {{gecko}} init

# report every precondition ✓/⚠/✗ with the fix; non-zero exit iff a hard check fails
doctor:
    {{gecko}} doctor

# pre-stage the embedding model into the cache (one-time ~1.3GB)
fetch-model:
    {{gecko}} model fetch

# ---------- hygiene ----------

fmt:
    cargo fmt

# every clippy configuration CI runs, plus fmt and the structural guards
lint:
    scripts/ci-checks.sh static

# pre-push gate: format, lint, fast tests
check: fmt lint test

# before asking for a review: CI's static checks and every serviceless test (scripts/ci-checks.sh)
pre-review:
    scripts/ci-checks.sh serviceless

# (test-serviceless is left out: test-workspace runs the same tests from the same build)
# pre-review plus CI's TypeDB tests, six at a time unless NEXTEST_TEST_THREADS says otherwise; needs a TypeDB already on localhost:1729 (run `just up` first)
pre-review-it:
    NEXTEST_TEST_THREADS="${NEXTEST_TEST_THREADS:-6}" scripts/ci-checks.sh static test-runtime-no-orchestrate test-openapi-contract test-skills typedb

# CI's network checks (cargo audit, cargo deny, the skills' PDF tests) and the candle compile check, kept out of pre-review
pre-review-extra:
    scripts/ci-checks.sh network candle

# test count per test binary, for closing a ledger row (e.g. `just test-counts -p gecko-server`, add `-E 'test(prop)'` to filter)
test-counts *args:
    cargo nextest list --no-default-features --features cyber --message-format oneline {{args}} | awk '{n[$1]++; t++} END {for (b in n) printf "%6d  %s\n", n[b], b; printf "%6d  total\n", t}' | sort -k2

# time the syncs, memory operations and cyber reads at two sizes, in a release build under target/bench; needs a TypeDB on localhost:1729 (e.g. `just bench --out after.json --compare before.json`)
bench *args:
    python3 scripts/bench-live.py {{args}}

# ---------- disk ----------

# delete this checkout's stale dev artifacts (dependencies and target/release stay); list merged worktrees and scratch targets
gc:
    scripts/gc.sh

# a worktree in .worktrees/<name> on a new branch, with the main checkout's compiled dependencies
worktree name base="origin/main":
    scripts/new-worktree.sh {{name}} {{base}}

# ---------- verification (opt-in; never in per-push CI) ----------

# fuzz one target from its committed seeds and its dictionary, if any (nightly + cargo-fuzz), built for this host, which a prebuilt cargo-fuzz may not default to; new inputs go to the ignored fuzz/corpus/
fuzz target secs="60":
    mkdir -p fuzz/corpus/{{target}}
    cd fuzz && cargo +nightly fuzz run --target "$(rustc +nightly -vV | sed -n 's/^host: //p')" {{target}} corpus/{{target}} seeds/{{target}} -- -max_total_time={{secs}} -rss_limit_mb=2048 -seed=1 $([ -f dicts/{{target}}.dict ] && echo -dict=dicts/{{target}}.dict)

# fuzz every target `cargo fuzz list` names, in turn, for `secs` seconds each
fuzz-all secs="600":
    targets=$(cd fuzz && cargo +nightly fuzz list) || exit 1; for t in $targets; do just fuzz "$t" {{secs}} || exit 1; done

# the Quint models: witnesses, seeded simulation of every invariant, bounded verify where marked (Node; Java for verify); then the memory model (Python 3)
verify-models:
    scripts/verify-models.sh

# the TypeScript types gecko-studio generates from openapi.json: openapi-typescript + tsc --strict, request optionality checked (Node)
openapi-ts:
    scripts/openapi-ts.sh
