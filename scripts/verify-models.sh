#!/usr/bin/env bash
# Runs the Quint models under verification/quint/: every witness file with
# `quint test`, then each invariant in manifest.tsv with seeded `quint run`, and, for
# rows marked `verify=yes`, bounded `quint verify` (Apalache, needs Java 17+).
# A `hold` row must find no violation; a `fail` row must find one (a pass means the
# model lost the behaviour). Exits non-zero on any mismatch.
set -euo pipefail

cd "$(dirname "$0")/../verification/quint"
quint() { npx --yes @informalsystems/quint@0.35.0 "$@"; }
SEED=0x4e3339
SAMPLES=20000
failed=0

# `hold` or `fail` from quint's report; non-zero when it reports neither (an error).
verdict() {
  if grep -q '^\[ok\]' <<<"$1"; then echo hold
  elif grep -q '^\[violation\]' <<<"$1"; then echo fail
  else return 1; fi
}
mkdir -p traces

for witnesses in *_test.qnt; do
  defined=$(grep -cE '^\s*run [A-Za-z0-9_]+Test\b' "$witnesses" || true)
  if out=$(quint test "$witnesses" 2>&1); then
    passed=$(grep -oE '^\s*[0-9]+ passing' <<<"$out" | grep -oE '[0-9]+' || echo 0)
    if [[ "$passed" != "$defined" ]]; then
      echo "FAIL $witnesses: $passed of $defined witnesses ran"; failed=1
    else
      echo "ok   $witnesses: $passed witnesses"
    fi
  else
    echo "FAIL $witnesses"; echo "$out" | tail -20; failed=1
  fi
done

java_ok=1
command -v java >/dev/null 2>&1 && java -version >/dev/null 2>&1 || java_ok=0

tail -n +2 manifest.tsv | while IFS=$'\t' read -r model inv expect steps verify; do
  out=$(quint run --seed="$SEED" --n-threads=1 --max-samples="$SAMPLES" --max-steps="$steps" \
          --invariant="$inv" --out-itf="traces/$model-$inv.itf.json" "$model.qnt" 2>&1) || true
  got=$(verdict "$out") || { echo "FAIL run    $model $inv: quint error"; echo "$out" | tail -20; exit 1; }
  [[ "$got" == hold ]] && rm -f "traces/$model-$inv.itf.json"
  if [[ "$got" == "$expect" ]]; then echo "ok   run    $model $inv ($got)"; else
    echo "FAIL run    $model $inv: expected $expect, got $got"; exit 1; fi
  if [[ "$verify" == yes ]]; then
    if (( ! java_ok )) && [[ "${VERIFY_REQUIRED:-0}" != 1 ]]; then
      echo "SKIP verify $model $inv (no Java; set VERIFY_REQUIRED=1 to require it)"; continue
    fi
    out=$(quint verify --max-steps="$steps" --invariant="$inv" "$model.qnt" 2>&1) || true
    got=$(verdict "$out") || { echo "FAIL verify $model $inv: quint error"; echo "$out" | tail -20; exit 1; }
    if [[ "$got" == "$expect" ]]; then echo "ok   verify $model $inv ($got)"; else
      echo "FAIL verify $model $inv: expected $expect, got $got"; exit 1; fi
  fi
done || failed=1

exit "$failed"
