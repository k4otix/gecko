#!/usr/bin/env bash
# Runs the Quint models under verification/quint/: every witness file with
# `quint test`, then each invariant in manifest.tsv with seeded `quint run`, and, for
# rows marked `verify=yes`, bounded `quint verify` (Apalache, needs Java 17+).
# A `hold` row must find no violation; a `fail` row must find one (a pass means the
# model lost the behaviour). Then runs the bounded model of the memory semantics,
# verification/ledger/ledger_model.py (Python 3, standard library only). Every check runs;
# the exit status is non-zero if any mismatched or errored.
set -uo pipefail

cd "$(dirname "$0")/../verification/quint"
quint() { npx --yes @informalsystems/quint@0.35.0 "$@" </dev/null; }
SEED=0x4e3339
SAMPLES=20000
failed=0
mkdir -p traces

# `hold` or `fail` from quint's report; non-zero when it reports neither (an error).
verdict() {
  if grep -q '^\[ok\]' <<<"$1"; then echo hold
  elif grep -q '^\[violation\]' <<<"$1"; then echo fail
  else return 1; fi
}

# Each witness file states how many witnesses it holds (`// witnesses: N`), so a
# deleted or renamed witness is caught.
for witnesses in *_test.qnt; do
  expected=$(sed -nE 's|^// witnesses: ([0-9]+)$|\1|p' "$witnesses")
  if [[ -z "$expected" ]]; then
    echo "FAIL $witnesses: no '// witnesses: N' line"; failed=1; continue
  fi
  if out=$(quint test "$witnesses" 2>&1); then
    passed=$(grep -oE '^\s*[0-9]+ passing' <<<"$out" | grep -oE '[0-9]+' || echo 0)
    if [[ "$passed" != "$expected" ]]; then
      echo "FAIL $witnesses: $passed of $expected witnesses passed"; failed=1
    else
      echo "ok   $witnesses: $passed witnesses"
    fi
  else
    echo "FAIL $witnesses"; echo "$out" | tail -20; failed=1
  fi
done

java_ok=1
{ command -v java && java -version; } >/dev/null 2>&1 || java_ok=0

rows=0
while IFS=$'\t' read -r model inv expect steps verify || [[ -n "${model:-}" ]]; do
  [[ "$model" == model || -z "$model" ]] && continue
  rows=$((rows + 1))
  out=$(quint run --seed="$SEED" --n-threads=1 --max-samples="$SAMPLES" --max-steps="$steps" \
          --invariant="$inv" --out-itf="traces/$model-$inv.itf.json" "$model.qnt" 2>&1)
  if ! got=$(verdict "$out"); then
    echo "FAIL run    $model $inv: quint error"; echo "$out" | tail -20; failed=1; continue
  fi
  [[ "$got" == hold ]] && rm -f "traces/$model-$inv.itf.json"
  if [[ "$got" == "$expect" ]]; then echo "ok   run    $model $inv ($got)"
  else echo "FAIL run    $model $inv: expected $expect, got $got"; failed=1; fi
  if [[ "$verify" == yes ]]; then
    if (( ! java_ok )); then
      if [[ "${VERIFY_REQUIRED:-0}" == 1 ]]; then
        echo "FAIL verify $model $inv: no Java"; failed=1
      else
        echo "SKIP verify $model $inv (no Java; set VERIFY_REQUIRED=1 to require it)"
      fi
      continue
    fi
    out=$(quint verify --max-steps="$steps" --invariant="$inv" "$model.qnt" 2>&1)
    if ! got=$(verdict "$out"); then
      echo "FAIL verify $model $inv: quint error"; echo "$out" | tail -20; failed=1; continue
    fi
    if [[ "$got" == "$expect" ]]; then echo "ok   verify $model $inv ($got)"
    else echo "FAIL verify $model $inv: expected $expect, got $got"; failed=1; fi
  fi
done < manifest.tsv

if (( rows == 0 )); then echo "FAIL manifest.tsv has no rows"; failed=1; fi
echo "$rows manifest rows checked"

if out=$(python3 ../ledger/ledger_model.py --depth 3 2>&1); then
  echo "ok   ledger_model.py --depth 3: $(grep -c '^ok ' <<<"$out") witnesses and checks"
else
  echo "FAIL ledger_model.py --depth 3"; echo "$out"; failed=1
fi
exit "$failed"
