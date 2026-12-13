# N43: fuzz the remaining untrusted decoders

Ledger row: **N43** in [`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md).
Follows [N39](./2026-12-11-n39-concurrency-models-and-fuzzing-design.md) Part 2, whose
out-of-scope list named these decoders. Spec review:
`.superpowers/sdd/N43/{handoff,review}-spec-r1.md`.

## Goal

Every decoder that reads guest bytes or a sensor file has a cargo-fuzz target held to N39's
bar: seeded, 10 minutes each, `-rss_limit_mb=2048 -seed=1`, with no crash, leak or OOM.
Each target calls the entry point production calls, never a copy of the decoding.

The item also fixes one defect that reading the decoders turned up. Cyber's detect bridge
ignores argument keys it does not know, so a typo such as `"visiblity": "shared"` writes a
**private** claim and reports success. It now refuses an unknown key, as mem's bridge does
(ruling U2).

## Rulings

- **U1 (user).** `guest_output` is in scope: `read_guest_output` decodes the guest's stdout
  envelope and is the same class of untrusted decoder. `stash_outcome` is not fuzzed. It
  encodes the host's reply *to* the guest, its only real branches start at 16 MiB, and unit
  tests already cover it (`wasm_executor.rs:1512`–`:1545`).
- **U2 (user).** Cyber's unknown-key refusal is fixed in N43, with failing-first tests.
- Approach A from the kickoff: decoder-level byte targets plus a libFuzzer dictionary each.
  Bridge-level targets with mocks (B) and `arbitrary` JSON trees (C) were rejected: B is
  slower and reaches nothing more, and C skips the bytes → UTF-8 → `serde_json` step.
- `CatalogKey::from_bytes` is out of scope. A cursor is AES-256-GCM sealed and bound to its
  scope (`gecko-runtime/src/ops/cursor.rs`), so `from_bytes` only sees bytes the host sealed.
- The sensor target fuzzes file contents. The HTTP body (`SensorsSyncBody`) carries a path
  under `[server] allowed_roots`, and the runtime reads the file (4 MiB cap, strict UTF-8).
- No pre-parse YAML alias or size guard is added unless a run or a failing-first test
  reproduces an OOM. `serde_yaml` 0.9.34 already stops small-scalar alias bombs
  (`a_yaml_alias_bomb_is_a_yaml_error`, `core/gecko-engine/src/okf/parser.rs`).

## Entry points

No crate-private type appears in a `pub` signature. Each new `#[doc(hidden)] pub` item is
called by the production path it stands for.

### `core/gecko-engine/src/sandbox/wasm_executor.rs`

- `read_guest_bytes(mem, ptr, len, max) -> Result<&[u8], ReadError>` (private). It checks
  `TooLong` before `OutOfBounds`, as `read_guest_str` does today, so a guest passing
  `len = u32::MAX` still hears "is over 8 MiB". `read_guest_str` becomes
  `read_guest_bytes` plus `from_utf8`.
- `#[doc(hidden)] pub fn decode_guest_args(bytes: &[u8]) -> Result<Value, String>`.
  It refuses `bytes.len() > MAX_ARGS_JSON_LEN` with `read_error`'s `TooLong` text. Then it
  checks UTF-8 (`"the args JSON is not UTF-8"`) and parses with `serde_json::from_str`
  (`"invalid args JSON: {e}"`). `host_call_extension` reads the bytes with
  `read_guest_bytes(.., MAX_ARGS_JSON_LEN)`, then calls it. Every message stays word for
  word, and the cap is still checked before guest memory is touched.
- `#[doc(hidden)] pub fn decode_guest_output(bytes: &[u8]) -> Result<Value, (FailureKind,
  String)>` is `String::from_utf8_lossy` plus `read_guest_output`. Step 6 of the run calls
  it. `FailureKind` is already `pub` (`sandbox/engine.rs`).
- `MAX_QUOTED_OUTPUT_LEN` becomes `#[doc(hidden)] pub`, and so do the two prefixes an
  `InvalidOutput` refusal quotes after: `NOT_JSON_PREFIX` = `"guest output is not JSON: "`
  and `NOT_ENVELOPE_PREFIX` = `"guest output is not a result envelope: "`.

### `core/gecko-engine/src/sandbox/mem_host.rs`

- `pub fn parse_recall(p: &Value) -> Input<(RecallQuery, ContextBudget)>` holds the
  decoding now inline in `dispatch_mem_recall`, which calls it. Its order and messages are
  unchanged: `check_payload`, `text`, `as_of`, `known_at`, `max_chunks`.
- `#[doc(hidden)] pub`: `allowed_keys`, `RESERVED_PROVENANCE_KEYS`,
  `HOST_STAMPED_TIME_KEYS`. The target asserts against these tables, not copies of them.

### `extensions/cyber-gecko/src/detect/mod.rs`

- A private `enum DetectCall { Claim(ClaimRequest), Disposition(DispositionRequest),
  CoverageGaps, Blinded, RecommendSources, Precision(PrecisionRequest) }` and a private
  `fn decode_detect_call(func: &str, args: &Value) -> Result<DetectCall, String>`. `dispatch`
  matches on its result once, so nothing is parsed twice. An unknown `func` is
  `unknown detect function {func:?}`, as today.
- `#[doc(hidden)] pub fn decode_detect_args(func, args) -> Result<(), String>` is
  `decode_detect_call(..).map(|_| ())`.
- `#[doc(hidden)] pub`: `DETECT_FNS`, and `fn detect_arg_names(func) -> Option<&'static
  [&'static str]>`, the argument names each function accepts.

### U2: refusing unknown arguments

`decode_detect_call` first resolves `func` through `detect_arg_names`, so an unknown
function is `unknown detect function {func:?}` whatever its args. It then runs
`check_args(func, args)`, the counterpart of mem's `check_payload`:

| Function | Accepts |
|---|---|
| `claim` | `logic_id`, `technique_id`, `method`, `confidence`, `evidence`, `visibility` |
| `disposition` | `logic_id`, `verdict`, `evidence`, `method`, `visibility` |
| `precision` | `logic_id`, `window` |
| `coverage_gaps`, `blinded`, `recommend_sources` | nothing |

- A non-object is refused: `cyber-gecko.{func} arguments must be a JSON object, got
  {shown}`. Today the three no-argument functions accept any JSON value. The guest always
  sends an object, and `{}` when a playbook passes no arguments (`core/js-sandbox/src/main.rs`,
  `callExtension`), so no shipped playbook changes.
- A key outside the table is refused, naming it: `cyber-gecko.{func} does not accept the
  argument {shown}; it accepts {names}`, or `…; it takes no arguments` for the three
  readers. A `null` under an unknown key is refused too, as mem does.
- The key check runs before every field check, as mem's does. A payload with both an
  unknown key and a missing `logic_id` names the unknown key.
- Callers checked on `main`: every repository call of a detect function passes only
  accepted keys (the sample playbooks, `cyber_detect_test.rs`, `cyber_stix_sync_test.rs`, `multi_bundle_test.rs`,
  `belief_tier_reconciliation_test.rs`). The runtime, MCP and HTTP surfaces build
  `ClaimRequest`/`DispositionRequest`/`PrecisionRequest` from typed values, so this change
  does not reach them.

## Targets

| Target | Feeds | Asserts beyond no panic |
|---|---|---|
| `mem_guest_args` | byte 0 picks a `MemHostFn` (`all()[b % 7]`), the rest goes to `decode_guest_args`, and an accepted `Value` goes to `bind_mem_call` with a fixed `RunContext` and then that function's `parse_*` (including `parse_recall`) | the stamped `run_id`, `actor`, `source` and `occurred_at` equal the context's; an object payload holds no `RESERVED_PROVENANCE_KEYS` key; an accepted parse means an object payload whose keys are within `allowed_keys(func)` and hold no `HOST_STAMPED_TIME_KEYS` key; a refusal has a non-empty `message` (its `field` may be `""`: `check_payload` names an unknown key as written, and `{"": 1}` is valid JSON) |
| `cyber_guest_args` | byte 0 picks one of `DETECT_FNS`, the rest goes to `decode_guest_args`, then `decode_detect_args` | accepted means an object whose keys are within `detect_arg_names(func)`; a refusal is a non-empty string |
| `sensor_file` | bytes as the runtime decodes them (strict UTF-8; others skipped), then `sensors::parse`; on success `to_okf(&file, "sensors")` | `to_okf` yields `1 + sensors.len()` concepts with distinct `concept_id`s; every sensor name passes `is_valid_name` |
| `guest_output` | raw bytes to `decode_guest_output` | `Script` has a non-blank message. An `InvalidOutput` refusal is `"guest wrote no output"`, or one of the two prefixes followed by a quote. The quote is at most `MAX_QUOTED_OUTPUT_LEN` bytes plus `…` when cut, and without its `…` it is a prefix of the trimmed lossy text |

`mem_guest_args` stops at the `parse_*` result. Nothing after it reads guest bytes.

### Seeds and dictionaries

`fuzz/seeds/<target>/`, one file per input:
- `mem_guest_args`: the payloads in `mem_host.rs`'s tests and in
  `sample-bundle/playbooks/mem_recall_demo.md`, each with its selector byte.
- `cyber_guest_args`: the args in `gecko-bin/tests/cyber_detect_test.rs` and the cyber
  sample playbooks, each with its selector byte.
- `sensor_file`: the YAML files in `gecko-bin/tests/cyber_sensors_sync_test.rs`.
- `guest_output`: the envelopes in `wasm_executor.rs`'s `read_guest_output` tests, plus one
  over 1024 bytes with a multi-byte character across the cut.

`fuzz/dicts/<target>.dict` (libFuzzer format):
- `mem_guest_args`: every `allowed_keys` name, the reserved and host-stamped keys, the
  `DerivationMethod` names, `world-change`/`correction`, and an RFC 3339 timestamp.
- `cyber_guest_args`: the argument names, the verdicts, the method and visibility names.
- `sensor_file`: `platforms`, `sensors`, `name`, `log_sources`, `components`, YAML `&`/`*`/`<<`.
- `guest_output`: `{"ok":`, `{"err":`.

## Infrastructure

- `fuzz/Cargo.toml`: four `[[bin]]`s. New dependencies: `gecko-extension-api` (path,
  `default-features = false`) for `RunContext`, and `serde_json`.
- `justfile`:
  - `just fuzz` appends `-dict=dicts/{{target}}.dict` when that file exists.
  - `just fuzz-all` reads the target list with
    `targets=$(cd fuzz && cargo +nightly fuzz list) || exit 1` before looping, so a missing
    toolchain fails instead of running zero targets.
- `.github/workflows/verification.yml`: the matrix lists all eight targets. It stays
  explicit, because a dispatch matrix cannot read `cargo fuzz list` without an extra job.
- `fuzz/README.md`: rows, seeds and dictionaries, and a Runs table for the new targets.

## Tests

Serviceless unit tests, in the owning crates:
- `wasm_executor.rs`:
  - `read_guest_str_names_each_failure` gains `len = u32::MAX` → `TooLong` (a regression
    test).
  - `decode_guest_args`: over the cap, not UTF-8 and not JSON each give today's message,
    and a valid object round-trips.
  - `decode_guest_output`: invalid UTF-8 whose lossy text puts a multi-byte character
    across byte `MAX_QUOTED_OUTPUT_LEN` is
    `InvalidOutput`, its quote is cut on a char boundary, and it holds `U+FFFD`.
- `mem_host.rs`: `parse_recall` on a valid payload (text, budget default, `as_of`,
  `known_at`), on an unknown key, on a missing `text` and on `max_chunks: 0`. The existing
  async recall tests stay as they are and pin that `dispatch_mem_recall` still calls it.
- `detect/mod.rs`:
  - `decode_detect_args` across all six `DETECT_FNS` with valid args, and an unknown
    function name.
  - U2, failing first: per function, an unknown key is refused and named (`visiblity` on
    `claim`, `evidance` on `disposition`, `windows` on `precision`, `x` on each reader).
    A non-object is refused. A `null` under an unknown key is refused. The unknown key is
    named before a missing `logic_id`.

Tier 2: `detect_rejects_bad_input_instead_of_fabricating`
(`gecko-bin/tests/cyber_detect_test.rs`) gains a `claim` carrying `visiblity`. It is refused
through the bridge, and `belief_count` is unchanged.

Fuzz: each target builds under `cargo +nightly fuzz check` and runs 600 s with
`just fuzz-all 600`. Each crash gets a failing-first unit test in the owning crate, then
the fix, then its input in `seeds/<target>/`.

## Docs

- `extensions/cyber-gecko/README.md`: under `claim`, `disposition` and `precision`, "Any
  other argument is refused, naming it." `coverage_gaps`, `blinded` and `recommend_sources`
  each take no arguments.
- `fuzz/README.md` as above.
- The ledger: N43 moves to Landed with its pinning tests and the Runs result. The row's two
  wrong anchors are not carried over.
- `KNOWN-LIMITATIONS.md`: only if a run finds something.

## Out of scope

- `stash_outcome` (U1).
- `parse_run_args`, `gecko.toml` and server request bodies, as N39 ruled.
- A pre-parse YAML guard, unless a run reproduces an OOM.
