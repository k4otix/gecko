# N43: Untrusted-Decoder Fuzzing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give every decoder of guest bytes or sensor files a cargo-fuzz target that calls
the production entry point, and make cyber's detect bridge refuse unknown argument keys.

**Architecture:** Each decoder that is still inline gets a small entry point, which
production calls and the fuzz target calls too (`decode_guest_args`,
`decode_guest_output`, `parse_recall`, `decode_detect_args`). Four new targets in the
out-of-workspace `fuzz/` crate assert invariants beyond "no panic". The cyber decoder gains
a key check modelled on mem's `check_payload`.

**Tech Stack:** Rust 2024, cargo-fuzz 0.13 / libFuzzer (nightly), serde_json, serde_yaml 0.9.

**Spec:** `docs/superpowers/specs/2026-12-12-n43-untrusted-decoder-fuzzing-design.md`

## Global Constraints

- Every new `#[doc(hidden)] pub` item is called by the production path it stands for.
  No `pub(crate)` type or field becomes public.
- Every existing guest-facing message stays word for word: "the args JSON is over 8 MiB",
  "the args JSON lies outside guest memory", "the args JSON is not UTF-8",
  "invalid args JSON: {e}", "guest wrote no output", "guest output is not JSON: ",
  "guest output is not a result envelope: ", and "unknown detect function {func:?}".
- New cyber refusals use exactly these forms:
  - `cyber-gecko.{func} arguments must be a JSON object, got {shown}`
  - `cyber-gecko.{func} does not accept the argument {shown}; it accepts {names joined by ", "}`
  - `cyber-gecko.{func} does not accept the argument {shown}; it takes no arguments`

  `{shown}` is `gecko_extension_api::shown` of the value, or of the key as a JSON string.
- The fuzz bar is N39's: seeded, `-rss_limit_mb=2048 -seed=1`, 600 s per target, with no
  crash, leak or OOM.
- Comments are greenfield (`CLAUDE.md`). Stage named paths only, never `git add -A <dir>`.
- Gates before each commit: `just lint`. Before the review handoff: `just pre-review`, and
  `just pre-review-it` when a TypeDB is already up on `localhost:1729`.
- The serviceless suite:
  `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber --lib --bins -j 1`
  (as `scripts/ci-checks.sh test-serviceless`; without `--lib --bins` it reaches the
  Tier-2 tests).

## Review Focus

1. A guest passing `args_json_len = u32::MAX` must still hear "is over 8 MiB", not "lies
   outside guest memory". Pinned in Task 1.
2. Guest stdout that is invalid UTF-8, over 1024 bytes, with a multi-byte character across
   the cut must give `InvalidOutput` with a char-boundary quote, never a panic. Pinned in
   Task 1.
3. A playbook calling `coverage_gaps()` with no args reaches the host as `{}` and must still
   work. Pinned in Task 3 (`{}` accepted for each reader).
4. A host caller passing `null` or an array as cyber args must be refused as a non-object,
   not served. Pinned in Task 3.
5. An unknown cyber key whose value is `null` (`{"visiblity": null}`) must be refused, not
   skipped. Pinned in Task 3.

---

### Task 1: Guest byte decoders in `wasm_executor.rs`

**Files:**
- Modify: `core/gecko-engine/src/sandbox/wasm_executor.rs` (`read_guest_str` :117,
  `MAX_QUOTED_OUTPUT_LEN` :142, `read_guest_output` :160, the args read :659–:663, step 6
  :751–:756, tests module)

**Interfaces:**
- Produces (all in `gecko_engine::sandbox::wasm_executor`, already a `pub mod`):
  - `#[doc(hidden)] pub fn decode_guest_args(bytes: &[u8]) -> Result<serde_json::Value, String>`
  - `#[doc(hidden)] pub fn decode_guest_output(bytes: &[u8]) -> Result<serde_json::Value, (FailureKind, String)>`
  - `#[doc(hidden)] pub const MAX_QUOTED_OUTPUT_LEN: usize = 1024`
  - `#[doc(hidden)] pub const NOT_JSON_PREFIX: &str = "guest output is not JSON: "`
  - `#[doc(hidden)] pub const NOT_ENVELOPE_PREFIX: &str = "guest output is not a result envelope: "`
  - private `fn read_guest_bytes(mem: &[u8], ptr: u32, len: u32, max: usize) -> Result<&[u8], ReadError>`

- [ ] **Step 1: Write the failing tests.**
  - `read_guest_str_names_each_failure` gains
    `assert_eq!(read_guest_str(&mem, 0, u32::MAX, 8), Err(ReadError::TooLong));`. This is a
    regression test and passes today.
  - `read_guest_bytes_checks_the_cap_before_the_bounds`:
    `read_guest_bytes(&mem, u32::MAX, u32::MAX, 8) == Err(TooLong)`, and `(3, 2, 8)` is
    `Err(OutOfBounds)`.
  - `decode_guest_args_names_each_failure`:
    - `vec![b' '; MAX_ARGS_JSON_LEN + 1]` gives `"the args JSON is over 8 MiB"`;
    - `b"\xff"` gives `"the args JSON is not UTF-8"`;
    - `b"{"` gives an error starting `"invalid args JSON: "`;
    - `br#"{"a":1}"#` gives `Ok(json!({"a":1}))`.
  - `decode_guest_output_quotes_invalid_utf8_on_a_char_boundary`. The input is
    `b"\xff"` followed by 1020 `x` bytes, then `"é"`, then `"tail"`. The lossy text is
    `U+FFFD` (3 bytes) + 1020 `x`, so `"é"` occupies bytes 1023..1025 across the 1024 cut.
    Expect `Err((InvalidOutput, msg))` where `msg` starts with `NOT_JSON_PREFIX`, and the
    quote contains `'\u{FFFD}'` and ends with `'…'`. Without `…`, the quote is exactly
    1023 bytes, which proves the cut backed up off byte 1024.
  - `decode_guest_output_cuts_before_a_replacement_char_across_the_cap`: 1023 `x` bytes,
    then `b"\xff"`, then `"tail"`. The `U+FFFD` straddles byte 1024, so the quote without
    `…` is 1023 `x` bytes.
  - `decode_guest_output_reads_an_ok_envelope`: `br#"{"ok":5}"#` gives `Ok(json!(5))`.

- [ ] **Step 2: Run them and watch them fail to compile.**
  Run: `cargo nextest run -p gecko-engine --no-default-features --lib wasm_executor -j 1`.
  Expected: errors for `read_guest_bytes`, `decode_guest_args`, `decode_guest_output`,
  `NOT_JSON_PREFIX`.

- [ ] **Step 3: Implement.**
  - `read_guest_bytes` holds today's `TooLong`-then-`OutOfBounds` logic, and
    `read_guest_str` becomes it plus `from_utf8`.
  - `decode_guest_args` re-checks the cap (`read_error("the args JSON", "8 MiB", TooLong)`),
    runs `from_utf8` (`read_error(.., NotUtf8)`), then `serde_json::from_str`.
  - `host_call_extension` uses `read_guest_bytes(mem, args_json_ptr, args_json_len,
    MAX_ARGS_JSON_LEN)` with today's `map_err`, then `decode_guest_args`.
  - `decode_guest_output` is `read_guest_output(&String::from_utf8_lossy(bytes))`, and step
    6 calls it.
  - `read_guest_output` builds its two messages from the prefix consts.

- [ ] **Step 4: Run the tests and the module's suite.** Use the same command; all pass.

- [ ] **Step 5: Commit.** Run `just lint`, then
  `git add core/gecko-engine/src/sandbox/wasm_executor.rs`
  and commit:
  `refactor(sandbox): decode guest args and output through one entry point each`.

### Task 2: `parse_recall` and the mem key tables

**Files:**
- Modify: `core/gecko-engine/src/sandbox/mem_host.rs` (`RESERVED_PROVENANCE_KEYS` :113,
  `HOST_STAMPED_TIME_KEYS` :117, `allowed_keys` :407, `dispatch_mem_recall` :928, tests)

**Interfaces:**
- Produces:
  - `pub fn parse_recall(p: &Value) -> Input<(RecallQuery, ContextBudget)>`. `Input<T>` is
    `Result<T, MemInputError>`, and `MemInputError.field`/`.message` are `pub`. Its decoding
    order is `check_payload`, `text`, `as_of`, `known_at`, `max_chunks` (default
    `DEFAULT_RECALL_MAX_CHUNKS`).
  - `#[doc(hidden)] pub const RESERVED_PROVENANCE_KEYS: [&str; 4]`
  - `#[doc(hidden)] pub const HOST_STAMPED_TIME_KEYS: [&str; 2]`
  - `#[doc(hidden)] pub fn allowed_keys(func: MemHostFn) -> &'static [&'static str]`

- [ ] **Step 1: Write the failing test** `parse_recall_reads_and_refuses_like_the_bridge`:
  - `{"text":"q"}` gives text `"q"`, `as_of`/`known_at` `None`, and `max_chunks == 8`;
  - `{"text":"q","max_chunks":3,"as_of":"2026-01-01T00:00:00Z","known_at":"2026-01-02T00:00:00Z"}`
    gives both datetimes and 3;
  - `{"text":"q","bogus":1}` is an error with `field == "bogus"`;
  - `{}` is an error with `field == "text"`;
  - `{"text":"q","max_chunks":0}` is an error with `field == "max_chunks"`.
- [ ] **Step 2: Run it and watch it fail.**
  Run: `cargo nextest run -p gecko-engine --no-default-features --lib mem_host -j 1`.
  Expected: `parse_recall` is not found.
- [ ] **Step 3: Implement** `parse_recall` by moving the inline decoding.
  `dispatch_mem_recall` becomes `let (query, budget) = parse_recall(p).map_err(input)?;`.
  Mark the three tables `#[doc(hidden)] pub`.
- [ ] **Step 4: Run the module's suite.** All pass, including the async recall tests, which
  pin the bridge.
- [ ] **Step 5: Commit.** Run `just lint`, then `git add core/gecko-engine/src/sandbox/mem_host.rs`
  and commit: `refactor(mem): parse_recall is the recall bridge's decoder`.

### Task 3: Cyber detect decoder and unknown-argument refusal (U2)

**Files:**
- Modify: `extensions/cyber-gecko/src/detect/mod.rs` (`DETECT_FNS` :105, `dispatch` :146,
  `claim_request` :178, tests)
- Modify: `gecko-bin/tests/cyber_detect_test.rs` (`detect_rejects_bad_input_instead_of_fabricating` :283)
- Modify: `extensions/cyber-gecko/README.md` (sections `claim`, `disposition`,
  `coverage_gaps`, `blinded`, `recommend_sources`, `precision`)

**Interfaces:**
- Produces, all re-exported from `cyber_gecko::detect`:
  - `#[doc(hidden)] pub const DETECT_FNS: [&str; 6]`
  - `#[doc(hidden)] pub fn detect_arg_names(func: &str) -> Option<&'static [&'static str]>`.
    It returns `None` for an unknown `func`, and the table in the design's U2 section
    otherwise (empty for the three readers).
  - `#[doc(hidden)] pub fn decode_detect_args(func: &str, args: &Value) -> Result<(), String>`
  - private `enum DetectCall`, `fn decode_detect_call(func, args) -> Result<DetectCall, String>`,
    `fn check_args(func: &str, args: &Value) -> Result<(), String>`

- [ ] **Step 1: Write the failing unit tests.**
  - `an_unknown_argument_is_refused_by_name`. Each of these is `Err`, the message contains
    the key in quotes, and for the first three it contains "it accepts":
    - `("claim", valid claim args + "visiblity":"shared")`
    - `("disposition", valid + "evidance":[])`
    - `("precision", {"logic_id":"d","window":60,"windows":1})`
    - each reader with `{"x":1}`, whose message ends "it takes no arguments".
  - `an_unknown_argument_is_refused_even_when_null`: `claim` with `"visiblity": null` is `Err`.
  - `detect_args_must_be_an_object`: each of the six with `json!(null)`, `json!([])` and
    `json!("s")` is `Err`, and the message contains "must be a JSON object".
  - `the_unknown_argument_is_named_before_a_missing_one`: `claim` with `{"zz":1}` gives an
    error that contains `"zz"` and does not contain `missing required` (the refusal's
    "it accepts" list names `logic_id`, so test for the missing-field wording instead).
  - `decode_detect_args_accepts_each_function`: each reader with `{}` is `Ok`. `claim`,
    `disposition` and `precision` with the existing valid args from the tests at :1448 are
    `Ok`. `("nope", {})` and `("nope", json!(1))` both give `"unknown detect function \"nope\""`.
  - `detect_arg_names_covers_every_detect_fn`: `DETECT_FNS.iter().all(|f| detect_arg_names(f).is_some())`,
    and `detect_arg_names("nope")` is `None`.
- [ ] **Step 2: Run them and watch the U2 tests fail.**
  Run: `cargo nextest run -p cyber-gecko --no-default-features --lib detect -j 1`.
  Expected: compile errors first. With the new names stubbed, the unknown-key and
  non-object tests fail on `Ok`.
- [ ] **Step 3: Implement.**
  - `decode_detect_call` resolves `func` first with
    `detect_arg_names(func).ok_or_else(|| format!("unknown detect function {func:?}"))?`,
    then runs `check_args` (object first, then each key against
    `detect_arg_names`, in the object's iteration order), then the existing
    `*_request`. Unit variants are used for the readers.
  - `dispatch` matches on `DetectCall`, and its `other =>` arm moves into
    `decode_detect_call`.
  - `decode_detect_args` maps the result to `()`.
  - The three `pub` items are defined in `detect/mod.rs`, so they are already
    `cyber_gecko::detect::*`; add no `pub use` for them.
- [ ] **Step 4: Run the module's suite.** All pass, including
  `claim_arguments_are_checked_in_their_documented_order`.
- [ ] **Step 5: Extend the Tier-2 test, failing first.** Write it together with Step 1, and
  when TypeDB is up run it at Step 2: it fails, because today the claim is written. In
  `detect_rejects_bad_input_instead_of_fabricating`, replace `apply_schemas(&test_db)` with
  `seed_detection_graph(&test_db)`, which applies the three schemas itself
  (`gecko-bin/tests/common/stix_objects.rs:51`), so `LOGIC_ID` and
  `attack::TECHNIQUE_ATTACK_ID` exist and the claim would otherwise succeed. Clone `graph`
  before it moves into `cyber_extension_callback`, and take `belief_count(&graph)` before.
  The claim uses those two ids. Assert that a `claim` with valid args plus
  `"visiblity":"shared"` is `Err` containing `"visiblity"`, and that `belief_count` is
  unchanged.
  Run: `cargo nextest run -p gecko-bin --no-default-features --features cyber --test cyber_detect_test detect_rejects_bad_input -j 1`.
  This needs TypeDB; when none is up, record it as not run. Expected after Step 3: PASS.
- [ ] **Step 6: Update the README.**
  - Under the `claim`, `disposition` and `precision` tables: "Any other argument is
    refused, naming it."
  - In the `coverage_gaps`, `blinded` and `recommend_sources` sections: "It takes no
    arguments; any argument is refused."
- [ ] **Step 7: Commit.** Run `just lint`, then
  `git add extensions/cyber-gecko/src/detect/mod.rs gecko-bin/tests/cyber_detect_test.rs extensions/cyber-gecko/README.md`
  and commit: `fix(cyber): the detect bridge refuses an argument it does not take`.

### Task 4: The four fuzz targets, seeds, dictionaries and recipes

**Files:**
- Modify: `fuzz/Cargo.toml`, `fuzz/Cargo.lock` (rewritten by `cargo fuzz check`), `justfile` (:125–:132), `.github/workflows/verification.yml`
  (matrix), `fuzz/README.md`
- Create:
  - `fuzz/fuzz_targets/{mem_guest_args,cyber_guest_args,sensor_file,guest_output}.rs`
  - `fuzz/seeds/<each>/…`
  - `fuzz/dicts/<each>.dict`

**Interfaces:**
- Consumes:
  - Task 1's `decode_guest_args`, `decode_guest_output` and the consts;
  - Task 2's `parse_recall`, the `parse_*` functions, `bind_mem_call`, `MemHostFn::all()`,
    `allowed_keys` and the two key tables;
  - Task 3's `DETECT_FNS`, `detect_arg_names` and `decode_detect_args`;
  - `cyber_gecko::sensors::{parse, to_okf, is_valid_name}`.

- [ ] **Step 1: Add dependencies and bins** to `fuzz/Cargo.toml`:
  - `gecko-extension-api = { path = "../core/gecko-extension-api", default-features = false }`;
  - `serde_json = "1"`;
  - four `[[bin]]` blocks in the existing shape.
- [ ] **Step 2: Write the targets.** The assertions are the design's Targets table, verbatim.
  - `mem_guest_args` builds one `RunContext::new(ActorId::new("fuzz"),
    ProvenanceSource::ExecutableDoc { concept_id: ConceptId::new("fuzz/doc") }, DateTime::default())` (the
    epoch; `DateTime` is re-exported by `gecko-extension-api`, so no `chrono` dependency) per
    input. Inputs are cheap, so it needs no `static`.
  - Both selector targets start with
    `let Some((&sel, rest)) = data.split_first() else { return };`, then index
    `MemHostFn::all()[sel as usize % 7]` or `DETECT_FNS[sel as usize % 6]`.
  - `guest_output` branches on the `FailureKind`, never on the message, because a `Script`
    error carries any guest string (`{"err":"guest output is not JSON: x"}` is a `Script`).
    `FailureKind` is `#[non_exhaustive]`, so the match needs a `_ => panic!` arm.
    - `Script`: assert the message is non-blank.
    - `InvalidOutput`: the message is "guest wrote no output", or it starts with one of the
      two prefixes. Strip the prefix and any trailing `…`;
    - assert `quote.len() <= MAX_QUOTED_OUTPUT_LEN`, and that
      `String::from_utf8_lossy(data).trim().starts_with(quote)`.
- [ ] **Step 3: Seeds.** One file per input, named for its source, from the sources the
  design lists. The first byte of each `mem_guest_args` seed is the `MemHostFn::all()`
  index, and of each `cyber_guest_args` seed the `DETECT_FNS` index, as a raw byte
  (`\x00`–`\x06`), not an ASCII digit.
- [ ] **Step 4: Dictionaries.** Use the design's lists, one quoted token per line in
  libFuzzer syntax (`"logic_id"`). Escape `"` and `\` inside a token: `{"ok":` is written
  `"{\"ok\":"`. A malformed line makes libFuzzer exit at startup.
- [ ] **Step 5: Recipes.**
  - `just fuzz` adds `$( [ -f dicts/{{target}}.dict ] && echo -dict=dicts/{{target}}.dict )`
    to the libFuzzer args.
  - `just fuzz-all` is one recipe line, because `just` runs each line in its own shell:
    `targets=$(cd fuzz && cargo +nightly fuzz list) || exit 1; for t in $targets; do just fuzz "$t" {{secs}} || exit 1; done`.
  - The workflow matrix lists all eight targets.
- [ ] **Step 6: Verify the build and a smoke run.**
  Run `cd fuzz && cargo +nightly fuzz check`. Expected: all eight build.
  Run `just fuzz <t> 30` for each new target. Expected: each ends `Done` with no crash, and
  libFuzzer logs `Dictionary: N entries`.
- [ ] **Step 7: Update `fuzz/README.md`** with the four target rows, the seeds and
  dictionaries sections, and a note that `fuzz-all` reads `cargo fuzz list`.
- [ ] **Step 8: Commit.** Run `just lint`, then `git add` each new and changed path by name,
  `fuzz/Cargo.lock` included, and commit: `test(fuzz): targets for guest args, guest output and sensor files`.

### Task 5: The 10-minute runs

- [ ] **Step 1: Run every target for 600 s.** Run `just fuzz-all 600`, which also runs
  N39's four, in the background. Expected: exit 0.
- [ ] **Step 2: Handle any crash.** For each crash under `fuzz/artifacts/<t>/`:
  - reproduce it with `cargo +nightly fuzz run <t> <file>`;
  - write a failing unit test in the owning crate that feeds those bytes to the same entry
    point, then fix the code and watch the test pass;
  - copy the input into `fuzz/seeds/<t>/`;
  - re-run that target for 600 s.

  An OOM in `sensor_file` is the case where a YAML guard is warranted (design, Rulings).
  Record it in `KNOWN-LIMITATIONS.md`.
- [ ] **Step 3: Record the runs.** Add the four new rows to `fuzz/README.md`'s Runs table,
  dated, from libFuzzer's final stats (executions, exec/s, coverage, corpus entries, peak
  RSS).
- [ ] **Step 4: Commit.** Stage `fuzz/README.md`, plus any seeds, fixes and
  `docs/refactor/KNOWN-LIMITATIONS.md` if Step 2 changed it, and commit:
  `docs(fuzz): ten-minute runs of the N43 targets`.

### Task 6: Close the item

- [ ] **Step 1: Run the gates.** Run `just pre-review`, and `just pre-review-it` if TypeDB
  is up. Record each exit code.
- [ ] **Step 2: Get the test counts.** Run `just test-counts -p gecko-engine` and
  `just test-counts -p cyber-gecko`. Any count the ledger quotes comes from these.
- [ ] **Step 3: Update the ledger.** Move N43 from Next up to Landed, naming the design,
  the pinning tests (Tasks 1–3), the eight fuzz targets and the Runs result. Update the
  intro's "Last reconciled" line, and the Next up prose that mentions N43.
- [ ] **Step 4: Update `KNOWN-LIMITATIONS.md`,** only for what a run found.
- [ ] **Step 5: Commit** with `git add docs/refactor/OWED-WORK-LEDGER.md` (plus
  `docs/refactor/KNOWN-LIMITATIONS.md` if changed):
  `docs(ledger): N43 landed`.
- [ ] **Step 6: Write the code handoff,** `handoff-code-r1.md` in `.superpowers/sdd/N43/`,
  with the review-handoff skill.
