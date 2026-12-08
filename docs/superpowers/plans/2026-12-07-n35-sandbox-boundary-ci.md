# N35 Sandbox Boundary, Guest ABI and CI Integrity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the four N35 gaps:
- scopes can no longer alias through `:`;
- a playbook's returned `{success:false}` is plain output;
- `deep_freeze` is iterative;
- CI checks the guest and the real model pin, and `gecko-bin --password` reads `GECKO_TYPEDB_PASSWORD`.

**Architecture:**
- One `Scope` parser in `gecko-extension-api` serves the OKF parser, the executor and extension
  assembly.
- The guest prints a tagged `{"ok":…}` / `{"err":…}` envelope, and the host decodes it with a
  serde enum.
- The model-bump gate compares the `fetch.rs` declarations directly, not through a diff.

**Tech Stack:** Rust (wasmtime, Boa, serde, clap), GitHub Actions, POSIX shell and awk.

**Spec:** `docs/superpowers/specs/2026-12-07-n35-sandbox-boundary-ci-design.md`

## Global Constraints

- **Scope parts.** A scope part is non-empty, with no `:` and no whitespace anywhere. A scope is
  `ext:func` with exactly one `:`.
- **A malformed `SandboxRun.scopes` entry** refuses the run as `FailureKind::Setup`, naming the
  entry.
- **Guest output.** The guest's stdout is exactly `{"ok": <value>}` or `{"err": "<non-blank message>"}`.
  - An `undefined` result prints `{"ok":null}`.
  - On `err`, `ExecutionResult.output` is `null`.
- **Envelope violations are `FailureKind::InvalidOutput`.** That covers more than one key, an
  unknown key, a non-string `err`, and a blank `err`. The message is
  `guest output is not a result envelope: <quote>`. The quote is at most 1 KiB, cut on a UTF-8
  boundary.
- **Stdout over 10 MiB** stays `FailureKind::OutputLimit`.
- **The S3 order holds** on a host call: name check, then scope check, then args read.
- **Comments are greenfield** (`CLAUDE.md`). All TQL stays untouched.
- **After any edit to `core/js-sandbox/src/main.rs`,** run `just build-guest`, and commit
  `core/gecko-engine/src/sandbox/quickjs.wasm` in the same commit.
- **Gates before every commit:**
  - `cargo fmt --all -- --check`;
  - both workspace clippy runs (`--no-default-features`, with and without `--features cyber`);
  - `cargo clippy -p js-sandbox --target wasm32-wasip1 --locked -- -D warnings` when the guest
    changes.
- **Stage named paths only.**

## Rulings from the plan review

- **A missing pin declaration counts as a bump.** It goes through the label gate rather than
  failing the job. The design asked for a loud failure, and it still is one: the job fails
  without the `tier3-validated` label. A hard failure would block every rename for good.
- **The `--password` env tests.** A Tier 1 unit test checks clap's declared env name and the
  flag precedence; no in-process test sets the variable. A Tier 2 subprocess test sets a wrong
  password in the environment and expects `TypedbAuthFailed`.
- **`targets: wasm32-wasip1` stays explicit** in the toolchain step, though
  `rust-toolchain.toml` already lists it.
- **`CLAUDE.md` is updated in Task 8,** as the user decided: the "What CI actually runs" list
  gains the guest clippy, and the "`--exclude js-sandbox` everywhere" line notes that the guest
  is clippy-checked for `wasm32-wasip1`.

## Review Focus

1. **A stale prebuilt guest.** The old `{"success":false,"error":…}` shape must fail as
   `InvalidOutput`, never succeed. Pinned in Task 5 (`a_pre_envelope_failure_is_invalid_output`).
2. **A playbook that returns an object with `ok` or `err` keys,** such as `({err: "x"})`. It must
   succeed with that object as output: the guest wraps it, so the host sees `{"ok":{"err":"x"}}`.
   Pinned in Task 5 (`a_returned_err_key_is_output`).
3. **A playbook that throws a non-Error value** (`throw 5`). It must be a `Script` failure with a
   non-blank message. Pinned in Task 5 (`throwing_a_non_error_is_a_script_failure`).
4. **Unicode in a granted scope** (`mém:recall`). It is a valid part, because only `:` and
   whitespace are banned, and it matches the same call exactly. Pinned in Task 1
   (`unicode_parts_are_allowed`).
5. **A scope bump hidden in a second hunk of `fetch.rs`,** with an unrelated edit higher up in
   the file. The gate compares declarations, so it is caught. Pinned in Task 7 (fixture case
   `two_hunks`).

---

### Task 1: The `Scope` parser

**Files:**
- Create: `core/gecko-extension-api/src/scope.rs`
- Modify: `core/gecko-extension-api/src/lib.rs` (`pub mod scope;` and `pub use scope::{Scope, is_scope_part};`)

**Interfaces:**
- Produces:
  - `pub fn is_scope_part(s: &str) -> bool`;
  - `#[derive(Debug, Clone, PartialEq, Eq)] pub struct Scope { pub ext: String, pub func: String }`;
  - `impl Scope { pub fn parse(s: &str) -> Option<Scope>; pub fn grants(&self, ext: &str, func: &str) -> bool }`;
  - `impl Display for Scope`, which writes `ext:func`.

- [ ] **Step 1: Write the failing unit tests** in `scope.rs` `mod tests`:
  - `valid_scopes_parse`: `mem:recall` gives `Scope{ext:"mem",func:"recall"}`, and
    `mem-gecko:derive` and `cyber:sync_stix` parse too.
  - `malformed_scopes_do_not_parse`: each of these is `None`:
    `""`, `"bare"`, `":f"`, `"e:"`, `"a:b:c"`, `"mem :recall"`, `"mem: recall"`,
    `"me m:recall"`, `"mem:re\tcall"`, `" mem:recall"`, `"mem:recall\n"`.
  - `unicode_parts_are_allowed`: `Scope::parse("mém:recall")` is `Some`, and it grants
    `("mém","recall")` but not `("mem","recall")`.
  - `grants_matches_both_halves_only`: `Scope::parse("a:b")` grants `("a","b")`, and not
    `("a","bc")`, `("ab","")` or `("a:b","")`.
  - `is_scope_part_rules`: true for `"mem"` and `"x_y-z"`; false for `""`, `"a:b"`, `"a b"`,
    `"a\u{00A0}b"` (Unicode whitespace).
- [ ] **Step 2: Run them and watch them fail.**
  `cargo test -p gecko-extension-api scope` fails to compile (no module).
- [ ] **Step 3: Implement.**
  - `is_scope_part`: non-empty, and no char is `:` or `char::is_whitespace`.
  - `parse`: `split_once(':')`, then both halves must pass `is_scope_part`. A second `:` fails
    because the func half contains it.
  - Give each item a one-sentence doc.
- [ ] **Step 4: Run them and watch them pass.** Same command: PASS.
- [ ] **Step 5: Commit.** `git add core/gecko-extension-api/src/scope.rs core/gecko-extension-api/src/lib.rs`, with the message `extension-api: one scope parser`.

### Task 2: The OKF parser refuses malformed scopes

**Files:**
- Modify: `core/gecko-engine/src/okf/parser.rs`: `take_scopes` (around 1183) and the
  `InvalidScopes` message (around 42).

**Interfaces:**
- Consumes: `gecko_extension_api::Scope::parse`.

- [ ] **Step 1: Write the failing test.** Add `a_malformed_scope_is_refused` next to
  `a_non_list_scopes_is_refused_as_written`.
  - For each of `scopes: [mem]`, `scopes: [":recall"]`, `scopes: ["mem:"]`,
    `scopes: ["a:b:c"]` and `scopes: ["mem: recall"]`: `parse_with(...)` is
    `Err(ParseError::InvalidScopes{..})`.
  - The error's `to_string()` contains `ext:func`.
- [ ] **Step 2: Run it and watch it fail.**
  `cargo test -p gecko-engine --no-default-features --lib a_malformed_scope_is_refused` fails.
  Today's parser accepts all five.
- [ ] **Step 3: Implement.**
  - The `valid` closure in `take_scopes` becomes `item.as_str().is_some_and(|s| Scope::parse(s).is_some())`.
  - Rewrite the `take_scopes` doc comment (`parser.rs:1180-1182`) to the `ext:func` rule.
  - The `InvalidScopes` message ends with: `it must be a list of 'ext:func' strings, each half
    non-empty with no ':' or whitespace`.
- [ ] **Step 4: Run the parser tests and watch them pass.**
  `cargo test -p gecko-engine --no-default-features --lib okf::parser`: PASS, existing tests
  included.
- [ ] **Step 5: Commit** `parser.rs`, with the message `okf: scopes must be ext:func`.

### Task 3: The executor matches scope pairs and reads guest strings without copying

**Files:**
- Modify: `core/gecko-engine/src/sandbox/wasm_executor.rs`:
  - `read_guest_str` (116);
  - `ExecutorCtx.allowed_scopes` (270);
  - `evaluate`'s validation (around 505);
  - the host-call closure (around 616–655);
  - the `read_guest_str_names_each_failure` unit test (1540).
- Modify: `core/gecko-engine/tests/wasm_tests.rs`: `call_extension_requires_string_names`
  (335).

**Interfaces:**
- Consumes: `Scope`, `is_scope_part`.
- Produces:
  - `fn read_guest_str(mem: &[u8], ptr: u32, len: u32, max: usize) -> Result<&str, ReadError>`;
  - `ExecutorCtx.allowed_scopes: Vec<Scope>`.

- [ ] **Step 1: Write the failing tests** in `wasm_tests.rs`, using the existing
  `run(code, scopes, cb)` and `counting` helpers.
  - `a_malformed_granted_scope_refuses_the_run`:
    - for each of `["e:f", ":f"]`, `["e:"]`, `["a:b:c"]` and `["bare"]`, the run fails with
      `FailureKind::Setup`;
    - the error names the bad entry;
    - the callback count is 0.

    Use `evaluate` directly where `run` doesn't expose `failure_kind`.
  - `a_colon_in_a_call_name_cannot_borrow_a_scope`:
    - the code is `gecko.callExtension("a:b", "c", {})` with the granted scope `["a:b_c"]`;
    - repeat with `gecko.callExtension("a", "b:c", {})`;
    - both fail, the error contains `':'`, and the callback count is 0;
    - add a comment that the grant deliberately differs from the call: the test is about the
      name refusal, which comes before any scope lookup.
  - `a_blank_call_name_is_refused`: `gecko.callExtension("", "f", {})` with `["e:f"]` fails,
    the error contains `non-empty`, and the callback count is 0. Today it already fails, with
    `scope ':f' not granted`, so the message assertion is what makes it red.
  - In `call_extension_requires_string_names`, change the scopes to `&["e:f"]`. Its subject is
    the names, not malformed grants.
- [ ] **Step 2: Run them and watch them fail.**
  `cargo test -p gecko-engine --no-default-features --test wasm_tests -- malformed_granted colon_in_a_call blank_call_name`.
  The first fails because the run reaches the guest. The colon test fails because it is denied
  by scope, not by name (the assertion on `':'` text). The blank test fails on the message.
- [ ] **Step 3: Implement.**
  - `read_guest_str` uses `std::str::from_utf8(bytes)` and returns the borrowed `&str`. Update
    its unit test to compare against `Ok("…")`.
  - At the start of `evaluate`, next to the `timeout_ms` check, parse every `scopes` entry with
    `Scope::parse`. The first failure is `fail(FailureKind::Setup, format!("granted scope '{s}'
    is not 'ext:func' (each half non-empty, no ':' or whitespace)"))`.
  - Store the `Vec<Scope>` in `ExecutorCtx`.
  - In the closure, after both names are read: if either fails `is_scope_part`, return
    `Err("the extension and function names must be non-empty, with no ':' or whitespace")`.
  - Then check `allowed_scopes.iter().any(|s| s.grants(ext_name, func_name))`. The denial
    message stays `scope '{ext_name}:{func_name}' not granted to this concept`.
  - The args are read only after both checks.
  - Keep every borrow of `memory.data(&caller)` and `caller.data()` shared inside the closure.
    Allocate the `called` label only when the callback runs.
- [ ] **Step 4: Run the guest tests and watch them pass.**
  `cargo test -p gecko-engine --no-default-features --test wasm_tests` and `--lib sandbox`:
  PASS.
- [ ] **Step 5: Commit** both files, with the message `sandbox: scopes are (ext, func) pairs; zero-copy guest strings`.

### Task 4: Extension assembly refuses names that can't be scoped

**Files:**
- Modify: `gecko-runtime/src/config.rs`:
  - `build_extensions` (434), after the duplicate-name loop;
  - add a `#[cfg(test)] pub(crate) struct ImportExt(&'static str, &'static str)` (name, import)
    next to `NamedExt`.

**Interfaces:**
- Consumes: `is_scope_part`.

- [ ] **Step 1: Write the failing tests** in `config.rs` tests, using `config_error`.
  - Split `registered` (`config.rs:837`): a new
    `fn registered_ext(key: &str, make: impl Fn() -> Box<dyn GeckoExtension> + Send + Sync + 'static) -> ((String, ExtensionFactory), Arc<AtomicUsize>)`
    holds the counting logic, and `registered(key, name)` calls it with
    `move || Box::new(NamedExt(name))`.
  - `an_extension_name_that_cannot_be_scoped_is_refused`: for each of `"x:y"`, `"x y"` and
    `""` as the `NamedExt` name (key `"x"`), `config_error(build_extensions(&cfg_with(&["x"]), &[custom]))`
    contains `cannot be granted`.
  - `a_host_import_name_that_cannot_be_scoped_is_refused`: `ImportExt("x-ext", "do:it")` gives
    an error naming `do:it`.
- [ ] **Step 2: Run them and watch them fail.**
  `cargo test -p gecko-runtime --no-default-features --lib cannot_be_scoped`: FAIL, assembly
  succeeds.
- [ ] **Step 3: Implement.** Loop over `extensions.iter().zip(&keys)`:
  - if `!is_scope_part(extension.name())`, return a `RuntimeError::config_message(Some("extensions.enabled"), …)`
    naming the key and the name, saying it `cannot be granted as a scope ('ext:func' halves
    must be non-empty, with no ':' or whitespace)`;
  - do the same for each `host_imports()` name.
- [ ] **Step 4: Run them and watch them pass.**
  `cargo test -p gecko-runtime --no-default-features --lib config`: PASS.
- [ ] **Step 5: Commit** `config.rs`, with the message `runtime: refuse extension and import names that cannot be scoped`.

### Task 5: The guest output envelope, and an iterative `deep_freeze`

The guest and host change together. A host on the new contract with the old `quickjs.wasm`
fails every run, so this is one task and one commit.

**Files:**
- Modify: `core/js-sandbox/src/main.rs`:
  - `deep_freeze` (362);
  - `main`'s print sites (387–527);
  - replace `print_json_result` (530) with `print_ok(value: &Value)` and
    `print_err(message: &str)`; `print_ok` takes `Value` by value.
- Regenerate: `core/gecko-engine/src/sandbox/quickjs.wasm` (`just build-guest`).
- Modify: `core/gecko-engine/src/sandbox/wasm_executor.rs`:
  - delete `GuestOutput`;
  - `read_guest_output` (155);
  - its call site (737);
  - its unit tests and the `failed`/`succeeded` helpers (around 755 and 1440–1500);
  - `failure_kind_distinguishes_script_invalid_output_and_timeout` (1029).
- Modify: `core/gecko-engine/src/sandbox/engine.rs:27,35`: the `FailureKind::Script` and
  `FailureKind::InvalidOutput` docs.
- Modify: `core/gecko-engine/tests/wasm_tests.rs`:
  - replace `a_guest_failure_without_a_message_is_reported` (841);
  - add the `deep_freeze` tests next to `eval_with_args` (704).
- Regenerate: `gecko-server/openapi.json` (`just openapi`).
- Modify: `docs/refactor/guest-wasm.md`: "Run output" (50–68) and "Why it is prebuilt and
  out of CI" (90–95).

**Interfaces:**
- Produces:
  - `fn read_guest_output(stdout: &str) -> Result<serde_json::Value, (FailureKind, String)>`;
  - a private `#[derive(Deserialize)] #[serde(rename_all = "lowercase")] enum GuestEnvelope { Ok(serde_json::Value), Err(String) }`.

- [ ] **Step 1: Write the failing host unit tests** in `wasm_executor.rs` tests. These replace
  the `read_guest_output` set. Keep `empty_stdout_is_no_output` and the two quote tests, with
  their asserts adapted to `Err((kind, msg))`.
  - `an_ok_envelope_is_the_output`:
    - `{"ok":{"result":1}}` gives `Ok(json!({"result":1}))`;
    - `{"ok":null}` gives `Ok(Null)`;
    - `{"ok":{"success":false,"error":"x"}}` gives that inner object.
  - `an_err_envelope_is_a_script_failure`: `{"err":"boom"}` gives `Err((Script, "boom"))`.
  - `a_bad_envelope_is_invalid_output`: each of `{"ok":1,"err":"x"}`, `{"ok":1,"extra":2}`,
    `{"result":1}`, `{"err":7}`, `{"err":null}`, `{"err":""}`, `{"err":"  "}`, `[1]` and `5`
    gives `Err((InvalidOutput, m))`, where `m` starts with
    `guest output is not a result envelope: `.
  - `a_pre_envelope_failure_is_invalid_output`: `{"success":false,"error":"boom"}` gives
    `Err((InvalidOutput, _))`.
  - `a_long_bad_envelope_is_quoted_on_a_char_boundary`: `{"result":"ééé…"}` over 1 KiB is
    quoted, cut on a char boundary, and ends with `…`.
- [ ] **Step 2: Run them and watch them fail.**
  `cargo test -p gecko-engine --no-default-features --lib -- sandbox::wasm_executor::tests` fails
  to compile (the return type).
- [ ] **Step 3: Implement the host side.**
  - Parse to a `Value`. If that fails, it's the existing not-JSON message.
  - Otherwise apply `serde_json::from_value::<GuestEnvelope>`. If that fails, or the result is
    `Err(m)` with `m.trim().is_empty()`, it's the envelope message, quoting `text` with the
    shared quoting helper. Factor the existing 1 KiB cut into `fn quote(text: &str) -> String`.
  - `Err(m)` maps to `(Script, m)`, and `Ok(v)` to `v`.
  - At the call site: `Ok(v)` → `ExecutionResult::succeeded(v, …)`, and `Err((k, m))` →
    failed with `output: Null`. Use whichever constructors `engine.rs` already provides.
  - Doc text:
    - `Script`: `The guest's script threw, or the guest could not start it.`
    - `InvalidOutput`: `The guest's stdout was empty, not JSON, or not a result envelope.`
- [ ] **Step 4: Run them and watch them pass.** The same `--lib` command: PASS. (The guest-level
  tests aren't run until Step 9.)
- [ ] **Step 5: Write the failing guest-level tests** in `wasm_tests.rs`. They run through
  `quickjs.wasm`, so they fail until the rebuild.
  - `a_returned_success_false_is_output`: `({ success: false })` succeeds, with output
    `{"success": false}`. This replaces `a_guest_failure_without_a_message_is_reported`.
  - `a_returned_err_key_is_output`: `({ err: "x" })` succeeds, with output `{"err":"x"}`.
  - `undefined_is_null_output`: `undefined` succeeds, with output `null`.
  - `a_throw_is_a_script_failure_with_null_output`: `throw new Error("boom")` gives `Script`,
    an error containing `boom`, and output `null`.
  - `throwing_a_non_error_is_a_script_failure`: `throw 5` gives `Script`, with a non-blank
    error.
  - `deeply_nested_args_freeze` (a regression test: depth 127 already freezes under the
    recursive guest, and it goes red here only because of the envelope):
    - build the args in Rust as nested maps, 127 levels deep:
      `let mut v = json!(1); for _ in 0..127 { v = json!({"a": v}); }`;
    - the code walks to the innermost object and returns `Object.isFrozen(o)`; the output is
      `true`.
  - `args_past_the_parse_limit_fail_cleanly`: the same construction at depth 200 gives
    `Script` (not `Trap`), with an error containing `recursion limit`.
  - In `wasm_executor.rs`, `failure_kind_distinguishes…`: change the script case to
    `throw new Error('boom')`, and assert that the error contains `boom`.
- [ ] **Step 6: Run them and watch them fail** against the old guest.
  `cargo test -p gecko-engine --no-default-features --test wasm_tests`: the new tests and most
  existing ones fail with `not a result envelope`. That's expected, and it proves the
  stale-guest path.
- [ ] **Step 7: Implement the guest side.**
  - `print_ok(value: Value)` moves the value into a one-key `serde_json::Map` (no deep copy),
    and `print_err(message: &str)` prints `{"err": message}`. Both use `println!` (a full
    pipe must still abort).
  - Every former `print_json_result(false, m)` becomes `print_err(&m)`.
  - The eval-success arm prints `print_ok(json_val.unwrap_or(Value::Null))`.
  - `deep_freeze` becomes a worklist:

    ```rust
    let mut pending = vec![obj.clone()];
    while let Some(o) = pending.pop() {
        if !o.set_integrity_level(IntegrityLevel::Frozen, context)? { return Err(type_error(..)); }
        for key in o.own_property_keys(context)? {
            if let Some(child) = o.get(key, context)?.as_object() { pending.push(child); }
        }
    }
    ```

    Its doc: `Freezes obj and every object reachable through its own property values.`
- [ ] **Step 8: Rebuild and check the guest.** Run `just build-guest`, then
  `cargo clippy -p js-sandbox --target wasm32-wasip1 --locked -- -D warnings`. Expected: clean.
- [ ] **Step 9: Run the guest tests and watch them pass.**
  `cargo test -p gecko-engine --no-default-features -- --test-threads=1` passes, every
  `wasm_tests` included. Its `pipeline_tests` need TypeDB on `127.0.0.1:1729`. Then
  `cargo nextest run -p gecko-bin --no-default-features --features cyber -j 1 cli_json run_args sandbox`
  passes. `cli_json_test.rs:494` still sees `Script` from its failing playbook. If that
  playbook returns `{success:false}`, change it to `throw`.
- [ ] **Step 10: Regenerate the API doc and update the guide.**
  - Run `just openapi`. Then
    `cargo nextest run -p gecko-server --no-default-features --features cyber committed_openapi`
    passes.
  - Rewrite `guest-wasm.md` "Run output" to the envelope table from the spec.
  - Rewrite "Why it is prebuilt" to say CI never rebuilds the binary, but does clippy-check the
    guest source for `wasm32-wasip1`.
- [ ] **Step 11: Commit** in one commit, with the message
  `guest: tagged result envelope; iterative deep_freeze`. Stage:
  - `core/js-sandbox/src/main.rs`;
  - `core/gecko-engine/src/sandbox/quickjs.wasm`;
  - `core/gecko-engine/src/sandbox/wasm_executor.rs`;
  - `core/gecko-engine/src/sandbox/engine.rs`;
  - `core/gecko-engine/tests/wasm_tests.rs`;
  - `gecko-server/openapi.json`;
  - `docs/refactor/guest-wasm.md`;
  - any `gecko-bin` test touched in Step 9.

### Task 6: `gecko-bin --password` reads `GECKO_TYPEDB_PASSWORD`

**Files:**
- Modify: `gecko-bin/Cargo.toml:36` (`clap = { workspace = true, features = ["env"] }`).
- Modify: `gecko-bin/src/main.rs:50-52`.
- Modify: every `Command::new(env!("CARGO_BIN_EXE_gecko"))` in `gecko-bin/tests/` (13 files)
  gains `.env_remove("GECKO_TYPEDB_PASSWORD")`.
- Create: `gecko-bin/tests/password_env_test.rs`.

- [ ] **Step 1: Write the failing tests** in `password_env_test.rs`. They are serviceless.
  - `help_names_the_variable_but_never_its_value`: `gecko --help` with
    `GECKO_TYPEDB_PASSWORD=s3cret-from-env` exits 0. Stdout contains `GECKO_TYPEDB_PASSWORD`
    and does not contain `s3cret-from-env`.
  - In a new `#[cfg(test)] mod tests` in `gecko-bin/src/main.rs`, add
    `the_password_falls_back_to_the_environment`. It mutates no environment: edition 2024
    makes `set_var` unsafe, and it races parallel tests.
    - Find the `password` arg on `Cli::command()` (`use clap::CommandFactory`).
    - Assert its `get_env() == Some(OsStr::new("GECKO_TYPEDB_PASSWORD"))`.
    - Assert `is_hide_env_values_set()`.
    - Assert that `Cli::try_parse_from(["gecko", "--password", "flag", "status"])` gives
      `cli.password == "flag"`.
  - End to end, against live TypeDB, in `cli_json_test.rs`'s bad-credentials block (around 505),
    add a second call that drops `--password` and sets
    `.env("GECKO_TYPEDB_PASSWORD", "not-the-password")` on the command.
    - Expected: `ErrorCode::TypedbAuthFailed`.
    - The `Rig::gecko` helper builds the `Command`, so add a variant taking extra env, or build
      that one command inline.
- [ ] **Step 2: Run them and watch them fail.**
  `cargo test -p gecko-bin --no-default-features --test password_env_test` and
  `cargo test -p gecko-bin --no-default-features --bin gecko the_password_falls_back`. The red is a
  compile error: `get_env` and `is_hide_env_values_set` exist only with clap's `env` feature, so
  the help test fails and the unit test doesn't build.
- [ ] **Step 3: Implement.**
  - `#[arg(long, env = "GECKO_TYPEDB_PASSWORD", hide_env_values = true, default_value = "password", global = true)]`.
  - The doc comment matches `gecko-server`'s wording.
  - Add the `env_remove` calls.
- [ ] **Step 4: Run them and watch them pass.** The same commands, plus
  `cargo nextest run -p gecko-bin --no-default-features --features cyber -j 1`: PASS.
- [ ] **Step 5: Add the README note and commit.** `README.md` has no `gecko` CLI password note.
  Add one sentence where the CLI's TypeDB connection flags are described (find it with
  `grep -n -- '--address' README.md`), in the `gecko-mcp` wording at line 143: the password
  comes from `--password` or `GECKO_TYPEDB_PASSWORD` (default `password`), and the flag wins. Commit `gecko-bin/Cargo.toml`, `Cargo.lock` (if touched),
  `gecko-bin/src/main.rs`, the named test files and `README.md`, with the message
  `cli: --password reads GECKO_TYPEDB_PASSWORD`.

### Task 7: CI checks the guest and the real model pin

**Files:**
- Create: `scripts/model-pin-decls.sh`. It prints the `PINNED_MODEL_REVISION` and
  `BGE_LARGE_EN_V15_CHECKSUMS` declarations of `fetch.rs` read from stdin, and exits 1 if
  either is missing.
- Create: `scripts/test-model-pin-decls.sh`. It is the fixture-driven check described in Step 1.
- Modify: `.github/workflows/ci.yml`:
  - the `model-bump-gate` detect step (47–85) and its header comment (25–35);
  - the `build-and-test` toolchain step (116–120);
  - a new clippy step after `Clippy (candle-free, cyber)`.

**Interfaces:**
- Produces: `scripts/model-pin-decls.sh < fetch.rs`. On stdout it prints the
  `pub const PINNED_MODEL_REVISION …;` line or lines, then `const BGE_LARGE_EN_V15_CHECKSUMS`
  through its closing `];`. It exits 1 with a message on stderr when either is absent.

- [ ] **Step 1: Write the failing fixture check** `scripts/test-model-pin-decls.sh`. Each case
  copies `core/gecko-semantic-index/src/fetch.rs` to the scratch dir, applies one edit with
  `sed … < in > out` (never `sed -i`, which differs between BSD and GNU),
  and compares `model-pin-decls.sh` output for the original and the edited copy.

  | case | edit | expected |
  |---|---|---|
  | `revision` | change the revision SHA | differs |
  | `safetensors_digest` | change the `45e19…` digest | differs |
  | `two_hunks` | change the first line of the file and the `45e19…` digest | differs |
  | `unrelated` | change a line in `download_file` or another fn body | same |
  | `renamed` | rename `PINNED_MODEL_REVISION` | script exits exactly 1 (so Step 2's missing-script 127 can't pass) |

  The test prints `ok <case>` per case and exits non-zero on any miss.
- [ ] **Step 2: Run it and watch it fail.** `sh scripts/test-model-pin-decls.sh`: FAIL
  (the script is missing).
- [ ] **Step 3: Implement `model-pin-decls.sh`.**
  - POSIX `sh` plus `awk`.
  - Print from `/^pub const PINNED_MODEL_REVISION/` through the first line ending in `;`.
  - Print from `/^const BGE_LARGE_EN_V15_CHECKSUMS/` through the first line matching `^];`.
  - Track a found flag for each. If either is missing, `exit 1` with
    `model-pin-decls: <name> not found` on stderr.
- [ ] **Step 4: Run it and watch it pass.** `sh scripts/test-model-pin-decls.sh`: every case
  prints `ok`.
- [ ] **Step 5: Wire it into the gate.**
  - In the detect step:
    - `BASE_PIN="$(git show "$BASE_SHA:core/gecko-semantic-index/src/fetch.rs" | sh scripts/model-pin-decls.sh)"`;
    - the same for `HEAD_PIN`;
    - capture each side in two statements:
      - `BASE_SRC="$(git show "$BASE_SHA:core/gecko-semantic-index/src/fetch.rs")"`, which
        aborts on a `git show` failure under `set -euo pipefail`;
      - `BASE_PIN="$(printf '%s\n' "$BASE_SRC" | sh scripts/model-pin-decls.sh)" || BASE_PIN=MISSING`.

      Do the same for `HEAD_*`. A missing declaration counts as a bump, so a rename goes
      through the `tier3-validated` label path;
    - it is a bump when `[ "$BASE_PIN" = MISSING ] || [ "$HEAD_PIN" = MISSING ] || [ "$BASE_PIN" != "$HEAD_PIN" ]`.
      Two `MISSING` sides must never compare equal and pass;
    - on a bump, `FETCH_HITS="fetch.rs: PINNED_MODEL_REVISION or BGE_LARGE_EN_V15_CHECKSUMS changed or missing"`;
    - add `$FETCH_HITS` to the `CHANGED` printf.
  - Fix the awk region scan: in the `/^@@/` rule, print the held hunk when
    `in_hunk && has_fn`, before it resets.
  - Update the header comment to name `fetch.rs` and the declaration comparison.
  - Add `sh scripts/test-model-pin-decls.sh` as a step in `build-and-test`, so the helper is
    tested in CI.
- [ ] **Step 6: Add the guest clippy step.**
  - The toolchain step gains `targets: wasm32-wasip1`.
  - A new step after the cyber clippy, named `Clippy (js-sandbox guest, wasm32-wasip1)`, runs
    `cargo clippy -p js-sandbox --target wasm32-wasip1 --locked -- -D warnings`.
- [ ] **Step 7: Verify locally.**
  - `actionlint .github/workflows/ci.yml`, if installed; otherwise
    `python3 -c 'import yaml,sys; yaml.safe_load(open(".github/workflows/ci.yml"))'`. Expected:
    exit 0.
  - Run the detect step's shell by hand, with `BASE_SHA=$(git merge-base main HEAD)`,
    `HEAD_SHA=HEAD` and `GITHUB_OUTPUT=/dev/stdout`. Expected: `bumped=false`.
- [ ] **Step 8: Commit** `scripts/model-pin-decls.sh`, `scripts/test-model-pin-decls.sh` and
  `.github/workflows/ci.yml`, with the message `ci: gate on the fetch.rs model pin; clippy the guest for wasm32-wasip1`.

### Task 8: The docs and the full suite

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md`: the `scopes` entry (177–181), and any
  run-output entry that names `"success": false`.
- Modify: `extensions/README.md:163-165,299`, where it states the scope form.
- Modify: `CLAUDE.md`, lines 23–26 ("What CI actually runs") and line 41.
- Modify: `docs/refactor/OWED-WORK-LEDGER.md`. This happens after the final review: the N35 row
  moves to *Landed since the review* with the design doc and the pinning tests, and the
  "N35–N36 remain" line in Next up changes.

- [ ] **Step 1: Update the docs.**
  - The scopes entry states the `ext:func` rule and that a malformed grant refuses the run.
  - The run-output entry states the envelope, and that a playbook fails by throwing.
- [ ] **Step 2: Run the full gates,** each checked by its own exit code:
  - `cargo fmt --all -- --check`;
  - both workspace clippy runs;
  - the js-sandbox wasm clippy;
  - `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`
    against TypeDB on `127.0.0.1:1729`;
  - `cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber -j 1`.

  Expected: all green.
- [ ] **Step 3: Commit** the named doc files, with the message `docs: N35 scopes and run-output contract`.
