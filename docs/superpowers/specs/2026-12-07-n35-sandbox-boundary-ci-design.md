# Sandbox boundary, guest ABI and CI integrity — design (N35)

Closes owed-work ledger item **N35**. A small change, so this is the short design. It folds in
an outside review of the first sketch; every finding was checked against the code before it was
taken in.

## Intent

Four gaps sit at the edges of the sandbox and CI. A scope string can alias two different host
calls. A playbook's legitimate return value can be read as a failure. A check that should run
in CI doesn't. And `gecko-bin` reads its password differently from the server and the MCP binary.
None of these is a fault in ordinary use. Each one makes the boundary mean something other than
what its documentation says.

**Done when:**

- `js-sandbox` is clippy-checked for `wasm32-wasip1` in the merge-gating CI job;
- `model-bump-gate` fails on an edit to `PINNED_MODEL_REVISION` or `BGE_LARGE_EN_V15_CHECKSUMS`;
- a colon in an extension, function or scope name can't make two calls share a scope;
- a playbook that returns `{success: false}` succeeds, with that object as its output.

**Non-goals:**

- no new host imports and no change to the `host_call_extension` / `host_read_reply` ABI;
- no backward compatibility for an old `quickjs.wasm` or for stored playbooks whose scopes are
  malformed (D-ALPHA).

## Approaches (output channel)

- **Chosen: A, a tagged envelope on stdout.** The guest prints `{"ok": <value>}` or
  `{"err": "<message>"}`. A stale prebuilt `quickjs.wasm` still prints the old
  `{"success": false, …}` shape, so it fails loudly as `InvalidOutput`.
- **Rejected: B, failure by WASI exit code.** It tangles `I32Exit` with the trap and
  output-limit handling in `evaluate` (`wasm_executor.rs:716-744`). It would also let a stale
  guest's `{"success": false}` pass as a successful return value.

## Design

### 1. Scopes are `(ext, func)` pairs, validated once

- **One parser.** A new `gecko_extension_api::scope` module defines:
  - `is_scope_part(&str) -> bool`: non-empty, with no `:` and no whitespace anywhere;
  - `Scope { ext, func }`, with `Scope::parse(&str) -> Option<Scope>`: exactly one `:`, and
    both halves pass `is_scope_part`.

  Every check below calls these two. None of them copies the rule.
- **The parser.** `okf/parser.rs` `take_scopes` refuses an entry that isn't a valid `Scope`.
  The refusal is `InvalidScopes`, with a message that states the `ext:func` rule.
- **The executor.**
  - `evaluate` parses `SandboxRun.scopes` once, into a `Vec<Scope>` held on `ExecutorCtx`.
    A linear scan compares borrowed `&str` halves without allocating. A `HashSet<Scope>` of
    owned strings can't be queried with a borrowed `(&str, &str)`, and playbooks grant only a
    few scopes.
  - A malformed entry refuses the run as `FailureKind::Setup` and names the entry. This matches
    how `timeout_ms` is checked at every layer, and a bad stored scope surfaces instead of
    failing closed in silence.
  - *My call:* refuse rather than filter. The test `call_extension_requires_string_names`
    passes `":f"` and `"e:"` as scopes, so it changes to valid scopes only.
- **The host call.**
  - `host_call_extension` refuses an `ext_name` or `func_name` that fails `is_scope_part`
    before the scope check and before the args are read. S3 order is kept: the call learns
    nothing about its payload. This also covers custom bridge layers, which dispatch on any
    `ext` string.
  - The scope check compares the pair, with no `format!` per call. The denial message still
    names `ext:func`.
- **`build_extensions`** (`gecko-runtime/src/config.rs`) refuses an extension whose `name()`, or
  any of whose `host_imports()` names, fails `is_scope_part`. Such an import could never be
  granted.
- **`read_guest_str`** returns `Result<&'a str, ReadError>`, borrowing guest memory through
  `std::str::from_utf8`. No allocation, even for 8 MiB of invalid UTF-8. Every use inside the
  host-call closure is a shared borrow, and `data_mut()` is only touched after the closure ends.

### 2. The guest output envelope

- **Guest** (`core/js-sandbox/src/main.rs`).
  - `print_json_result(bool, String)` is replaced by `print_ok(Value)` and `print_err(String)`.
  - A result with no JSON form (`undefined`) prints `{"ok":null}`, never a bare `null`.
  - Printing still goes through `println!`, so a full stdout pipe still aborts the guest and
    stays an `OutputLimit` failure.
- **Host.** `read_guest_output` becomes
  `fn(&str) -> Result<serde_json::Value, (FailureKind, String)>`, and `GuestOutput` is deleted.
  It parses a `Value` first, then applies `serde_json::from_value` to an externally tagged
  `enum GuestEnvelope { Ok(Value), Err(String) }`. The cases:

  | stdout | result |
  |---|---|
  | empty or whitespace | `InvalidOutput`, `guest wrote no output` |
  | not JSON | `InvalidOutput`, `guest output is not JSON: <quote>` |
  | JSON but not exactly one `ok` / `err` key, or an `err` that isn't a string (`{"ok":1,"err":"x"}`, `{"result":1}`, `{"err":7}`, `{"success":false,"error":"x"}`) | `InvalidOutput`, `guest output is not a result envelope: <quote>` |
  | `{"err": ""}` or blank | `InvalidOutput`, the same message (the guest always has a message, so a blank one is a protocol violation) |
  | `{"err": "m"}` | `Script`, `m`; `output` is `null` |
  | `{"ok": v}` | success, `output` is `v`, including `{"success": false}` |

  Quotes are at most 1 KiB, cut on a UTF-8 boundary, as they are today.
- **Docs that change with it:**
  - the `FailureKind::Script` doc becomes "the guest's script threw, or the guest could not
    start it";
  - the `InvalidOutput` doc becomes "the guest's stdout was empty, not JSON, or not a result
    envelope";
  - `just openapi` regenerates `gecko-server/openapi.json`, and that is committed.

### 3. `deep_freeze` is iterative

Today the guest's `serde_json` parse caps `GECKO_ARGS` nesting at 128, so the recursive freeze
can't overflow. The guest is being rebuilt anyway, so a `Vec<JsObject>` worklist replaces the
recursion and drops the reliance on that default.

- **Order.** Freezing parent-first is safe here: reading the own properties of a frozen object
  is allowed, and these objects come straight from JSON.
- **Regression test.** It builds the nested `serde_json::Map` in Rust, not by parsing, and passes
  it to `evaluate`:
  - depth 127 succeeds, and `Object.isFrozen` holds at the innermost level;
  - depth 200 fails cleanly as `Script` with `recursion limit exceeded`, never as `Trap`.

### 4. CI and CLI

- **js-sandbox clippy.**
  - The `build-and-test` job's `dtolnay/rust-toolchain` step gains `targets: wasm32-wasip1`.
  - A new step runs
    `cargo clippy -p js-sandbox --target wasm32-wasip1 --locked -- -D warnings`.
  - *My call:* it goes in that job, so it is merge-gating under the existing branch protection,
    at the cost of compiling `boa_engine` there.
- **Model bump gate.**
  - For `core/gecko-semantic-index/src/fetch.rs`, the gate compares the two declarations
    themselves rather than a diff.
    - It runs `git show "$BASE_SHA:…"` and `git show "$HEAD_SHA:…"`, and extracts each side's
      `pub const PINNED_MODEL_REVISION` through its `;` and `const BGE_LARGE_EN_V15_CHECKSUMS`
      through its `];` with `awk`.
    - Any difference counts as a bump.
    - This doesn't depend on `-U` or on the table's length. The `model.safetensors` digest sits
      11 lines below the `const`, outside a `-U10` hunk. Rust hunk headers don't name a `const`.
    - Unrelated edits to `fetch.rs` don't trip it.
    - A declaration that can't be found on either side counts as a bump. A rename then needs
      the `tier3-validated` label rather than failing the job forever.
  - The awk region scan flushes a matching hunk when the next `@@` starts. Today, a second hunk
    in the same file discards an earlier match.
- **`gecko-bin --password`.**
  - `gecko-bin` gains clap's `env` feature. `--password` takes
    `env = "GECKO_TYPEDB_PASSWORD"` and `hide_env_values = true`, and the flag wins.
  - Its subprocess test helpers `env_remove("GECKO_TYPEDB_PASSWORD")`.
  - Two tests pin the behaviour, mirroring `gecko-mcp`'s stdio tests: the variable is read, and
    `--help` doesn't print its value.

### Tests and docs to update

- **Tests that pin the old contract.** These are rewritten:
  - `a_guest_failure_without_a_message_is_reported`;
  - `failure_kind_distinguishes_script_invalid_output_and_timeout` (it now uses `throw`);
  - the `read_guest_output` unit tests.

  A new test checks that `({ success: false })` succeeds with that output.
- **Docs.**
  - `docs/refactor/guest-wasm.md`: Run output, and the "CI stays free of a wasm target" lines.
  - The `KNOWN-LIMITATIONS.md` entries for scopes and for run output.
  - `extensions/README.md`, if it states the scope form.
  - The ledger row moves to *Landed*.
- **Guest rebuild.** One `just build-guest`, with `quickjs.wasm` in the same commit as
  `main.rs`.

## Left to the builder

- The exact wording of the error messages.
- Whether `Scope` is a struct or a `(String, String)` tuple.
- The test names.
