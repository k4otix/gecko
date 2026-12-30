# Rebuilding the sandbox guest wasm

The exec-doc sandbox runs a **Boa** JavaScript engine compiled to
`wasm32-wasip1`. The binary is **checked in prebuilt** at
`core/gecko-engine/src/sandbox/quickjs.wasm` and pulled into the engine with a
single `include_bytes!` (`core/gecko-engine/src/sandbox/wasm_executor.rs`). Its
source is `core/js-sandbox/src/main.rs`.

## The host-call ABI

The guest imports two functions from module `env`. Only the guest calls them.

- **`host_call_extension(ext_ptr, ext_len, func_ptr, func_len, args_ptr, args_len) -> i32`**
  clears any reply left from an earlier call, then works in this order:
  1. It reads the extension and function names (at most 256 bytes each).
  2. It refuses a name that is empty or holds `:` or whitespace, since it could never be a
     scope half.
  3. It checks the S3 scope: a declared `ext:func` whose halves equal the two names and that
     no person has turned off. A scope that is turned off is refused with its own text,
     `scope 'ext:func' is turned off for this playbook`.
  4. It reads and parses the args JSON (at most 8 MiB).
  5. It runs the extension callback **at most once**.

  A bad name or an ungranted call is refused whatever its args are. The outcome is held
  host-side, and the return value is its length: `+len` for a JSON reply, `-len` for a UTF-8
  error message. It is never 0, because an empty error gets a message. A reply over 16 MiB
  becomes the error `host response exceeded 16 MiB`, and an error over 16 MiB is truncated.
- **`host_read_reply(out_ptr, out_cap) -> i32`** takes the held outcome, so it can be read once.
  It writes the outcome into the guest buffer and returns its length, or returns:
  - `-1`: nothing is held;
  - `-2`: `out_cap` is too small;
  - `-3`: the write is out of bounds.

  The outcome is cleared in every case.

Both imports trap if the guest exports no linear memory. The guest allocates exactly
`|len|` bytes for each call.

## The `mem` object

`mem.*` is the run's memory. Each function is a host call to the extension `mem`, and is
granted by a scope of its host name:

| Guest | Scope | Returns |
|---|---|---|
| `mem.observe(text, { eventTime })` | `mem:observe` | `{ id }` |
| `mem.assert(text, evidence, { confidence, validFrom, validTo, visibility, proceed, replaces, method })` | `mem:assert` | `{ id }`, or `{ near_duplicates, near_duplicates_more }` when nothing was written; an entry whose `retracted` is not null is a belief that a person rejected |
| `mem.ingest(messages, candidates, { visibility })` | `mem:ingest` | `{ uncited_messages, results }`, one result for each candidate, in order |
| `mem.end(id, successor, { reason, effectiveAt, sameClaim })` | `mem:end` | `{ id, edge_id, successor, effective_at, undermined, undermined_more }` |
| `mem.withdraw(id, reason)` | `mem:withdraw` | `{ edge_id, kind, restored, ended_successor, undermined, undermined_more }` |
| `mem.contest(claims)` | `mem:contest` | `{ anomaly, edge_id }` |
| `mem.restsOn(resting, assumptions)` | `mem:rests_on` | `{ resting, edges: [{ edge_id, assumption }] }` |
| `mem.recall(query, { maxChunks, asOf, knownAt, minTier, edgeKind, excludeContested })` | `mem:recall` | `[{ id, text, score, matched_identifiers }]` |
| `mem.observations()` | `mem:observations` | `[{ id, extension, function, outcome }]` |

- **Arguments.** Only the first one is needed, and `restsOn` and `ingest` need both.
  `successor` is a new belief, `{ text, evidence, confidence, validFrom, validTo, visibility,
  method }`, or `null`.
- **Replies.** `undermined` is `[{ id, undermined }]`, the beliefs the write left without an
  intact support. It is `null`, with the reason in `undermined_error`, when it could not be
  read: the write is done all the same. With `replaces`, `assert` adds
  `replaced: { id, edge_id, undermined, undermined_more }`.
- **Checks.** The guest checks the shape of the arguments and renames the options to the
  host's snake_case keys. The host checks everything else, because
  `gecko.callExtension("mem", …)` reaches it without the guest's checks. It refuses an
  unknown key, a blank text or id, and a value of the wrong type.
- **Ingest.** `messages` are `{ text, author, at }` and `candidates` are `{ text, from,
  confidence }`, where `from` lists the numbers, from 0, of the messages a candidate is drawn
  from. The limits are 1 to 100 messages, 1 to 20 candidates, 1 to 20 messages for each, and a
  confidence below 1 when given. A result is `written` (`id`, `sources`, `related`), `similar`
  (`near_duplicates`, `near_duplicates_more`; nothing written), `failed` (`error`, a text; the
  candidates after it are `not-tried`) or `not-tried`. A belief it writes is always
  `llm-synthesis`, and it takes no `method`: the guest refuses one as an unknown key.
- **Identity.** The run's id, actor, source and authority are the host's. A payload that names
  one is refused.
- **Method.** A playbook runs as an agent, and an agent that passes `method` is refused: the
  host decides from the evidence how a belief came about. In a run with a human's authority
  `method` is required, and is `human-assertion`, `external-tool` or `llm-synthesis`.

## The `http` object

`http` calls a connection that the owner named in `gecko.toml` (see the connections
section of [INSTALL.md](INSTALL.md)). Each function is a host call to the extension `http`,
granted by the scope `http:<connection>`. The playbook declares that scope in its
frontmatter, and a person must turn it on for the playbook; otherwise the call is refused. It
is always refused in a run with a human's authority.

| Guest | Returns |
|---|---|
| `http.get(connection, path?, { query, headers }?)` | `{ status, headers, body }` |
| `http.post(connection, path?, { query, headers, body, json }?)` | `{ status, headers, body }` |
| `http.request(connection, { method, path, query, headers, body, json }?)` | `{ status, headers, body }` |

- **Path.** `path` is relative to the connection's `url`, and is cut at each `/`;
  each part is encoded, a `%` too. It may not start with `/`, or hold `\`, `?`, `#` or a control
  character, and no part may be `.` or `..`. `query` values are text, numbers, booleans or lists
  of these.
- **Answers.** Any status is an answer: a 404 does not throw. Redirects are returned, not
  followed. Only the answer headers `content-type`, `link`, `location` and `retry-after` are
  given. The guest sets only `accept` and `content-type`; the connection's fixed headers and
  its key are added by the host.
- **Sizes and encoding.** A request body is at most 1 MiB. `json` is serialized with
  the keys of its objects sorted, and sets `content-type` to `application/json` unless the guest
  gives one. Where the order matters, as in a JSON schema that a model fills in, send
  `JSON.stringify(…)` as `body`. An answer is at most 4 MiB after decompression, and must be UTF-8
  text. A GET has no body. Only the methods the
  connection allows may be used (GET by default).
- **Limits.** A run makes at most 100 calls, each counted whether it was answered or not. A call
  waits for the shorter of the connection's `timeout_secs` and the rest of the run.
- **Errors.** A failed call throws. Its message says that the request may have been carried out
  whenever that is so; after any other message, nothing was. The host never sends a request
  again, so a playbook that retries after that message must expect the effect to have happened
  already.
- **Evidence.** An answer is kept as an observation that a belief can cite as a tool's fact only
  when the connection has `evidence = true` and the status is 2xx. Otherwise no belief can cite
  it that way. Set `evidence` only for a service that reports facts: a local model's reply is
  a guess, and must not become `tool-derived`.

```js
const r = http.get("virustotal", ["files", gecko.args.sha256]);
({ status: r.status, body: r.status === 200 ? JSON.parse(r.body) : null });
```

## The `files` object

`files` reads a folder that the owner named in `gecko.toml` (see the folders section of
[INSTALL.md](INSTALL.md)). Each function is a host call to the extension `files`, granted by the
scope `files:<folder>`. The playbook declares that scope in its frontmatter, and a person must turn
it on for the playbook; otherwise the call is refused. It is always refused in a run with a human's
authority.

| Guest | Returns |
|---|---|
| `files.list(folder, path?)` | `{ entries: [{ name, kind, size, modified }], skipped }` |
| `files.read(folder, path)` | `{ text, size, modified }` |

- **Path.** `path` is relative to the folder, and is cut at each `/`. No part may be empty or start
  with `.`, and it may not hold `\` or a control character, or be over 1,024 bytes. Without one, or
  with `""`, `list` lists the folder itself. Each part is the very name that `list` gives, in the
  same case and the same Unicode form, whatever the filesystem would also accept.
- **Lists.** One level, by name. `kind` is `file` or `folder`; `size`, in bytes, is given for a file
  alone, and `modified` is an RFC 3339 time. `skipped` counts what is left out and not hidden:
  links, special files, and names that no path can hold. A level with over 10,000 entries is an
  error.
- **Files.** A whole file of at most 4 MiB, in UTF-8. No part of a longer one is given.
- **Errors.** A failed call throws. Its message holds the path that was given and one of: bad path,
  not found, not a file, not a folder, too long, not text, not permitted, no answer, the folder
  cannot be opened, or "the system failed" with the system's reason. A link is "not
  a file", or "not a folder" within a path. A hidden name is a bad path, whether or not it exists.
- **Limits.** A run makes at most 10,000 calls, those that fail included. A call waits for the rest
  of the run at most. A call looks each part of its path up in its folder's list, so reading every
  file of a folder of many thousands takes seconds.
- **Evidence.** A `read` is kept as an observation that a belief can cite as a tool's fact only when
  the folder has `evidence = true`. Its summary holds the folder's name and the path. A `list` is
  never kept.

```js
const { entries } = files.list("notes", "2026");
const texts = entries.filter((e) => e.kind === "file").map((e) => files.read("notes", `2026/${e.name}`).text);
```

## Observations

The host records each call that an extension other than `mem` serviced, whether it
succeeded or failed, except an `http` or a `files` call, which is recorded only as
[the `http` object](#the-http-object) and [the `files` object](#the-files-object) say: the extension and function, the outcome, the SHA-256 digest of the
arguments, the digest and size of the reply, and a small summary if the extension supplies
one. The digests are of the JSON text that crossed the boundary, or of an error's text. A
reply over 16 MiB is recorded as the success it was, though the guest gets an error for it. A
call refused before it ran, for its scope for example, leaves no observation.

`mem.observations()` lists them, oldest first. An agent's belief that cites one with outcome
`ok` in its `evidence` is `external-tool`; any other is `llm-synthesis`. An observation is
stored with the first belief that cites it or rests on it, and one that nothing cites is
never stored.

A run remembers its latest 1024 calls. Beyond that it forgets the oldest: the call leaves the
list, and if it was not stored yet it can no longer be cited. A playbook that makes more calls
cites the ones it needs as it goes.

## Run arguments

The guest's program arrives on stdin. Its run arguments arrive in its environment, which
is otherwise empty, as **`GECKO_ARGS`**:

- **Always set** to a JSON object. It is `{}` when `gecko run` is given no `--args`.
- **At most 1 MiB** serialized. The executor refuses a larger value before the guest
  starts.
- **Read once at startup.** A missing, invalid or non-object value fails the run before
  any program code runs.
- **Exposed as `gecko.args`.** It is deep-frozen: every nested object and array is frozen
  too. The property is non-writable and non-configurable.
- **Not gated by an S3 scope.** The arguments come from the operator, not from a host
  capability.

## Run output

The guest writes exactly one JSON line to stdout, a result envelope: `{"ok": <value>}`
holding the value of the program's last expression (`null` for `undefined`), or
`{"err": "<message>"}` when the program throws, its result cannot be turned into JSON, or
the guest cannot start it. A playbook fails by throwing; whatever it returns, `{"success":
false}` included, is its output.

`console.log` writes to stderr, so it never mixes into that line. The host returns that stderr as the run's logs, one entry per line, on success and failure alike. It
keeps the first 1 MiB (`MAX_LOG_LEN`) and at most 10,000 lines (`MAX_LOG_LINES`), drops the
rest and sets `logs_truncated`; a write is never refused. A guest that aborts leaves the Rust runtime's panic message there too, for
example `failed printing to stdout` on the output limit. The host reads the stdout line as follows:

- **`{"ok": value}`** succeeds, with `value` as the run's output.
- **`{"err": message}`** fails the run as `script`, with that message and a `null` output.
- **Empty or whitespace-only output** fails the run with `guest wrote no output`.
- **Output that is not JSON** fails the run with `guest output is not JSON: <text>`.
- **JSON that is not exactly one of the two envelopes** (another key, both keys, an `err`
  that is not a non-blank string) fails the run with
  `guest output is not a result envelope: <text>`. A stale prebuilt guest lands here.
- **Output over 10 MiB** fails the run with `guest output exceeded the 10 MiB limit`.

Empty output, output that is not JSON and a bad envelope are `invalid_output` failures, and
the two quoting ones quote at most the first 1 KiB. Output over the cap is `output_limit`.

## Compiling the guest on the host

The host compiles `quickjs.wasm` to native code with Cranelift once per process:
every `WasmExecutor` shares that one compiled module, its engine, and the one
thread that advances the engine's epoch for timeouts. The compile goes through
wasmtime's compile cache in `<cache root>/wasmtime/`, so a machine compiles a given
guest once and later processes load it from disk. `GECKO_WASMTIME_CACHE_DIR`
overrides that directory; the repository's `.cargo/config.toml` points it at
`target/wasmtime-cache` so every test process shares one compile. The host loads
cached native code unchecked, so it uses a cache directory only when the path is
absolute, below the root and free of `..` (a trailing `/` or `/.` is dropped first),
and, on Unix, no one but root or you can change any part of it. The path is checked
one component at a time from `/`: each directory on the way must be owned by root or
you and not writable by group or others unless it has the sticky bit (as `/tmp` has);
each symlink on the way must be owned by root or you and is followed from where it
sits, at most 40 of them; and the directory itself must be a real directory (not a
symlink) owned by you and not writable by group or others. Every existing part is
checked before a missing one is created (mode `0o700`, as is any missing directory above
it, which can include the cache root when a playbook run is the first thing to create it), and the cache is used through
the resolved path, which holds no symlink. Pre-create a shared one with `mkdir -m 700`, or let gecko create it. The cache is
best-effort: a directory it refuses, or one that cannot open, is logged and the guest
compiles in memory. wasmtime keys each entry by the module bytes, its own version
and the engine configuration, so a rebuilt guest or a wasmtime bump compiles anew.

## Why it is prebuilt and out of CI

CI never rebuilds the guest: it consumes the committed binary as-is, and every build,
test and host clippy step runs with `--exclude js-sandbox`, which keeps them free of a
multi-minute release Boa compile. One step clippy-checks the guest source for
`wasm32-wasip1` (`cargo clippy -p js-sandbox --target wasm32-wasip1`), so a source change
that doesn't compile or lint fails CI. The tradeoff: **after editing the guest source you
must rebuild and re-commit the binary by hand**, or the change never reaches a run. The
committed stamp `quickjs.wasm.inputs` catches a forgotten rebuild: it holds the SHA-256 of
every file under `core/js-sandbox/src/`, the guest's `Cargo.toml` (and `build.rs`) and
`quickjs.wasm`, and `scripts/ci-checks.sh guest-stamp` (in `just lint`, `just pre-review`
and CI) fails when any of them differs from it.

## How to rebuild

```
just build-guest
```

This runs `cargo build -p js-sandbox --target wasm32-wasip1 --release`, copies
`target/wasm32-wasip1/release/js-sandbox.wasm` over the checked-in
`quickjs.wasm`, and rewrites its stamp (`scripts/guest-stamp.sh --write`). The `wasm32-wasip1` target is pinned in `rust-toolchain.toml`
(`just build-guest` also runs `rustup target add wasm32-wasip1` defensively).

Then run the guest-executing tests — they must stay green — and commit the source
change, the regenerated binary and its stamp **together**:

```
cargo test -p gecko-engine --test wasm_tests --test pipeline_tests --no-default-features
cargo test -p gecko-ledger --test guest --no-default-features       # live TypeDB on :1729
cargo test -p gecko-bin --test sandbox_test --no-default-features   # live TypeDB on :1729
```

## Reproducibility scope

The goal is a **working** guest (the tests above green), not a bit-identical
rebuild. Release wasm is not byte-reproducible without extra toolchain pinning we
deliberately don't carry; a rebuild from unchanged source differs by a few bytes
of build metadata, which is expected and harmless.

So the stamp cannot prove the binary was built from the stamped sources; it records that
the last `just build-guest` ran on them. It does not cover everything that shapes the
guest: a `Cargo.lock`-only change to a guest dependency (as in a grouped Dependabot bump),
a change to the root `Cargo.toml`'s workspace dependencies or profiles (the guest's
`serde_json` is a workspace dependency), and a `rust-toolchain.toml` bump all leave the
committed guest on the old build without tripping it. A deliberate `boa_engine` bump edits
`core/js-sandbox/Cargo.toml` and does trip it.

## Naming note

The artifact is historically named `quickjs.wasm` but the engine inside is Boa,
not QuickJS. The name is kept to avoid binary/path churn; treat it as "the guest
wasm".
