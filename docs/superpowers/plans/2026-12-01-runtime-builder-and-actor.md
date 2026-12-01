# N16 Runtime Builder and Per-Handle Actor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `GeckoRuntime::builder` registers custom extensions by their `[extensions] enabled` key and custom host-bridge layers, and a `Database` handle carries its own actor.

**Architecture:** A new `gecko-runtime/src/builder.rs` holds the builder and `BridgeContext`. The registered factories and layers live on `RuntimeInner`. `build_extensions` resolves `enabled` against the built-ins, then the factories. `build_host_bridge` folds the layers on after mem and cyber. `Database` gains an `actor` field that `run_playbook` stamps. `gecko-bin` keeps calling `GeckoRuntime::new`, now `builder(..).build()`.

**Tech Stack:** Rust 2024, tokio, `gecko-runtime`, `gecko-engine` sandbox, TypeDB 3.15 for the live tests.

**Spec:** `docs/superpowers/specs/2026-12-01-runtime-builder-and-actor-design.md`

## Global Constraints

- `gecko-runtime` keeps `#![deny(clippy::print_stdout, clippy::print_stderr)]` and gains no dependency.
- Construction (`new`, `builder`, `build`) does no I/O, opens no connection and assembles no extension.
- Reserved extension keys: `mem` and `cyber`, reserved under every feature set.
- An unregistered enabled key keeps today's exact error: `RuntimeError::Config`, field `extensions.enabled`, message `unknown or not-compiled extension: <key>`.
- A custom bridge never receives the `MemWriter`; `edge_writer_for` is the only belief-edge write path it gets.
- Comments are greenfield (`CLAUDE.md`): no plan tags, no changelog phrasing.
- Gates, each by its own exit code: `cargo fmt --all -- --check`; `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`; the same with `--features cyber`; `cargo clippy -p gecko-runtime --no-default-features --all-targets -- -D warnings`.
- Suite: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`. Live tests use throwaway databases on `127.0.0.1:1729`, never `gecko`.
- Stage named paths only; never `git add -A <dir>`.

## Review Focus

1. A custom extension whose schema modifies a core or mem type is refused by the belief-edge registry like a built-in one (Task 2: `a_custom_extension_that_undefines_a_mem_type_is_refused`).
2. The same custom key listed twice in `enabled` gets the uniform `more than once` error (Task 2: `a_custom_key_listed_twice_is_a_config_error`).
3. `with_observer` on a handle scoped by `with_actor` keeps that actor, and `with_actor` keeps the observer (Task 4: `with_observer_and_with_actor_keep_each_other`).
4. A layer sees only the activated extensions, so a registered but unlisted extension's layer can tell it is inactive (Task 3: `a_layer_sees_only_the_activated_extensions`).
5. A runtime cloned through `with_observer` keeps its registered factories and layers, because they live on the shared `RuntimeInner` (Task 1: `with_observer_keeps_the_registrations`).

---

### Task 1: The builder and its registration panics

**Files:**
- Create: `gecko-runtime/src/builder.rs`
- Modify: `gecko-runtime/src/lib.rs` (`mod builder;`, re-exports, `RuntimeInner` fields, `GeckoRuntime::new` at `lib.rs:206`, `GeckoRuntime::builder`)

**Interfaces:**
- Produces:
  - `pub(crate) type ExtensionFactory = Arc<dyn Fn() -> Box<dyn GeckoExtension> + Send + Sync>;`
  - `pub(crate) type BridgeLayer = Arc<dyn Fn(&BridgeContext<'_>, ExtensionCallback) -> Result<ExtensionCallback, RuntimeError> + Send + Sync>;`
  - `pub struct BridgeContext<'a>` with the five public fields of the spec (`database`, `run_ctx`, `graph: Arc<dyn GraphReader>`, `extensions: &'a [Box<dyn GeckoExtension>]`, `edge_writer_for: &'a dyn Fn(&str) -> Result<Arc<dyn BeliefEdgeWriter>, RuntimeError>`). It is filled in by Task 3.
  - `pub struct GeckoRuntimeBuilder` with `with_extension(self, name: impl Into<String>, factory: impl Fn() -> Box<dyn GeckoExtension> + Send + Sync + 'static) -> Self`, `with_bridge_layer(self, layer: impl Fn(&BridgeContext<'_>, ExtensionCallback) -> Result<ExtensionCallback, RuntimeError> + Send + Sync + 'static) -> Self`, `build(self) -> GeckoRuntime`.
  - `GeckoRuntime::builder(cfg: GeckoConfig, conn: ConnectionOpts) -> GeckoRuntimeBuilder`.
  - `RuntimeInner` gains `pub(crate) custom_extensions: Vec<(String, ExtensionFactory)>` and `pub(crate) bridge_layers: Vec<BridgeLayer>`, in registration order.
  - Crate-root re-exports: `ActorName`, `GeckoRuntimeBuilder`, `BridgeContext`.

- [ ] **Step 1: Write the failing tests** in `builder.rs`'s `#[cfg(test)] mod tests`. Add `pub(crate) fn conn_at(address: &str) -> ConnectionOpts` to `lib.rs`'s test module, and have `runtime_at` use it; these tests build over `conn_at("127.0.0.1:1")`. Pass factories as paths (`mem_gecko::extension`), not closures, or `clippy::redundant_closure` fails the gate:
  - `registering_a_reserved_name_panics`: for each of `"mem"` and `"cyber"`, `std::panic::catch_unwind` around `GeckoRuntime::builder(..).with_extension(name, mem_gecko::extension)` is `Err`. No `cfg` gate, so it runs under both feature sets.
  - `registering_a_blank_or_padded_name_panics`: the same for `""`, `" x"` and `"x "`.
  - `registering_a_name_twice_panics`: two `with_extension("x", ..)` calls panic.
  - `with_observer_keeps_the_registrations`: a builder with one extension `"x"` and one layer; after `.build().with_observer(Arc::new(NoopObserver))`, `inner.custom_extensions.len() == 1` and `inner.bridge_layers.len() == 1`.
  - `the_builder_assembles_nothing_at_build`: `inner.extensions.get().is_none()` after `build()`.

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo nextest run -p gecko-runtime --no-default-features builder::tests`
Expected: FAIL to compile (`GeckoRuntimeBuilder` not found).

- [ ] **Step 3: Implement the builder.** `GeckoRuntime::new` becomes `Self::builder(cfg, conn).build()`, and `build` holds today's body of `new`. Each registration mistake panics with a message naming the key. Doc comments: `with_extension` says the key is the `[extensions] enabled` name and the extension is assembled only when listed there; `with_bridge_layer` says layers wrap after mem and cyber, last registered outermost, and shows the activation check (`ctx.extensions.iter().any(|e| e.name() == "my-ext")`, returning `next` untouched when false). The returned callback is `'static`, so the example clones what it keeps (`ctx.database.to_string()`, `ctx.run_ctx.clone()`, `Arc::clone(&ctx.graph)`) and resolves `edge_writer_for` before returning, as cyber's bridge does (`ops/mod.rs:271-277`). The `BridgeContext` doc says `edge_writer_for` serves any extension whose schema declares belief edges, cyber's included: a layer is trusted host code compiled into the binary.

- [ ] **Step 4: Run them and the existing lib tests**

Run: `cargo nextest run -p gecko-runtime --no-default-features`
Expected: PASS, including `lazy_extensions_not_built_at_new_and_cached_in_once_cell` and `server_and_read_ops_never_assemble_extensions` unchanged.

- [ ] **Step 5: Commit**

```bash
git add gecko-runtime/src/builder.rs gecko-runtime/src/lib.rs
git commit -m "A runtime builder registers extensions and bridge layers"
```

### Task 2: Assembly resolves custom keys and refuses a duplicate name

**Files:**
- Modify: `gecko-runtime/src/config.rs:408-458` (`build_extensions`) and its tests; `gecko-runtime/src/lib.rs:71` (the one caller)

**Interfaces:**
- Consumes: `ExtensionFactory`, `RuntimeInner::custom_extensions` (Task 1).
- Produces: `pub(crate) fn build_extensions(cfg: &GeckoConfig, custom: &[(String, ExtensionFactory)]) -> Result<Vec<Box<dyn GeckoExtension>>, RuntimeError>`.

- [ ] **Step 1: Write the failing tests** in `config.rs`'s test module. The fixture `NamedExt(&'static str)` sits at module level as `#[cfg(test)] pub(crate)`, beside `BadExt` (`config.rs:473`), because Task 3 imports it too. Its `name()` returns its field, its schema is `define\n  entity custom-thing @doc("A test entity of a custom extension.");` and it has no imports:
  - `a_registered_but_unlisted_extension_is_not_assembled`: `custom = [("x", NamedExt("x-ext"))]`, `enabled = []`. The result holds only `mem-gecko`, and the factory's call counter (an `Arc<AtomicUsize>` captured by the closure) is 0.
  - `a_listed_custom_extension_is_assembled_in_order`: `enabled = ["x"]` gives names `["mem-gecko", "x-ext"]`, and `check_extension_schemas(CORE_SCHEMA, &exts)` is `Ok`.
  - `an_unregistered_enabled_name_is_the_same_config_error`: `enabled = ["nope"]` with `custom = [("x", ..)]` gives `Config`, field `extensions.enabled`, message `unknown or not-compiled extension: nope`.
  - `a_custom_key_listed_twice_is_a_config_error`: `enabled = ["x", "x"]` gives the `more than once` error.
  - `two_extensions_with_one_name_are_refused`: `custom = [("first-key", NamedExt("dup")), ("second-key", NamedExt("dup"))]`, `enabled = ["first-key", "second-key"]` gives `Config`, field `extensions.enabled`, whose message contains `first-key`, `second-key` and `dup`. A second case, `("shadow-mem", NamedExt("mem-gecko"))` with `enabled = ["shadow-mem"]`, is refused with `shadow-mem` and `mem-gecko` in the message. Under `#[cfg(feature = "cyber")]`, `("shadow-cyber", NamedExt("cyber-gecko"))` with `enabled = ["cyber", "shadow-cyber"]` is refused with `shadow-cyber` in the message.
  - `a_custom_extension_that_undefines_a_mem_type_is_refused`: `("bad", BadExt)` listed, then `check_extension_schemas` gives `RuntimeError::Schema`.
  - Existing callers in this module pass `&[]`.

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo nextest run -p gecko-runtime --no-default-features config::tests`
Expected: FAIL to compile (wrong arity of `build_extensions`).

- [ ] **Step 3: Implement.** The walk follows the spec's order: the duplicate-key check, `mem` and `cyber`, then the factories, then the unchanged unknown error. After the walk, track `name() → key` (`mem` for `mem-gecko`, which is always present) and refuse the second key with one name, naming both keys. `RuntimeInner::extensions()` passes `&self.custom_extensions`.

- [ ] **Step 4: Run them**

Run: `cargo nextest run -p gecko-runtime --no-default-features config::tests` and again with `--features cyber`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add gecko-runtime/src/config.rs gecko-runtime/src/lib.rs
git commit -m "Assembly resolves a registered extension by its enabled key"
```

### Task 3: Bridge layers wrap the host bridge

**Files:**
- Modify: `gecko-runtime/src/ops/mod.rs:234-284` (`build_host_bridge`) and its tests; `gecko-runtime/src/builder.rs` (`BridgeContext` docs)

**Interfaces:**
- Consumes: `BridgeContext`, `RuntimeInner::bridge_layers` (Task 1).
- Produces: `build_host_bridge`, same signature, applying `inner.bridge_layers` after the cyber fold.

- [ ] **Step 1: Write the failing tests** in `ops/mod.rs`'s tests, every one `#[tokio::test(flavor = "multi_thread")]`: `epistemic_extension_callback` asserts a multi-thread runtime when the bridge is built (`mem_host.rs:545`). The runtime has `semantic_index.enabled = false`, so the writer needs no I/O. The store is a lazy `RouterGraphStore::new` over `inner.router("bridge-rig")` at `127.0.0.1:1`, built as `graph_store.rs`'s `unconnected_store()` does. `run_ctx` is `RunContext::new(ActorId::new("system"), ProvenanceSource::Manual, Utc::now())`.
  - `bridge_layers_wrap_in_registration_order`: layers `A` then `B`, each pushing its letter to a shared `Mutex<Vec<&str>>` and then calling `next`. Calling the bridge with `("nobody", "f", json!({}))` records `["B", "A"]` and returns `Err` containing `Extension 'nobody' not found`.
  - `a_failing_layer_fails_the_bridge`: a layer returning `Err(RuntimeError::config_message(None, "layer refused"))` makes `build_host_bridge` return that error, read with `.err().expect(..)` (`ExtensionCallback` is not `Debug`), as a `Config` error whose message is `layer refused`.
  - `a_layer_sees_only_the_activated_extensions`: with `x` registered and not listed, the layer's recorded `ctx.extensions` names are `["mem-gecko"]`; with it listed, they are `["mem-gecko", "x-ext"]`. `ctx.database == "bridge-rig"`.
  - `a_layer_gets_edge_writers_not_the_writer`: `(ctx.edge_writer_for)("mem-gecko")` is `Err`, because mem declares no edges. Under `#[cfg(feature = "cyber")]` with `cyber` listed, `"cyber-gecko"` is `Ok`.
  - `a_lost_server_inside_a_layer_is_typedb_unreachable`: the layer's callback reads through `ctx.graph` (`block_in_place` plus `Handle::current().block_on` on `read("match entity $t; fetch { \"t\": $t };", &[], &[])`) and returns `Err`. Afterwards `inner.lost_server(&store, "c", "r")` is `Some(RuntimeError::TypeDbUnreachable { .. })`, and `store.stop_flag().load(SeqCst)` is true.

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo nextest run -p gecko-runtime --no-default-features ops::tests`
Expected: FAIL (the order test records `[]`).

- [ ] **Step 3: Implement.** Clone `store` as `Arc<dyn GraphReader>` before the cyber fold consumes it, and keep an `Arc::clone(&extensions)` for the context before `base_cb` takes it (`ops/mod.rs:253`). Build the `BridgeContext` after the function's last `.await`: its `&dyn Fn` field is not `Sync`, so holding it across an await makes `run_playbook`'s future non-`Send`. Build `edge_writer_for` as a closure over `mem_writer` that maps the mem error with `RuntimeError::internal`. Fold `inner.bridge_layers` in order with `?`.

- [ ] **Step 4: Run them under both feature sets**

Run: `cargo nextest run -p gecko-runtime --no-default-features ops::tests` and with `--features cyber`
Expected: PASS, including the existing `cyber_bridge_requires_cyber_belief_edges`.

- [ ] **Step 5: Commit**

```bash
git add gecko-runtime/src/ops/mod.rs gecko-runtime/src/builder.rs
git commit -m "Custom bridge layers wrap the host bridge after mem and cyber"
```

### Task 4: A database handle carries its actor

**Files:**
- Modify: `gecko-runtime/src/lib.rs:281-312` (`GeckoRuntime::database`, `Database`); `gecko-runtime/src/ops/run.rs:486`

**Interfaces:**
- Produces: `Database::actor(&self) -> &ActorName`; `Database::with_actor(&self, actor: ActorName) -> Database`; field `pub(crate) actor: ActorName`.

- [ ] **Step 1: Write the failing tests** in `lib.rs`'s tests:
  - `database_with_actor_overrides_handle_actor_without_mutating_config`: with `cfg.identity.actor` parsed from `"system"`, `rt.database("d").actor().as_str() == "system"`. `rt.database("d").with_actor(ActorName::try_from("human:tester".to_string()).unwrap())` reads `human:tester`, `rt.config().identity.actor.as_str()` is still `system`, and a fresh `rt.database("d")` still reads `system`.
  - `with_observer_and_with_actor_keep_each_other`: `db.with_actor(a).with_observer(o)` keeps `a`, and `db.with_observer(o).with_actor(a)` keeps the observer (`Arc::ptr_eq`).

- [ ] **Step 2: Run them and watch them fail**

Run: `cargo nextest run -p gecko-runtime --no-default-features tests::database_with_actor`
Expected: FAIL to compile (`actor` not found).

- [ ] **Step 3: Implement.** `database()` clones `cfg.identity.actor`. `run_playbook` stamps `ActorId::new(self.actor.as_str())`. The `with_actor` doc comment carries the spec's wording: the actor is never fed from unauthenticated client input such as a raw HTTP header; the local CLI, MCP and HTTP servers keep `[identity] actor` for writes; a host that passes another actor authenticates the caller first, or limits that handle to read-only inspection.

- [ ] **Step 4: Run them**

Run: `cargo nextest run -p gecko-runtime --no-default-features`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add gecko-runtime/src/lib.rs gecko-runtime/src/ops/run.rs
git commit -m "A database handle carries the actor its runs are stamped with"
```

### Task 5: Live proof on TypeDB

**Files:**
- Create: `gecko-runtime/tests/builder_test.rs`

**Interfaces:**
- Consumes: the public API from Tasks 1–4 only.

The rig follows `connection_test.rs`: `unique`, a `Cleanup` drop guard, and an unindexed runtime on `127.0.0.1:1729`, built through `GeckoRuntime::builder` with `enabled = ["probe"]` and `with_extension("probe", ..)`. The `probe-ext` extension declares a schema of `define\n  entity probe-thing @doc("A test entity of the probe extension.");` and host import `ping`, and its `call_import("ping", _)` returns `json!({"pong": true})` and bumps an `Arc<AtomicUsize>` import counter the factory closure captures. One layer counts every call it sees in an `Arc<AtomicUsize>`, then calls `next`. The bundle (`bundle.json` named `builder-rig`) holds three playbooks:
- `playbooks/ping`, with `scopes: [probe-ext:ping]` and the body `gecko.callExtension("probe-ext", "ping", {})`;
- `playbooks/ungranted`, with no scopes and the body `try { gecko.callExtension("probe-ext", "ping", {}); ({ called: true }) } catch (e) { ({ refused: String(e) }) }`;
- `playbooks/remember`, with `scopes: [mem:remember]` and the body `mem.remember("builder actor check")`.

- [ ] **Step 1: Write the tests** (`#[tokio::test(flavor = "multi_thread")]`):
  - `a_registered_extension_syncs_and_answers_through_its_layer`: `sync_okf` succeeds (the custom schema is applied). `run_playbook("playbooks/ping")` succeeds with `execution.output == json!({"pong": true})`, `extensions` contains `probe-ext`, and the layer count is 1. `db.query("match $t isa probe-thing; select $t;", QueryOpts::default())` is `Ok`, which proves the type exists.
  - `an_ungranted_call_is_refused_before_any_layer_runs`: `run_playbook("playbooks/ungranted")` output has a `refused` key, and the layer count is 0.
  - `a_failing_layer_fails_the_run_before_it_starts`: a second runtime over the same database that also registers `probe` (with its own import counter), and whose only layer returns `Err(RuntimeError::config_message(None, "layer refused"))`. Its `run_playbook("playbooks/ping")` is `Err(RuntimeError::Config { message, .. })` with `message` containing `layer refused` (it survives `with_mode`, `run.rs:505`), and its import counter is 0: the script never reached the extension.
  - `a_with_actor_run_is_stamped_and_written_as_that_actor`: `db.with_actor(human:builder).run_playbook("playbooks/remember")` has `actor == "human:builder"`, and `db.query("match $a isa agent, has agent-id $id; select $id;", QueryOpts::default())` returns `QueryPayload::Rows` where some row's `"id"` is `ConceptValue::Attribute` with value `"human:builder"`.

- [ ] **Step 2: Run them.** Expected: PASS once Tasks 1–4 are in. These are regression and smoke proofs of the earlier tasks, labelled as such in the file's module doc. To see each one fail, run it before Task 3 or Task 4, or temporarily drop the layer fold, and record that in the SDD progress file.

Run: `cargo nextest run -p gecko-runtime --no-default-features --test builder_test -j 1`

- [ ] **Step 3: Commit**

```bash
git add gecko-runtime/tests/builder_test.rs
git commit -m "Live proof: a registered extension, its layer, the S3 gate and a scoped actor"
```

### Task 6: Docs, ledger and gates

**Files:**
- Modify: `extensions/README.md` (registration step near line 32), `docs/refactor/KNOWN-LIMITATIONS.md`, `docs/refactor/OWED-WORK-LEDGER.md`

- [ ] **Step 1: `extensions/README.md`.** Next to "Register it in the Assembler", add the builder path for an extension outside this repo: a `GeckoRuntime::builder(cfg, conn).with_extension("my-ext", || Box::new(MyExt))` example, the listing in `[extensions] enabled`, the reserved keys, and a `with_bridge_layer` example with the activation check and `edge_writer_for`.
- [ ] **Step 2: `KNOWN-LIMITATIONS.md`.** Add a section: a custom extension cannot read its own `gecko.toml` table, because `GeckoConfig` drops unknown tables, so it parses the file itself.
- [ ] **Step 3: Ledger.** The N16–N23 rows are already committed with the design and this plan. Move N16 from Next up to Landed since the review, naming the design doc and the tests from Tasks 1–5.
- [ ] **Step 4: Gates and the suite.** Run each Global Constraints gate and the full suite command by their own exit codes. Expected: all exit 0.
- [ ] **Step 5: Commit**

```bash
git add extensions/README.md docs/refactor/KNOWN-LIMITATIONS.md docs/refactor/OWED-WORK-LEDGER.md
git commit -m "N16 lands: extension docs, limitation and ledger"
```
