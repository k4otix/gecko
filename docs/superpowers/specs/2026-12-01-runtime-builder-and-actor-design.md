# N16 — Runtime builder and per-handle actor — Design

**Status:** Approved 2026-12-01
**Ledger:** N16 (`docs/refactor/OWED-WORK-LEDGER.md`)
**Supersedes, in part:** `2026-11-29-gecko-runtime-and-cli-json-design.md` (landed as PR #109).
That document's §7.3 has `GeckoRuntime::new` as the only constructor and stamps a run with
`[identity] actor`; this one adds the builder and the per-handle actor and leaves the rest
as landed.

## Intent

`gecko-runtime` is the library Assembler, but the only way to add an extension today is to
edit `build_extensions` inside it (`extensions/README.md:32`). A downstream Rust program
cannot register its own `GeckoExtension`, or wrap the sandbox host bridge, without forking
the crate. Two Stage 2 items also need a place this one adds: N18 declares a long-lived
runtime on the builder, and N22's "view as" scopes a `Database` handle to another actor.

## Goals, non-goals, anti-goals

- **Goals:** a builder that registers custom extensions by their `[extensions] enabled` key
  and custom bridge layers; a `Database` handle that carries its own actor; both with no
  change to `gecko-bin` and no I/O at construction.
- **Non-goals:** N18's long-lived option (it lands with N18); a custom extension reading its
  own `gecko.toml` table (`GeckoConfig` drops unknown tables, so such an extension parses
  the file itself); any CLI flag for the actor.
- **Anti-goals:** weakening config validation, the belief-edge registry, the S3 scope gate or
  the run's stop flag; handing a custom bridge the `MemWriter`; letting a registered but
  unlisted extension activate.

## Approaches

1. **Factories run after `build_extensions`** (the first sketch): an opaque closure receives
   the config and the built-in list and pushes onto it. Rejected: `build_extensions` refuses
   any name it does not know (`config.rs:448`) before a factory could run, so a custom name
   could never be listed in `[extensions] enabled`; the closure would either bypass that
   list or force it to be loosened.
2. **Factories keyed by their `enabled` name (chosen):** the builder records
   `name → factory`, and `build_extensions` resolves every `enabled` entry against the
   built-ins and then the registered factories. The activation rule stays exactly as it is:
   compiled or registered into the binary, activated by `gecko.toml`.

## Design

### Builder

```rust
impl GeckoRuntime {
    pub fn new(cfg: GeckoConfig, conn: ConnectionOpts) -> Self; // = builder(cfg, conn).build()
    pub fn builder(cfg: GeckoConfig, conn: ConnectionOpts) -> GeckoRuntimeBuilder;
}

impl GeckoRuntimeBuilder {
    pub fn with_extension(
        self,
        name: impl Into<String>,
        factory: impl Fn() -> Box<dyn GeckoExtension> + Send + Sync + 'static,
    ) -> Self;
    pub fn with_bridge_layer(
        self,
        layer: impl Fn(&BridgeContext<'_>, ExtensionCallback) -> Result<ExtensionCallback, RuntimeError>
            + Send + Sync + 'static,
    ) -> Self;
    pub fn build(self) -> GeckoRuntime;
}
```

- The builder stores factories and layers in `Arc`s on `RuntimeInner`; callers pass plain
  closures.
- `build()` is infallible and does no I/O, opens no connection and assembles no extension,
  as `new` does today.
- A factory takes no arguments and cannot fail, like the built-in `extension()`
  constructors. It must be `Fn`, not `FnOnce`: a failed assembly is not kept in the
  `OnceLock`, so assembly may run again.

### Registration mistakes panic

`with_extension` panics on a programmer error that no config file can cause:

- the key `mem` or `cyber`, reserved whatever features are compiled, so a custom extension
  cannot take `cyber` in a `--no-default-features` build;
- an empty key, or one with leading or trailing whitespace (`name != name.trim()`);
- a key registered twice.

This keeps `build()` infallible, and the panic fires on the first line of startup.

### Assembly: `build_extensions(&cfg, &custom)`

It walks `cfg.extensions.enabled` in order:

1. The duplicate-key check (`seen.insert`) covers every key.
2. `mem` and `cyber` resolve as today, including the not-compiled `cyber` error.
3. Any other key is looked up in the registered factories and built.
4. An unregistered key gets today's `unknown or not-compiled extension: <key>` config error,
   field `extensions.enabled`.

After the list is built, assembly refuses two extensions with the same `name()`, including
a custom one named `mem-gecko` or `cyber-gecko`. The base dispatcher answers a call with
the first extension whose name matches (`ops/mod.rs:253`), so a duplicate would otherwise
be hidden without notice. The refusal is a `Config` error on `extensions.enabled`, naming
both keys, because removing one of them from `enabled` fixes it.

Every assembled extension, built-in or custom, then goes through `check_extension_schemas`
and `BeliefEdgeRegistry::from_extensions` unchanged. `schema_init` applies a custom
extension's schema the same way, because it reads the same assembled list.

### Bridge layers

```rust
pub struct BridgeContext<'a> {
    pub database: &'a str,
    pub run_ctx: &'a RunContext,
    pub graph: Arc<dyn GraphReader>,
    pub extensions: &'a [Box<dyn GeckoExtension>],
    pub edge_writer_for: &'a dyn Fn(&str) -> Result<Arc<dyn BeliefEdgeWriter>, RuntimeError>,
}
```

- `build_host_bridge` (`ops/mod.rs:234`) applies the layers after mem's and cyber's bridges,
  in registration order, so the last registered is outermost.
- A layer that returns an error fails the run before the script starts.
- `graph` is the run's own store (`Arc::clone(&store)` as `Arc<dyn GraphReader>`), so a server
  lost inside a custom layer still raises the store's stop flag and is reported as
  `TYPEDB_UNREACHABLE` (`lib.rs:160`).
- `edge_writer_for` is bound to mem's writer (`MemWriter::edge_writer_for`, which refuses an
  extension that declares no edges). The layer never receives the writer.
- A layer whose extension is registered but not listed in `enabled` returns `next`
  untouched. The doc comment and the `extensions/README.md` example show the check, as
  cyber's own bridge does it:
  `ctx.extensions.iter().any(|e| e.name() == "my-ext")`.
- The S3 scope gate runs in the executor before the callback is invoked, and the stop flag is
  checked after it returns, so both cover every layer with no change. Tests pin it.

### Per-handle actor

- `Database` gains `actor: ActorName`, set from `[identity] actor` by `rt.database(name)`.
- `db.actor()` reads it, and `db.with_actor(actor)` returns a clone scoped to another actor,
  leaving `GeckoConfig` unchanged.
- `run_playbook` stamps `self.actor` in its `RunContext` (`run.rs:486`), not the config's.
- The `with_actor` doc comment: the actor is never fed from unauthenticated client input,
  such as a raw HTTP header. The local CLI, MCP and HTTP servers keep `[identity] actor` for
  writes. A host that passes another actor authenticates the caller first, or limits that
  handle to read-only inspection (runtime spec Decision 1).

### Re-exports

`ActorName`, `GeckoRuntimeBuilder` and `BridgeContext` are re-exported from the crate root,
next to `GeckoConfig`.

### Docs

- `extensions/README.md`: the registration step gains the builder path for an extension
  that lives outside this repo, with the bridge-layer example and its activation check.
- `KNOWN-LIMITATIONS.md`: a custom extension cannot read its own `gecko.toml` table.

## Tests

Each is watched failing first.

- `runtime_builder_registers_custom_extension_and_bridge_layer`: a custom extension listed
  in `enabled` is assembled, its schema passes the registry, and its layer wraps the
  callback.
- `a_registered_but_unlisted_extension_is_not_assembled`.
- `an_unregistered_enabled_name_is_the_same_config_error`.
- `registering_a_reserved_name_panics` (`mem`, `cyber`, under both feature sets),
  `registering_a_blank_or_padded_name_panics`, `registering_a_name_twice_panics`.
- `two_extensions_with_one_name_are_refused`, including a custom `cyber-gecko`.
- `bridge_layers_wrap_in_registration_order`; `a_failing_layer_fails_the_run_before_it_starts`.
- `an_ungranted_call_is_refused_before_any_layer_runs`.
- `a_lost_server_inside_a_layer_is_typedb_unreachable`.
- `database_with_actor_overrides_handle_actor_without_mutating_config`; a live run stamped
  with a `with_actor` actor persists that actor.
- `server_and_read_ops_never_assemble_extensions` and the existing CLI suites stay green:
  `gecko-bin` keeps calling `new`.

## Left to the builder

- Field names on `RuntimeInner`, and whether the layers sit beside `resources`.
- The wording of the panic messages.
- Whether the `with_actor` live check extends `connection_test.rs` or gets its own file.
