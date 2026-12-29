# Writing a GECKO extension

An extension adds a domain to GECKO: a TypeQL schema fragment, host functions that
sandboxed playbooks can call, and (optionally) TypeDB functions. Extensions are
composed into a binary at **compile time** by the Assembler and **activated** at
run time by `gecko.toml`'s `[extensions] enabled`. The `mem` substrate is
forced-on and not listed; everything else is opt-in.

This document is the contract for authoring one. It is deliberately vendor-neutral
— the same rules apply whoever (or whatever) writes the code. Code-quality
conventions that apply repo-wide (parameterized TQL, greenfield comments, never
fabricate success on bad input) live in the root `CLAUDE.md`; this file covers the
extension **seams**.

`cyber-gecko` (`extensions/cyber-gecko`) is the reference implementation. When in
doubt, copy its shape. The memory itself is the run ledger (`core/gecko-ledger`), whose
schema the `mem` substrate carries.

## The `GeckoExtension` trait

Defined in `core/gecko-extension-api/src/lib.rs`. Implement it and expose a
constructor the Assembler can register:

| Method | Purpose |
| --- | --- |
| `name()` | Stable identifier, e.g. `"cyber-gecko"`. Used for host-call routing and the S3 scope prefix. |
| `schema()` | The extension's TypeQL, applied after core + the ledger in registration order. Return `""` for none. |
| `belief_edges()` | Declares the relations this extension writes alongside a belief, through `LedgerEdgeWriter`. |
| `host_imports()` | Declares the callable host functions (`HostImportDef { name, description }`). |
| `call_import(name, args)` | **Synchronous** dispatch for host imports that need nothing but their arguments. |
| `observation_summary(function, result)` | Optional: a few typed facts about a call, stored with its observation. Whoever can see a belief citing the call reads them, so keep out anything raw or secret; the host drops a summary over 4 KiB. |
| `document_type(doc)`, `check_documents(bundle, graph)`, `document_hook(bundle)` | Optional: the extension's own types of OKF document. See [Document types](#document-types). |

Register it in the Assembler (`build_extensions` in `gecko-runtime/src/config.rs`), and
build the extension only inside the CLI arms that use it — a typo in
`[extensions] enabled` must not break unrelated commands like `up`/`drop`.

### Registering an extension from another crate

A program that embeds `gecko-runtime` registers its own extensions on the runtime
builder, under the key `gecko.toml` lists them by, with no change to this repository:

```rust
let rt = GeckoRuntime::builder(cfg, conn)
    .with_extension("my-ext", || Box::new(MyExt::new()))
    .build();
```

```toml
[extensions]
enabled = ["my-ext"]
```

- The extension is assembled only when `enabled` lists its key, lazily, like a built-in
  one, and its schema goes through the same core and ledger checks and belief-edge registry.
- The keys `mem` and `cyber` are reserved, and registering one, an empty or padded key,
  or a key twice panics. An unregistered key in `enabled` is the usual
  `unknown or not-compiled extension` error.
- Two activated extensions with the same `name()` are refused: host calls are
  dispatched by that name.

An extension whose imports need the graph, the belief-edge writer or the run's
identity adds a **bridge layer** (see [Host-import seams](#host-import-seams-which-one-to-use)). A layer
wraps the host bridge after mem's and cyber's, receives a `BridgeContext`, and must
return `next` untouched when its extension is not activated. The returned callback
outlives the context, so it clones what it keeps:

```rust
let rt = GeckoRuntime::builder(cfg, conn)
    .with_extension("my-ext", || Box::new(MyExt::new()))
    .with_bridge_layer(|ctx, next| {
        if !ctx.extensions.iter().any(|e| e.name() == "my-ext") {
            return Ok(next);
        }
        let graph = Arc::clone(&ctx.graph);
        let edges = (ctx.edge_writer_for)("my-ext")?;
        let run_ctx = ctx.run_ctx.clone();
        Ok(Arc::new(move |ext, func, args| {
            if ext != "my-ext" {
                return next(ext, func, args);
            }
            my_ext::dispatch(&graph, &edges, &run_ctx, func, args)
        }))
    })
    .build();
```

`ctx.extensions`, `edge_writer_for` and the calls a layer receives all use the
extension's `name()`, not its `enabled` key; the two differ for the built-ins
(`cyber` activates `cyber-gecko`). The S3 scope gate refuses an ungranted call before any layer sees it, and a server
lost through `ctx.graph` is reported with the run as `TYPEDB_UNREACHABLE`. A layer
never receives mem's writer; `edge_writer_for` gives it the writer bound to the edges
an extension's schema declares. That writer carries the run's write policy: in a run an MCP
server starts, as in any run that is not a person's own, a belief names no method and
an `end` of a belief above `tool-derived` is refused with an `EntrenchmentViolation`
before anything is written, so a layer reports it to the playbook as the call's error.

## Document types

An extension can give an OKF file a type of its own, by the file's `type`. `gecko sync` and
every other OKF sync call three methods, in this order:

1. **`document_type(doc)`**, for each file, before the database is touched. `None` leaves the
   file a plain `concept`. A `TypedDocument` names the `concept` subtype it is stored as and
   its typed attributes, and nothing else of the file can be changed. An `Err` says what is
   wrong with the file.
2. The schemas are applied, and then **`check_documents(bundle, graph)`** reads the graph and
   returns refusals and warnings, each naming its file. The graph is as it was before this
   sync: look an id up in the bundle first.
3. **`document_hook(bundle)`** returns a `SyncHook` whose writes join the sync's
   transaction. It runs at every sync, for unchanged files too, so it is the place to
   reconcile the relations of the bundle's documents.

The first two steps each report every problem they find in one `INVALID_INPUT`, and no
document is written; the second has already created the database and applied its schema. The
host adds the file's name to what `document_type` says. A document that two loaded extensions
claim is refused. A file typed while an extension was loaded becomes a plain `concept` at the
next sync without it, and typed again at the next one with it, unless a belief refers to it:
then the sync that would change its type is refused.

## The schema fragment

- Subtype the core **`concept`** for records (observed, authoritative facts). It is
  concrete, so an unrecognized input can be ingested as a bare `concept` subtype.
  Do **not** subtype the abstract `okf-concept` unless your type is itself abstract
  (TypeDB requires an abstract type to have an abstract supertype).
- **Cross-fragment `plays`/`owns` additions** onto core or ledger types (e.g.
  `belief plays technique-detection:detection-claim;`) are applied additively from
  your fragment. Validate them against live TypeDB — `plays` additions are
  reliable; `owns` additions onto a foreign type are riskier.
- Records that carry queryable fields should persist them as **typed `owns`**, not
  as a `metadata-json` blob. Populate `OkfConcept.typed_attributes` (a
  `Vec<TypedAttribute>`); the syncer writes each as a real typed attribute on the
  entity's subtype. See cyber-gecko's STIX adapter.
- **Document every type, role, and function with `@doc`.** These strings live in the
  graph and are readable at runtime (`get_doc`, `get_relates_doc`), so a client — or
  an agent introspecting the live schema — can discover what your ontology means. It
  is **never inherited**, so a subtype and each `as`-renamed role needs its own. The
  string goes right after the label/return-type: `entity foo @doc("…"), owns …`,
  `relates bar @card(1..) @doc("…")`, `fun f() -> { foo } @doc("…"):`. On an
  **attribute** it must precede `value`, separated by a comma:
  `attribute foo @doc("…"), value string @values("a","b");`. Keep it to one accurate,
  greenfield sentence (no plan/epic tags). Attribute-level `@doc` is currently left to
  the source `#` comments; type/role/function coverage is the convention.
- **`alias` is a reserved word.** The belief-edge registry refuses an extension fragment
  that contains the token `alias` anywhere, so don't use it as a label.
- **No type or role renames.** The registry also refuses a fragment that
  renames a type or role (`redefine <type> label <new>;`,
  `redefine <relation>:<role> label <new>;`), including the extension's own types: it
  resolves every type by the label the fragments declare.
- **No role named `ended` or `withdrawn`.** The ledger's reads find what stops a belief by
  those roles alone, so the registry refuses a relation that declares one.
- **No modifying core or the ledger.** The registry refuses an extension fragment
  that `undefine`s or `redefine`s anything core or the ledger introduces, or that defines a
  function with a core or ledger function name. It runs before any extension schema is
  applied (`schema-init`, `sync`, `sync-stix`) and again when `run` builds the bridge.
- **A schema is a `define` fragment.** The registry refuses any `undefine` or `redefine`
  statement in it. There are no schema migrations during alpha (D-ALPHA): edit your
  `define` fragment, and a database built on the earlier text is dropped and
  re-initialized (`gecko drop <db>`, `gecko schema-init --database <db>`). Functions are
  the exception: the engine redefines changed functions itself on an existing database.
- **What holds is not restated.** A query that asks whether a claim counts inlines the
  clauses of `gecko_extension_api::ledger::clauses` (`holds`, `held`, `in_force`,
  `in_force_at`) and visibility from `gecko_extension_api::visibility`, and binds `$now`
  to the run's `occurred_at`. A stored function of the extension takes `$now` as a
  parameter and gets the same clauses when its schema is composed, as cyber's do.
  Changing a function's parameters is an ordinary edit to your `define` fragment: the
  engine redefines it, callees first.
- **Every graph `datetime` is UTC.** A bound passed to a function, a window written
  through a draft, and a value read back are all UTC instants; the host normalizes an
  offset spelling to the same instant.
- **A belief edge shows on the belief card.** The card reads every relation a belief
  plays a role in that is not the ledger's, from the live schema, so it needs no registration:
  the relation's own attributes, and for each other player its type, `concept-id`,
  `title` and `retired-at` when its type owns them, plus the `RoleDecl.key` the
  declaration names. Never a player's other attributes, so a document's `body` stays
  off the card.
- **Retiring a belief edge** cannot be done from an extension fragment. It is a reviewed
  change to the fragments, applied to a rebuilt database.
- **`@meta("key","value")` (client-readable schema metadata) is deliberately unused.**
  It only pays off when an *unknown-at-compile-time* client reads the schema; GECKO
  composes its schema at compile time and its current clients never introspect it. Two
  concrete candidates are parked for when a runtime schema-introspection consumer (an
  LLM agent reasoning over the live graph is the expected first one) lands: tagging
  cyber types with their STIX/ATT&CK origin, and tagging types with their invariant
  number / source-of-truth-vs-rebuildable classification.

## Host-import seams: which one to use

A sandboxed playbook calls `gecko.callExtension(ext, func, args)`. Every such call
is **S3 default-deny gated** in `wasm_executor.rs`: it runs only if the concept
granted the `ext:func` scope in its frontmatter (e.g.
`scopes: [cyber-gecko:claim]`). A scope has exactly one `:`, and each half is non-empty
with no `:` or whitespace; the gate matches the `(ext, func)` pair, so a call whose
names break that rule is refused before any scope lookup. The gate is checked
**before** the args are read or any dispatch runs, so a host function never has to
re-check scopes. Assembly refuses an extension whose `name()` or host-import name could
not be a scope half. The gate also refuses a scope that a person turned off. A host import's
`HostImportDef` `description` is what that person reads beside the switch, so write it for them.

`ext` and `func` must be strings, or the guest throws a `TypeError`. An absent,
`undefined` or `null` `args` is sent as `{}`. Any other `args` must convert to JSON:
a function, a non-finite number, a `Symbol`, a cyclic object or a `BigInt` throws a
`TypeError`. A non-object `args` is forwarded as is, and the handler judges it. The
callback runs once per call, and its reply may be up to 16 MiB.

There are two ways to service a call. Pick by what the function needs:

### 1. Plain synchronous imports — `call_import`

For a function that needs only its arguments (pure computation, in-memory work),
implement `call_import`. It is synchronous and receives no graph handle, no writer,
and no run identity. This is the simplest seam and the default.

If an import receives a missing or invalid field, **return an error** — never
default it (`""`, `0`) and report success. If your extension has no plain imports,
`host_imports()` returns `vec![]` and `call_import` errors.

### 2. Host-bridge imports — for graph / belief / run-identity access

An import that must read the graph, write beliefs with the extension's declared
edges, or know the run's identity **cannot** use `call_import` — that seam has
none of those. Instead it is serviced by a **host bridge**: a wrapper
around the sandbox's `ExtensionCallback` that captures the capabilities and
intercepts this extension's calls, delegating everything else to the inner
callback.

Two reference bridges exist, wired in `build_host_bridge` (`gecko-runtime/src/ops/mod.rs`):

- **mem** — `ledger_extension_callback` (`core/gecko-engine/src/sandbox/mem_host.rs`)
  routes `mem.*` to the `LedgerWriter`/`LedgerReader`.
- **cyber** — `cyber_extension_callback` (`extensions/cyber-gecko/src/detect/mod.rs`)
  routes the detect imports to a `GraphSnapshots` (one snapshot per detect read call)
  and a `LedgerEdgeWriter`.

When a host also calls an extension's operations directly (as `gecko-runtime` and
`gecko-mcp` call cyber's), keep one typed API under the bridge, as `cyber_gecko::detect`
does: requests checked before any I/O (`ClaimRequest::new` …), serde reports, and a
typed error (`DetectError`) the host maps to its own error codes. The bridge parses the
playbook's JSON into those requests and turns the reports into JSON, so the sandbox and
the host apply the same rules and the host never classifies an error by its words.

The shape (copy it):

```rust
pub fn my_extension_callback(
    graph: Arc<dyn GraphReader>,         // parameterized reads only
    edges: Arc<dyn LedgerEdgeWriter>,    // writes a belief with this extension's declared edges
    ctx: RunContext,                     // host-minted run identity (never sandbox-forged)
    base: ExtensionCallback,             // the inner callback to fall through to
) -> ExtensionCallback {
    let handle = tokio::runtime::Handle::current();
    Arc::new(move |ext, func, args| {
        if ext == MY_EXT && MY_FNS.contains(&func) {
            // Sync -> async: the callback is synchronous but the graph/writer are
            // async, so drive the future on the ambient multi-thread runtime.
            return tokio::task::block_in_place(|| handle.block_on(dispatch(/* … */)));
        }
        base(ext, func, args)   // not ours: delegate
    })
}
```

Wiring it (in `build_host_bridge`): construct the capabilities once, then fold your
bridge around the callback chain when your extension is activated. Bridges compose
— each wraps the previous, so a non-matching call falls through to the next and
finally to the base dispatcher.

Notes and invariants:

- **Run identity is the host's.** The `RunContext` (`run_id`/`actor`/`source`) is
  minted by the host per run; sandbox code cannot forge or omit it (invariant 2).
  Stamp every belief write with it.
- **The `GraphReader` seam** (`core/gecko-extension-api/src/graph.rs`): bridges get
  read-only graph access. `read(query, vars, row)` runs a parameterized `fetch` and
  returns JSON documents. Values cross as typed `GraphValue` params — never
  interpolate values into query text. Only fixed schema labels (types, roles,
  attributes) may be interpolated, and even those, if extension-supplied, should be
  validated as TypeQL identifiers first.
  `read_rows(query, vars, rows)` runs one query over many `given` rows and returns
  the documents of all of them. No order is promised across or within rows, so key
  each document by fetching an attribute the row matched. Rows should be distinct.
  `limit`, `sort` and `reduce` apply across all rows, so a per-row `limit 1` must
  not be batched: drop it and collapse host-side. Empty `rows` issue no query; an
  empty `vars` (use `read` for a query with no `given`) or a row whose length
  differs from `vars` is refused. A read of either kind must end in `fetch`; any
  other query is refused.
- **Belief edges.** A relation that attaches to a belief is declared in
  `belief_edges()` and written through the `LedgerEdgeWriter` the host binds to your
  extension (`assert_with_edges`): the belief and its edges commit in one transaction or
  not at all. Only the ledger writes the belief tier.
  The declaration's `scope` says whether beliefs with the edge belong in default recall
  and in the anomaly queue. Declare `EdgeScope::EVERYWHERE` unless they do not. The scope
  is stored with the graph, so it applies whether or not the extension is loaded.
- **Revising an edged belief.** `end` with a successor refuses a belief that carries a
  domain edge, found from the graph (any relation that is not one of the ledger's own),
  so an edge is never dropped by accident whichever extensions are enabled. An extension
  revises its own edged belief through `end_with_edges` with an `EdgedEnd`: the ending
  (which must name a successor), the edges `written` with the successor, the relations
  `dropped`, `keep_others` (give the successor the old edges of every relation of this
  extension that is neither) and `keep_assumptions` (give it the old belief's visible
  assumptions without saying the claim is the same, which `end.same_claim` does).
  Every extension edge of the old belief must be accounted for by one of these, and the
  writer refuses a relation the bound extension does not declare. A belief with an
  extension edge can be ended without a successor by any caller within its authority;
  an ending whose successor carries an edge cannot be withdrawn.
- **Import-time writes.** An import-time post-sync step (e.g. cyber's
  `cyber_post_sync`) returns a `Vec<GraphWrite>`, which the engine runs inside the
  sync transaction. The sync is guarded: a sync whose writes (or whose importer's
  concepts) change any belief-tier type's instance, attribute or link count is
  refused with `DbError::BeliefTierWrite` and commits nothing. A concept's
  `type_hint` must name a `concept` subtype. A changed `type_hint` replaces the
  concept: the sync deletes it with every relation it plays (core or extension,
  including one such as a STIX `uses` that links it to another bundle's concept) and
  inserts it under the new type, so it loses incoming links and extension relations
  that this sync's links and writes do not recreate. Garbage collection of a concept
  no belief edge references deletes it the same way. The sync refuses with `DbError::TypeChangeShared` when
  another bundle also contains it, and with `DbError::TypeChangeReferenced` when a
  belief edge references it, since the edge cannot follow. Garbage collection retires, rather than
  deletes, a concept a belief edge references: it keeps the entity, its ID and
  containment, removes its other attributes and relations, and sets `retired-at`.
  A required attribute on a concept subtype is kept across retirement.
- **Multi-thread runtime required.** `block_in_place` panics on a current-thread
  runtime; the binary and sandbox both run multi-thread.
- **Still never fabricate.** Validate arguments and refuse to act on references that
  don't exist in the graph, rather than writing a meaningless record.

### Why the bridge is wired in the binary, not the trait

`ExtensionCallback` lives in `gecko-extension-api`, beside `GeckoExtension`, so an
extension can define its bridge without depending on the engine. The bridge is
still composed in `build_host_bridge`, because the host owns everything a bridge
captures: the `GraphReader`, the `LedgerEdgeWriter` bound to the extension, and the
`RunContext`. Adding a new bridged extension means adding one fold there, next to
mem's and cyber's.

## Checklist for a new extension

1. Crate under `extensions/<name>/`, depending only on `gecko-extension-api` —
   never `gecko-engine` or `typedb-driver`. CI enforces this with
   `scripts/check-extension-deps.sh`.
2. Implement `GeckoExtension`; return your schema fragment from `schema()`.
3. Validate the schema against live TypeDB (a schema-init test on a throwaway DB).
4. Plain imports → `call_import`. Graph-read/belief/identity imports → a host
   bridge wired in `build_host_bridge`, over a `GraphReader` and a
   `LedgerEdgeWriter`.
5. Persist queryable record fields as `typed_attributes`, not `metadata-json`.
6. Register in `build_extensions`, activate via `gecko.toml`, grant scopes in
   playbook frontmatter (`scopes: [<name>:<func>]`; neither half may hold `:` or
   whitespace).
7. Tests: schema applies, imports validate bad input, and an end-to-end sync/run.
