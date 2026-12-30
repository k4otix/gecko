//! Assembling a [`GeckoRuntime`] with extensions and host-bridge layers that live
//! outside this crate.

use std::sync::Arc;

use gecko_extension_api::ledger::LedgerEdgeWriter;
use gecko_extension_api::{ExtensionCallback, GeckoExtension, GraphReader, RunContext};

use crate::config::GeckoConfig;
use crate::error::RuntimeError;
use crate::{ConnectionOpts, GeckoRuntime, OwnerFiles};

/// The extension keys this crate resolves itself; a registered extension cannot
/// take one, whatever features are compiled.
const RESERVED_EXTENSION_KEYS: &[&str] = &["mem", "cyber", "http", "files"];

/// Builds a registered extension each time the extensions are assembled.
pub(crate) type ExtensionFactory = Arc<dyn Fn() -> Box<dyn GeckoExtension> + Send + Sync>;

/// Wraps a run's host bridge.
pub(crate) type BridgeLayer = Arc<
    dyn Fn(&BridgeContext<'_>, ExtensionCallback) -> Result<ExtensionCallback, RuntimeError>
        + Send
        + Sync,
>;

/// Resolves the belief-edge writer bound to one extension's declared edges.
pub type EdgeWriterLookup<'a> =
    dyn Fn(&str) -> Result<Arc<dyn LedgerEdgeWriter>, RuntimeError> + 'a;

/// What a bridge layer sees of the run it wraps.
///
/// The callback a layer returns outlives this context, so a layer clones what its
/// callback keeps (`ctx.database.to_string()`, `ctx.run_ctx.clone()`,
/// `Arc::clone(&ctx.graph)`) and resolves `edge_writer_for` before it returns.
/// Only the runtime builds one; it may gain fields.
#[non_exhaustive]
pub struct BridgeContext<'a> {
    /// The database the run executes against.
    pub database: &'a str,
    /// The run's host-minted identity.
    pub run_ctx: &'a RunContext,
    /// The run's own graph store, so a server lost inside a layer is reported with
    /// the run.
    pub graph: Arc<dyn GraphReader>,
    /// The activated extensions: mem first, then in `[extensions] enabled` order. A
    /// layer whose extension is registered but not listed there finds it missing.
    /// Match on [`GeckoExtension::name`] (`cyber-gecko`), not the `enabled` key
    /// (`cyber`).
    pub extensions: &'a [Box<dyn GeckoExtension>],
    /// The belief-edge writer bound to the edges an extension's schema declares,
    /// looked up by [`GeckoExtension::name`], not the `enabled` key. It serves any
    /// extension, cyber's included: a layer is trusted host code compiled into the
    /// binary. It fails, as a config error naming the extension, for one that
    /// declares no edges. The ledger itself is never handed out.
    pub edge_writer_for: &'a EdgeWriterLookup<'a>,
}

/// Builds a [`GeckoRuntime`] with extensions and host-bridge layers registered
/// from outside this crate. Building does no I/O, opens no connection and
/// assembles no extension.
pub struct GeckoRuntimeBuilder {
    cfg: GeckoConfig,
    conn: ConnectionOpts,
    extensions: Vec<(String, ExtensionFactory)>,
    layers: Vec<BridgeLayer>,
    owner_files: OwnerFiles,
    own_port: Option<u16>,
}

impl GeckoRuntimeBuilder {
    pub(crate) fn new(cfg: GeckoConfig, conn: ConnectionOpts) -> Self {
        GeckoRuntimeBuilder {
            cfg,
            conn,
            extensions: Vec::new(),
            layers: Vec::new(),
            owner_files: OwnerFiles::None,
            own_port: None,
        }
    }

    /// Registers an extension under its `[extensions] enabled` key. It is assembled
    /// only when `gecko.toml` lists that key, and then goes through the same schema
    /// and belief-edge checks as a built-in extension.
    ///
    /// # Panics
    ///
    /// When `name` is `mem`, `cyber` or `http`, is empty or padded with whitespace, or is
    /// already registered.
    pub fn with_extension(
        mut self,
        name: impl Into<String>,
        factory: impl Fn() -> Box<dyn GeckoExtension> + Send + Sync + 'static,
    ) -> Self {
        let name = name.into();
        assert!(
            !RESERVED_EXTENSION_KEYS.contains(&name.as_str()),
            "extension key '{name}' is reserved by gecko-runtime"
        );
        assert!(
            !name.is_empty() && name == name.trim(),
            "extension key {name:?} must be non-empty with no surrounding whitespace"
        );
        assert!(
            !self.extensions.iter().any(|(key, _)| *key == name),
            "extension key '{name}' is registered twice"
        );
        self.extensions.push((name, Arc::new(factory)));
        self
    }

    /// Registers a layer around every run's host bridge. Layers wrap after mem's
    /// and cyber's bridges, in registration order, so the last registered sees a
    /// call first. A layer that fails fails the run before its script starts. The
    /// S3 scope gate runs before every layer, and the run's stop flag is checked
    /// after it.
    ///
    /// Both the layer and the callback it returns run synchronously on a runtime
    /// worker inside `run_playbook`: async work goes through `block_in_place` and
    /// `Handle::block_on`, and slow setup belongs in the callback, not the layer.
    ///
    /// A layer serving one extension checks that it is activated and otherwise
    /// returns `next` untouched:
    ///
    /// ```ignore
    /// builder.with_bridge_layer(|ctx, next| {
    ///     if !ctx.extensions.iter().any(|e| e.name() == "my-ext") {
    ///         return Ok(next);
    ///     }
    ///     let graph = Arc::clone(&ctx.graph);
    ///     let edges = (ctx.edge_writer_for)("my-ext")?;
    ///     let run_ctx = ctx.run_ctx.clone();
    ///     Ok(Arc::new(move |ext, func, args| {
    ///         if ext != "my-ext" {
    ///             return next(ext, func, args);
    ///         }
    ///         my_ext::dispatch(&graph, &edges, &run_ctx, func, args)
    ///     }))
    /// })
    /// ```
    pub fn with_bridge_layer(
        mut self,
        layer: impl Fn(&BridgeContext<'_>, ExtensionCallback) -> Result<ExtensionCallback, RuntimeError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.layers.push(Arc::new(layer));
        self
    }

    /// Lets playbooks use the connections and folders of `source`, each off for a playbook
    /// until a person turns it on. Without a source there are none. The files are read each time
    /// they are needed, so a change needs no restart.
    pub fn with_owner_files(mut self, source: OwnerFiles) -> Self {
        self.owner_files = source;
        self
    }

    /// The port this process serves on. No playbook reaches it on this computer.
    pub fn with_own_port(mut self, port: u16) -> Self {
        self.own_port = Some(port);
        self
    }

    /// The runtime, reporting to a [`NoopObserver`](crate::NoopObserver).
    pub fn build(self) -> GeckoRuntime {
        GeckoRuntime::assemble(
            self.cfg,
            self.conn,
            self.extensions,
            self.layers,
            self.owner_files,
            self.own_port,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Arc;

    use gecko_extension_api::ExtensionCallback;

    use crate::config::{GeckoConfig, substrate};
    use crate::tests::conn_at;
    use crate::{BridgeContext, GeckoRuntime, GeckoRuntimeBuilder, NoopObserver, RuntimeError};

    fn builder() -> GeckoRuntimeBuilder {
        GeckoRuntime::builder(GeckoConfig::default(), conn_at("127.0.0.1:1"))
    }

    fn pass_through(
        _ctx: &BridgeContext<'_>,
        next: ExtensionCallback,
    ) -> Result<ExtensionCallback, RuntimeError> {
        Ok(next)
    }

    fn panics(register: impl FnOnce() -> GeckoRuntimeBuilder) -> bool {
        catch_unwind(AssertUnwindSafe(register)).is_err()
    }

    #[test]
    fn registering_a_reserved_name_panics() {
        for name in ["mem", "cyber", "http", "files"] {
            assert!(
                panics(|| builder().with_extension(name, substrate)),
                "{name} is reserved"
            );
        }
    }

    #[test]
    fn registering_a_blank_or_padded_name_panics() {
        for name in ["", " x", "x "] {
            assert!(
                panics(|| builder().with_extension(name, substrate)),
                "{name:?} is refused"
            );
        }
    }

    #[test]
    fn registering_a_name_twice_panics() {
        assert!(panics(|| builder()
            .with_extension("x", substrate)
            .with_extension("x", substrate)));
    }

    #[test]
    fn with_observer_keeps_the_registrations() {
        let rt = builder()
            .with_extension("x", substrate)
            .with_bridge_layer(pass_through)
            .build()
            .with_observer(Arc::new(NoopObserver));
        assert_eq!(rt.inner.custom_extensions.len(), 1);
        assert_eq!(rt.inner.bridge_layers.len(), 1);
    }

    #[test]
    fn the_builder_assembles_nothing_at_build() {
        let rt = builder().with_extension("x", substrate).build();
        assert!(rt.inner.extensions.get().is_none());
    }
}
