//! # gecko-extension-api
//!
//! The **extension contract** for the GECKO framework — and nothing else.
//!
//! Domain extensions (`cyber-gecko`) implement [`GeckoExtension`] to contribute a TypeQL schema and host-imported
//! functions. This crate isolates that contract from the rest of the engine
//! (parser, sandbox, syncer, router), so an extension needs only this thin
//! crate — never a dependency on the whole engine — to implement one trait.
//!
//! Extensions depend on this thin crate; `gecko-engine` re-exports these types
//! for its internal plumbing; the Assembler (`gecko-bin`) dispatches over
//! `Box<dyn GeckoExtension>`.
//!
//! ## The security invariant
//! The host mediates every capability. **Registration is the gate**: an
//! extension that `gecko-bin` registers gets its [`host_imports`] loaded and its
//! write-paths opened; an unregistered one gets neither. Extensions never expose
//! a write-path that bypasses host mediation. The host hands no extension the memory's
//! [`LedgerWriter`](ledger::LedgerWriter): the runtime binds it to mem's own sandbox bridge alone.
//!
//! [`host_imports`]: GeckoExtension::host_imports

use serde::{Deserialize, Serialize};

// ── Epistemic substrate contract ──────────────────────────────────────────────
//
// `RunContext`, the ledger's traits and `Embedder` live alongside
// `GeckoExtension`/`HostImportDef` in this same crate. `gecko-ledger` implements the
// traits; `gecko-engine` uses them for the sandbox host bridge.
pub mod belief_edge;
pub mod bitemporal;
pub mod clock;
pub mod document;
pub mod epistemic;
pub mod error;
pub mod graph;
pub mod guest_value;
pub mod ids;
pub mod kebab;
pub mod ledger;
pub mod okf;
pub mod provenance;
pub mod relation_syntax;
pub mod scope;
pub mod semantic;
pub mod validation;
pub mod visibility;

pub use belief_edge::{AttrDecl, AttrValueType, BeliefEdge, BeliefEdgeDecl, EdgeScope, RoleDecl};
pub use bitemporal::{BitemporalPoint, ClaimsBasis};
pub use clock::{FixedClock, StepClock, SystemClock, WriteClock};
pub use document::{DocumentCheck, TypedDocument};
pub use epistemic::{Chunk, DerivationMethod};
pub use error::{EndedBelief, EndedState, EpistemicError, MissingIds};
pub use graph::{
    GraphReader, GraphSnapshots, GraphStore, GraphValue, GraphWrite, RowCountMismatch, SyncHook,
    distinct_string_values, is_schema_label, validate_read_rows,
};
pub use guest_value::{shown, whole_number};
pub use ids::{ActorId, AnomalyId, ConceptId, DateTime, EdgeId, MemId, RunId};
pub use provenance::{
    MAX_RUN_OBSERVATIONS, ObservedCall, PendingObservation, ProvenanceSource, RunContext,
    RunScratch, SharedScratch,
};
pub use scope::{Scope, is_scope_part};
pub use semantic::{BeliefState, Embedder, validate_vector};

/// Host-imported function definition exposed to sandboxed scripts.
///
/// Returned by [`GeckoExtension::host_imports`] to declare which functions the
/// extension makes callable from sandboxed playbook code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostImportDef {
    /// Function name callable from the script (e.g., "mde_isolate").
    pub name: String,
    /// Human-readable description.
    pub description: String,
}

/// Host-side handler for a sandboxed `host_call_extension(ext, func, args)` call,
/// returning its JSON result or an error message.
pub type ExtensionCallback = std::sync::Arc<
    dyn Fn(&str, &str, serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync,
>;

/// Trait that domain-specific extensions must implement.
///
/// The Assembler binary (`gecko-bin`) instantiates extension structs and passes
/// them to the engine via this trait. This wires TypeDB schemas and host-imported
/// Wasm functions together at startup without violating the dependency graph.
///
/// # The Golden Rule
/// `gecko-engine` MUST NEVER import or reference anything in `extensions/`.
/// If a feature feels like it belongs in the core but requires knowledge of
/// an IP address, an asset, or a SIEM, the interface is abstracted here,
/// and the logic is implemented in the extension.
#[async_trait::async_trait]
pub trait GeckoExtension: Send + Sync {
    /// Extension name (e.g., "cyber-gecko").
    fn name(&self) -> &str;

    /// TypeQL schema to apply additively on top of the core schema.
    ///
    /// Must use `sub` to inherit from `okf-concept` or `okf-link` types
    /// defined in the core schema (design §4).
    fn schema(&self) -> &str;

    /// Relations this extension attaches to a belief, which the ledger writes atomically with
    /// it. Empty when the extension adds no belief edges.
    fn belief_edges(&self) -> &[BeliefEdgeDecl] {
        &[]
    }

    /// Host-imported functions this extension provides to sandboxed scripts.
    ///
    /// These are registered with the sandbox engine and callable from
    /// Rhai/QuickJS code during playbook execution.
    fn host_imports(&self) -> Vec<HostImportDef>;

    /// Optional initialization hook called after schema application.
    /// Extensions can use this to seed initial data or validate configuration.
    fn on_init(&self) -> Result<(), Box<dyn std::error::Error>> {
        Ok(())
    }

    /// Execute a host import function provided by this extension.
    fn call_import(
        &self,
        name: &str,
        _args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        Err(format!("Import '{name}' not implemented"))
    }

    /// The type this extension gives an OKF document, or `None` when it is not one of its
    /// own. Called for each file before the database is touched, so it judges the file
    /// alone. An `Err` refuses the bundle; it says what is wrong with the file, whose name
    /// the host adds.
    fn document_type(&self, _doc: &okf::OkfConcept) -> Result<Option<TypedDocument>, String> {
        Ok(None)
    }

    /// Checks the bundle's documents against the graph, before the sync's transaction and
    /// after the schemas are applied. It reads only.
    ///
    /// A refusal or a warning about one file starts with the file, as `<source_path>: `, so
    /// that whoever edits that file learns that it is theirs.
    ///
    /// `graph` is as it was before this sync: it lacks a document the bundle adds, holds
    /// one under the type it had, and still holds one whose file is gone. So an id is
    /// looked up in `bundle` first, and in the graph only when the bundle does not have it.
    async fn check_documents(
        &self,
        _bundle: &okf::OkfBundle,
        _graph: &dyn GraphReader,
    ) -> Result<DocumentCheck, EpistemicError> {
        Ok(DocumentCheck::default())
    }

    /// The hook that writes the relations the bundle's documents need, in the sync's
    /// transaction, or `None` when they need none. It runs at every sync, for unchanged
    /// files too, and tolerates a node that vanished since [`Self::check_documents`].
    fn document_hook(&self, _bundle: &okf::OkfBundle) -> Option<Box<dyn SyncHook>> {
        None
    }

    /// A few typed facts about one call of `function` that a playbook made and the host
    /// serviced, kept with the call's observation: a count, a status, a name. `result` is
    /// what the call returned.
    ///
    /// Whoever can see a belief that cites the call reads them, so they hold nothing raw or
    /// secret. The host keeps an empty summary in place of one that is not small.
    fn observation_summary(
        &self,
        _function: &str,
        _result: Result<&serde_json::Value, &str>,
    ) -> serde_json::Map<String, serde_json::Value> {
        serde_json::Map::new()
    }
}
